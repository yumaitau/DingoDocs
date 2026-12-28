# Architecture

DingoDocs is a single Go binary (`cmd/dingodocs`) with an embedded React single-page application. The Go server owns every route: the versioned REST API (`/api/v1`), the client portal API (`/api/portal`), Better Auth–compatible authentication (`/api/auth/*`, same tables, password hashes and signed session cookies), SCIM, MCP, and the JSON endpoints the SPA uses in place of server actions (`/api/app/<domain>/*`, same-origin and `X-DingoDocs-Action` protected). Any other path serves the SPA, which renders pages client-side with React Router and TanStack Query. The binding contract is [docs/rewrite/ARCHITECTURE.md](rewrite/ARCHITECTURE.md).

## Boundaries

- `cmd/dingodocs`: `serve`, `migrate [status]`, `seed`, `mcp`, `healthcheck` and the findings YAML CLI
- `internal/server`: router assembly, middleware, route-ownership table, health/readiness, SPA fallback
- `internal/app/<domain>`: one package per domain (auth core, auth federation, engagements, findings, reports, portal, imports/exchange, platform, integrations/ops, tooling); cross-domain calls go through ports in `internal/app/services.go`
- `internal/db`: pgx pool, tenant scoping (`WithTenant` sets the RLS role and organisation per transaction), embedded SQL migrations with a Drizzle-compatible journal
- `internal/auth/session`: Better Auth 1.7 cookie, password-hash and session core
- `internal/authz`: RBAC matrix, principals (sessions, `dd_pat_` / `dd_svc_` keys), MFA policy and authoritative server checks
- `internal/audit`: redacted audit event recording
- `internal/jobs`, `internal/outbound`, `internal/integrationcrypto`: PostgreSQL job queue and dispatcher, SSRF-safe outbound HTTP, integration secret encryption
- `internal/app/tooling/mcp`: MCP tool catalogue and JSON-RPC protocol (stdio and HTTP)
- `web/`: Vite + React SPA; `web/src/routes/<domain>.tsx` route tables and `web/src/domains/<domain>/` pages

## MCP and scanner ingest

The REST API under `/api/v1` is the source of truth. The stdio MCP process (`dingodocs mcp`) and the HTTP JSON-RPC endpoint (`POST /api/mcp`) are facades: they authenticate a Bearer `dd_pat_` / `dd_svc_` key, then call the same tenant-scoped routes. Scanner ingest (`POST /api/v1/engagements/{id}/imports`) stores the original output as internal evidence, creates draft findings and assets for new fingerprints, and records a testing-journal note plus timeline event. Findings created this way remain `draft` until they complete the existing review and publication workflow.

White-label report rendering merges organisation branding with the template definition. Logo fields accept `data:image/png` or `data:image/jpeg` URIs only; `http(s)` URLs are discarded to prevent SSRF during PDF generation.

## Entity overview

```mermaid
erDiagram
  ORGANISATION ||--o{ ORGANISATION_MEMBER : contains
  USER ||--o{ ORGANISATION_MEMBER : joins
  ORGANISATION ||--o{ CLIENT : owns
  CLIENT ||--o{ CLIENT_CONTACT : has
  CLIENT ||--o{ ENGAGEMENT : commissions
  ENGAGEMENT ||--o{ SCOPE_VERSION : versions
  SCOPE_VERSION ||--o{ SCOPE_ITEM : contains
  ENGAGEMENT ||--o{ ASSET : tracks
  ENGAGEMENT ||--o{ FINDING : produces
  FINDING_TEMPLATE ||--o{ FINDING : snapshots
  FINDING ||--o{ FINDING_VERSION : versions
  FINDING ||--o{ FINDING_TRANSITION : transitions
  FINDING ||--o{ REMEDIATION_UPDATE : records
  FINDING ||--o{ RETEST_ATTEMPT : verifies
  RETEST_ATTEMPT ||--o{ RETEST_NOTE : documents
  RETEST_ATTEMPT }o--o{ EVIDENCE : supports
  ENGAGEMENT ||--o{ EVIDENCE : preserves
  EVIDENCE }o--o{ FINDING : supports
  ENGAGEMENT ||--o{ REPORT : generates
  REPORT ||--o{ REPORT_VERSION : publishes
  ENGAGEMENT ||--o{ TASK : coordinates
  ORGANISATION ||--o{ AUDIT_EVENT : records
```

## Authentication

The Go server implements Better Auth 1.7's wire and data formats over the same tables: users, credential and OAuth accounts, sessions, verification tokens, passkeys and TOTP records. Existing password hashes, signed session cookies, passkeys and encrypted TOTP secrets keep working. Session tokens are secure HTTP-only cookies. The SPA's route guards only decide redirects; every API endpoint resolves the session again on the server. Authentication tables remain separate from the engagement domain while foreign keys preserve attribution.

Email/password, magic-link, TOTP, passkeys, session revocation, and OAuth proxy are supported. Social and OIDC providers are enabled only when their server-side environment credentials are configured. Per-organisation SAML 2.0 (`internal/app/authfederation`) is configured in each organisation's security policy; see [Security model](security.md#per-organisation-saml-sso).

### Better Auth 1.7 upgrade

Generic OAuth and Entra sign-in now use the social sign-in API. Before deploying this version, register `/api/auth/callback/oidc` (or the configured `OIDC_PROVIDER_ID`) and `/api/auth/callback/microsoft-entra-id` at the corresponding identity provider instead of the old `/api/auth/oauth2/callback/...` URLs. OIDC issuer validation now comes from `OIDC_DISCOVERY_URL`; `OIDC_ISSUER` is no longer used. Entra requires a concrete tenant GUID.

Run database migrations before starting the updated app. Migration `0012_better_auth_1_7_mfa` adds the MFA verification and lockout columns, preserving verified enrolments from each user's existing MFA-enabled flag.

Existing Microsoft accounts require a data migration before accepting sign-in traffic: map each `microsoft-entra-id` account's old `sub` identifier to its verified directory `oid`. Use verified stored ID tokens or a trusted Entra export; do not infer the mapping or merge users by email. Check for duplicate `(providerId, accountId)` pairs using the configured database column names. See the [Better Auth 1.7 upgrade guide](https://better-auth.com/docs/guides/1-7-upgrade-guide) for the required identity migration. The 1.6 account schema needs no new issuer column when upgrading directly to 1.7.5.

## Authorisation and multi-tenancy

Every organisation-owned table contains `organisation_id`. An active-organisation cookie is a hint, never authority. `resolveActiveOrganisation` checks that hint against current membership and falls back only to another valid membership. Server operations call `requirePermission`; repository lookups accept a server-derived tenant scope and combine it with record identifiers.

Client-provided organisation identifiers are not accepted as authority. Cross-client and cross-engagement access is further constrained through membership, classification, publication state, and evidence visibility in the relevant services.

Client roles have a separate `/portal` route group and cannot render the internal application layout. Portal services derive access through the current user, client contact, and engagement-contact grant in one tenant-scoped join. Findings require both a publication timestamp and explicit client visibility; report visibility is version-specific. Approved scope, client-visible evidence and comments, and client-visible retest notes are selected independently, so internal notes and QA content are never loaded and then filtered in the browser. The same role boundary rejects browser sessions and client-owned keys at organisation-wide REST endpoints.

Remediation updates and retest requests are append-only. A retest request snapshots the original finding and remediation state, while completion creates a new finding version and, when a published report exists, a new draft report revision. Original report versions remain immutable.

## Background work

Background jobs run in a Go dispatcher (`internal/jobs`) on goroutines inside `dingodocs serve`; it starts with the server. Domains register their job handlers (report rendering, evidence scanning, retention) through the `Jobs` port.

PostgreSQL rows are claimed with `FOR UPDATE SKIP LOCKED` and a lease (`JOB_LEASE_SECONDS`). Completion writes are fenced by the claimed `locked_at`. Failed jobs use exponential backoff and reach `dead_letter` after their configured attempt limit. Each of two lanes polls on its own goroutine pool:

- **delivery** (`JOB_DELIVERY_CONCURRENCY`, default 16): webhook delivery (HMAC-signed), notification delivery (Slack, Teams, Discord, webhook, in-app, SMTP) and `health.noop`. Outbound requests (`internal/outbound`) re-check every resolved address at connect time and refuse redirects.
- **work** (`JOB_NODE_CONCURRENCY`, default 2): every other job type, e.g. report rendering, evidence scanning and retention.

A slow report render therefore cannot hold up webhook delivery. Retention is enqueued, and reminders for due tasks are sent, daily at 02:15 in `CRON_TIMEZONE`. `JOB_RUNTIME=disabled` stops the dispatcher in that process (e.g. for a separate API-only replica). Scanner imports run inline in the request, with the existing cap of 10,000 records. They are applied with set-based, chunked statements rather than per-item queries.
