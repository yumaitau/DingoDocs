# Architecture

DingoDocs is a Next.js 16 App Router monolith. React Server Components render protected data by default; Client Components are limited to browser interactions such as the command palette and responsive navigation. Server Actions handle first-party mutations, Route Handlers expose versioned integration APIs, and services/repositories hold business and persistence logic.

## Boundaries

- `src/app`: routes, layouts, Route Handlers, and thin request composition
- `src/features`: domain workflow rules independent of React
- `src/server/actions`: validated first-party mutations
- `src/server/services`: multi-step domain orchestration
- `src/server/repositories`: tenant-aware persistence access
- `src/db/schema`: domain-separated Drizzle schemas
- `src/lib/auth`: Better Auth and session resolution
- `src/lib/permissions`: RBAC matrix and authoritative server checks
- `src/lib/storage`: local and S3-compatible storage providers
- `src/lib/jobs`: PostgreSQL-backed job claiming, retries, and dead-letter state
- `src/lib/audit`: redacted audit event recording
- `src/mcp`: shared MCP tool catalog, JSON-RPC protocol, stdio server, and REST client
- `src/lib/reports`: professional pentest template and white-label branding helpers

## MCP and scanner ingest

The REST API under `/api/v1` is the source of truth. The stdio MCP process (`pnpm mcp`) and the HTTP JSON-RPC endpoint (`POST /api/mcp`) are facades: they authenticate a Bearer `dd_pat_` / `dd_svc_` key, then call the same tenant-scoped routes. Scanner ingest (`POST /api/v1/engagements/{id}/imports`) stores the original output as internal evidence, creates draft findings and assets for new fingerprints, and records a testing-journal note plus timeline event. Findings created this way remain `draft` until they complete the existing review and publication workflow.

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

Better Auth owns users, credential and OAuth accounts, sessions, verification tokens, and TOTP records through its Drizzle adapter. Session tokens are secure HTTP-only cookies. The route proxy is only a fast redirect path; protected layouts, Server Actions, and Route Handlers resolve the session again on the server. Authentication tables remain separate from the engagement domain while foreign keys preserve attribution.

Email/password, magic-link, TOTP, session revocation data, and OAuth proxy foundations are configured. Social and OIDC providers are enabled only when their server-side environment credentials are configured. Per-organisation SAML 2.0 is a first-party Better Auth plugin (`src/lib/auth/saml-plugin.ts`) configured in each organisation's security policy; see [Security model](security.md#per-organisation-saml-sso).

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

Background jobs run in a Go dispatcher (`internal/jobs`) on goroutines, not on the Node.js event loop. It lives in the Go route process that Next.js builds from `src/app/api/internal/jobs/start/route.go` (`experimental.goRoutes`, Next.js 16.5+). Next.js only starts that process on the first request to a Go route, so `instrumentation.ts` calls the start route at boot and every minute after that. The call is idempotent, and it restarts the dispatcher if the Go process was replaced. Both internal routes require a bearer token derived from `BETTER_AUTH_SECRET` (`dingodocs:internal-jobs:v1`), and the callback origin must be loopback or `INTERNAL_APP_ORIGIN`.

PostgreSQL rows are claimed with `FOR UPDATE SKIP LOCKED` and a lease (`JOB_LEASE_SECONDS`). Completion writes are fenced by the claimed `locked_at`. Failed jobs use exponential backoff and reach `dead_letter` after their configured attempt limit. Each of two lanes polls on its own goroutine pool:

- **delivery** (Go-native, `JOB_DELIVERY_CONCURRENCY`, default 16): webhook delivery (HMAC-signed), notification delivery (Slack, Teams, Discord, webhook, in-app, SMTP) and `health.noop`. Outbound requests use the same SSRF rules as `src/lib/security/outbound-url.ts`: every resolved address is re-checked at connect time and redirects are refused.
- **node** (`JOB_NODE_CONCURRENCY`, default 2): every other job type. Report rendering, evidence scanning and retention need JavaScript libraries, so Go posts the claimed job to `/api/internal/jobs/run`. Node runs it there, and Go records the outcome.

A slow report render therefore cannot hold up webhook delivery. Retention is enqueued daily at 02:15 in `CRON_TIMEZONE`. Set `JOB_RUNTIME=node` to fall back to the in-process Node poller. Scanner imports run inline in the request, with the existing cap of 10,000 records. They are applied with set-based, chunked statements rather than per-item queries.
