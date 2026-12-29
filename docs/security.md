# Security model

The practical baseline is OWASP ASVS Level 2 with additional controls for sensitive assessment evidence and multi-tenant operation.

## Primary threats and controls

| Threat                    | Principal controls                                                                                                                                                                                                                               |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Cross-organisation access | Server-derived tenant context, organisation key on owned tables, scoped repositories, membership revalidation, PostgreSQL row-level security on tenant content tables (see below), integration tests                                             |
| Cross-engagement access   | Need-to-know ACL: only organisation owners/admins see every engagement; other roles require an engagement membership. Lists, search, evidence, reports, and writes use that membership. Engagement assignment is the ACL, not a privilege add-on |
| Invitation privilege      | Invites cannot grant a more privileged role than the inviter. Accepting an invite cannot overwrite an active membership                                                                                                                          |
| Identifier enumeration    | UUID identifiers, tenant predicates, uniform not-found behaviour                                                                                                                                                                                 |
| Session theft             | HTTP-only secure cookies, SameSite, finite expiry, revocation records, MFA support, and one-click admin Force logout revoking both browser sessions and personal API/MCP keys for the organisation                                               |
| Stored XSS                | React output encoding, restrictive CSP, server-side validation                                                                                                                                                                                   |
| Evidence leakage          | Private storage, opaque keys, signed short-lived S3 URLs, server-authorised downloads, download audit events                                                                                                                                     |
| Malicious uploads         | Size and type allowlists, filename normalisation, SHA-256 hashing, malware-scan state, quarantine-ready jobs, sandboxed preview CSP (`sandbox`), forced attachment download for PDF, DOCX, MP4, and binary archives                              |
| Workflow bypass           | Explicit transition graph, permission checks, reasoned override, append-only transition and audit records                                                                                                                                        |
| Client portal leakage     | Separate role-gated routes, named engagement grants, explicit publication flags, server-side field selection, uniform 404 tests                                                                                                                  |
| Secret disclosure         | Server-only provider credentials, redacted audit metadata, no browser storage tokens, no sensitive content in email                                                                                                                              |
| Job replay or duplication | Idempotency keys, transactional claiming, retry/backoff, dead-letter state, single in-flight lock per organisation export, and a per-organisation cap of 4 concurrent active report generation jobs                                              |

## Operational requirements

Use TLS, high-entropy unique secrets, encrypted disks, isolated networks, regular coordinated backups, dependency scanning, and a supported PostgreSQL release (PostgreSQL 16+). Configure an SMTP or Amazon SES provider before production and ensure notification templates contain links and metadata only, never finding or evidence content.

### Startup secret hygiene and data-handling controls

When `NODE_ENV=production`, `dingodocs serve` refuses to start if:

- `BETTER_AUTH_SECRET` is unset, a known placeholder, or shorter than 32 characters.
- `INTEGRATION_ENCRYPTION_KEY` is unset, a known placeholder, shorter than 32 characters, or identical to `BETTER_AUTH_SECRET`.
- `DATABASE_URL` uses the on-prem template placeholder password (`replace-with-random-password`).
- When `STORAGE_PROVIDER` is `s3`, `minio`, or `r2`, `S3_SECRET_ACCESS_KEY` uses a placeholder secret (`replace-with-random-minio-password`, `replace-with-at-least-32-random-bytes`, `changeme`), or uses `dingodocs-local-only` against any non-local endpoint.
- `SIGN_UP_MODE` is not `open`, `invite`, or `closed`.

`dingodocs seed` also refuses to run when `NODE_ENV=production` so demo credentials cannot be loaded into a live environment.

At startup in production, `dingodocs serve` emits structured `warn` logs (without secret values) if `BETTER_AUTH_URL` is not `https://`, if `DATABASE_URL` uses the local development credentials (`dingodocs:dingodocs`) or sets `sslmode=disable` on a remote host, if local MinIO uses `dingodocs-local-only`, or if `REQUIRE_EMAIL_VERIFICATION=false`.

Session cookies always carry `HttpOnly`, `SameSite=Lax`, and in `NODE_ENV=production` always carry `Secure` (plus the `__Secure-` cookie name prefix when `BETTER_AUTH_URL` starts with `https://`). Browsers will drop `Secure` cookies over non-localhost plain HTTP, so TLS termination with an `https://` `BETTER_AUTH_URL` is required for remote deployments. Mutating requests authenticated with session cookies on `/api/v1` and other non-`/api/app` endpoints require same-origin verification (`Origin` or `Sec-Fetch-Site`), and SPA actions send `X-DingoDocs-User` and `X-DingoDocs-Organisation` so a stale tab cannot write under another signed-in account or organisation. Removing a member revokes sessions against the application clock immediately, organisation **Force logout** (`POST /api/app/platform/revoke-user-sessions`) revokes both active browser sessions and personal `dd_pat_` API/MCP keys for that organisation in the same transaction (preserving service-account keys and other organisations and recording `apiAccessEnded` in `authentication.sessions.admin_revoked`), and platform-admin revocation (`POST /api/auth/admin/revoke-user-sessions`) revokes sessions and personal `dd_pat_` API/MCP keys globally across all organisations (preserving service-account keys and recording `apiAccessEnded` per affected organisation).

Organisation exports (`POST /api/exports/organisation`) strip `securityPolicy.sso.clientSecretEncrypted`, `securityPolicy.scimDomains[*].token`, private notes, private comments, and soft-deleted records, and acquire a non-blocking per-organisation PostgreSQL transaction advisory lock (`pg_try_advisory_xact_lock`) bound to the request context so concurrent requests return HTTP `429` (`export_in_progress`, `Retry-After: 15`) and a dropped connection releases the lock immediately. Cross-organisation handover imports require an explicit opt-in (`allowDifferentOrganisation=true`), mint fresh UUIDs in the target organisation, ignore `members` role arrays, force imported findings to unpublished drafts (`client_visible = false`), import scope versions as `draft` (requiring normal two-person approval and never mutating already-approved scope versions on re-imports), clear `is_default` on cross-organisation risk matrices, and audit `crossOrganisation: true`. Report generation queueing caps active (`queued`, `running`, or `retrying`) report versions at 4 per organisation (excluding the requested version itself; returning HTTP `429` `report_generation_limit`, `Retry-After: 15`); dead-lettered `report.generate` jobs are displayed as `failed` on workspace read and persisted to `failed` on the next write action so crashed workers never permanently wedge a report version. Report redaction terms (`redactionTerms`) scrub sections, finding content and metadata (title, narratives, affected assets, references, CWE, OWASP, CVE, ATT&CK techniques, compliance tags, and framework mappings), scope, assets, evidence filenames, cover branding, classification, document control, contacts, signatures, headers/footers, watermarks, and exam candidate details across all seven export formats. Finding identifiers are preserved verbatim for client-visibility filtering and are not altered by `redactionTerms`.

Local object storage creates directories as `0700` and evidence/report files as `0600` (`O_EXCL`), refuses symlink traversal, and verifies directory writability during `/api/ready` checks. Unhandled panics return a static HTTP `500` `internal_error` envelope (or abort silently if response headers were already flushed) and log only the Go type name and request ID. Structured logs, readiness responses, email alerts, and client portal payloads must never include passwords, session tokens, API keys, database DSNs, raw evidence bytes, or unshared findings.

AI is disabled by default. Enabling an external provider is an explicit organisation decision and generated content remains an untrusted draft requiring human confirmation.

Client roles are intentionally excluded from organisation-wide REST reads, report preview/export handlers, and the internal application shell. Client-owned API keys receive `client_portal_required`; service credentials remain organisation-scoped integrations and are treated as organisation-wide for engagement ACL. Personal API keys inherit the owner's need-to-know membership. Client evidence preview/download is the exception and reuses the evidence service's client/contact, engagement, classification, restriction, quarantine, and tenant checks.

Better Auth's admin plugin defaults every new user to `role=user`. Break-glass impersonation and admin APIs are limited to user ids in `BETTER_AUTH_ADMIN_USER_IDS`. Banned or `disabledAt` users lose their session on the next request.

`SIGN_UP_MODE` controls who can create their own account: `open` (default) lets anyone sign up, `invite` accepts only someone holding an invitation link: the sign-up request must carry that invitation's token (sent from `/invite/<token>` through sign-in to sign-up) and use the email it was sent to, and `closed` refuses all self-service accounts. The check runs when the user record is created, so it covers email sign-up, magic links and OAuth callbacks alike. SAML JIT (gated by verified domains) and admin-created users are not affected. Any other value stops the app at start-up.

## Tenant row-level security

Every query already carries an explicit `organisation_id` predicate. PostgreSQL row-level security (RLS) is a second, independent layer that catches a missing predicate.

- **Policies.** Migrations 0014 and 0016 enable RLS and a `tenant_isolation` policy on 59 tenant content tables (clients, engagements, findings, evidence, reports and their child tables, collaboration, runbooks, imports, and integration configuration). The policy allows a row only when `organisation_id` equals the transaction-local setting `app.organisation_id`, for reads (`USING`) and for writes (`WITH CHECK`). An unset setting matches nothing.
- **Tables without RLS.** Auth, membership and system tables are read before an organisation is known, or across tenants by design, so they have no policy: `users`, `accounts`, `sessions`, `verification_tokens`, `two_factor`, `passkeys`, `login_attempts`, `organisations`, `organisation_members`, `organisation_invitations`, `api_keys`, `service_accounts`, `scim_tokens`, `audit_events` and `background_jobs`. The migration records the reason for each.
- **Tenant role.** Table owners and superusers bypass RLS. Migration 0016 therefore creates a `NOLOGIN NOSUPERUSER NOBYPASSRLS` role, `dingodocs_tenant`, grants it to the migrating user, and gives it table privileges. Request work runs in `db.WithTenant(ctx, organisationID, fn)` (`internal/db/db.go`). This opens a transaction, switches to `dingodocs_tenant` with `SET LOCAL ROLE`, and sets `app.organisation_id`. Both revert at commit, so pooled connections never carry tenant state. A superuser can still `SET ROLE` to the tenant role, and RLS then applies. This is why it enforces under the Docker Compose superuser, and the integration test checks that case.
- **Owner path.** RLS is not `FORCE`d. Code outside a tenant scope runs as the connecting user and sees every row: migrations, the background job runner, authentication, SCIM token lookup and retention. That is the trusted system path. RLS only enforces when the connecting user is neither a superuser nor the owner, or when work runs inside `db.WithTenant`.
- **Context-scoped database handle.** `db.Q(ctx)` resolves to the active tenant transaction stored in `context.Context` while a `WithTenant` scope is active. A nested `WithTenant` call for the same organisation opens a savepoint; nesting a different organisation returns an error. Code that runs outside a tenant scope (or for tables without RLS) calls `db.System()` explicitly.
- **Scoped surfaces.** All `/api/v1` handlers run their authorised work inside a tenant scope, as do the client portal and SCIM routes, `/api/search`, `/api/notifications`, organisation and audit exports, the domain services under `internal/app/`, and the evidence, import, webhook and notification-channel services. Storage reads and writes, DNS checks for outbound URLs, and report rendering run outside the transaction. Webhook, notification, malware-scan and report-generation delivery are background jobs. Use `authz.Resolver.RunInOrganisation(ctx, actor, fn)` (`internal/authz/context.go`) when adding new tenant-scoped handlers.
- **Managed PostgreSQL.** When the migrating user lacks `CREATEROLE`, the migration logs a warning and continues. The app detects at startup that it cannot assume the role, logs `db.tenant_rls.inactive` once, and keeps working with only the GUC set, so RLS stays inactive. Have a DBA create the role (see [Deployment](deployment.md#postgresql-roles-and-row-level-security)).

## SCIM provisioning and verified domains

A SCIM token lets an organisation's identity provider manage that organisation's memberships. User accounts are global, so SCIM may only create or attach users whose email domain the organisation has proven it controls.

1. In **Settings → SCIM 2.0 → Verified domains**, add the email domain (for example `example.com`). Domains are lowercased, a trailing dot is ignored, and single labels, public suffixes such as `com.au`, and shared mailbox providers (Gmail, Outlook, Hotmail, Yahoo, iCloud, Proton and similar) are rejected.
2. Create the DNS TXT record shown next to the domain:
   - Name: `_dingodocs-verification.<domain>`
   - Value: `dingodocs-domain-verification=<token>`
3. Select **Verify**. DingoDocs looks up the TXT record and marks the domain verified when the value matches. A domain can be verified by only one organisation at a time; another organisation must remove it first.

Matching is exact: `sub.example.com` needs its own verification. Adding, verifying and removing a domain are recorded in the audit log (`scim.domain.added`, `scim.domain.verified`, `scim.domain.removed`). The TXT record can be deleted after verification; removing the domain in DingoDocs stops further provisioning on it.

`POST /api/scim/v2/Users` behaviour:

- Email domain not verified for the organisation: `403`, `scimType: invalidValue`. No user or membership is created.
- New address on a verified domain: a user is created with the IdP-asserted address treated as verified, plus a `read_only` membership.
- Existing verified account on a verified domain: a membership is attached, even when the person belongs to other organisations. Global name and disabled state are never changed by SCIM.
- Existing account whose email is not verified: `409`, `scimType: uniqueness`. The account must be verified or removed first, so a pre-registered look-alike account can't be adopted and elevated through group pushes.

**Upgrading existing SCIM setups:** creates now fail with `403` until the organisation verifies its domains. Users already provisioned keep working: `GET`, `PATCH` and `DELETE` on existing members, and Group pushes, do not require a verified domain. Verify domains before the IdP's next create or re-POST cycle.

## Per-organisation SAML SSO

SAML sign-in is implemented directly in the Go server (`internal/app/authfederation/saml_*.go`) with endpoints under `/api/auth/sso/saml/<organisation-slug>/` (`login`, `acs`, `metadata`). Setup steps are in the [administrator guide](admin-guide.md#saml-single-sign-on).

Response validation (`internal/app/authfederation/saml_validate.go`):

- The organisation is taken from the ACS path slug, never from RelayState. RelayState only carries an HMAC-signed, organisation-bound, expiring internal callback path.
- The assertion must be signed by a certificate configured for that organisation, its Issuer must equal the configured IdP entity ID, and its Audience must equal the organisation's SP entity ID (`.../sso/saml/<slug>/metadata`). An assertion minted for another organisation or another service provider fails.
- Clock skew tolerance is 60 seconds. Validation operates strictly on the signature-verified assertion XML (never the raw response, to resist XML signature wrapping): `IssueInstant` must be within 5 minutes, `Conditions` `NotBefore`/`NotOnOrAfter` must hold when present, and there must be a bearer `SubjectConfirmationData` with a future `NotOnOrAfter`, a `Recipient` equal to the organisation's ACS URL and, when the response has an `InResponseTo`, the same `InResponseTo`.
- SP-initiated only by default (`InResponseTo` is required). AuthnRequest IDs are stored in `verification_tokens` (not process memory, so all replicas share them) for 10 minutes and consumed atomically on first use. The ID is also bound to the starting browser by a signed, `SameSite=None`, ACS-path-scoped cookie, so a response captured by one person can't sign in another browser (login CSRF).
- Every assertion ID is recorded in `verification_tokens` until `max(NotOnOrAfter values, IssueInstant + 5 minutes) + 60 seconds`, which is the last moment the assertion could pass the checks above. An assertion whose deadline has already passed is rejected before anything is stored. The reservation is insert-if-absent and never replaces an existing row, expired or not, so a second use is always rejected, including for IdP-initiated responses. Expired rows are cleaned up only after the assertion they record can no longer validate.
- The ACS is a cross-site POST from the IdP, so the same-origin check is skipped for the `/sso/saml` prefix only (the only POST under it is the ACS). The assertion signature, audience and single-use `InResponseTo` are the protection there. `/sso/discover` keeps the normal origin check.

Identity resolution is scoped to the organisation:

- The email comes from the configured attribute (default `email`) or an email-shaped NameID, lowercased. Its domain must be DNS-verified by this organisation. Sessions are not tenant-scoped, so without domain proof one organisation's IdP could assert the address of a guest member and get that person's session for their other organisations.
- An active member of this organisation is signed in. With JIT provisioning on, a new user (email verified, because the domain is proven) or a membership for an existing verified user is created, with the role from the group mapping (`read_only` default; owner and platform administrator are never granted, using the SCIM rules). Unverified look-alike accounts are never adopted. Users who are an owner or platform administrator in any organisation cannot sign in through SAML; they use their local credential, because organisation administrators control the IdP configuration.
- Each IdP subject is linked as an `accounts` row with `providerId = saml:<organisationId>` and `accountId = NameID`. A NameID already linked to a different user is rejected.
- Disabled or banned users, deactivated memberships and memberships whose `sessions_revoked_at` is later than now are refused. All failures redirect to `/sign-in?error=sso_failed` and never reveal whether the user, organisation or domain exists; the reason is written to the audit log (`sso.saml.rejected`). Discovery by email returns the same opaque, encrypted continue link for every domain. Following that link does reveal whether a domain uses SSO (it goes to the IdP or back to `sso_failed`); this is accepted as standard home-realm discovery behaviour.

Sessions are created through the shared session core (`internal/auth/session`), so the second-factor guard, banned-user check, session audit, and revoked-session guard apply as for any other sign-in. For TOTP-enrolled users the ACS is allow-listed in the second-factor guard only when the organisation sets **IdP enforces MFA**; otherwise they are sent to `/sign-in?error=two_factor_required` and must use password and code. A successful SAML sign-in sets the active-organisation cookie to that organisation.

Not implemented: SAML Single Logout, signed AuthnRequests, encrypted assertions, and per-org OIDC sign-in (OIDC settings are stored only).

See [SECURITY.md](../SECURITY.md) for vulnerability reporting.
