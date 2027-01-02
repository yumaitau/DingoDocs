# DingoDocs Go + React rewrite — architecture contract

Status: **binding** for every domain agent. Owner: foundation. If something
here is wrong or missing, record it in your domain's
`docs/rewrite/parity/<domain>.md` notes and work around it inside your own
directory. Do not edit foundation-owned files (listed in §2) on a domain
branch. Merge conflicts in shared files are what this contract prevents.

Reference implementation: the Next.js app formerly under `src/`. The
integration removed it from the tree; read it from git history (the
`main` branch, or any commit before the integration merge) when checking
parity.

---

## 0. Goal and parity standard

The goal is a single Go binary (`cmd/dingodocs`) plus an embedded React SPA
(`web/`) with complete functional parity with the Next.js 16 app. It runs
against the **same Postgres database**, so existing users, sessions,
passkeys, TOTP secrets and API keys keep working.

Parity means the same behaviour for every page, route, server action, API
endpoint (status, JSON shape _and key order_, headers, error envelope),
permission check, audit event, domain event/notification, tenant/RLS
behaviour, rate limit, and every visible text or accessible name the tests
use. The acceptance tests are:

- `tests/e2e/*.spec.ts` (Playwright) and
- `tests/testerarmy/*.e2e.ts` (Tester Army),

run against the Go server. Port the vitest `*.test.ts` and
`*.integration.test.ts` cases listed in your inventory to Go `_test.go`
files, or to web vitest for UI logic.

## 1. Repository layout

```
cmd/dingodocs/                 main: serve | migrate [status] | <tooling commands>
internal/
  config/                      env loading (same names as .env.example)          [foundation]
  logx/                        structuredLog JSON lines                          [foundation]
  apperr/                      typed errors -> responses.ts envelope             [foundation]
  httpx/                       request id, security headers, JSON, body limits,
                               SameOrigin (CSRF), WriteError/WriteActionError     [foundation]
  db/                          pgx pool, WithTenant/Tx/Q, Args, JSON types        [foundation]
  db/migrations/               embedded SQL (byte-identical to src/db/migrations) [foundation]
  db/migrate/                  drizzle-compatible migrator                        [foundation]
  auth/session/                Better Auth cookie/password/session core           [foundation]
  authz/                       permissions matrix, access, require*, portal,
                               MFA policy, API keys, org context resolver         [foundation]
  audit/                       recordAudit + insertAuthenticationAudit            [foundation]
  events/  storage/  email/    interfaces (implemented by integrations-ops)       [foundation]
  app/                         Deps, Router, cross-domain Services ports          [foundation]
  app/<domain>/                ONE PACKAGE PER DOMAIN (see §2)                    [domain]
  server/                      router assembly, ownership table, health/ready    [foundation]
  webui/                       go:embed SPA + proxy.ts redirect                   [foundation]
  jobs/ outbound/ integrationcrypto/   existing Go code                          [integrations-ops]
web/                           Vite + React 19 SPA (pnpm workspace package "web")
  src/app/ src/lib/ src/components/ui/ src/styles/ src/routes/{index,types,placeholder}.ts(x)  [foundation]
  src/routes/<domain>.tsx      the domain's route table                           [domain]
  src/domains/<domain>/**      the domain's pages and components                  [domain]
docs/rewrite/                  this contract + parity inventories
tools/rewrite/ownership.py     regenerates parity/OWNERSHIP.md                    [foundation]
```

## 2. Domains and file ownership

| Domain           | Go package                                                                                            | Web route table                      | Web code                           |
| ---------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------ | ---------------------------------- |
| auth-core        | `internal/app/authcore`                                                                               | `web/src/routes/authcore.tsx`        | `web/src/domains/authcore/`        |
| auth-federation  | `internal/app/authfederation`                                                                         | `web/src/routes/authfederation.tsx`  | `web/src/domains/authfederation/`  |
| engagements      | `internal/app/engagements`                                                                            | `web/src/routes/engagements.tsx`     | `web/src/domains/engagements/`     |
| findings         | `internal/app/findings`                                                                               | `web/src/routes/findings.tsx`        | `web/src/domains/findings/`        |
| reports          | `internal/app/reports`                                                                                | `web/src/routes/reports.tsx`         | `web/src/domains/reports/`         |
| portal           | `internal/app/portal`                                                                                 | `web/src/routes/portal.tsx`          | `web/src/domains/portal/`          |
| imports-exchange | `internal/app/importsexchange`                                                                        | `web/src/routes/importsexchange.tsx` | `web/src/domains/importsexchange/` |
| platform         | `internal/app/platform`                                                                               | `web/src/routes/platform.tsx`        | `web/src/domains/platform/`        |
| integrations-ops | `internal/app/integrationsops` (+ `internal/jobs`, `internal/outbound`, `internal/integrationcrypto`) | `web/src/routes/integrationsops.tsx` | `web/src/domains/integrationsops/` |
| tooling          | `internal/app/tooling`                                                                                | `web/src/routes/tooling.tsx`         | `web/src/domains/tooling/`         |

`docs/rewrite/parity/OWNERSHIP.md` maps **every** `src/` file, page, route
handler and Better Auth endpoint to exactly one domain. It is generated by
`python3 -I tools/rewrite/ownership.py`, which fails if any file is
unassigned. Your inventory is `docs/rewrite/parity/<domain>.md`. Keep your
progress below its `<!-- domain notes -->` marker.

**A domain agent may edit only:**

1. `internal/app/<domain>/**`, plus new sub-packages under it
   (`internal/app/<domain>/<sub>`);
2. `web/src/routes/<domain>.tsx` and `web/src/domains/<domain>/**`;
3. `docs/rewrite/parity/<domain>.md`, below the marker;
4. `go.mod` / `go.sum` (add dependencies only; never bump or remove an
   existing requirement) and `web/package.json` / `pnpm-lock.yaml` (add
   only);
5. integrations-ops only: `internal/jobs`, `internal/outbound`,
   `internal/integrationcrypto`; tooling only: `Dockerfile*`,
   `docker-compose.yml`, `docker-entrypoint.sh`, `charts/`, `deploy/`,
   `scripts/` (except `scripts/build-web.sh`), `playwright*.config.ts`,
   `e2e.config.ts`, `tests/**/support/**`.

Do **not** edit `tests/e2e/*.spec.ts` or `tests/testerarmy/*.e2e.ts`. They
are the acceptance tests. If one must change because of an unavoidable,
documented behaviour difference, write that up in your parity notes and
leave the change to the integrator.

The shared infrastructure ports (permissions, tenant scoping, error
envelope, session cookie, audit, logger, request-body limits,
internal-path, MFA policy, active-organisation) are **already in
foundation**. Use them; don't re-port them.

## 3. Go conventions

- Module `dingodocs`, Go 1.27 toolchain (`go.mod` says `go 1.25.0`; don't
  raise it).
- **Router: chi v5** (`github.com/go-chi/chi/v5`). Path params use
  `{name}` and are read with `chi.URLParam(r, "id")`. Param names are fixed
  by `internal/server/ownership.go`: `{id}`, `{stepId}`, `{format}`,
  `{versionId}`, `{orgSlug}`, `{token}`, `{providerId}`. Chi panics on
  conflicting param names in the same position, so never invent new names
  for an existing segment.
- **DB: pgx v5 pool + hand-written SQL** (no ORM, no sqlc). Use `$n`
  placeholders, building dynamic WHERE clauses with `db.Args` and `db.And`.
  Scan `numeric` with `::text` into `string`. Use `db.Time` and `db.Date`
  in response structs (§6). Column names come from `src/db/schema/*.ts`
  and the migrations.
- Errors: return `*apperr.Error` (or wrap one with `%w`) for every mapped
  case. `apperr.Domain` messages become 422 `action_failed` on both
  `/api/v1` and `/api/app`. Plain errors and `apperr.ServerFault` become 500
  `internal_error`.
- Logging: `logx.Info|Warn|Error(event, attrs)`, which matches the
  `structuredLog` format and redaction exactly. Keep the TS event names
  (`api.error`, `job.process`, ...).
- IDs: Postgres defaults (`gen_random_uuid()`) unless the TS code generated
  ids in the app. `uuidv7()` call sites must keep v7 ids (ordering).
  `github.com/google/uuid` (`uuid.NewV7`) is allowed as a dependency.
- Tests: `go test ./...` must pass with no database (DB tests
  `t.Skip("TEST_DATABASE_URL is not set")`). DB tests read
  `TEST_DATABASE_URL`, a migrated, disposable database whose name ends in
  `_e2e`. Create your own:
  `docker --context colima exec dingodocs-rewrite-pg createdb -U postgres dingodocs_<domain>_e2e`
  then `DATABASE_URL=postgres://postgres:postgres@127.0.0.1:55433/dingodocs_<domain>_e2e go run ./cmd/dingodocs migrate`.
  Clean up the rows you insert (follow the existing `deleteAuditEventsForOrganisations` patterns).

## 4. Server assembly and domain registration

`cmd/dingodocs serve`:

1. `config.Load()` (§11), then `ValidateForServe` (DATABASE_URL, auth secret).
2. `db.Open` (pool 20 in production, otherwise 5).
3. If `DINGODOCS_MIGRATE_ON_SERVE=true`, run migrations (§7).
4. `server.NewDeps` builds `app.Deps`: Config, DB, Sessions, Auth
   (`authz.Resolver`), Checker, Audit, `Events` (Noop), `Email` (Noop),
   `Storage` (nil), and `Services` (port registry).
5. `integrationsops.Provide(deps)` replaces Events, Storage and Email and
   installs the `Jobs` port.
6. `server.New(deps, server.Domains)` adds global middleware (request id →
   recover → security headers → per-request session cache), registers
   `/api/health` and `/api/ready`, then calls each domain's
   `Register(app.Router, *app.Deps) error` **in the fixed order of
   `internal/server/domains.go`**. Unknown `/api/*` paths get the JSON 404
   envelope; everything else goes to the SPA handler.
7. Listen on `HOSTNAME:PORT` (default `0.0.0.0:3000`), then
   `integrationsops.Start(ctx, deps)` runs background work in-process: the
   `internal/jobs` dispatcher, licence revalidation and the daily retention
   schedule. **This replaces `instrumentation.ts` and
   `src/app/api/internal/jobs/start/route.go`.** There is no Go-route
   process anymore. `/api/internal/jobs/*` become integrations-ops' to keep,
   retire, or turn into no-ops, and job types that previously called back
   into Node (`report.generate`, `evidence.scan`, `retention.*`) are handled
   by Go handlers registered via `Services.Jobs().RegisterHandler`.

`app.Router` has two views of the **same** chi tree:

- `Root` has the global middleware. Use it for `/api/v1/*`,
  `/api/portal/*`, `/api/auth/*`, `/api/scim/*`, `/api/mcp`, `/api/search`,
  `/api/notifications`, `/api/openapi` and `/api/exports/*`.
- `App` is Root plus `httpx.SameOrigin`. Use it **only** for `/api/app/*`.

Always register **full paths**. `Route()` and `Mount()` are allowed only
under a prefix your domain owns exclusively (e.g. `/api/app/<domain>`);
never mount `/api/v1` or `/api/auth`. `server.New` records every pattern
you register and fails startup (and `go test ./internal/server`) when a
pattern isn't owned by your domain per `internal/server/ownership.go`.

### Cross-domain calls: ports

Never import another domain's package. Shared behaviour that crossed
domain boundaries in TS is expressed as interfaces in
`internal/app/services.go`:

| Port                                                                    | Owner (implements + `d.Services.SetX`) | Consumers                                                     |
| ----------------------------------------------------------------------- | -------------------------------------- | ------------------------------------------------------------- |
| `EngagementWorkspace` (notes, timeline, health refresh, writable guard) | engagements                            | imports-exchange, findings                                    |
| `Evidence` (upload, access-condition SQL, scoped actor)                 | findings                               | imports-exchange, portal, reports, platform, integrations-ops |
| `Findings` (transition, schedule defaults)                              | findings                               | integrations-ops (Jira), imports-exchange, portal             |
| `Reports` (create revision, render client version)                      | reports                                | portal                                                        |
| `Portal` (list portal engagements)                                      | portal                                 | platform (global search)                                      |
| `Comments` (create, reply)                                              | portal                                 | findings, reports                                             |
| `Jobs` (enqueue in caller tx, register handler)                         | integrations-ops                       | reports, findings, platform, integrations-ops                 |
| `AccountSecurity` (revoke org sessions)                                 | auth-core                              | platform, portal                                              |

Owners call `d.Services.SetX(impl)` inside `Register`. Consumers call
`d.Services.X()` **at request time**; it may be nil while the owner is
unfinished, so return a 500 `apperr.ServerFault("... not available")`. An owner
may add methods to its port interface, but only in its own file:
create `internal/app/<domain>/port.go` with an extended interface and
type-assert to it. Changing a method already listed in `services.go` is a
foundation change, so ask for it.

Pure helpers used by several domains (CVSS, SLA, risk matrix, positiveDays,
...) stay in the owning domain's package. If another domain needs one,
expose it through that domain's port or copy the 10-line function, citing
its TS source. Correctness beats DRY across domain boundaries during the
parallel phase; the integrator will dedupe.

## 5. Authentication and authorisation

### 5.1 Better Auth compatibility (foundation core, verified)

`internal/auth/session` reproduces better-auth 1.7.25, verified against the
real JS by `tools/fixtures/better-auth-fixtures.mjs` →
`internal/auth/session/testdata/better-auth-fixtures.json` and in both
directions (JS verifies Go hashes and cookies):

- **Cookie names**: `better-auth.session_token`, `.session_data` and
  `.dont_remember`, with the `__Secure-` prefix exactly when
  `BETTER_AUTH_URL` starts with `https://`.
- **Signed cookie value**:
  `encodeURIComponent(token + "." + base64(HMAC-SHA256(secret, token)))`.
  The signature is 44 chars and ends in `=`. On read, the value is URI-decoded
  and split at the last `.`; an invalid signature counts as no session.
- **Attributes**: `Max-Age=<idle limit in seconds>; Path=/; HttpOnly; [Secure;] SameSite=Lax`,
  in better-call's attribute order. `Secure` is set when prefixed or when
  `NODE_ENV=production`.
- **Session row**: `sessions.token` is `generateId(32)` (a–z, A–Z, 0–9).
  `expires_at` is now + the idle limit, never later than
  `absolute_expires_at` (sign-in + the absolute limit). The limits come from
  `SESSION_IDLE_MINUTES` / `SESSION_ABSOLUTE_HOURS`, otherwise from
  `installation_settings`: 15 minutes and 12 hours on new installations, 8 and
  12 hours on upgraded ones (`legacy_preserved`) until somebody adopts the
  new ones. Only on the latter, a session with dont_remember lasts until its
  absolute limit and never slides. Sliding refresh applies when
  `expires_at - idle + min(1h, idle/5) <= now` (at least 30 seconds), and not
  for background polls (`X-DingoDocs-Background: 1`).
- **Changed limits**: `sessions.idle_limit_seconds` is the longest inactivity
  a session may ever have and is only ever lowered (NULL: written by an
  earlier version). `ShortenSessions` lowers both expiry times at start-up
  (`server.ApplySessionLimits`), when limits are adopted, when a server takes
  over new limits (read every 30 seconds), and when a longer session is used.
  Raising the limits never changes an existing session. Impersonation sessions
  have a fixed hour and are left alone.
- **How a session was signed in**: `auth_method` and the provider columns
  (`session.AuthProvenance`). `passkey` means the authenticator verified the
  user; `passkey_unverified` never satisfies MFA. `authcore/factors.go` holds
  the rule for changing second factors. Expired rows are deleted and their
  cookies cleared. **Cookie cache is disabled** (a stray `session_data` is
  cleared).
- **DingoDocs extras**: `absolute_expires_at` caps session life (the row is
  deleted when past). Disabled users and banned users with no or future
  expiry have no session.
- **Password hash**: `hex(salt16):hex(scrypt(NFKC(pw), saltHexString, N=16384, r=16, p=1, dkLen=64))`
  in `accounts.password` (provider `credential`).
- **Secret**: `BETTER_AUTH_SECRET`; the development fallback outside
  production; placeholders are rejected in production.
  `BETTER_AUTH_PREVIOUS_SECRET` is a second secret accepted for reading only.
  (`BETTER_AUTH_SECRETS` versioned secrets are not used by DingoDocs and
  not supported.)

auth-core owns every `/api/auth/*` endpoint in
`docs/rewrite/parity/better-auth-endpoints.txt`, except the federation ones
listed in OWNERSHIP.md. Request/response JSON, status codes, error `code`s
(e.g. `INVALID_EMAIL_OR_PASSWORD`, `SESSION_REVOKED`, `TWO_FACTOR_REQUIRED`),
`Set-Cookie` behaviour, the twoFactor `{ twoFactorRedirect: true }` flow,
rate limits (global 30/60s; `/sign-in/*` 30/60s; `/request-password-reset`
and `/send-verification-email` 5/300s; 429 + `X-Retry-After` promoted to
`Retry-After`), the 5-failures/15-minutes lockout (429,
`retry-after: 900`), login_attempts rows, authentication audit events, the
revoked-session guard and the second-factor session guard all follow
`src/lib/auth/auth.ts`, `src/app/api/auth/[...all]/route.ts` and the
better-auth source in `node_modules/better-auth/dist`. TOTP secrets in
`two_factor` are encrypted with better-auth's `symmetricEncrypt` (XChaCha20-
Poly1305, key = SHA-256(secret), hex). Port it in authcore and verify it
against JS fixtures, like the session core.

Use `session.Store` (`deps.Sessions`): `Get`, `Create`, `Delete`,
`DeleteCookies`, `SetSessionCookie`. Session create/delete hooks
(`authentication.session.created|ended` audit, second-factor guard) are
auth-core's job and must run around `Create`/`Delete`.

### 5.2 Principals

`authz.Actor` unifies browser sessions, personal keys (`dd_pat_`) and
service keys (`dd_svc_`). `deps.Auth` (`*authz.Resolver`) ports
`src/lib/permissions/require.ts` and `src/lib/api/authentication.ts`:

| TS                                                                                                     | Go                                                                                                                     |
| ------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `getSession()` / `requireSession()`                                                                    | `Auth.Session(w,r)` / `Auth.RequireSession(w,r)`                                                                       |
| `requireOrganisationContext()`                                                                         | `Auth.OrganisationContext(w,r)` (session + active org cookie `dingodocs_active_organisation` + revocation + MFA guard) |
| `requireInternalOrganisationContext()`                                                                 | `Auth.InternalContext(w,r)`                                                                                            |
| `requirePermission(p, {engagementId})`                                                                 | `Auth.RequirePermission(w,r,p,engagementID)`                                                                           |
| `apiReadContext(req, scope)`                                                                           | `Auth.APIRead(w,r,scope)`                                                                                              |
| `apiWriteContext(req, scope, p, {engagementId})`                                                       | `Auth.APIWrite(w,r,scope,p,engagementID)`                                                                              |
| `requireApiBearer(req)`                                                                                | `Auth.RequireBearer(r)`                                                                                                |
| `runInOrganisation(ctx, fn)`                                                                           | `Auth.RunInOrganisation(ctx, actor, fn)`                                                                               |
| `rolesForOperation`, `assertEngagementAccess`, `assertActorEngagementAccess`, `requireActorPermission` | `Checker.*`                                                                                                            |
| `engagementVisibility`, `clientVisibility`, `visibleToAuthor`, `canListAllClients`                     | `authz.EngagementVisibility(actor, "e.id", &args)` etc. (SQL fragments)                                                |
| `requirePortalEngagement`, `portalEngagementQuery`, `canWritePortal`                                   | `authz.RequirePortalEngagement`, `authz.PortalEngagementSQL`, `authz.CanWritePortal`                                   |
| `hasPermission`, matrix constants, `effectiveRoles`, `grantableRoles`, service-account allow-list      | `authz.*`                                                                                                              |
| MFA policy (`decideMfaEnforcement`, `mfaAccessDecision`, `loadMfaEnforcement`)                         | `authz.DecideMFAEnforcement`, `authz.MFAAccessDecision`, `authz.LoadMFAEnforcement`                                    |

**MFA in the SPA world**: pages no longer run guards on the server.
`GET /api/app/session` (auth-core) returns the MFA decision, and the SPA
guard redirects (§9.3). Every JSON endpoint called with a blocked user gets
**403 `mfa_required`**, except `/api/auth/*` and the GETs that the account
security page needs. auth-core registers those under `/api/app/authcore/...`
and calls `OrganisationContext`. A GET whose path is not
`/account/security` is denied, so auth-core must check MFA itself with
`authz.LoadMFAEnforcement` and allow that page's data endpoint explicitly.
(Next equivalent: GET on `/account/security` allowed, everything else denied
or redirected.)

The pathname-signature mechanism (`x-pathname`, `x-pathname-signature`)
existed only because Next API routes bypassed the proxy. Go has no such
gap, so it is **not ported**.

## 6. HTTP API conventions (`/api/v1`, `/api/portal`, misc)

- **Error envelope**: always `httpx.WriteError(w, r, err)`:
  `{"error":{"code","message","details"?},"requestId"}`, using the mapping
  in `internal/apperr/apperr.go` (400 validation_error/invalid_json, 401
  authentication_required / invalid_api_key + `WWW-Authenticate: Bearer
realm="DingoDocs API"`, 403 permission_denied / mfa_required /
  insufficient_scope / service_account_forbidden / client_portal_required,
  404 not_found, 409 conflict, 413 payload_too_large, 422 action_failed,
  500 internal_error).
  The `requestId` is the incoming `x-request-id`, or a generated one.
  Routes that hand-built other shapes in TS (e.g. portal export 404
  `{"error":"Report was not found"}`, SCIM `application/scim+json` errors,
  Better Auth `{code,message}`) must keep their exact shape. Port them
  as-is.
- **Success bodies that echoed `requestId`** used the _raw_ header (null when
  absent), so use `httpx.RequestIDOrNil(r)`.
- **Validation**: zod-equivalent checks in Go. On failure return
  `apperr.Validation(issues...)`. Tests rarely inspect `details`, but keep
  `path` and `message` close to the zod output.
- **Body limits**: `httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &v)`
  (1 MiB; invalid or empty body → invalid_json; too large → 413). Uploads
  enforce `MAX_UPLOAD_BYTES` / `MAX_UPLOAD_REQUEST_BYTES` as in
  `src/lib/security/upload.ts` and `request-body.ts`.
- **JSON parity**: Drizzle returned camelCase keys in schema order,
  timestamps as `"2026-01-02T03:04:05.678Z"` (`db.Time`), dates as
  `"YYYY-MM-DD"` (`db.Date`), numerics as strings, and jsonb as raw JSON
  (`json.RawMessage`). Use **structs with json tags in the TS key order**,
  not maps; Go maps sort keys. `null` vs. absent matters, so mirror TS (use
  pointer fields without `omitempty` for nullable columns).
- **Tenant scoping**: authenticate and authorise first, read and validate the
  body, then run DB work inside `Auth.RunInOrganisation(ctx, actor, fn)` and
  use `d.DB.Q(ctx)` inside `fn`. Keep storage, AI, webhook and other network
  I/O **outside** the tenant transaction (same rule as TS). Use the system
  path (`d.DB.System()` or `Q(ctx)` outside a scope) only for tables without
  RLS (users, sessions, accounts, organisation_members, organisations,
  audit_events, background_jobs, api_keys, login_attempts, ...), with a
  comment saying why. RLS-enabled tables are listed in migration
  `0016_tenant_rls_role.sql`.
- **Audit**: `d.Audit.Record(ctx, audit.MetaFrom(r), audit.Event{...})`. It
  writes via `Q(ctx)`, so it commits with the surrounding transaction. Keep
  TS action names, target types and metadata keys. Redaction is applied for
  you.
- **Domain events**: `d.Events.Emit(ctx, events.Event{...})` after the change
  commits. Never fail the request because of it.
- **Security headers** are global (next.config.ts parity), including the
  preview CSP overrides for `/api/v1/evidence/{id}/preview` and
  `/api/(v1|portal)/reports/{id}/preview`. Handlers may set stricter
  headers.

## 7. Database and migrations

- SQL lives in `internal/db/migrations/*.sql` + `meta/_journal.json`,
  **byte-identical** to `src/db/migrations` (enforced by
  `TestEmbeddedMatchesDrizzleFolder` while both exist). The drizzle snapshot
  JSON files are not embedded.
- `dingodocs migrate` matches drizzle-orm 0.45 exactly: it uses the
  `drizzle.__drizzle_migrations(id serial, hash text, created_at bigint)`
  table, hash = sha256 hex of the file bytes, created_at = the journal
  `when`, and applies every entry newer than the max created_at in one
  transaction, split on `--> statement-breakpoint`. It holds
  `pg_advisory_lock(1376323284)` on a dedicated connection.
  `dingodocs migrate status` lists pending migrations.
  Verified: a drizzle-kit-migrated database is a no-op for Go; a Go-only
  database has an identical `pg_dump --schema-only` to a drizzle-kit one
  (74 tables).
- **New migrations** (if a domain truly needs one) go only through the
  integrator. Note the need in your parity notes. Parallel branches must not
  add journal entries (conflicts and ordering). The schema is frozen for the
  parallel phase.
- `serve` migrates first only with `DINGODOCS_MIGRATE_ON_SERVE=true`. The
  container/Helm flow keeps a separate migrate step (`dingodocs migrate`
  replaces `node dist/migrate.cjs`).
- Tenant scoping (`internal/db/db.go`) reproduces `src/db/tenant.ts`:
  `WithTenant` runs
  `select set_config('role','dingodocs_tenant',true), set_config('app.organisation_id',$1,true)`.
  The role is used only if the connecting user can `SET ROLE` to it (checked
  once and cached; logs `db.tenant_rls.inactive` otherwise). A nested scope
  for the same org becomes a savepoint, while a different org returns
  `ErrTenantScopeMismatch`. `Tx` is `db.transaction()`. `SavepointIfScoped`
  is `savepointIfScoped`. A deferred goroutine holding an ended scope gets
  `pgx.ErrTxClosed` (never a silent widening to the owner pool).

## 8. Server actions → JSON endpoints

Every Next server action becomes a JSON endpoint on `r.App` at
`POST /api/app/<domain>/<kebab-action-name>`, e.g.
`createClient` → `POST /api/app/engagements/create-client`. Bound arguments
(`action.bind(null, id)`) become path params, e.g.
`POST /api/app/reports/reports/{id}/refresh-findings`. Conventions:

- **Request**: JSON body. Field names are the original `FormData` names
  (the SPA sends `formObject(form)`); repeated fields are arrays. Files use
  `multipart/form-data` with the same field names.
- **Auth**: call the same guard the action called (`Auth.RequirePermission`,
  `Auth.InternalContext`, …).
- **CSRF**: `httpx.SameOrigin` on `App` requires a same-origin `Origin`
  (or `Sec-Fetch-Site: same-origin`) **and** `X-DingoDocs-Action: 1` on
  every non-GET. `web/src/lib/api.ts` sends both.
- **Success**: `200 {"ok":true,"redirect"?:string,"data"?:...}`. `redirect`
  is where the action called `redirect()`. The SPA navigates there.
  `revalidatePath` becomes TanStack Query invalidation on the client (return
  nothing extra).
- **Failure**: `httpx.WriteActionError(w, r, err, fallback)`. Typed 4xx
  errors use the normal envelope. Other errors give
  `422 {"error":{"code":"action_failed","message":<userFacingError>}}`,
  where DB errors collapse to `fallback`, mirroring
  `src/lib/errors.ts#userFacingError`. Actions using `useActionState`
  returned `{error}`/`{secret}` state objects; return that state as
  `data` with 200 so the form renders it as before.
- **Page data** (server components that queried the DB) becomes
  `GET /api/app/<domain>/...` endpoints returning exactly what the page
  rendered from. Name them after the page, e.g.
  `GET /api/app/engagements/engagements/{id}/workspace?view=Scope`.
  `notFound()` is a 404 envelope, and the SPA shows the NotFound page.
- **Sub-actions**: one endpoint per action. Don't build generic RPC.

## 9. Frontend (web/)

### 9.1 Stack

Vite 8, React 19, TypeScript 6, **React Router 8 (data router:
`createBrowserRouter` + `lazy`)**, **TanStack Query 5**, Tailwind v4 via
`@tailwindcss/vite`, Radix, lucide-react, cva/clsx/tailwind-merge, Geist
fonts via `@fontsource-variable/geist{,-mono}` (replacing `next/font`).
`web/src/styles/globals.css` is `src/app/globals.css` plus the font imports
and `--font-geist-*` variables. `../public` is Vite's `publicDir`, so
`/brand/*` and `/fonts/*` URLs are unchanged.

### 9.2 Routes

`web/src/routes/index.ts` (foundation) imports every
`web/src/routes/<domain>.tsx`. Each entry is
`{ path, group, lazy: () => import("@/domains/<domain>/<page>").then(m => ({ Component: m.default })) }`.
Paths equal the Next paths with `[id]` → `:id`. Stubs exist for every page
in OWNERSHIP.md. Replace the `placeholder(...)` calls with your lazy
modules.

Groups mirror the Next route groups and layouts: `public`, `auth` (uses
`domains/authcore/auth-layout.tsx`), `app`, `portal` and `bare`. The guards
in `web/src/app/guards.tsx` reproduce the layout redirects (sign-in?next=,
`/onboarding`, `/portal`, `/dashboard`, `/account/security`,
`/sign-in?error=session_revoked`). They are unit-tested in
`guards.test.ts`.

The shells (`AppShell`, `ClientPortalShell`) live in
`web/src/domains/platform/shells.tsx` (platform ports
`src/components/app-shell.tsx` and `client-portal-shell.tsx` into that file,
keeping the export names and props). `AuthLayout` lives in
`web/src/domains/authcore/auth-layout.tsx` (auth-core).

Engagement workspace composition: `/engagements/:id` belongs to engagements.
Findings, Evidence, Retesting, Client Portal, Reports, QA and Audit History
sections come from other domains. Owners export them as React components
from `web/src/domains/<owner>/workspace.tsx` with the fixed props
`{ engagementId: string; organisationId: string; userId: string; timeZone: string }`:
findings → `FindingsSection`, `EvidenceSection`; portal →
`RetestingSection`, `ClientPortalSection`; reports → `EngagementReportsSection`;
findings → `EngagementQaSection`; platform → `EngagementAuditSection`.
engagements imports them **lazily** (`React.lazy(() => import("@/domains/findings/workspace").then(m => ({default: m.FindingsSection})))`).
Until the owner ships the file, engagements renders a placeholder. Owners
must create `workspace.tsx` exporting those names (a stub is fine) so the
import resolves.

### 9.3 Session

`GET /api/app/session` (auth-core) returns `AppSession`
(`web/src/lib/session.tsx`): user, session, active organisation (or null),
isClient, mfa {inScope, satisfied, blocked} and revoked. It returns 401 when
signed out. Read it with `useSession()`. After sign-in/out, org switch or
MFA changes, call `useRefreshSession()`. Don't add fields without updating
the type (additions only).

### 9.4 Next.js replacements

| Next                                       | SPA                                                                                                     |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| `next/link` `<Link href>`                  | `react-router` `<Link to>` (same `href` output)                                                         |
| `useRouter().push/replace/refresh`         | `useNavigate()`; refresh → `queryClient.invalidateQueries`                                              |
| `usePathname`, `useSearchParams`, `params` | `useLocation`, `useSearchParams`, `useParams`                                                           |
| `redirect()` in components                 | `<Navigate replace>` or `navigate()`                                                                    |
| `notFound()`                               | throw `new Response("", {status: 404})` inside a route, or render `NotFound`                            |
| `export const metadata = {title}`          | `usePageTitle("Sign in")` → `Sign in · DingoDocs` (template `%s · DingoDocs`, default `DingoDocs`)      |
| server component data                      | `useQuery` on `GET /api/app/<domain>/...` (or the existing `/api/v1` route if it returns the same data) |
| `<form action={serverAction}>`             | `<form onSubmit>` → `action("/api/app/...", formObject(form))`, then follow `redirect`                  |
| `useActionState`                           | local state + `useMutation`                                                                             |
| `next/image`                               | `<img>` with the same `alt`, `width`, `height`                                                          |
| `error.tsx`                                | route `errorElement` (foundation `RouteError`)                                                          |
| `next/font`                                | fontsource (done)                                                                                       |

Keep **visible text, headings, labels, placeholders, button names, aria
labels and roles identical**. The acceptance tests select by role and name.
Keep `ConfirmButton` dialogs titled as before.

### 9.5 i18n

`src/lib/i18n.ts` (platform) stays a typed dictionary. Port it to
`web/src/domains/platform/i18n.ts` unchanged: same locales
`en|de|fr|es`, same `localStorage` key `dingodocs.locale`, same nav labels.
No i18n framework.

### 9.6 Web tests

`pnpm --filter web test` (vitest + jsdom + Testing Library). Port the UI
`.test.tsx` cases (e.g. `markdown-field.test.tsx`) next to the component.

## 10. SPA serving and the proxy

`internal/webui` embeds `internal/webui/static`, which `scripts/build-web.sh`
fills from `web/dist`. Only a placeholder `index.html` is committed, so the
Go build always works. Behaviour:

- Static files are served as-is. `/assets/*` get `immutable` caching.
- **Protected paths without a session cookie** get a 307 to
  `/sign-in?next=<url-encoded path+query>`, exactly like `src/proxy.ts`.
  This is a cookie-presence check that accepts the `__Secure-` and legacy
  names. Public paths: `/`, `/sign-in`, `/sign-up`, `/forgot-password`,
  `/reset-password`, `/invite`, `/icon` (and sub-paths), plus static
  extensions.
- Any other path returns `index.html` (`no-store`), and the SPA router
  renders the page or NotFound. The status is 200 for a path in
  `webui.Pages` (kept equal to `web/src/routes` by `TestPagesMatchWebRoutes`)
  and 404 otherwise, as Next's not-found page was. An unknown `/api/*`
  returns the JSON 404 envelope.
- Next's routing rules apply before routing (`internal/server/nextroutes.go`):
  308 for repeated slashes and for a trailing slash; on an existing `/api`
  route, automatic HEAD (runs GET) and OPTIONS (204 + sorted `Allow`), 405
  with an empty body for other unimplemented methods, 400 for methods
  outside Next's `HTTP_METHODS`.
- `X-Forwarded-For` defaults to the TCP peer address when absent
  (`httpx.ForwardedFor`), as `next start` did, so rate-limit keys and stored
  IPs are per client without a proxy.
- Every response carries `X-Request-Id`.

## 11. Configuration

Same env names as `.env.example` (`internal/config`): `NODE_ENV`
(`production` switches on the production rules), `PORT` (3000), `HOSTNAME`,
`DATABASE_URL`, `BETTER_AUTH_SECRET`, `BETTER_AUTH_PREVIOUS_SECRET`,
`BETTER_AUTH_URL`, `TRUSTED_ORIGINS`, `SESSION_IDLE_MINUTES`,
`SESSION_ABSOLUTE_HOURS`,
`REQUIRE_EMAIL_VERIFICATION`, `SIGN_UP_MODE`, provider vars, `STORAGE_*`,
`S3_*`, `AZURE_*`, `SMTP_*`, `EMAIL_*`, `SES_REGION`, `CRON_TIMEZONE`,
`JOB_*`, `MAX_UPLOAD_*`, `AI_ENABLED`, `OLLAMA_BASE_URL`,
`INTEGRATION_ENCRYPTION_KEY`, `MALWARE_SCAN_URL`, `LANGUAGE_TOOL_URL`,
`SIEM_WEBHOOK_URL`, `BETTER_AUTH_ADMIN_USER_IDS`, `DINGODOCS_*`,
`TEST_DATABASE_URL`. Domains read their own settings with
`d.Config.Get/GetDefault/Bool/Int`, never `os.Getenv` in request code.
`NEXT_PUBLIC_*` variables are unnecessary because the SPA is same-origin.
`NEXT_PUBLIC_APP_VERSION` becomes `APP_VERSION` served by platform. The
only new variable is `DINGODOCS_MIGRATE_ON_SERVE`.

## 12. E2E harness plan (tooling owns the wiring)

- The Go server listens on the same ports the suites expect: Playwright uses
  `PLAYWRIGHT_PORT` (3000) with readiness `GET /api/health`; Tester Army
  uses `TESTERARMY_PORT` (3107) with readiness `GET /api/ready`.
- Tooling replaces the `webServer.command` and `e2e.config.ts`
  `app.command` with `scripts/build-web.sh && go build -o bin/dingodocs
./cmd/dingodocs && bin/dingodocs serve`, passing `HOSTNAME`/`PORT` and the
  same inherited env. Migration runs via `bin/dingodocs migrate`; seeding
  via `bin/dingodocs seed` (Go port of `src/db/seeds/index.ts`, which still
  produces `admin@dingodocs.local` / `DingoDocs-Demo-2026!`) and the
  Tester Army support seed. Until the Go seed exists, the TS seeds may run
  against the same database: the schema is identical and Go reads
  better-auth hashes.
- Each domain agent runs the suites touching its area against its own
  `_e2e` database. Full-suite green is the integrator's gate.

## 13. Container

A single image: a Go builder stage, plus a Node stage that runs `pnpm
--filter web build`, plus a distroless or alpine runtime holding only
`/app/dingodocs` (SPA embedded) and `public/fonts` if report rendering needs
them. `ENTRYPOINT ["dingodocs"]`, `CMD ["serve"]`, a migrate job using
`dingodocs migrate`, and a `HEALTHCHECK` on `/api/health` (tooling owns
this; the marketplace licence enforcer becomes a Go call inside `serve`,
owned by integrations-ops). Never use AWS CodeBuild or CodePipeline.

## 14. What foundation verified

- `go build ./...`, `go vet ./...` and `go test ./...` pass (DB tests run
  with `TEST_DATABASE_URL` set to a migrated `_e2e` database).
- Migrator: a fresh database via Go only, then a no-op re-run; a
  drizzle-kit-migrated database is a no-op for Go; Go and drizzle schemas
  are identical (`pg_dump --schema-only` diff empty).
- Session core: Go verifies better-auth JS hashes and signed cookies, JS
  verifies Go hashes and cookies, and a JS-minted cookie resolves a real
  session row (including sliding refresh, ban and absolute expiry).
- `WithTenant` sets the role and org per transaction, uses savepoints for
  nesting and refuses a mismatched org. RLS hides other tenants' rows.
- Server: health/ready JSON and headers, preview CSPs, the proxy-style
  redirect, the JSON 404, SameOrigin, and route-ownership enforcement.
- Web: `pnpm --filter web build` and `pnpm --filter web test` pass. The
  binary serves the embedded SPA.

Not done by foundation (by design): every domain endpoint and page, Better
Auth endpoints, the real shells, storage/email/events implementations, the
jobs dispatcher start, the CLI tool commands and the e2e wiring.
