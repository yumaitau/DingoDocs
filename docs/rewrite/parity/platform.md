# Parity inventory: platform

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/platform`
- Web: `web/src/routes/platform.tsx, web/src/domains/platform/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/analytics` | `src/app/(app)/analytics/page.tsx` | Risk analytics |
| `/audit` | `src/app/(app)/audit/page.tsx` | Audit Log |
| `/dashboard` | `src/app/(app)/dashboard/page.tsx` | No engagements start in the next 30 days |
| `/settings` | `src/app/(app)/settings/page.tsx` | Security and operations |
| `/team` | `src/app/(app)/team/page.tsx` | Team |
| `/account/preferences` | `src/app/account/preferences/page.tsx` | Personal preferences |
| `/` | `src/app/page.tsx` | Pentest engagement operations |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/exports/audit` | `src/app/api/exports/audit/route.ts` |
| GET, POST | `/api/notifications` | `src/app/api/notifications/route.ts` |
| GET | `/api/openapi` | `src/app/api/openapi/route.ts` |
| GET | `/api/search` | `src/app/api/search/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/preferences.ts`
  - [ ] `TimeZoneState`
  - [ ] `updateTimeZoneAction`
- `src/server/actions/security.ts`
  - [ ] `SettingsSecretState`
  - [ ] `revokeOwnSessionAction`
  - [ ] `revokeUserSessionsAction`
  - [ ] `createInvitationAction`
  - [ ] `updateMemberRoleAction`
  - [ ] `revokeInvitationAction`
  - [ ] `acceptInvitationAction`
  - [ ] `placeLegalHoldAction`
  - [ ] `releaseLegalHoldAction`
  - [ ] `purgeRetentionAction`
  - [ ] `updateDataRegionAction`
  - [ ] `MfaPolicyState`
  - [ ] `saveMfaPolicyAction`
  - [ ] `saveJiraConnectionAction`
  - [ ] `testJiraConnectionAction`
  - [ ] `createScimTokenAction`
  - [ ] `addScimDomainAction`
  - [ ] `verifyScimDomainAction`
  - [ ] `removeScimDomainAction`
  - [ ] `saveSsoPolicyAction`

## Services and libraries (exports)

- `src/lib/i18n.ts`: `locales`, `Locale`, `defaultLocale`, `LOCALE_STORAGE_KEY`, `isLocale`, `getDictionary`, `readStoredLocale`, `subscribeStoredLocale`, `writeStoredLocale`
- `src/lib/time-zone.ts`: `DEFAULT_TIME_ZONE`, `listSupportedTimeZones`, `isSupportedTimeZone`, `formatDateTime`, `greeting`, `formatDateTimeInput`, `parseDateTimeInTimeZone`
- `src/server/services/analytics.ts`: `RiskAnalyticsFilters`, `riskAnalyticsOptions`, `parseRiskAnalyticsFilters`, `getRiskAnalytics`, `startOfUtcMonthsAgo`
- `src/server/services/dashboard.ts`: `getDashboardData`
- `src/server/services/global-search.ts`: `SearchActor`, `GlobalSearchResult`, `globalSearch`
- `src/server/services/retention.ts`: `RetentionActor`, `previewRetention`, `placeLegalHold`, `releaseLegalHold`, `purgeExpiredEvidence`, `finishEvidenceDeletion`, `applyRetention`, `enqueueScheduledRetention`, `retentionJobMetrics`

## UI components

- `src/app/(app)/settings/settings-forms.tsx`
- `src/app/account/preferences/time-zone-form.tsx`
- `src/components/analytics-charts.tsx`
- `src/components/app-shell.tsx`
- `src/components/client-portal-shell.tsx`
- `src/components/locale-switch.tsx`
- `src/components/page-header.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/time-zone.test.ts` (5 cases)
  - [ ] formats one UTC instant differently for each user time zone
  - [ ] converts a user
  - [ ] rejects a wall time skipped by daylight saving
  - [ ] accepts IANA time zones and rejects offsets
  - [ ] greets by the user
- `src/server/services/analytics.integration.test.ts` (3 cases)
  - [ ] normalizes untrusted URL filters
  - [ ] aggregates all workflow states without crossing tenant boundaries
  - [ ] applies time, workflow, severity, and client filters
- `src/server/services/analytics.test.ts` (2 cases)
  - [ ] does not skip short months when today is the 31st
  - [ ] crosses year boundaries
- `src/server/services/security-retention.integration.test.ts` (5 cases)
  - [ ] excludes active legal holds and requires an exact purge confirmation
  - [ ] keeps findings and engagements whose evidence is under legal hold
  - [ ] does not grant membership when an invitation is revoked before consumption
  - [ ] accepts single-use invitations and allows administrator forced logout
  - [ ] blocks invitation privilege escalation and membership overwrite

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/landing.spec.ts` (1 tests)
  - [ ] landing page presents the product and primary journeys
- `tests/e2e/platform.spec.ts` (6 tests)
  - [ ] deployment health, readiness, and API documentation stay public
  - [ ] tenant resources reject unauthenticated browser clients
  - [ ] personal preferences redirect unauthenticated users to sign in
  - [ ] owner can reach every workspace and follow seeded assessment records
  - [ ] user time zone preference persists
  - [ ] owner can publish and execute a reusable assessment runbook
- `tests/testerarmy/filters-auth.e2e.ts` (5 tests)
  - [ ] analytics applies ${label} ${value}
  - [ ] reset link without token gives useful error
  - [ ] password recovery does not reveal unknown account
  - [ ] empty sign-in and malformed email stay on form
  - [ ] portal search finds shared engagement and handles no matches
- `tests/testerarmy/routes.e2e.ts` (1 tests)
  - [ ] every page route belongs to browser coverage inventory
- `tests/testerarmy/screens.e2e.ts` (9 tests)
  - [ ] workspace screen ${path}
  - [ ] engagement tab ${tab}
  - [ ] public screen ${path}
  - [ ] signed-out route guard ${path}
  - [ ] invitation preserves sign-in return path
  - [ ] invitation screen presents current identity
  - [ ] new account reaches onboarding
  - [ ] client portal screen ${path}
  - [ ] client cannot open internal screen ${path}
- `tests/testerarmy/shell.e2e.ts` (6 tests)
  - [ ] all primary and administration links navigate and mark active destination
  - [ ] command palette navigates every destination, quick action, search result and empty state
  - [ ] every language changes navigation and survives reload
  - [ ] notifications navigate and persist individual and bulk read state
  - [ ] portal navigation opens preferences, security and engagements
  - [ ] portal sign-out revokes its own fresh session

## Other files

- `src/app/page.module.css`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/platform`
- Web: `web/src/routes/platform.tsx, web/src/domains/platform/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/analytics` | `src/app/(app)/analytics/page.tsx` | Risk analytics |
| `/audit` | `src/app/(app)/audit/page.tsx` | Audit Log |
| `/dashboard` | `src/app/(app)/dashboard/page.tsx` | No engagements start in the next 30 days |
| `/settings` | `src/app/(app)/settings/page.tsx` | Security and operations |
| `/team` | `src/app/(app)/team/page.tsx` | Team |
| `/account/preferences` | `src/app/account/preferences/page.tsx` | Personal preferences |
| `/` | `src/app/page.tsx` | Pentest engagement operations |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/exports/audit` | `src/app/api/exports/audit/route.ts` |
| GET, POST | `/api/notifications` | `src/app/api/notifications/route.ts` |
| GET | `/api/openapi` | `src/app/api/openapi/route.ts` |
| GET | `/api/search` | `src/app/api/search/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/preferences.ts`
  - [ ] `TimeZoneState`
  - [ ] `updateTimeZoneAction`
- `src/server/actions/security.ts`
  - [ ] `SettingsSecretState`
  - [ ] `revokeOwnSessionAction`
  - [ ] `revokeUserSessionsAction`
  - [ ] `createInvitationAction`
  - [ ] `updateMemberRoleAction`
  - [ ] `revokeInvitationAction`
  - [ ] `acceptInvitationAction`
  - [ ] `placeLegalHoldAction`
  - [ ] `releaseLegalHoldAction`
  - [ ] `purgeRetentionAction`
  - [ ] `updateDataRegionAction`
  - [ ] `MfaPolicyState`
  - [ ] `saveMfaPolicyAction`
  - [ ] `saveJiraConnectionAction`
  - [ ] `testJiraConnectionAction`
  - [ ] `createScimTokenAction`
  - [ ] `addScimDomainAction`
  - [ ] `verifyScimDomainAction`
  - [ ] `removeScimDomainAction`
  - [ ] `saveSsoPolicyAction`

## Services and libraries (exports)

- `src/lib/i18n.ts`: `locales`, `Locale`, `defaultLocale`, `LOCALE_STORAGE_KEY`, `isLocale`, `getDictionary`, `readStoredLocale`, `subscribeStoredLocale`, `writeStoredLocale`
- `src/lib/time-zone.ts`: `DEFAULT_TIME_ZONE`, `listSupportedTimeZones`, `isSupportedTimeZone`, `formatDateTime`, `greeting`, `formatDateTimeInput`, `parseDateTimeInTimeZone`
- `src/server/services/analytics.ts`: `RiskAnalyticsFilters`, `riskAnalyticsOptions`, `parseRiskAnalyticsFilters`, `getRiskAnalytics`, `startOfUtcMonthsAgo`
- `src/server/services/dashboard.ts`: `getDashboardData`
- `src/server/services/global-search.ts`: `SearchActor`, `GlobalSearchResult`, `globalSearch`
- `src/server/services/retention.ts`: `RetentionActor`, `previewRetention`, `placeLegalHold`, `releaseLegalHold`, `purgeExpiredEvidence`, `finishEvidenceDeletion`, `applyRetention`, `enqueueScheduledRetention`, `retentionJobMetrics`

## UI components

- `src/app/(app)/settings/settings-forms.tsx`
- `src/app/account/preferences/time-zone-form.tsx`
- `src/components/analytics-charts.tsx`
- `src/components/app-shell.tsx`
- `src/components/client-portal-shell.tsx`
- `src/components/locale-switch.tsx`
- `src/components/page-header.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/time-zone.test.ts` (5 cases)
  - [ ] formats one UTC instant differently for each user time zone
  - [ ] converts a user
  - [ ] rejects a wall time skipped by daylight saving
  - [ ] accepts IANA time zones and rejects offsets
  - [ ] greets by the user
- `src/server/services/analytics.integration.test.ts` (3 cases)
  - [ ] normalizes untrusted URL filters
  - [ ] aggregates all workflow states without crossing tenant boundaries
  - [ ] applies time, workflow, severity, and client filters
- `src/server/services/analytics.test.ts` (2 cases)
  - [ ] does not skip short months when today is the 31st
  - [ ] crosses year boundaries
- `src/server/services/security-retention.integration.test.ts` (5 cases)
  - [ ] excludes active legal holds and requires an exact purge confirmation
  - [ ] keeps findings and engagements whose evidence is under legal hold
  - [ ] does not grant membership when an invitation is revoked before consumption
  - [ ] accepts single-use invitations and allows administrator forced logout
  - [ ] blocks invitation privilege escalation and membership overwrite

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/landing.spec.ts` (1 tests)
  - [ ] landing page presents the product and primary journeys
- `tests/e2e/platform.spec.ts` (6 tests)
  - [ ] deployment health, readiness, and API documentation stay public
  - [ ] tenant resources reject unauthenticated browser clients
  - [ ] personal preferences redirect unauthenticated users to sign in
  - [ ] owner can reach every workspace and follow seeded assessment records
  - [ ] user time zone preference persists
  - [ ] owner can publish and execute a reusable assessment runbook
- `tests/testerarmy/filters-auth.e2e.ts` (5 tests)
  - [ ] analytics applies ${label} ${value}
  - [ ] reset link without token gives useful error
  - [ ] password recovery does not reveal unknown account
  - [ ] empty sign-in and malformed email stay on form
  - [ ] portal search finds shared engagement and handles no matches
- `tests/testerarmy/routes.e2e.ts` (1 tests)
  - [ ] every page route belongs to browser coverage inventory
- `tests/testerarmy/screens.e2e.ts` (9 tests)
  - [ ] workspace screen ${path}
  - [ ] engagement tab ${tab}
  - [ ] public screen ${path}
  - [ ] signed-out route guard ${path}
  - [ ] invitation preserves sign-in return path
  - [ ] invitation screen presents current identity
  - [ ] new account reaches onboarding
  - [ ] client portal screen ${path}
  - [ ] client cannot open internal screen ${path}
- `tests/testerarmy/shell.e2e.ts` (6 tests)
  - [ ] all primary and administration links navigate and mark active destination
  - [ ] command palette navigates every destination, quick action, search result and empty state
  - [ ] every language changes navigation and survives reload
  - [ ] notifications navigate and persist individual and bulk read state
  - [ ] portal navigation opens preferences, security and engagements
  - [ ] portal sign-out revokes its own fresh session

## Other files

- `src/app/page.module.css`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/platform`
- Web: `web/src/routes/platform.tsx, web/src/domains/platform/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/analytics` | `src/app/(app)/analytics/page.tsx` | Risk analytics |
| `/audit` | `src/app/(app)/audit/page.tsx` | Audit Log |
| `/dashboard` | `src/app/(app)/dashboard/page.tsx` | No engagements start in the next 30 days |
| `/settings` | `src/app/(app)/settings/page.tsx` | Security and operations |
| `/team` | `src/app/(app)/team/page.tsx` | Team |
| `/account/preferences` | `src/app/account/preferences/page.tsx` | Personal preferences |
| `/` | `src/app/page.tsx` | Pentest engagement operations |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/exports/audit` | `src/app/api/exports/audit/route.ts` |
| GET, POST | `/api/notifications` | `src/app/api/notifications/route.ts` |
| GET | `/api/openapi` | `src/app/api/openapi/route.ts` |
| GET | `/api/search` | `src/app/api/search/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/preferences.ts`
  - [ ] `TimeZoneState`
  - [ ] `updateTimeZoneAction`
- `src/server/actions/security.ts`
  - [ ] `SettingsSecretState`
  - [ ] `revokeOwnSessionAction`
  - [ ] `revokeUserSessionsAction`
  - [ ] `createInvitationAction`
  - [ ] `updateMemberRoleAction`
  - [ ] `revokeInvitationAction`
  - [ ] `acceptInvitationAction`
  - [ ] `placeLegalHoldAction`
  - [ ] `releaseLegalHoldAction`
  - [ ] `purgeRetentionAction`
  - [ ] `updateDataRegionAction`
  - [ ] `MfaPolicyState`
  - [ ] `saveMfaPolicyAction`
  - [ ] `saveJiraConnectionAction`
  - [ ] `testJiraConnectionAction`
  - [ ] `createScimTokenAction`
  - [ ] `addScimDomainAction`
  - [ ] `verifyScimDomainAction`
  - [ ] `removeScimDomainAction`
  - [ ] `saveSsoPolicyAction`

## Services and libraries (exports)

- `src/lib/i18n.ts`: `locales`, `Locale`, `defaultLocale`, `LOCALE_STORAGE_KEY`, `isLocale`, `getDictionary`, `readStoredLocale`, `subscribeStoredLocale`, `writeStoredLocale`
- `src/lib/time-zone.ts`: `DEFAULT_TIME_ZONE`, `listSupportedTimeZones`, `isSupportedTimeZone`, `formatDateTime`, `greeting`, `formatDateTimeInput`, `parseDateTimeInTimeZone`
- `src/server/services/analytics.ts`: `RiskAnalyticsFilters`, `riskAnalyticsOptions`, `parseRiskAnalyticsFilters`, `getRiskAnalytics`, `startOfUtcMonthsAgo`
- `src/server/services/dashboard.ts`: `getDashboardData`
- `src/server/services/global-search.ts`: `SearchActor`, `GlobalSearchResult`, `globalSearch`
- `src/server/services/retention.ts`: `RetentionActor`, `previewRetention`, `placeLegalHold`, `releaseLegalHold`, `purgeExpiredEvidence`, `finishEvidenceDeletion`, `applyRetention`, `enqueueScheduledRetention`, `retentionJobMetrics`

## UI components

- `src/app/(app)/settings/settings-forms.tsx`
- `src/app/account/preferences/time-zone-form.tsx`
- `src/components/analytics-charts.tsx`
- `src/components/app-shell.tsx`
- `src/components/client-portal-shell.tsx`
- `src/components/locale-switch.tsx`
- `src/components/page-header.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/time-zone.test.ts` (5 cases)
  - [ ] formats one UTC instant differently for each user time zone
  - [ ] converts a user
  - [ ] rejects a wall time skipped by daylight saving
  - [ ] accepts IANA time zones and rejects offsets
  - [ ] greets by the user
- `src/server/services/analytics.integration.test.ts` (3 cases)
  - [ ] normalizes untrusted URL filters
  - [ ] aggregates all workflow states without crossing tenant boundaries
  - [ ] applies time, workflow, severity, and client filters
- `src/server/services/analytics.test.ts` (2 cases)
  - [ ] does not skip short months when today is the 31st
  - [ ] crosses year boundaries
- `src/server/services/security-retention.integration.test.ts` (5 cases)
  - [ ] excludes active legal holds and requires an exact purge confirmation
  - [ ] keeps findings and engagements whose evidence is under legal hold
  - [ ] does not grant membership when an invitation is revoked before consumption
  - [ ] accepts single-use invitations and allows administrator forced logout
  - [ ] blocks invitation privilege escalation and membership overwrite

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/landing.spec.ts` (1 tests)
  - [ ] landing page presents the product and primary journeys
- `tests/e2e/platform.spec.ts` (6 tests)
  - [ ] deployment health, readiness, and API documentation stay public
  - [ ] tenant resources reject unauthenticated browser clients
  - [ ] personal preferences redirect unauthenticated users to sign in
  - [ ] owner can reach every workspace and follow seeded assessment records
  - [ ] user time zone preference persists
  - [ ] owner can publish and execute a reusable assessment runbook
- `tests/testerarmy/filters-auth.e2e.ts` (5 tests)
  - [ ] analytics applies ${label} ${value}
  - [ ] reset link without token gives useful error
  - [ ] password recovery does not reveal unknown account
  - [ ] empty sign-in and malformed email stay on form
  - [ ] portal search finds shared engagement and handles no matches
- `tests/testerarmy/routes.e2e.ts` (1 tests)
  - [ ] every page route belongs to browser coverage inventory
- `tests/testerarmy/screens.e2e.ts` (9 tests)
  - [ ] workspace screen ${path}
  - [ ] engagement tab ${tab}
  - [ ] public screen ${path}
  - [ ] signed-out route guard ${path}
  - [ ] invitation preserves sign-in return path
  - [ ] invitation screen presents current identity
  - [ ] new account reaches onboarding
  - [ ] client portal screen ${path}
  - [ ] client cannot open internal screen ${path}
- `tests/testerarmy/shell.e2e.ts` (6 tests)
  - [ ] all primary and administration links navigate and mark active destination
  - [ ] command palette navigates every destination, quick action, search result and empty state
  - [ ] every language changes navigation and survives reload
  - [ ] notifications navigate and persist individual and bulk read state
  - [ ] portal navigation opens preferences, security and engagements
  - [ ] portal sign-out revokes its own fresh session

## Other files

- `src/app/page.module.css`

<!-- domain notes -->

## Notes and progress (platform agent, branch `rewrite/platform`)

Legend: `[x]` implemented **and** exercised by a Go test, a web vitest or a
browser run against the Go handler; `[~]` implemented but not exercised end
to end; `[ ]` not done. "Browser" means Playwright against the real Go
binary (`dingodocs serve`, embedded SPA) on `dingodocs_platform_e2e`.

### Where things live

- Go: `internal/app/platform/`: `register.go` (routes), `notifications.go`,
  `search.go`, `dashboard.go`, `analytics.go`, `audit.go`, `pages.go`
  (landing/team/settings/preferences + time-zone action),
  `security_actions.go` (every `security.ts` action), `accountsecurity.go`
  (local fallback copies of auth-core's `account-security.ts`),
  `accountsecurity_port.go` (delegation to auth-core's port), `retention.go`,
  `jscompat.go` (URLSearchParams, zod email/url, WHATWG URL host, ICU
  collation, UTF-16 slicing, V8 `JSON.parse` messages, X.509 negative
  serials), `timezone.go` + generated `timezones_gen.go`, `openapi.go` +
  `openapi/openapi.json`, `crypto.go`, `ordered.go`.
- Tests: `unit_test.go`, `jscompat_test.go` (Node-recorded expectations),
  `integration_test.go`, `gaps_integration_test.go`; fixtures in
  `testdata/` (`format-date-time.json` from `gen-time-zone-fixture.mjs`,
  `negative-serial.pem` public test certificate).
- Web: `web/src/routes/platform.tsx`, `web/src/domains/platform/*`
  (`shells.tsx`, `i18n.ts`, `*-page.tsx`, `analytics-charts.tsx`,
  `workspace.tsx`, `ui.tsx`); tests `shells.test.tsx`,
  `preferences-page.test.tsx`.

### HTTP routes

- [x] `GET /api/openapi`: byte-for-byte the TS document. Public. Go test +
  browser (`platform.spec.ts` "deployment health ...").
- [x] `GET /api/notifications`, `POST /api/notifications`: shapes, key order,
  `private, no-store`, strict body (`{"id":null}` now gives zod's
  `Invalid input: expected string, received null`).
- [x] `GET /api/search?q=`: internal (12 unions) and client-portal (6 unions)
  SQL; length rules in UTF-16 units like TS (a lone astral character is a
  2-unit query). Go tests now cover: publication + tenant restrictions,
  SQL-injection string, restricted evidence (owner vs consultant vs portal),
  private notes, runbook results per tenant, and retention-archived reports
  withdrawn from portal search (ports of data-exchange:343,
  engagement-workspace:281, runbooks:95, client-portal:388).
- [x] `GET /api/exports/audit?format=csv`.
- [ ] `GET /api/v1/{clients,engagements,findings,tasks}` 401: **not platform's
  routes** (`internal/server/ownership.go`: engagements + findings). On this
  branch Go returns 404, so `platform.spec.ts` "tenant resources reject
  unauthenticated browser clients" fails here (observed in the browser run
  below). rewrite/engagements and rewrite/findings register these routes and
  test the 401 (`engagements/http_integration_test.go` "unauthenticated tenant
  resources are 401"); it can only pass on the merged build.

### Page data (`GET /api/app/platform/*`)

- [x] `landing`, `dashboard`, `analytics`, `audit`, `team`, `settings`,
  `preferences`: Go HTTP tests.
- [x] `dashboard` now uses `InternalContext`: client roles get 403
  `permission_denied` (the `(app)` layout kept them away from this data).
  Go test `TestDashboardRefusesClientRolesWithPostgres`.
- [x] `engagements/{id}/audit` ("Audit History"). **Fixed blocker:** the
  query reused `$2` as text and uuid (`uuid = text`, SQLSTATE 42883, every
  call 500). It now binds the id twice (`$2` text for `target_id`, `$3` for
  the uuid subqueries). `TestEngagementAuditEventsWithPostgres` covers the
  service query and the HTTP endpoint (engagement + finding/report/evidence/
  task/asset events, other engagements and tenants excluded, 404 for
  malformed, unknown and invisible engagements). It fails with the old SQL
  (verified: 500).

### Server actions (`POST /api/app/platform/<name>`)

Every action now has a Go HTTP test (`TestPlatformHTTPWithPostgres`,
`TestSettingsActionsOverHTTPWithPostgres`):

- [x] `update-time-zone`, `save-mfa-policy`, `update-data-region`,
  `update-member-role`, `add/remove-scim-domain`, `create-scim-token`,
  `save-sso-policy` (existing tests).
- [x] `create-invitation` (zod email; stored lower-cased; listed on settings),
  `revoke-invitation` (twice → "Active invitation was not found"; bad id →
  400 "Invalid UUID").
- [x] `invitations/{token}/accept`: short token → 400; success →
  `{"ok":true,"redirect":"/dashboard"}`; reuse → "Invitation is invalid,
  ..."; signed out → 401. See "Invitation flow" below.
- [x] `revoke-user-sessions`: sets `sessions_revoked_at`, the member's
  existing session is then refused (401), unknown member message.
- [x] `revoke-own-session`: deletes the session, second call → "Session was
  not found", audit rows checked.
- [x] `place-legal-hold` (trimmed reason, min 4), `release-legal-hold`
  (twice → "Active legal hold was not found").
- [x] `purge-retention`: **ordering fixed**: a wrong confirmation now gives
  "Type PURGE n to confirm irreversible destruction" even without storage
  (TS order). With the right confirmation and no `d.Storage`, the action
  refuses with "Storage is not available" **before** claiming anything, so no
  evidence is left `deletion_pending`. With a storage provider, it destroys
  and audits.
- [x] `save-jira-connection` (SSRF refusal, zod URL, `//` trimmed, encrypted
  config byte-checked, upsert keeps one row, API token never in settings),
  `test-jira-connection` (not configured, `Jira OK: <displayName>`, HTTP 401
  message, and a non-JSON 2xx body now surfaces V8's `JSON.parse` message as
  TS did). The test uses a local TLS server; only DNS and the final dial are
  substituted, and `AssertPublicHTTPURL` still runs.
- [x] `verify-scim-domain`: missing TXT message, verification with a
  whitespace-padded TXT value and a mixed-case trailing-dot input, and
  refusal when another organisation already verified the domain. DNS is
  faked through `txtLookup`; a real resolver lookup is not exercised.
- [x] `save-sso-policy`: SAML entry point uses WHATWG parsing
  (`https:idp.example/sso` is accepted like `new URL`); certificates with a
  negative serial number are accepted like Node's `X509Certificate`
  (re-parsed with a positive serial so every other check still applies).
- [x] Analytics "Save view" / "Save SLA" post to
  `/api/app/engagements/save-view` and `/upsert-sla-policy`. Checked on
  rewrite/engagements: both routes exist and read `name/resource/filtersJson`
  and `severity/days/clientId`, the field names these forms send. [~] Not
  exercised across branches (merged build only).

### Invitation flow

- auth-core (rewrite/auth-core `b6044b6`) ships `/invite/:token`
  (`InvitationPage`). It calls its own `GET /api/app/authcore/invite/{token}`
  and `POST /api/app/authcore/invite/{token}/accept`, not platform's
  endpoint. Both endpoints have the same contract (session, token min 20,
  redirect `/dashboard`).
- Platform's `invitations/{token}/accept`, `create/revoke-invitation`,
  `update-member-role`, `revoke-user-sessions` and `revoke-own-session` now
  **delegate to auth-core's `AccountSecurity` implementation** whenever it is
  registered and implements the extended methods (`accountsecurity_port.go`,
  a structural interface matching `authcore.AccountSecurityPort`). The local
  copies in `accountsecurity.go` run only when auth-core is absent (domain
  branch tests). That removes the drift risk for writes. The settings list
  helpers stay local and read-only (auth-core's row types belong to its
  package).
- Integrator: keep one accept endpoint. Either drop
  `POST /api/app/platform/invitations/{token}/accept` or point the invite
  page at it. Portal's `/api/app/portal/security/revoke-session` and
  auth-core's `/api/app/authcore/revoke-own-session` duplicate
  `revoke-own-session`; all three now share auth-core's implementation when
  it is registered.

### MFA on `/account/preferences`

- [x] The SPA preferences page reproduces `guardOrganisationMfa`'s redirect:
  if `session.mfa.blocked`, or the page data returns 403 `mfa_required`, it
  navigates to `/account/security` instead of throwing to the error boundary.
  (The route stays in the `bare` group because the page picks its own shell.)
  Tests: vitest `preferences-page.test.tsx` (blocked session → redirect
  without fetching; 403 `mfa_required` → redirect, no error page) and Go
  `TestPreferencesDataRefusesMFABlockedUsersWithPostgres`.

### Retention

- [x] `security-retention.integration.test.ts` (5 cases) →
  `TestSecurityAndRetentionWithPostgres`.
- [x] `delivery-retention.integration.test.ts:135` "rechecks the hold after
  waiting for a concurrent hold transaction" →
  `TestRetentionPurgeOrderingWithPostgres`: a second connection locks the
  evidence row and inserts a hold; the scheduled purge is observed blocked on
  it via `pg_blocking_pids`, then sees the committed hold. Result: `{1, 0}`,
  storage untouched, evidence stays `active`.
- [x] `:196` "retries a failed storage deletion before recording destruction":
  storage fails and reads the committed status (`deletion_pending`); a
  `retention.delete` job is queued; a late hold is refused; the retry
  finishes once (`true`), then `false`, and calls delete once; one audit row
  with a null actor.
- [x] "does not grant membership when an invitation is revoked before
  consumption" now also has a real race test
  (`TestInvitationRevokedDuringAcceptanceWithPostgres`): a concurrent
  transaction revokes and holds the row lock while acceptance starts (observed
  blocked), then commits; the conditional UPDATE re-checks and refuses. This
  replaces the TS `db.transaction` spy, which has no Go equivalent.
- [x] `retention.process` / `retention.delete` job handlers:
  `TestRetentionJobHandlersWithPostgres` registers them through a fake Jobs
  port and runs them (payload validation, applyRetention + scheduled purge,
  idempotent delete). [~] The integrations-ops dispatcher → handler path is
  not run here (the dispatcher lives on rewrite/integrations-ops).

### Pages and UI

- [x] `/` landing, `/dashboard`, `/analytics`, `/audit`, `/team`,
  `/settings`, `/account/preferences`: visible text and labels match the TS
  pages (unchanged by this pass).
- [x] AppShell, command palette, i18n, notifications: vitest.
- [x] `EngagementAuditSection` (`workspace.tsx`): vitest renders the "Audit
  History" heading, count and events from the endpoint. rewrite/engagements
  currently renders its own copy from `panels.tsx`
  (`/api/app/engagements/engagements/{id}/audit`); the integrator should pick
  one.

### Formatting and validation parity (Node-recorded expectations)

- `formEncode` matches `URLSearchParams` (`*` kept, `~` → `%7E`); used by
  `csvHref` and analytics saved-view hrefs.
- Client risk ties and top CWEs sort with `golang.org/x/text/collate`
  (en-US), matching `localeCompare` on a 16-name probe (accents, case,
  punctuation, digits).
- `isEmail` is zod v4's regex (non-ASCII local parts refused); `isURL` and
  SAML entry points use a WHATWG-style host parse. Known gaps: no IDNA
  punycoding of non-ASCII hosts, no IPv4 shorthand (`0x7f.1`) normalisation.
  Neither affects acceptance or rejection for zod `.url()`; only the audit
  `entryPointHost` text could differ.
- `formatDateTime`: `TestFormatDateTimeMatchesNodeFixture` checks all 419
  zones × 5 instants against Node 26.13 / ICU 79.1. The one mismatch is
  America/Havana from Nov 2026: Go 1.27.4 ships tz 2026c, Node's ICU ships tz
  2026e, and Cuba's DST rule differs between those releases. This is a data
  version difference, not a formatter bug. It is logged, not failed; it
  clears when the Go toolchain ships tzdata ≥ 2026e. Regenerate the fixture
  (`node internal/app/platform/testdata/gen-time-zone-fixture.mjs`) and
  `timezones_gen.go` when ICU changes.

### Acceptance suites against Go on this branch

Ran `tests/e2e/landing.spec.ts` and the sign-in-free cases of
`tests/e2e/platform.spec.ts` with `PLAYWRIGHT_BASE_URL` pointing at
`bin/dingodocs serve` (embedded SPA, chromium + mobile): 5 passed (landing ×2,
deployment health, preferences redirect ×2), 1 failed ("tenant resources
reject unauthenticated", 404 because `/api/v1/*` belong to engagements and
findings), 2 skipped by the spec on mobile.

Not run (need auth-core sign-in plus other domains on one build):
`platform.spec.ts` "owner can reach every workspace", "user time zone
preference persists", runbook; Tester Army `shell`, `filters-auth`
(analytics), `screens`, `workflows` "audit filtering exports exactly filtered
events", `accounts` preferences; `auth.spec.ts` "administrators can open
retention controls"; `lightpanda/smoke.spec.ts` analytics.

### Deviations and notes for the integrator

1. **`platform.spec.ts` "user time zone preference persists"** waits for a
   POST whose pathname is `/account/preferences`. Domains may only register
   `/api/*` (`internal/server/ownership.go`), and acceptance specs are
   integrator-owned (ARCHITECTURE.md §2), so platform cannot fix this alone.
   Pick one:
   - change the predicate to
     `pathname === "/api/app/platform/update-time-zone"` (smallest change;
     the persistence assertions are unchanged), or
   - have foundation route `POST /account/preferences` (SameOrigin +
     `X-DingoDocs-Action`) to `platform.updateTimeZone`. The SPA would also
     need to post there, which is not REST-like.
   The Tester Army `accounts.e2e.ts` preference loop waits on the visible
   `Time zone saved: <zone>` status, which the SPA renders, so it needs no
   change.
2. Date labels are computed in Go (`*Label` fields) from `timezones_gen.go`.
3. The time rollup tables don't use `@tanstack/react-table` (same markup);
   `recharts` and `cmdk` were added to `web/package.json`.
4. Account-security writes delegate to auth-core when registered (see
   "Invitation flow"). Jira: integrations-ops' `Port.SaveJiraConnection` /
   `TestJiraConnection` duplicate platform's Jira code. Platform's copy is
   tested here and keeps TS's JSON-parse message (integrations-ops ignores a
   non-JSON body). Dedupe at integration and keep one implementation; keep
   that message behaviour.
5. `purge-retention` needs `d.Storage` (integrations-ops `Provide` sets it);
   without it, it refuses after the confirmation check and claims nothing.
6. Plain actions: domain errors → 422 `action_failed`; zod-style validation →
   400 `validation_error` envelope; `useActionState` actions → 200
   `{ok, data:{message|error|secret}}`.
7. Node 26's global `localStorage` shadows jsdom's; `shells.test.tsx`
   installs an in-memory Storage.
8. Scope notes: clients pages/actions, organisations actions, markdown-field
   and `src/lib/permissions` are assigned to engagements/auth-core/findings/
   foundation by OWNERSHIP.md and were not ported here.
9. Seen once, not reproduced in this pass, not platform's package:
   `internal/jobs` `TestEnqueue` flake (`go test ./...` passed twice here).
