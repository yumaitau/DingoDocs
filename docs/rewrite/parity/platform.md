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

Legend: `[x]` implemented **and** exercised by a Go test, web vitest or a
browser run against the Go handler; `[~]` implemented but not exercised;
`[ ]` not done. "Browser" = Playwright (chromium + Pixel 7) against the real
`server.New` handler with the embedded SPA, seeded by `pnpm db:seed` into
`dingodocs_platform_e2e`, using a hand-minted Better Auth session cookie and
a stand-in `GET /api/app/session` (auth-core's endpoint is not on this
branch). The temporary harness and spec were not committed.

### Where things live

- Go: `internal/app/platform/`: `register.go` (routes), `notifications.go`,
  `search.go`, `dashboard.go`, `analytics.go`, `audit.go`, `pages.go`
  (landing/team/settings/preferences data + time-zone action),
  `security_actions.go` (all `security.ts` actions), `accountsecurity.go`
  (local copies of auth-core's `account-security.ts`), `retention.go`,
  `timezone.go` + generated `timezones_gen.go` (Intl en-AU zone names),
  `openapi.go` + `openapi/openapi.json`, `crypto.go`, `ordered.go`.
- Web: `web/src/routes/platform.tsx`, `web/src/domains/platform/*`
  (`shells.tsx`, `i18n.ts`, `locale-switch.tsx`, `page-header.tsx`,
  `*-page.tsx`, `analytics-charts.tsx`, `workspace.tsx`, `ui.tsx`).

### HTTP routes

- [x] `GET /api/openapi`: byte-for-byte the TS document (generated with
  `npx tsx` from `src/app/api/openapi/route.ts`, embedded). Public. Tests:
  `TestOpenAPIDocument`, e2e "deployment health ... API documentation".
- [x] `GET /api/notifications`: `{notifications[≤20], unreadCount}`, key order
  id,title,eventType,actionUrl,readAt,createdAt; `cache-control: private,
  no-store`; 401 envelope when signed out; tenant scoped.
- [x] `POST /api/notifications`: strict `{id}` / `{all:true}` (unknown keys,
  bad uuid, `all:false`, `{}` → 400 validation_error); returns refreshed inbox.
- [x] `GET /api/search?q=`: `{results:[{type,id,title,subtitle,href,rank}]}`;
  q > 200 chars → 400; < 2 chars → `[]`; internal SQL (12 unions, role
  visibility, restricted-evidence rules) and client-portal SQL (6 unions)
  copied verbatim; limit 30. `evidenceAccessCondition` copied from findings'
  `evidence.ts` per §4.
- [x] `GET /api/exports/audit?format=csv`: `audit:view`; 400 text/plain
  `format=csv is required`; CSV header + CRLF + formula guard + headers.
- [x] `/api/health`, `/api/ready`, security headers (CSP `frame-ancestors
  'none'`, nosniff, X-Request-Id echo): foundation-owned; verified here by
  `tests/e2e/platform.spec.ts` "deployment health ..." against Go.
- [ ] `GET /api/v1/clients`: **owned by engagements** in
  `internal/server/ownership.go`; not registrable here. The e2e "tenant
  resources reject unauthenticated" check fails (404) until engagements and
  findings ship their `/api/v1/*` routes.

### Page data (`GET /api/app/platform/*`)

- [x] `landing` → `{signUpOpen}` (SIGN_UP_MODE, public).
- [x] `dashboard` → greeting (user tz), 4 metrics, upcoming (≤ 30 days),
  5 recent findings, 5 open tasks, all with `engagementVisibility`; formatted
  labels computed in Go.
- [x] `analytics?period&severity&status&clientId` → `getRiskAnalytics` + saved
  views (`href`) + SLA policies; `requireInternalOrganisationContext`.
- [x] `audit?q&action&targetType&format` → filters, `csvHref`, ≤ 200 rows.
- [x] `team` → members (internal roles only).
- [x] `settings` → members + active sessions, pending invitations, retention
  preview + bytes label, active holds, data region, MFA policy, Jira defaults
  (token never returned), SCIM domains, SAML SP URLs, SSO view; `user:manage`.
- [x] `preferences` → tz, 418 zones (Intl list + UTC), current display, isClient.
- [~] `engagements/{id}/audit` → "Audit History" data with visibility check
  (engagement page is engagements'; not browser-tested).

### Server actions (`POST /api/app/platform/<name>`)

- [x] `update-time-zone`: state `{message|error}`, IANA check, audit
  `user.time_zone.updated` (previous/new). Go HTTP + browser persistence.
- [x] `save-mfa-policy`: zod messages incl. 0–30 range; keeps other policy keys
  (ordered jsonb); audit `organisation.mfa_policy.updated`. Go HTTP + browser.
- [x] `update-data-region`: default `ap-southeast-2`, 2–64 chars, audit
  `organisation.data_region.updated`. Go HTTP + browser.
- [x] `update-member-role`: own-role refusal, rank checks, last-owner guard,
  audit `organisation.member.role_changed`. Go HTTP.
- [x] `create-invitation`, `revoke-invitation`, `invitations/{token}/accept`
  (redirect `/dashboard`): hashed single-use tokens, 72 h expiry, escalation
  guard, `invitation.sent` event, email via `d.Email`. Ported integration cases.
  TODO(auth-core): the `/invite/:token` page must call the accept endpoint.
- [x] `revoke-user-sessions`: prefers `Services.AccountSecurity()` (auth-core),
  else local copy (org-scoped `sessions_revoked_at`, audit
  `authentication.sessions.admin_revoked`). Go DB test.
- [~] `revoke-own-session`: implemented; UI is auth-core's.
- [x] `place-legal-hold`, `release-legal-hold`, `purge-retention`: retention
  service ported (`previewRetention`, holds, `PURGE n` confirmation,
  `finishEvidenceDeletion`, `applyRetention`). HTTP purge needs `d.Storage`
  (integrations-ops), otherwise "Storage is not available".
- [x] `save-jira-connection` (byte-compatible `encryptIntegrationSecret` copy,
  SSRF check); [~] `test-jira-connection` (needs a public Jira).
- [x] `create-scim-token`, `add-scim-domain`, `remove-scim-domain`;
  [~] `verify-scim-domain` (DNS TXT lookup not exercised).
- [x] `save-sso-policy`: OIDC/SAML validation, certificate parsing, group-role
  JSON rules, keeps existing secret/cert, audit summary + `changed`.
- [ ] `saveViewAction`, `upsertSlaPolicyAction` (analytics forms) belong to
  engagements (`planning.ts`). The SPA posts to
  `/api/app/engagements/save-view` and `/api/app/engagements/upsert-sla-policy`
  (TODO(engagements): confirm names).

### Pages and UI (visible text, roles, names kept identical)

- [x] `/` landing: `landing.spec.ts` passes on Go (chromium + mobile).
- [x] `/dashboard`, `/analytics` (filters, saved views, SLA, recharts charts,
  client risk, time rollups, findings table), `/audit` (filters, Export CSV,
  `?format=csv` redirect), `/team`, `/settings` (every section/label, confirm
  dialogs), `/account/preferences` (bare route, shell by role). Browser.
- [x] AppShell: 13 Primary + 5 Administration links with `aria-current`,
  "Search or jump to", drawer dialog "Navigation" (Open/Close navigation),
  "Open command palette", bell ("Notifications[, n unread]", "Mark all read",
  "No notifications"), "Sign out <name>" (POST `/api/auth/sign-out`,
  auth-core). vitest + browser (desktop and Pixel 7).
- [x] Command palette (cmdk): dialog "Command palette", placeholder, 18
  destinations + "Create engagement", server results (forceMount), "No
  matching commands", Escape, Ctrl/⌘+K. vitest + browser.
- [x] i18n en/de/fr/es, `dingodocs.locale` key, survives reload. vitest + browser.
- [x] ClientPortalShell ("Client portal" nav, footer). vitest only.
- [~] `EngagementAuditSection` in `workspace.tsx`. Type-checked only.

### Tests ported

- `src/lib/time-zone.test.ts` (5) → `unit_test.go` (exact Intl strings for 12
  zone/instant pairs). [x]
- `analytics.test.ts` (2) → `TestStartOfUTCMonthsAgo`. [x]
- `analytics.integration.test.ts` (3) → `TestParseRiskAnalyticsFiltersNormalises`,
  `TestRiskAnalyticsWithPostgres`. [x]
- `security-retention.integration.test.ts` (5) → `TestSecurityAndRetentionWithPostgres`
  (the "revoked before consumption" case revokes first instead of spying on
  `db.transaction`; same single conditional UPDATE guarantee). [x]
- Extra: `TestPlatformHTTPWithPostgres`, web `shells.test.tsx` (7 cases).

### Acceptance suites against Go on this branch

- `landing.spec.ts` [x]; `platform.spec.ts`: health/readiness/openapi [x],
  preferences redirect [x], unauthenticated `/api/v1/*` [ ] (other domains),
  every-workspace walk [ ] (needs auth-core sign-in + other domains),
  time-zone persistence [~] (see deviation 1), runbook [ ] (engagements).
- Tester Army `shell.e2e.ts`, `filters-auth.e2e.ts` (analytics), `screens.e2e.ts`:
  not run (runner + auth-core sign-in unavailable); equivalent flows passed in
  the temporary browser spec.

### Deviations and notes for the integrator

1. `platform.spec.ts` "user time zone preference persists" waits for a POST to
   pathname `/account/preferences` (the Next server action). The SPA posts to
   `/api/app/platform/update-time-zone`; domains may only register `/api/*`.
   The integrator should adjust the predicate or add an alias.
2. Date labels (`formatDateTime`, en-AU short zone names) are computed in Go
   (`*Label` fields). `timezones_gen.go` is generated from Node Intl; regenerate
   when ICU changes.
3. The time rollup tables no longer use `@tanstack/react-table` (same markup).
4. Account-security functions are copied from auth-core; dedupe at integration.
5. `retention.delete` / `retention.process` job handlers register through
   `Services.Jobs()` only when integrations-ops provides it.
6. Plain actions: domain errors → 422 `action_failed` with the message;
   `useActionState` actions → 200 `{ok, data:{message|error|secret}}`.
7. Node 26's experimental global `localStorage` shadows jsdom's in vitest;
   `shells.test.tsx` installs an in-memory Storage locally.
