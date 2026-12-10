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

## Notes and progress

_Domain agent: record decisions, deviations and verification here._
