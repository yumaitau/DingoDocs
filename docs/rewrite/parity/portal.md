# Parity inventory: portal

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/portal`
- Web: `web/src/routes/portal.tsx, web/src/domains/portal/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/portal/engagements/:id` | `src/app/(portal)/portal/engagements/[id]/page.tsx` | Approved scope |
| `/portal` | `src/app/(portal)/portal/page.tsx` |  |
| `/portal/security` | `src/app/(portal)/portal/security/page.tsx` | Sign out this device? |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/portal/engagements/:id/findings/export` | `src/app/api/portal/engagements/[id]/findings/export/route.ts` |
| GET | `/api/portal/reports/:versionId/export` | `src/app/api/portal/reports/[versionId]/export/route.ts` |
| GET | `/api/portal/reports/:versionId/preview` | `src/app/api/portal/reports/[versionId]/preview/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/client-portal.ts`
  - [ ] `addPortalCommentAction`
  - [ ] `pushFindingToJiraAction`
  - [ ] `submitRemediationAction`
  - [ ] `requestRetestAction`
  - [ ] `approvePortalReportAction`
  - [ ] `uploadRemediationEvidenceAction`
  - [ ] `scheduleRetestAction`
  - [ ] `addRetestNoteAction`
  - [ ] `attachRetestEvidenceAction`
  - [ ] `completeRetestAction`
  - [ ] `grantPortalAccessAction`
  - [ ] `revokePortalAccessAction`
  - [ ] `setFindingPortalVisibilityAction`
  - [ ] `setReportPortalVisibilityAction`

## Services and libraries (exports)

- `src/lib/reports/portal-sheet.ts`: `PortalSheetRow`, `findingsToCsv`, `findingsToXlsx`
- `src/server/services/client-portal.ts`: `PortalActor`, `RemediationStatus`, `RetestOutcome`, `listPortalEngagements`, `getPortalEngagement`, `buildPortalAnalytics`, `addPortalComment`, `submitRemediationUpdate`, `requestRetest`, `approvePortalReport`, `scheduleRetest`, `addRetestNote`, `attachRetestEvidence`, `completeRetest`, `getEngagementRetests`, `getPortalAdministration`, `grantPortalAccess`, `revokePortalAccess`, `setFindingPortalVisibility`, `setReportPortalVisibility`, `getPortalReportVersion`, `PortalNotFoundError`
- `src/server/services/comments.ts`: `CommentActor`, `CommentTargetType`, `CommentVisibility`, `CommentError`, `CommentRecord`, `ThreadedComment`, `createComment`, `replyComment`, `editComment`, `listComments`, `parseMentionEmails`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/reports/portal-sheet.test.ts` (2 cases)
  - [ ] neutralises a leading carriage return and still quotes it
  - [ ] quotes commas and quotes after neutralising
- `src/server/services/client-portal.integration.test.ts` (11 cases)
  - [ ] returns only explicitly authorised and published client-safe records
  - [ ] withdraws all portal reads when retention archives the parent report
  - [ ] uses the same not-found response for random, cross-client, and cross-organisation identifiers
  - [ ] rejects client-owned API keys at the shared REST authentication boundary
  - [ ] enforces read-only grants across every portal mutation
  - [ ] revokes evidence access for both client roles with the engagement grant
  - [ ] records client comments, explicit remediation states, report approval, and immutable retest requests
  - [ ] schedules, assigns, evidences, compares, completes, and revises the published report without rewriting history
  - [ ] refuses to complete a finished retest, reopen a closed finding, or assign a client
  - [ ] rejects portal writes on a cancelled engagement
  - [ ] hides named-user, infected and unscanned evidence from the portal

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/portal.e2e.ts` (2 tests)
  - [ ] portal remediation persists ${status} update
  - [ ] portal exports shared findings as ${format}

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/portal`
- Web: `web/src/routes/portal.tsx, web/src/domains/portal/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/portal/engagements/:id` | `src/app/(portal)/portal/engagements/[id]/page.tsx` | Approved scope |
| `/portal` | `src/app/(portal)/portal/page.tsx` |  |
| `/portal/security` | `src/app/(portal)/portal/security/page.tsx` | Sign out this device? |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/portal/engagements/:id/findings/export` | `src/app/api/portal/engagements/[id]/findings/export/route.ts` |
| GET | `/api/portal/reports/:versionId/export` | `src/app/api/portal/reports/[versionId]/export/route.ts` |
| GET | `/api/portal/reports/:versionId/preview` | `src/app/api/portal/reports/[versionId]/preview/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/client-portal.ts`
  - [ ] `addPortalCommentAction`
  - [ ] `pushFindingToJiraAction`
  - [ ] `submitRemediationAction`
  - [ ] `requestRetestAction`
  - [ ] `approvePortalReportAction`
  - [ ] `uploadRemediationEvidenceAction`
  - [ ] `scheduleRetestAction`
  - [ ] `addRetestNoteAction`
  - [ ] `attachRetestEvidenceAction`
  - [ ] `completeRetestAction`
  - [ ] `grantPortalAccessAction`
  - [ ] `revokePortalAccessAction`
  - [ ] `setFindingPortalVisibilityAction`
  - [ ] `setReportPortalVisibilityAction`

## Services and libraries (exports)

- `src/lib/reports/portal-sheet.ts`: `PortalSheetRow`, `findingsToCsv`, `findingsToXlsx`
- `src/server/services/client-portal.ts`: `PortalActor`, `RemediationStatus`, `RetestOutcome`, `listPortalEngagements`, `getPortalEngagement`, `buildPortalAnalytics`, `addPortalComment`, `submitRemediationUpdate`, `requestRetest`, `approvePortalReport`, `scheduleRetest`, `addRetestNote`, `attachRetestEvidence`, `completeRetest`, `getEngagementRetests`, `getPortalAdministration`, `grantPortalAccess`, `revokePortalAccess`, `setFindingPortalVisibility`, `setReportPortalVisibility`, `getPortalReportVersion`, `PortalNotFoundError`
- `src/server/services/comments.ts`: `CommentActor`, `CommentTargetType`, `CommentVisibility`, `CommentError`, `CommentRecord`, `ThreadedComment`, `createComment`, `replyComment`, `editComment`, `listComments`, `parseMentionEmails`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/reports/portal-sheet.test.ts` (2 cases)
  - [ ] neutralises a leading carriage return and still quotes it
  - [ ] quotes commas and quotes after neutralising
- `src/server/services/client-portal.integration.test.ts` (11 cases)
  - [ ] returns only explicitly authorised and published client-safe records
  - [ ] withdraws all portal reads when retention archives the parent report
  - [ ] uses the same not-found response for random, cross-client, and cross-organisation identifiers
  - [ ] rejects client-owned API keys at the shared REST authentication boundary
  - [ ] enforces read-only grants across every portal mutation
  - [ ] revokes evidence access for both client roles with the engagement grant
  - [ ] records client comments, explicit remediation states, report approval, and immutable retest requests
  - [ ] schedules, assigns, evidences, compares, completes, and revises the published report without rewriting history
  - [ ] refuses to complete a finished retest, reopen a closed finding, or assign a client
  - [ ] rejects portal writes on a cancelled engagement
  - [ ] hides named-user, infected and unscanned evidence from the portal

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/portal.e2e.ts` (2 tests)
  - [ ] portal remediation persists ${status} update
  - [ ] portal exports shared findings as ${format}

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/portal`
- Web: `web/src/routes/portal.tsx, web/src/domains/portal/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/portal/engagements/:id` | `src/app/(portal)/portal/engagements/[id]/page.tsx` | Approved scope |
| `/portal` | `src/app/(portal)/portal/page.tsx` |  |
| `/portal/security` | `src/app/(portal)/portal/security/page.tsx` | Sign out this device? |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/portal/engagements/:id/findings/export` | `src/app/api/portal/engagements/[id]/findings/export/route.ts` |
| GET | `/api/portal/reports/:versionId/export` | `src/app/api/portal/reports/[versionId]/export/route.ts` |
| GET | `/api/portal/reports/:versionId/preview` | `src/app/api/portal/reports/[versionId]/preview/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/client-portal.ts`
  - [ ] `addPortalCommentAction`
  - [ ] `pushFindingToJiraAction`
  - [ ] `submitRemediationAction`
  - [ ] `requestRetestAction`
  - [ ] `approvePortalReportAction`
  - [ ] `uploadRemediationEvidenceAction`
  - [ ] `scheduleRetestAction`
  - [ ] `addRetestNoteAction`
  - [ ] `attachRetestEvidenceAction`
  - [ ] `completeRetestAction`
  - [ ] `grantPortalAccessAction`
  - [ ] `revokePortalAccessAction`
  - [ ] `setFindingPortalVisibilityAction`
  - [ ] `setReportPortalVisibilityAction`

## Services and libraries (exports)

- `src/lib/reports/portal-sheet.ts`: `PortalSheetRow`, `findingsToCsv`, `findingsToXlsx`
- `src/server/services/client-portal.ts`: `PortalActor`, `RemediationStatus`, `RetestOutcome`, `listPortalEngagements`, `getPortalEngagement`, `buildPortalAnalytics`, `addPortalComment`, `submitRemediationUpdate`, `requestRetest`, `approvePortalReport`, `scheduleRetest`, `addRetestNote`, `attachRetestEvidence`, `completeRetest`, `getEngagementRetests`, `getPortalAdministration`, `grantPortalAccess`, `revokePortalAccess`, `setFindingPortalVisibility`, `setReportPortalVisibility`, `getPortalReportVersion`, `PortalNotFoundError`
- `src/server/services/comments.ts`: `CommentActor`, `CommentTargetType`, `CommentVisibility`, `CommentError`, `CommentRecord`, `ThreadedComment`, `createComment`, `replyComment`, `editComment`, `listComments`, `parseMentionEmails`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/reports/portal-sheet.test.ts` (2 cases)
  - [ ] neutralises a leading carriage return and still quotes it
  - [ ] quotes commas and quotes after neutralising
- `src/server/services/client-portal.integration.test.ts` (11 cases)
  - [ ] returns only explicitly authorised and published client-safe records
  - [ ] withdraws all portal reads when retention archives the parent report
  - [ ] uses the same not-found response for random, cross-client, and cross-organisation identifiers
  - [ ] rejects client-owned API keys at the shared REST authentication boundary
  - [ ] enforces read-only grants across every portal mutation
  - [ ] revokes evidence access for both client roles with the engagement grant
  - [ ] records client comments, explicit remediation states, report approval, and immutable retest requests
  - [ ] schedules, assigns, evidences, compares, completes, and revises the published report without rewriting history
  - [ ] refuses to complete a finished retest, reopen a closed finding, or assign a client
  - [ ] rejects portal writes on a cancelled engagement
  - [ ] hides named-user, infected and unscanned evidence from the portal

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/portal.e2e.ts` (2 tests)
  - [ ] portal remediation persists ${status} update
  - [ ] portal exports shared findings as ${format}

<!-- domain notes -->

## Notes and progress

_Domain agent: record decisions, deviations and verification here._
