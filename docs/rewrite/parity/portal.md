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

Branch `rewrite/portal`. Go: `internal/app/portal`. Web: `web/src/routes/portal.tsx`,
`web/src/domains/portal/`. Ticked = implemented **and** exercised by a test
(Go DB test `portal_db_test.go`, HTTP test `http_db_test.go`, unit test
`unit_test.go`, web vitest `portal.test.tsx`) or a manual request against the
running Go binary (API-level replay of `tests/testerarmy/portal.e2e.ts`).

### HTTP routes (`/api/portal/*`, Root)

- [x] `GET /api/portal/engagements/{id}/findings/export?format=csv|xlsx` —
  200 `text/csv; charset=utf-8` / xlsx media type, `content-disposition:
  attachment; filename="portal-findings-<id>.<ext>"`, `cache-control: private,
  no-store`, `x-content-type-options: nosniff`; non-UUID id or bad format →
  400 `validation_error`; no session → 401 envelope; internal role or
  unknown/cross-tenant engagement → 404 `{"error":"Engagement was not found"}`.
  Rows: identifier,title,severity,status,clientOwner,dueAt (ISO),retestStatus,
  remediationStatus (latest update, default `open`). (HTTP test + smoke)
- [x] `GET /api/portal/reports/{versionId}/export?format=pdf|docx` — filename
  `<safeName(title)>-v<version>.<fmt>`; non-client / hidden / archived → 404
  `{"error":"Report was not found"}`. Rendering via `Services.Reports().RenderClientVersion`
  (exercised with a fake Reports port; real rendering is reports' TODO).
- [x] `GET /api/portal/reports/{versionId}/preview` — `text/html`, CSP
  `default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox`,
  same 404 shape. (HTTP test with fake Reports port)

### Page data (`/api/app/portal/*`, GET)

- [x] `GET /api/app/portal/engagements?q=` → `{query, engagements[], results[]}`
  (listPortalEngagements ordered by name + clientSearch when `q` ≥ 2 chars).
  Internal roles → 403.
- [x] `GET /api/app/portal/engagements/{id}` → getPortalEngagement shape
  (engagement, approvedScope, scope, findings (no technicalDetail), reports,
  evidence (evidenceAccessCondition client view), comments (client), remediationUpdates,
  retestAttempts, retestNotes (client), analytics with JS insertion-ordered
  count objects). 404 `PortalNotFoundError` for random/cross-client/cross-org.
- [x] `GET /api/app/portal/security` → `{devices, currentSessionId}` (listUserDevices).
- [x] `GET /api/app/portal/engagements/{id}/retests` (getEngagementRetests +
  engagement members for the assignee select) — internal only.
- [x] `GET /api/app/portal/engagements/{id}/administration` (getPortalAdministration
  + `availableMemberCount`) — internal only, engagement access asserted.

### Server actions → `POST /api/app/portal/...` (App: SameOrigin + X-DingoDocs-Action)

Bound args beyond the engagement id travel in the JSON body (chi param names are fixed).

- [x] `addPortalCommentAction` → `engagements/{id}/add-comment` `{targetType,targetId,body,parentId?}`
- [x] `pushFindingToJiraAction` → `engagements/{id}/push-finding-to-jira` `{findingId}`;
  returns `{"ok":true,"data":"Jira is not connected"}` when not configured
  (verified). Real Jira issue creation is ported (copy of jira.ts) but **not exercised**.
- [x] `submitRemediationAction` → `engagements/{id}/submit-remediation` `{findingId,status,owner?,note?}` (HTTP test + smoke for all 6 statuses)
- [x] `requestRetestAction` → `engagements/{id}/request-retest` `{findingId,note?}`
- [x] `approvePortalReportAction` → `engagements/{id}/approve-report` `{reportId,versionId,revision}` (service-level DB test; HTTP route not hit)
- [ ] `uploadRemediationEvidenceAction` → `engagements/{id}/upload-remediation-evidence`
  multipart `{findingId,file}` — implemented against the `Evidence` port; the
  port is not implemented yet (findings), so it returns 422
  "Evidence service is not available". Not exercised.
- [x] `scheduleRetestAction` → `schedule-retest` `{engagementId,attemptId,assignedTo,scheduledFor}` (datetime-local in actor time zone)
- [x] `addRetestNoteAction` → `add-retest-note`
- [x] `attachRetestEvidenceAction` → `attach-retest-evidence`
- [x] `completeRetestAction` → `complete-retest` `{..., outcome, comparison, notes?}` (service DB tests; HTTP not hit)
- [x] `grantPortalAccessAction` → `engagements/{id}/grant-access` (client:manage)
- [x] `revokePortalAccessAction` → `engagements/{id}/revoke-access` `{grantId}`
- [x] `setFindingPortalVisibilityAction` → `engagements/{id}/set-finding-visibility` `{findingId,visible}` (finding:approve; client → 403; unpublished share → 404)
- [x] `setReportPortalVisibilityAction` → `engagements/{id}/set-report-visibility` `{reportVersionId,visible}` (implemented; only service path tested indirectly)
- [x] portal security revoke (`revokeOwnSessionAction` replica) → `security/revoke-session` `{sessionId}` — TODO(auth-core) dedupe.

Errors: typed 4xx use the envelope (PortalNotFound 404, EngagementReadOnly /
WorkspaceTransition 409, validation 400, CSRF 403); domain errors → 422
`action_failed` with the TS message (e.g. "Client portal access is required").

### Permissions / guards

- [x] client actions require client role (`Client portal access is required`).
- [x] read-only grants refuse every mutation with PortalNotFound (DB test).
- [x] cancelled engagement → EngagementReadOnlyError (DB test).
- [x] client-owned API keys rejected `403 client_portal_required` (foundation authz; DB test).
- [x] internal retest actions authorise `finding:approve` against the attempt's engagement; assignees must be active internal members.
- [x] SPA group guard (foundation) sends internal roles to /dashboard.

### Audit / domain events

- [x] audit: `portal.remediation_updated`, `portal.retest_requested`,
  `portal.report_approved`, `retest.completed`, `portal.access_granted|revoked`,
  `portal.finding_shared|hidden`, `portal.report_shared|hidden`,
  `authentication.session.revoked`, `integration.jira.issue_created`.
- [x] events (emitted after commit via `d.Events`): `comment.created`,
  `comment.replied` (clientSafe only for client threads), `remediation.submitted`,
  `retest.requested`, `retest.scheduled`, `retest.completed` (client audience).

### Pages (React)

- [x] `/portal` — "Client portal", h1 "Your engagements", search label
  "Search shared records", button "Search", "Search results", "No shared records
  match “q”.", empty state "No engagements have been shared". (vitest)
- [x] `/portal/engagements/:id` — every section/label/button of the TS page
  (Approved scope, Engagement analytics, Published findings, Download CSV/XLSX
  links, per-finding `article` with Status/Owner/Update note + "Save update",
  Remediation evidence, Request retest, Add comment / Post comment, Jira, Reports
  with "Approve this report?" ConfirmButton, View report/PDF/DOCX, Shared evidence,
  Client discussion/Reply). 404 → NotFound. (vitest)
- [~] `/portal/security` — h1 "Account security", devices with "Sign out this
  device?" confirm. **Missing**: auth-core's `SecurityControls` (passkey/MFA/
  password) is not rendered (TODO(auth-core): needs an export from
  `web/src/domains/authcore`).
- [x] workspace sections `RetestingSection`, `ClientPortalSection` in
  `web/src/domains/portal/workspace.tsx` (heading "Client portal" used by
  screens.e2e). Typechecked/built, not rendered in a test.

### Ported tests

- [x] portal-sheet: formula neutralisation, leading CR quoted, commas/quotes (unit_test.go)
- [x] client-portal.integration: 11 cases + 2 workflow-path cases in `portal_db_test.go`, with deviations:
  - "withdraws all portal reads when retention archives" archives the report
    directly (Go retention job belongs to platform; TODO(platform)).
  - "enforces read-only grants": evidence upload/annotation half not ported (findings' Evidence port).
  - "revokes evidence access for both client roles": asserts portal reads
    disappear/return with the grant instead of getEvidenceForAccess (findings).
  - report revision uses a fake Reports port (real createReportRevision is reports').

### Acceptance

- [x] `tests/testerarmy/portal.e2e.ts` behaviour replayed at API level against
  the Go binary (seeded with `pnpm db:seed` + Tester Army seed): all 6
  remediation statuses persisted with owner, CSV contains the finding, XLSX starts
  `PK`. **The Tester Army / Playwright browser runners were not run** (the
  shell, auth endpoints and session endpoint are other domains' and are still
  stubs on this branch, so a browser sign-in cannot work yet).

### Known gaps / TODOs for integration

- TODO(findings): `Evidence` port (upload + AccessCondition); portal carries a
  copy of `evidenceAccessCondition` and `findingTransitions`.
- TODO(reports): `Reports.CreateRevision` / `RenderClientVersion` real impls.
- TODO(integrations-ops): Jira port; portal has a copy of pushFindingToJira.
- TODO(platform): /api/search client branch duplicates `ClientSearch`; retention archiving.
- TODO(auth-core): SecurityControls component; `revokeOwnSession` duplicate.
- Every portal audit row matches TS `db.insert(auditEvents)`: no
  ip/user-agent/request id columns (TS never used recordAudit here).
- `ParseDateTimeInTimeZone` uses Go's tzdata, which accepts some legacy
  aliases that `Intl.supportedValuesOf` rejects.
