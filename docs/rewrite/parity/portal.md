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
`web/src/domains/portal/`. Ticked = implemented **and** exercised by a test:
Go DB tests `portal_db_test.go`, HTTP tests `http_db_test.go` +
`http_actions_db_test.go` (real server assembly, session cookie, SameOrigin),
unit tests `unit_test.go`, web vitest `portal.test.tsx`, `workspace.test.tsx`,
`security-controls.test.tsx`. DB/HTTP tests need `TEST_DATABASE_URL` (a
migrated `_e2e` database).

### Client-safe page data (security)

TS rendered `/portal/engagements/[id]` in a server component, so nothing it
selected reached the browser unless the JSX printed it. In the SPA the JSON
**is** the browser payload, so `GET /api/app/portal/engagements/{id}` returns
projections limited to what the page rendered:

- `retestAttempts[]`: `id, findingId, status, outcome, scheduledFor,
  requestedAt, completedAt` only. Never `originalSnapshot` (the full findings
  row incl. technicalDetail/proofOfConcept/reproductionSteps/templateSnapshot/
  sourceProvenance/authorId/reviewerId), `remediationSnapshot`, `comparison`,
  `notes` (tester completion notes), `assignedTo`, `requestedBy`,
  `updatedReportVersionId`. The SQL never selects those columns.
- `comments[]`: no `mentions` (internal member emails) or `authorId`.
- `approvedScope`: `id, version, approvedAt` (no createdBy/approvedBy/changeSummary).
- `remediationUpdates[]`: no `submittedBy`/`organisationId`.
- `retestNotes[]`: client notes only, no `authorId`.
- Tests: `TestPortalPageDataIsClientSafe` (DB; scans the whole marshalled
  payload for snapshot keys/content, internal notes, comparison, user ids and
  mention emails) and the HTTP case "page data never ships internal retest or
  comment fields".

### HTTP routes (`/api/portal/*`, Root)

- [x] `GET /api/portal/engagements/{id}/findings/export?format=csv|xlsx` —
  200 `text/csv; charset=utf-8` / xlsx media type, `content-disposition:
  attachment; filename="portal-findings-<id>.<ext>"`, `cache-control: private,
  no-store`, `x-content-type-options: nosniff`; non-UUID id or bad format →
  400 `validation_error`; no session → 401 envelope; internal role or
  unknown/cross-tenant engagement → 404 `{"error":"Engagement was not found"}`.
  (HTTP test + API-level smoke)
- [~] `GET /api/portal/reports/{versionId}/export?format=pdf|docx` — filename
  `<safeName(title)>-v<version>.<fmt>`; non-client / hidden / archived → 404
  `{"error":"Report was not found"}`. Rendering + `presentClientReport`
  filtering is `Services.Reports().RenderClientVersion`, which **reports
  implements on `rewrite/reports`** (`internal/app/reports/register.go` port,
  `PresentClientReport` + `Render`). Not registered on this branch, so here it
  returns 500 until integration; tested only with a fake Reports port.
- [~] `GET /api/portal/reports/{versionId}/preview` — `text/html`. The browser
  receives `httpx.CSPReportPreview` (`default-src 'none'; style-src
  'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox`) from the
  global middleware: in TS `next.config.ts` headers() beat the route's own CSP,
  so the handler no longer overwrites it (HTTP test asserts the full value).
  Rendering: same Reports-port caveat as export.

### Page data (`/api/app/portal/*`, GET)

- [x] `GET /api/app/portal/engagements?q=` → `{query, engagements[], results[]}`. Internal roles → 403.
- [x] `GET /api/app/portal/engagements/{id}` → client-safe projection (above);
  analytics with JS insertion-ordered count objects; 404 `PortalNotFoundError`
  for random/cross-client/cross-org and after a grant is revoked (HTTP test).
- [x] `GET /api/app/portal/security` → `{devices, currentSessionId}`.
- [x] `GET /api/app/portal/engagements/{id}/retests`, `/administration` — internal only.

### Server actions → `POST /api/app/portal/...` (App: SameOrigin + X-DingoDocs-Action)

Bound args beyond the engagement id travel in the JSON body. Every route
below is hit over HTTP in `http_db_test.go` / `http_actions_db_test.go`.

- [x] `addPortalCommentAction` → `engagements/{id}/add-comment` `{targetType,targetId,body,parentId?}` (replies: `TestPortalCommentReplies`)
- [x] `pushFindingToJiraAction` → `engagements/{id}/push-finding-to-jira` `{findingId}`.
  Real outbound issue creation exercised against an httptest Jira
  (`TestPortalJiraPush`: request body/description/issue type/basic auth,
  `source_provenance.jiraKey`, unredacted audit `jiraKey`). Config parsed like
  `jiraConfigSchema` (url, email, token ≥8, projectKey trim 1..32, issueType
  trim 1..64) and the first zod issue message is shown; `Jira projectKey is
  required to create issues`, `Jira create issue failed (HTTP n): <200 chars>`,
  `Jira did not return an issue key`, `Finding was not found` all reach the
  user as 422 messages (they were `errors.New` before and collapsed to the
  fallback). Disabled/missing connection → `{"ok":true,"data":"Jira is not connected"}`.
- [x] `submitRemediationAction` → `engagements/{id}/submit-remediation` (CSRF, 400, client-only)
- [x] `requestRetestAction` → `engagements/{id}/request-retest`
- [x] `approvePortalReportAction` → `engagements/{id}/approve-report` `{reportId,versionId,revision}` (CSRF, client-only, 400 missing revision, 409 stale revision, success)
- [~] `uploadRemediationEvidenceAction` → `engagements/{id}/upload-remediation-evidence`
  multipart `{findingId,file}`. Validation order now matches TS: client actor →
  engagement id → findingId → grant (write) + finding visible → **then** the
  file (`Input not instance of File`). HTTP-tested with a fake Evidence port:
  hidden finding → 422 before the file check, missing file → 400, read-only
  grant → 404 and nothing uploaded, internal user → 422, success uploads
  `client_visible` and inserts `evidence_findings`. Real upload depends on the
  findings `Evidence` port (implemented on `rewrite/findings`, not registered
  on this branch → 422 "Evidence service is not available" here).
- [x] `scheduleRetestAction` → `schedule-retest` (engagementId validated first; client 403; bad datetime 422; datetime-local in the user's zone; CSRF)
- [x] `addRetestNoteAction` → `add-retest-note` (trimmed body, visibility enum)
- [x] `attachRetestEvidenceAction` → `attach-retest-evidence` (unknown evidence 404)
- [x] `completeRetestAction` → `complete-retest` (comparison required; client 403; success links the revision; second completion 409)
- [x] `grantPortalAccessAction` / `revokePortalAccessAction` (client:manage; CSRF; sibling-client contact 404; revoke removes portal reads; grant restores)
- [x] `setFindingPortalVisibilityAction` (finding:approve; unpublished share 404)
- [x] `setReportPortalVisibilityAction` (finding:approve; internal_review share 404; hide/share + `portal.report_hidden` audit)
- [x] portal `revokeOwnSessionAction` replica → `security/revoke-session` (other user's session → "Session was not found"; CSRF; revoked cookie → 401; audit `{initiatedBy:"user"}`). TODO(auth-core) dedupe.

### completeRetest commit boundaries

`CompleteRetestFlow` (used by the handler) reproduces TS: the completion
(attempt, finding version, transitions, `retest.completed` audit) commits in
its own tenant transaction, the `retest.completed` event is emitted, and only
then `ReviseReportAfterRetest` runs in a second tenant transaction (published
report + `report:publish` → `Reports.CreateRevision`, link
`updated_report_version_id`; `PermissionDeniedError` swallowed). A revision
failure (including an unregistered Reports port) returns an error but the
completion stays committed and emitted (`TestCompleteRetestRevisionBoundary`).
The real `createReportRevision` is reports' (`rewrite/reports`
`Service.CreateRevision`); portal tests use a fake that supersedes the
published version and inserts draft v+1.

### Permissions / guards

- [x] client actions require client role (`Client portal access is required`).
- [x] read-only grants refuse every mutation incl. upload and Jira push.
- [x] cancelled engagement → EngagementReadOnlyError.
- [x] client-owned API keys rejected `403 client_portal_required`.
- [x] retest work authorises `finding:approve` against the **attempt's**
  engagement: a lead on A / consultant on C gets PermissionDenied for
  schedule/note/attach/complete on C, succeeds on A (`TestReviewGuards`, port
  of review-guards.integration.test.ts).
- [x] closed/resolved findings cannot be reopened from the portal; no
  remediation_updates row is written; `open` (no status change) still records
  (`TestReviewGuards`).
- [x] report revision only with `report:publish` (lead_consultant completes without a revision).

### Audit / domain events

- [x] Every portal audit row is written by `Service.insertAudit`, a direct
  insert matching TS `db.insert(auditEvents)`: **no redaction** (the shared
  regex matched `jiraKey` and stored `[REDACTED]`), **no SIEM forwarding**, no
  ip/user-agent/request-id. Covers `portal.remediation_updated`,
  `portal.retest_requested`, `portal.report_approved`, `retest.completed`,
  `portal.access_granted|revoked`, `portal.finding_shared|hidden`,
  `portal.report_shared|hidden`, `authentication.session.revoked`,
  `integration.jira.issue_created` (`TestPortalAuditRowsAreDirectInserts`).
- [x] events after commit: `comment.created`, `comment.replied` (clientSafe
  only for client threads; none for private replies), `remediation.submitted`,
  `retest.requested`, `retest.scheduled`, `retest.completed` (client audience).

### Pages (React)

- [x] `/portal` (vitest).
- [x] `/portal/engagements/:id` (vitest; types now match the client-safe payload).
- [x] `/portal/security` — h1 "Account security", `SecurityControls`
  (Password / Passkeys / Multi-factor authentication / recovery codes /
  "Finish authenticator setup"), devices with "Sign out this device?".
  `web/src/domains/portal/security-controls.tsx` is a port of
  `security-controls.tsx` that calls the Better Auth wire endpoints directly
  (`/api/auth/change-password`, `/passkey/generate-register-options`,
  `/passkey/verify-registration`, `/two-factor/enable|verify-totp|generate-backup-codes`)
  with the same bodies and messages, because the SPA has no Better Auth
  client. Vitest covers each flow with mocked endpoints (incl. WebAuthn
  encoding and the cancelled-ceremony message). TODO(auth-core): switch to
  auth-core's shared component when it exists; the Go `/api/auth/*`
  endpoints are auth-core's and are stubs on this branch.
- [x] workspace sections `RetestingSection`, `ClientPortalSection`
  (`workspace.test.tsx`): headings "Retesting" / "Client portal", every
  action posts the right path and fields, disabled Share for unpublished /
  non-shareable versions, revoke confirm dialog, action error alert, and the
  `<details> select` schema the screens.e2e `checkSelectOptions` walk reads.
  `rewrite/engagements` lazily mounts both from `@/domains/portal/workspace`.

### Ported tests

- [x] portal-sheet (unit_test.go).
- [x] client-portal.integration: 11 cases + 2 workflow-path cases, deviations:
  - retention: the report is archived directly (Go retention job is platform's).
  - read-only grants: upload half now covered over HTTP with a fake Evidence
    port; annotation (`createEvidenceAnnotation`) is findings' and not ported here.
  - evidence revocation: asserted as portal reads disappearing/returning
    (getEvidenceForAccess is findings').
- [x] review-guards.integration: the two portal-service cases (above).

### Acceptance

- [x] `tests/testerarmy/portal.e2e.ts` replayed at API level against the Go
  binary (earlier run; not re-run for this change set).
- [ ] **Browser suites not run**: Tester Army (`portal.e2e.ts`,
  `screens.e2e.ts` portal + Client Portal tab, `filters-auth.e2e.ts` portal
  search, `shell.e2e.ts` portal navigation/sign-out) and Playwright
  (`platform.spec.ts`, `lightpanda/smoke.spec.ts`). Blocked on this branch:
  `/api/auth/*`, `/api/app/session` and the shells are auth-core/platform
  stubs, so a browser cannot sign in. Must run after integration.

### Known gaps / TODOs for integration

- TODO(findings): register the `Evidence` port; portal still carries copies of
  `evidenceAccessCondition` and `findingTransitions`.
- TODO(reports): register the `Reports` port (exists on `rewrite/reports`);
  re-run portal tests against the real `CreateRevision` / `RenderClientVersion`.
- TODO(integrations-ops): Jira port; portal keeps its copy of pushFindingToJira.
- TODO(platform): /api/search client branch duplicates `ClientSearch`;
  retention archiving; `ParseDateTimeInTimeZone` should use platform's
  `IsSupportedTimeZone` (Go tzdata accepts legacy aliases that
  `Intl.supportedValuesOf` rejects).
- TODO(auth-core): shared SecurityControls; `revokeOwnSession` duplicate.
- `canParseURL` approximates WHATWG `URL.canParse` with Go's `url.Parse`
  (absolute URL with a scheme; special schemes need a host); exotic inputs may differ.
