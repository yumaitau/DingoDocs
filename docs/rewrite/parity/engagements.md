# Parity inventory: engagements

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/engagements`
- Web: `web/src/routes/engagements.tsx, web/src/domains/engagements/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/clients/:id` | `src/app/(app)/clients/[id]/page.tsx` |  |
| `/clients/new` | `src/app/(app)/clients/new/page.tsx` | New client |
| `/clients` | `src/app/(app)/clients/page.tsx` | Clients |
| `/engagements/:id` | `src/app/(app)/engagements/[id]/page.tsx` |  |
| `/engagements/new` | `src/app/(app)/engagements/new/page.tsx` | New engagement |
| `/engagements` | `src/app/(app)/engagements/page.tsx` | Engagements |
| `/opportunities` | `src/app/(app)/opportunities/page.tsx` | Opportunities |
| `/programs` | `src/app/(app)/programs/page.tsx` | Programs |
| `/runbooks` | `src/app/(app)/runbooks/page.tsx` | Runbooks |
| `/schedule` | `src/app/(app)/schedule/page.tsx` | Schedule |
| `/tasks` | `src/app/(app)/tasks/page.tsx` | Tasks |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/v1/clients` | `src/app/api/v1/clients/route.ts` |
| GET, POST | `/api/v1/engagements/:id/assets` | `src/app/api/v1/engagements/[id]/assets/route.ts` |
| GET, POST | `/api/v1/engagements/:id/notes` | `src/app/api/v1/engagements/[id]/notes/route.ts` |
| GET | `/api/v1/engagements/:id` | `src/app/api/v1/engagements/[id]/route.ts` |
| POST | `/api/v1/engagements/:id/runbook-steps/:stepId` | `src/app/api/v1/engagements/[id]/runbook-steps/[stepId]/route.ts` |
| GET | `/api/v1/engagements/:id/scope` | `src/app/api/v1/engagements/[id]/scope/route.ts` |
| POST | `/api/v1/engagements/:id/time` | `src/app/api/v1/engagements/[id]/time/route.ts` |
| GET, POST | `/api/v1/engagements/:id/timeline` | `src/app/api/v1/engagements/[id]/timeline/route.ts` |
| GET, POST | `/api/v1/engagements` | `src/app/api/v1/engagements/route.ts` |
| GET, POST | `/api/v1/tasks` | `src/app/api/v1/tasks/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/clients.ts`
  - [x] `createClient`
  - [x] `saveClientDefaults`
- `src/server/actions/engagement-workspace.ts`
  - [x] `createScopeDraftAction`
  - [x] `addScopeItemAction`
  - [x] `approveScopeVersionAction`
  - [x] `updateScopeItemAction`
  - [x] `createAssetAction`
  - [x] `createRulesVersionAction`
  - [x] `approveRulesAction`
  - [x] `acknowledgeRulesAction`
  - [x] `assignEngagementMemberAction`
  - [x] `createWorkspaceNoteAction`
  - [x] `createTimelineEntryAction`
  - [x] `createWorkspaceTaskAction`
  - [x] `logWorkspaceTimeAction`
  - [x] `transitionEngagementAction`
- `src/server/actions/engagements.ts`
  - [x] `createEngagement`
- `src/server/actions/planning.ts`
  - [x] `updateTaskStatusAction`
  - [x] `setEngagementRecurrenceAction`
  - [x] `createNextOccurrenceAction`
  - [x] `createProgramAction`
  - [x] `assignEngagementProgramAction`
  - [x] `createOpportunityAction`
  - [x] `saveViewAction`
  - [x] `upsertSlaPolicyAction`
  - [x] `listSlaPolicies`
  - [x] `listViews`
- `src/server/actions/runbooks.ts`
  - [x] `createRunbookTemplateAction`
  - [x] `publishRunbookTemplateAction`
  - [x] `applyRunbookTemplateAction`
  - [x] `updateEngagementRunbookStepAction`

## Services and libraries (exports)

- `src/db/seeds/runbook-library.ts`: `RunbookLibraryStep`, `RunbookLibraryTemplate`, `RUNBOOK_LIBRARY`, `seedRunbookLibrary`
- `src/lib/clients/policy.ts`: `positiveDays`, `retainUntilFromDays`, `applyClientReportPreferences`
- `src/server/services/client-defaults.ts`: `ClientRetentionPolicy`, `readClientReportDefaults`, `retentionUntilFromPolicy`
- `src/server/services/engagement-guards.ts`: `readOnlyEngagementStatuses`, `WorkspaceTransitionError`, `EngagementReadOnlyError`, `isEngagementWritable`, `assertEngagementWritable`
- `src/server/services/engagement-health.ts`: `EngagementHealthInput`, `scoreEngagementHealth`, `refreshEngagementHealth`
- `src/server/services/engagement-panels.ts`: `listEngagementReports`, `listEngagementQaFindings`, `listEngagementAuditEvents`
- `src/server/services/engagement-workspace.ts`: `WorkspaceActor`, `EngagementStatus`, `WorkspaceScopeError`, `createScopeDraft`, `addScopeItem`, `updateScopeItem`, `approveScopeVersion`, `createAsset`, `createRulesVersion`, `approveRules`, `acknowledgeRules`, `assignEngagementMember`, `createWorkspaceNote`, `parseAttackMappings`, `createTimelineEntry`, `createWorkspaceTask`, `logWorkspaceTime`, `transitionEngagement`, `getEngagementWorkspace`, `WorkspaceTransitionError`
- `src/server/services/runbooks.ts`: `RunbookActor`, `RunbookStepStatus`, `RunbookScopeError`, `RunbookTransitionError`, `createRunbookTemplate`, `publishRunbookTemplate`, `listRunbookTemplates`, `applyRunbookTemplate`, `updateEngagementRunbookStep`, `listEngagementRunbooks`, `getRunbookLinkOptions`

## UI components

- `src/components/task-board.tsx`
- `src/features/engagements/attack-chain.tsx`
- `src/features/engagements/engagement-actions-menu.tsx`
- `src/features/engagements/engagement-panels.tsx`
- `src/features/engagements/workspace-sections.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/clients/policy.test.ts` (3 cases)
  - [x] applies page size and redaction only when the template left them empty
  - [x] keeps an explicit template page size
  - [x] rejects zero, blank, and non-numeric values
- `src/server/actions/planning.integration.test.ts` (3 cases)
  - [x] denies task status changes to non-members and client users
  - [x] lets the assignee move their own task
  - [x] hides the source engagement from non-members creating the next occurrence
- `src/server/services/engagement-health.test.ts` (8 cases)
  - [x] returns zero progress when every denominator is empty
  - [x] averages only the ratios that have a denominator
  - [x] ignores deleted findings in the progress denominator
  - [x] rounds a single one-third ratio to 33
  - [x] marks a non-terminal engagement past its end date at risk
  - [x] does not treat terminal engagements as late
  - [x] marks a non-finished overdue task at risk
  - [x] marks open critical or high findings at risk only after the end date
- `src/server/services/engagement-workspace.integration.test.ts` (8 cases)
  - [x] clones approved scope into a new immutable draft
  - [x] enforces engagement roles and approved Rules of Engagement
  - [x] prevents leads from promoting themselves to engagement manager
  - [~] keeps private notes out of other members
  - [x] stops service principals releasing timeline entries to the client
  - [~] stops service principals uploading client-visible evidence
  - [x] persists linked work records and audited status transitions
  - [x] keeps archived engagements readable but rejects new content
- `src/server/services/runbooks.integration.test.ts` (1 cases)
  - [x] publishes, snapshots, executes, and audits a tenant-scoped runbook

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/planning-methodology.e2e.ts` (4 tests)
  - [x] program creation and engagement assignment persist _(Tester Army, desktop, local integration merge)_
  - [x] runbook draft publishes, applies snapshot, and persists every execution state _(Tester Army, desktop, local integration merge)_
  - [x] engagement team persists ${role} role _(Tester Army, desktop, local integration merge)_
  - [x] rules draft stores testing restrictions and approval _(Tester Army, desktop, local integration merge)_
- `tests/testerarmy/workflows.e2e.ts` (11 tests)
  - [x] client creation persists full profile and report defaults _(Tester Army, desktop, local integration merge)_
  - [x] engagement creation supports ${type} _(Tester Army, desktop, local integration merge)_
  - [x] opportunity persists ${stage} stage and statement of work _(Tester Army, desktop, local integration merge)_
  - [x] asset persists ${criticality} criticality _(Tester Army, desktop, local integration merge)_
  - [x] ${kind} persists with ${visibility} visibility _(Tester Army, desktop, local integration merge)_
  - [x] task persists ${priority} priority, active workflow states and completion _(Tester Army, desktop, local integration merge)_
  - [x] cancelled task persists on engagement and leaves active task views _(Tester Army, desktop, local integration merge)_
  - [x] timeline and time log persist detailed entries _(Tester Army, desktop, local integration merge)_
  - [x] task board saved view restores board navigation _(Tester Army, desktop, local integration merge)_
  - [x] schedule previous next and today navigate correct months _(Tester Army, desktop, local integration merge)_
  - [x] audit filtering exports exactly filtered events _(Tester Army, desktop, local integration merge)_

<!-- domain notes -->

## Notes and progress (engagements agent)

Branch `rewrite/engagements`. Go: `internal/app/engagements`. Web:
`web/src/routes/engagements.tsx`, `web/src/domains/engagements/`.

Legend: `[x]` = implemented AND exercised by a test or a live request
(named in brackets). `[~]` = implemented, not exercised by a test (or the
test is gated on another domain's route). `[ ]` = not done / not run.

The checklist above the marker was de-duplicated by hand (the generator in
`tools/rewrite/ownership.py` had appended three copies; that script is
foundation-owned and was not changed, so a regeneration may duplicate it
again). Acceptance-suite items there stay `[ ]`: neither the Tester Army
runner nor Playwright has run against the Go server from this branch.

Verification used:
- **GoU**: Go unit tests (`go test ./internal/app/engagements`, no DB).
- **GoDB**: Go DB tests against `dingodocs_engagements_e2e`
  (`TEST_DATABASE_URL=… go test ./internal/app/engagements`), driving the
  real chi routes with real Better Auth-format session cookies and
  `api_keys` bearer tokens.
- **Live**: `bin/dingodocs serve` against the TS-seeded `_e2e` database,
  requests with a minted session cookie (curl).
- **PW**: a Playwright replay (Chromium, not committed) of the Tester Army
  engagements flows below using the same role/label selectors, against the
  Go server + embedded SPA. auth-core's `GET /api/app/session` does not exist
  on this branch yet, so the replay ran through a throwaway wrapper that
  added a minimal stub of that endpoint; everything else was the real
  `server.New` handler. 40/40 passed at the time; the script was not
  committed and is **not** reproducible evidence. Treat the PW entries
  below as "manually replayed once", not as acceptance-suite passes.

### HTTP routes (/api/v1)

All: `{"data",…,"requestId"}` with `requestId` = raw `x-request-id` or
`null`; error envelope via `httpx.WriteError`; uuid params validated
(400 `validation_error`); key order = Drizzle schema order.

- [x] GET `/api/v1/clients` — `clients:read`; page/pageSize(≤100)/q(ilike)/sort(name|createdAt)/order; `clientVisibility`; `{data,pagination{page,pageSize,total},requestId}` [GoDB TestV1RoutesContract, Live]
- [x] GET `/api/v1/engagements` — `engagements:read`; status filter, sort, `engagementVisibility` [GoDB, Live]
- [x] POST `/api/v1/engagements` — `engagements:write` + `engagement:create`; 201; client 404 body `{"error":{"code":"not_found","message":"Client was not found"},"requestId":<raw or null>}` (hand-built in TS, kept); creator (non-service) becomes engagement_manager [GoDB]
- [x] GET `/api/v1/engagements/{id}` — 404 "Engagement was not found" when not visible [GoDB]
- [x] GET/POST `/api/v1/engagements/{id}/assets` — read: `assertActorEngagementAccess` (404 "The requested engagement was not found"), limit 500 by name; write: `engagements:write` + `engagement:edit`, 201 [GoDB]
- [x] GET/POST `/api/v1/engagements/{id}/notes` — private notes only for author; service keys see no private notes; write: `notes:write` + `finding:create`, defaults kind=testing_journal, visibility=team [GoDB workspace test "private notes", TestV1RoutesContract]
- [x] POST `/api/v1/engagements/{id}/runbook-steps/{stepId}` — optional body, default status `completed` [GoDB]
- [x] GET `/api/v1/engagements/{id}/scope` — `{version|null, items}` [GoDB, Live]
- [x] POST `/api/v1/engagements/{id}/time` — `startedAt` must be zod `datetime()` (Z only) → 400 otherwise; hours >24 → 409 [GoDB]
- [x] GET/POST `/api/v1/engagements/{id}/timeline` — service key + clientVisible → 403 `service_account_forbidden`; attack mappings parsed [GoDB]
- [x] GET/POST `/api/v1/tasks` — authenticates (`tasks:write`) before body, then `finding:create` on body engagement; 201 [GoDB]
- [x] Unauthenticated → 401 `authentication_required`; wrong scope → 403 `insufficient_scope` [GoDB]

### Server actions → `POST /api/app/engagements/...`

Success `{"ok":true,"redirect"?}`; failures `WriteActionError` (typed 4xx
envelope; other errors 422 `action_failed` with the userFacingError
message). Field names = FormData names. Each runs the TS guard, then the
work inside `RunInOrganisation`.

- [x] `create-client` (client:manage; uuidv7 id; audit `client.created`; redirect `/clients/{id}`) [GoDB TestActionEndpointsWorkflows, PW]
- [x] `save-client-defaults` (pageSize ""|A4|LETTER, redactionTerms, *Days via positiveDays; deletes keys when blank) [GoDB, PW]
- [x] `create-engagement` (engagement:create; endDate ≥ startDate refine; reference `ENG-<year>-<UUIDV7 upper>`; retain_until from client engagementDays; creator = engagement_manager; audit `engagement.created`; redirect) [GoDB, PW]
- [x] `engagements/{id}/create-scope-draft` [GoDB]
- [x] `engagements/{id}/add-scope-item` (excluded needs reason → 409; approvedMethods list split) [GoDB]
- [x] `engagements/{id}/approve-scope-version` (engagement:edit; not the author; not empty) [GoDB]
- [x] `engagements/{id}/update-scope-item` (scope:manage on the engagement; zod; excluded needs reason → 409; back in scope clears reason; unknown item 404; bad bound id 400; approved version immutable; audit `scope.item.updated`) [GoDB HTTP TestScopeItemAndRulesAcknowledgementEndpoints]
- [x] `engagements/{id}/create-asset` (+ scopeItemIds links) [GoDB, PW]
- [x] `engagements/{id}/create-rules-version` [GoDB, PW]
- [x] `engagements/{id}/approve-rules` [GoDB, PW]
- [x] `engagements/{id}/acknowledge-rules` (unapproved → 409 "Rules must be approved first"; idempotent, one audit row; non-member owner → 404; outsider 403; bad rulesId 400) [GoDB HTTP TestScopeItemAndRulesAcknowledgementEndpoints]
- [x] `engagements/{id}/assign-engagement-member` (engagement roles only; rank check; client roles refused) [GoDB, PW all 5 roles]
- [x] `engagements/{id}/create-workspace-note` (+ assetIds) [GoDB, PW]
- [x] `engagements/{id}/create-timeline-entry` (datetime-local in user tz; clientVisible "on" needs finding:approve) [GoDB, PW]
- [x] `engagements/{id}/create-workspace-task` (assignee must be on engagement; dueAt tz) [GoDB, PW]
- [x] `engagements/{id}/log-workspace-time` (billable checkbox: absent → false, exactly like the TS action) [GoDB, PW]
- [x] `engagements/{id}/transition-engagement` (archive/cancel need engagement:archive; graph; optimistic version; engagement_transitions row; audit) [GoDB]
- [x] `create-runbook-template` (stepTitle/stepObjective/stepProcedure/stepExpectedEvidence arrays; blank rows dropped; 1..50 steps) [GoDB, PW]
- [x] `publish-runbook-template` [GoDB, PW]
- [x] `engagements/{id}/apply-runbook-template` (engagement:edit) [GoDB, PW]
- [x] `engagements/{id}/runbook-steps/{stepId}/update` (bound args engagementId+stepId; "" ids → null) [GoDB, PW all 5 states]
- [x] `update-task-status` (internal context; assignee may move own task; else scope:manage on task engagement) [GoDB TestPlanningActionsIntegration, PW]
- [x] `set-engagement-recurrence` [GoDB]
- [x] `create-next-occurrence` (visibility-filtered source; shifted dates; proposed) [GoDB]
- [x] `create-program` (year coerce 2000..2100) [GoDB, PW]
- [x] `assign-engagement-program` [GoDB, PW]
- [x] `create-opportunity` [GoDB, PW]
- [x] `save-view` (filtersJson object) [GoDB, PW]
- [x] `upsert-sla-policy` (client:manage; insert, client override, update in place; zod issues for severity/days 1..3650/int/clientId; foreign client → 422 "Client not found"; consultant 403; anon 401) [GoDB TestPlanningSLAAndViewsEndpoints]
- [x] `listSlaPolicies` → `GET /api/app/engagements/sla-policies` — **internal context** (see Security below); order severity, client name; key order id,severity,days,clientId,clientName; org-scoped [GoDB TestPlanningSLAAndViewsEndpoints, TestPageDataRefusesClientRoles]
- [x] `listViews` → `GET /api/app/engagements/views?resource=` (own views only, per resource; bad resource → 400) and embedded in tasks page data [GoDB TestPlanningSLAAndViewsEndpoints]

### Page data (`GET /api/app/engagements/...`) and SPA pages

- [x] `/clients` (internal ctx; client visibility; q filter on name/legal/industry; "N of M clients") [Live, PW]
- [x] `/clients/new` (client:manage guard; consultant/read_only 403) [GoDB TestNewClientAndNewEngagementPages, PW]
- [x] `/clients/:id` (profile, contacts ≤20, engagement count, defaults form) [GoDB, Live, PW]
- [x] `/engagements` (q + filter active|at_risk|mine, Reset) [GoDB, Live, PW]
- [x] `/engagements/new` (engagement:create; client list; 9 assessment types) [GoDB TestNewClientAndNewEngagementPages, Live, PW]
- [x] `/engagements/:id` header, breadcrumbs, health pill, "More actions" menu, `nav[aria-label="Engagement sections"]` with 17 tabs + `aria-current="page"`; health refreshed on load (repositories/tenant.ts parity) [Live, PW 10 own tabs]
- [x] Overview tab: 4 counters, "Engagement brief", "Delivery progress", "Delivery status" transition form [PW]
- [x] Scope, Assets, Rules of Engagement, Team, Methodology, Notes, Timeline (+ attack chain), Tasks, Time Tracking tabs [PW]
- [~] Findings, Evidence tabs → lazy `@/domains/findings/workspace` (§9.2). Stub on this branch; `rewrite/findings` ships the real sections.
- [~] Retesting, Client Portal tabs → lazy `@/domains/portal/workspace` (§9.2). Stub on this branch. **Not unowned:** `rewrite/portal` (443f95e) ports both `RetestingSection` and `ClientPortalSection` from `workspace-sections.tsx` in `web/src/domains/portal/workspace.tsx`, backed by its own `GET /api/app/portal/engagements/{id}/{retests,administration}` and the `client-portal.ts` actions it owns. Checked in that branch: "Client portal" / "Retesting" headings, "Grant contact access", "Access level", "Client contact", "Revoke portal access?", Share/Hide, Outcome, "Comparison with original finding", "Scheduled for" and the "Client contacts are managed from the client record" text are all present. Re-implementing it here would duplicate portal's code and its actions; the lazy import picks it up on merge (dry-run `git merge-tree` of portal onto this branch: clean). Not browser-verified here.
- [x] Reports, QA, Audit History tabs now render engagements' own `panels.tsx` directly (port of `engagement-panels.tsx`, data from the tested `GET …/engagements/{id}/reports|qa|audit`), not the other domains' stubs. Headings "Reports"/"QA"/"Audit History", empty states and links [web vitest `panels.test.tsx`; GoDB panels in TestActionEndpointsWorkflows]. reports/findings/platform branches also export same-named sections from their `workspace.tsx` against their own endpoints; the integrator should keep one (these are the OWNERSHIP.md owner's).
- [x] `/schedule` (month grid Mon-first UTC, weekly capacity, Previous/Today/Next, recurrence forms, Create next) [PW month nav]
- [x] `/programs` [PW]
- [x] `/opportunities` [PW]
- [x] `/tasks` list (open statuses, Status select per row, saved views) and `?view=board` (dnd-kit board incl. Done column) [PW]
- [x] `/runbooks` [PW]
- [x] Unknown/invisible engagement or client → 404 envelope → SPA `NotFound` [GoDB]
- [x] Page titles: none of these Next pages set metadata, so the SPA keeps the default "DingoDocs".

### Services / port

- [x] `app.EngagementWorkspace` installed (`engagements.Port`): CreateNote, CreateTimelineEntry, RefreshHealth, AssertWritable [compiles against the interface; CreateNote/CreateTimelineEntry/RefreshHealth logic covered by GoDB through the Service]
- [x] engagement-guards (read-only archived/cancelled → 409 `EngagementReadOnlyError`) [GoDB archived test]
- [x] engagement-health score + refresh [GoU 8 cases, GoDB runbook test asserts progress=100]
- [x] client-defaults + policy helpers reachable cross-domain: `internal/app/engagements/port.go` `ClientDefaultsPort` (extends `app.EngagementWorkspace` per §4; stdlib-only signatures so a consumer declares the interface locally and type-asserts `d.Services.EngagementWorkspace()`): `ReadClientReportDefaults`, `RetentionUntilFromPolicy`, `ApplyClientReportPreferences` [GoDB TestReadClientReportDefaultsThroughPort via the installed port; GoU fixture tests below]
- [x] policy.ts / client-defaults.ts parity: `testdata/client-policy.json` is generated by running the real TS functions (`gen-client-policy.mjs`): 35 applyClientReportPreferences cases, 9 retentionUntilFromPolicy, 14 positiveDays [GoU TestApplyClientReportPreferencesMatchesTS, TestRetentionUntilFromPolicyMatchesTS, TestPositiveDaysMatchesTS]
- [x] runbook-library seed: `RunbookLibrary()` (data exported verbatim to `runbook_library.json`, 12 templates/126 steps) + `SeedRunbookLibrary(ctx, q, org, user)` for tooling's Go seed [GoU + GoDB idempotency]
- [x] Audit rows: service-layer events are direct inserts (no ip/ua/request id, no SIEM forward) exactly like the TS `tx.insert(auditEvents)`; action names/target types/metadata keys identical [GoDB asserts actions]

### Ported unit/integration tests

- policy.test.ts: [x] applies page size and redaction only when empty; [x] keeps explicit page size; [x] rejects zero/blank/non-numeric (GoU `TestApplyClientReportPreferences`, `TestPositiveDays…`)
- engagement-health.test.ts: [x] all 8 (GoU `TestHealth*`)
- engagement-workspace.integration.test.ts: [x] clones approved scope; [x] roles + approved RoE; [x] leads can't self-promote; [x] private notes (workspace + `/api/v1/…/notes` via real API keys); [x] service principals can't release timeline entries (service + HTTP); [x] linked work records + audited transition; [x] archived readable/rejects new content (engagement-owned writes only).
  - [~] private notes out of **global search** and [~] service principals **uploading client-visible evidence**: now ported here in `crossdomain_integration_test.go` (external `engagements_test` package, full `server.New` with every domain, real session cookie / `dd_svc_` key, local storage in a temp dir). They hit platform's `GET /api/search` and findings' `POST /api/v1/engagements/{id}/evidence`, which are not registered on this branch, so they **t.Skip** here (verified). In the local throwaway merge with `rewrite/platform` + `rewrite/findings` all three **pass** (40/40 in the package there; the evidence test needed the part's `Content-Type: text/plain`, as the TS `new File(..., {type})` sets).
  - Not ported (findings-owned behaviour): findings/comment/bulk writes on archived engagements.
- runbooks.integration.test.ts: [x] publish/snapshot/execute/audit; [~] globalSearch assertions ported as `TestRunbookTemplatesInGlobalSearch` (same skip gating as above)
- planning.integration.test.ts: [x] all 3, through the HTTP action endpoints with real sessions

### Acceptance suites (real runs, local throwaway integration merge)

This branch alone cannot run them (sign-in, `/api/app/session`, the shell
and the Go harness are on other branches). I ran them against a **throwaway,
uncommitted** local merge in `/tmp/eng_integ`: this branch + `rewrite/{platform,
findings,portal,auth-core,tooling,reports,integrations-ops}` (go.mod union +
`go mod tidy`; imports-exchange and auth-federation **not** merged), with
tooling's real runner (`scripts/run-testerarmy-tests.mjs`: builds the SPA +
`bin/dingodocs`, migrates, seeds, `seed-testerarmy`, Chromium) on a disposable
`dingodocs_engagements_army_e2e` database, desktop target only.

- Run 1 (before the fixes in this round): planning-methodology 5/8, workflows 28/34.
  Failures: (a) opportunities ×5, programs, runbook-apply, rules-draft: the test
  does `if (!(await getByLabel(...).isVisible())) click(summary)` right after
  `app.open` (waits for `load`). Next SSR had the form in the HTML before `load`;
  the SPA renders after its data query, so on a cold first navigation the
  check ran against an empty page and the disclosure was toggled the wrong way.
  (b) task "normal" priority: `update-task-status` fired from the Status
  select was cancelled by the immediate navigation (Go request context →
  tenant tx rolled back). Fixed (b) here: every engagements mutation (all
  `/api/app/engagements/*` POSTs and `/api/v1` POSTs) runs `detached`
  (`context.WithoutCancel`, same as reports), TestMutationsSurviveClientDisconnect
  (fails without the fix).
- Run 2 (with fix (b) plus an **uncommitted experiment** that held the
  window `load` event until first render): planning-methodology **8/8**,
  workflows **34/34**.
- Run 3 (fix (b), no experiment, warm server): workflows **34/34**,
  screens **71/72** — all 17 engagement tabs (incl. Reports/QA/Audit History
  from `panels.tsx`, Retesting/Client Portal from portal, Findings/Evidence
  from findings) and all engagements screens with `checkSelectOptions` and
  the `nav[aria-label='Primary']` assertion pass; the 1 failure is
  `/imports` (imports-exchange not merged). planning-methodology re-run twice
  without the experiment: **8/8** both times.
- Playwright `tests/e2e/platform.spec.ts` (chromium, same tree): 4/6. Passing:
  health/readiness, `/api/v1/{clients,engagements,tasks}` 401s, personal
  preferences redirect, **runbook publish/execute (Linked finding/Linked task
  selectOption index 1)**. Failing, not engagements: "owner can reach every
  workspace" stops at `/imports` (imports-exchange not merged); "user time
  zone preference persists" waits for `POST /account/preferences` (platform).
  mobile-chrome project: the selected tests skip by design.

**Open risk (a):** the `isVisible()`-then-toggle pattern in
workflows/planning-methodology is racy against any client-rendered SPA on a
cold first navigation. It passed on warm runs, failed on the first cold
run. Fixing it needs either a foundation/tooling change (hold `load` until
the first route's data renders — prototyped, works) or a test change (wait
for the heading first); both are outside this domain's files. Flagged for
the integrator/tooling.

Server-side complement: `TestWorkflowParameterSweep` drives every
workflows.e2e.ts parameter value through the same endpoints.

Earlier one-off PW replay (not committed, see above):

- planning-methodology.e2e.ts: [x] program creation + assignment; [x] runbook draft → publish → apply → 5 states → 100%; [x] team persists each of 5 roles; [x] rules draft + approval
- workflows.e2e.ts: [x] client creation + defaults; [x] engagement creation (API Assessment only — the other 8 types use the same code path, not replayed); [x] opportunity (won only); [x] asset (critical only); [x] note (testing_journal/private only); [x] task priority + states + completion (urgent only); [x] cancelled task; [x] timeline + time log; [x] saved board view; [x] schedule month nav; [ ] audit filtering export (platform's /audit page, not this domain)
- screens.e2e.ts (this domain's screens + 10 own tabs): [x] headings; [ ] `checkSelectOptions`, the "nav[aria-label='Primary']" assertion (platform shell) and the 7 tabs owned by other domains were not exercised.
- tests/e2e/platform.spec.ts: `/api/v1/{clients,engagements,tasks}` 401 [x GoDB]; runbook publish/execute flow [x equivalent in PW]; owner reaches workspaces [ ] needs platform shell + auth-core sign-in.

### Security fixes (adversarial review)

- **Client roles on page data (blocker).** Every `GET /api/app/engagements/*` page-data endpoint now goes through `appContext` = `Auth.InternalContext` (403 `permission_denied`, "client accounts must use the restricted client portal"). In TS all of these pages sat under `src/app/(app)/layout.tsx`, which redirected `client_user`/`client_administrator` to `/portal` before any page ran, so no client-role session could read them. Previously `sla-policies` (all SLA policies + every client's name), `engagements`, `engagements/{id}` (+ workspace/methodology/reports/qa/audit), `tasks` and `views` only called `OrganisationContext`, and a demoted user who kept `engagement_members` rows could read internal engagement data. `new-client` / `new-engagement` are `appContext` + `requirePermission`. [GoDB TestPageDataRefusesClientRoles: both client roles, demoted with leftover engagement membership, 20 endpoints, no leaked names; owner/read_only control; verified the test fails (32 errors) with the old guard]
- **Actions under RunInOrganisation.** Checked beyond the happy path: an owner of org B passing org A's ids to 16 id-taking actions changes nothing in A (snapshot of clients, engagements, tasks, templates and 7 row counts) and writes no audit rows into A; B's GETs of A's records are 404 [GoDB TestActionsCannotReachAnotherOrganisation]. The `dingodocs_tenant` role has SELECT/INSERT/UPDATE/DELETE on the non-RLS tables these actions touch (`audit_events`, `organisation_members`, `users`), so writes there behave as on the owner pool.

### Deviations / decisions

1. **Tenant scoping in actions.** TS actions used the global `db` on the owner pool (no `runInOrganisation`); Go runs every action/page query inside `RunInOrganisation` for the actor's org. Predicates are identical, RLS is an extra backstop (cross-tenant test above). Paths not exercised by a test still rely on code review.
2. **Server-action errors.** TS server actions threw (Next error boundary: "Application error"). Go returns typed 4xx envelopes (validation 400, permission 403, not-found 404, conflict 409) or 422 `action_failed`; the SPA `ActionForm` shows the message in a `role="alert"` paragraph under the form, so domain messages (e.g. "Linked record is unavailable") are now visible to the user. Accepted as the §8 shared contract; the acceptance suites assert `Application error` count 0, which this satisfies. Invalid ids in `scopeItemIds`/`assetIds` (TS: Postgres uuid cast error) return the generic fallback message.
3. **JSON.parse error text in `save-view`**: TS surfaced V8's position-specific SyntaxError text (e.g. "Expected property name or '}' in JSON at position 1 (line 1 column 2)"); Go returns the fixed "Unexpected token in JSON" with the same 422 `action_failed`. The SPA always serialises valid JSON, so only hand-crafted requests see it. Pinned by TestPlanningSLAAndViewsEndpoints.
10. **Time zones.** `ParseDateTimeInTimeZone` now accepts exactly `["UTC", ...Intl.supportedValuesOf("timeZone")]` (generated from Node 26 / ICU 79.1 into `timezones_gen.go`), so aliases such as `US/Pacific`, `Etc/UTC`, `Asia/Kolkata` are rejected with "Unsupported time zone" as in TS. Wall time → instant stays `time.ParseInLocation` + the TS round-trip check: against 271 cases generated by running the real TS function under TZ=UTC (the container's zone) — DST gaps and folds in Sydney, Lord Howe (30-min DST), New York, London, Berlin, Chatham, Kathmandu, plus aliases — Go returns the same instant or the same error message for every case (`testdata/from-zoned-time.json`, `gen-timezones.mjs`). TS on a non-UTC host could resolve folds differently; that was already host-dependent.
11. **uuidv7** now uses `github.com/google/uuid` `NewV7` (added to go.mod, additive only), which carries sequence overflow into the timestamp and stays monotonic across clock regressions; TestUUIDV7 mints 20 000 ids in a burst and asserts strict ordering.
12. **x-request-id response header** on `/api/v1/*`: foundation's `RequestIDMiddleware` always sets it; TS (proxy matcher excluded `/api/`) only had the request header the caller sent. JSON bodies match TS (`requestId` raw or null on success, generated on errors). Foundation-owned, not changed here; harmless to clients, noted for contract tests.
4. **Panels.** `listEngagementReports/QaFindings/AuditEvents` and `engagement-panels.tsx` are engagements-owned in OWNERSHIP.md, but §9.2 assigns the Reports/QA/Audit History sections to reports/findings/platform. I kept the §9.2 lazy imports and shipped the data endpoints plus `panels.tsx`; owners can `export { EngagementReportsSection } from "@/domains/engagements/panels"` etc. Integrator to reconcile.
5. **PageHeader** is a local copy (platform owns `src/components/page-header.tsx`).
6. **Timestamps in /api/v1 bodies** are parsed with RFC 3339 after the zod-equivalent regex; every string the regex accepts parses, so the TS `Number.isNaN(date)` 500 branches are unreachable in both.
7. (superseded by 11)
8. **Dependency adds:** `web/package.json` + `pnpm-lock.yaml`: `@dnd-kit/core@^6.3.1`, `@dnd-kit/sortable@^10.0.0` (already resolved for the root package; no new versions). go.mod: `github.com/google/uuid v1.6.0` (same version auth-core, reports, integrations-ops and auth-federation already pin; go.mod/go.sum will need the usual union merge).
9. **Domain events:** none of the ported TS code emitted domain events, so no `d.Events.Emit` calls.

### Gaps / TODO for other domains

- TODO(auth-core): `GET /api/app/session` needed for any browser run of these pages.
- TODO(platform): shell nav (`nav[aria-label="Primary"]`) ships in `rewrite/platform` `shells.tsx`; `/audit`; `GET /api/search` (needed for the gated cross-domain tests here).
- TODO(integrator): **PageHeader** — `web/src/domains/engagements/ui.tsx` has a local copy; `rewrite/platform` now ships `web/src/domains/platform/page-header.tsx` with the same props (title, description, actions, breadcrumbs). Switch the import and delete the copy after merging platform (not done here: importing a file that does not exist on this branch would break the build).
- TODO(integrator): Reports/QA/Audit History sections exist both here (`panels.tsx`, OWNERSHIP.md owner, rendered by the engagement page) and in reports/findings/platform `workspace.tsx`; keep one.
- TODO(findings): archived-engagement guards on findings/comments/bulk writes.
- **Seed (resolved elsewhere):** `rewrite/tooling` `internal/app/tooling/seed/seed.go` has its own `SeedRunbookLibrary` (called at seed time, line ~303) over `data/runbook-library.json`, which is byte-for-byte the same data as `runbook_library.json` here (checked: 12 templates, deep-equal). A Go-seeded DB gets the library. The integrator can delete one copy; `engagements.SeedRunbookLibrary` is kept for imports/MCP callers.
- TODO(tooling/foundation): cold-navigation race for `isVisible()`-guarded disclosures (see Acceptance suites (a)).
- TODO(integrator): re-run `pnpm test:e2e:army` (all targets, incl. mobile) and `pnpm test:e2e` on the real integrated branch; my runs were desktop-only on a local throwaway merge without imports-exchange/auth-federation.
