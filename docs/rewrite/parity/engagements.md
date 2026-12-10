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
  - [ ] `createClient`
  - [ ] `saveClientDefaults`
- `src/server/actions/engagement-workspace.ts`
  - [ ] `createScopeDraftAction`
  - [ ] `addScopeItemAction`
  - [ ] `approveScopeVersionAction`
  - [ ] `updateScopeItemAction`
  - [ ] `createAssetAction`
  - [ ] `createRulesVersionAction`
  - [ ] `approveRulesAction`
  - [ ] `acknowledgeRulesAction`
  - [ ] `assignEngagementMemberAction`
  - [ ] `createWorkspaceNoteAction`
  - [ ] `createTimelineEntryAction`
  - [ ] `createWorkspaceTaskAction`
  - [ ] `logWorkspaceTimeAction`
  - [ ] `transitionEngagementAction`
- `src/server/actions/engagements.ts`
  - [ ] `createEngagement`
- `src/server/actions/planning.ts`
  - [ ] `updateTaskStatusAction`
  - [ ] `setEngagementRecurrenceAction`
  - [ ] `createNextOccurrenceAction`
  - [ ] `createProgramAction`
  - [ ] `assignEngagementProgramAction`
  - [ ] `createOpportunityAction`
  - [ ] `saveViewAction`
  - [ ] `upsertSlaPolicyAction`
  - [ ] `listSlaPolicies`
  - [ ] `listViews`
- `src/server/actions/runbooks.ts`
  - [ ] `createRunbookTemplateAction`
  - [ ] `publishRunbookTemplateAction`
  - [ ] `applyRunbookTemplateAction`
  - [ ] `updateEngagementRunbookStepAction`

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
  - [ ] applies page size and redaction only when the template left them empty
  - [ ] keeps an explicit template page size
  - [ ] rejects zero, blank, and non-numeric values
- `src/server/actions/planning.integration.test.ts` (3 cases)
  - [ ] denies task status changes to non-members and client users
  - [ ] lets the assignee move their own task
  - [ ] hides the source engagement from non-members creating the next occurrence
- `src/server/services/engagement-health.test.ts` (8 cases)
  - [ ] returns zero progress when every denominator is empty
  - [ ] averages only the ratios that have a denominator
  - [ ] ignores deleted findings in the progress denominator
  - [ ] rounds a single one-third ratio to 33
  - [ ] marks a non-terminal engagement past its end date at risk
  - [ ] does not treat terminal engagements as late
  - [ ] marks a non-finished overdue task at risk
  - [ ] marks open critical or high findings at risk only after the end date
- `src/server/services/engagement-workspace.integration.test.ts` (8 cases)
  - [ ] clones approved scope into a new immutable draft
  - [ ] enforces engagement roles and approved Rules of Engagement
  - [ ] prevents leads from promoting themselves to engagement manager
  - [ ] keeps private notes out of other members
  - [ ] stops service principals releasing timeline entries to the client
  - [ ] stops service principals uploading client-visible evidence
  - [ ] persists linked work records and audited status transitions
  - [ ] keeps archived engagements readable but rejects new content
- `src/server/services/runbooks.integration.test.ts` (1 cases)
  - [ ] publishes, snapshots, executes, and audits a tenant-scoped runbook

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/planning-methodology.e2e.ts` (4 tests)
  - [ ] program creation and engagement assignment persist
  - [ ] runbook draft publishes, applies snapshot, and persists every execution state
  - [ ] engagement team persists ${role} role
  - [ ] rules draft stores testing restrictions and approval
- `tests/testerarmy/workflows.e2e.ts` (11 tests)
  - [ ] client creation persists full profile and report defaults
  - [ ] engagement creation supports ${type}
  - [ ] opportunity persists ${stage} stage and statement of work
  - [ ] asset persists ${criticality} criticality
  - [ ] ${kind} persists with ${visibility} visibility
  - [ ] task persists ${priority} priority, active workflow states and completion
  - [ ] cancelled task persists on engagement and leaves active task views
  - [ ] timeline and time log persist detailed entries
  - [ ] task board saved view restores board navigation
  - [ ] schedule previous next and today navigate correct months
  - [ ] audit filtering exports exactly filtered events

<!-- domain notes -->` marker; keep your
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
  - [ ] `createClient`
  - [ ] `saveClientDefaults`
- `src/server/actions/engagement-workspace.ts`
  - [ ] `createScopeDraftAction`
  - [ ] `addScopeItemAction`
  - [ ] `approveScopeVersionAction`
  - [ ] `updateScopeItemAction`
  - [ ] `createAssetAction`
  - [ ] `createRulesVersionAction`
  - [ ] `approveRulesAction`
  - [ ] `acknowledgeRulesAction`
  - [ ] `assignEngagementMemberAction`
  - [ ] `createWorkspaceNoteAction`
  - [ ] `createTimelineEntryAction`
  - [ ] `createWorkspaceTaskAction`
  - [ ] `logWorkspaceTimeAction`
  - [ ] `transitionEngagementAction`
- `src/server/actions/engagements.ts`
  - [ ] `createEngagement`
- `src/server/actions/planning.ts`
  - [ ] `updateTaskStatusAction`
  - [ ] `setEngagementRecurrenceAction`
  - [ ] `createNextOccurrenceAction`
  - [ ] `createProgramAction`
  - [ ] `assignEngagementProgramAction`
  - [ ] `createOpportunityAction`
  - [ ] `saveViewAction`
  - [ ] `upsertSlaPolicyAction`
  - [ ] `listSlaPolicies`
  - [ ] `listViews`
- `src/server/actions/runbooks.ts`
  - [ ] `createRunbookTemplateAction`
  - [ ] `publishRunbookTemplateAction`
  - [ ] `applyRunbookTemplateAction`
  - [ ] `updateEngagementRunbookStepAction`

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
  - [ ] applies page size and redaction only when the template left them empty
  - [ ] keeps an explicit template page size
  - [ ] rejects zero, blank, and non-numeric values
- `src/server/actions/planning.integration.test.ts` (3 cases)
  - [ ] denies task status changes to non-members and client users
  - [ ] lets the assignee move their own task
  - [ ] hides the source engagement from non-members creating the next occurrence
- `src/server/services/engagement-health.test.ts` (8 cases)
  - [ ] returns zero progress when every denominator is empty
  - [ ] averages only the ratios that have a denominator
  - [ ] ignores deleted findings in the progress denominator
  - [ ] rounds a single one-third ratio to 33
  - [ ] marks a non-terminal engagement past its end date at risk
  - [ ] does not treat terminal engagements as late
  - [ ] marks a non-finished overdue task at risk
  - [ ] marks open critical or high findings at risk only after the end date
- `src/server/services/engagement-workspace.integration.test.ts` (8 cases)
  - [ ] clones approved scope into a new immutable draft
  - [ ] enforces engagement roles and approved Rules of Engagement
  - [ ] prevents leads from promoting themselves to engagement manager
  - [ ] keeps private notes out of other members
  - [ ] stops service principals releasing timeline entries to the client
  - [ ] stops service principals uploading client-visible evidence
  - [ ] persists linked work records and audited status transitions
  - [ ] keeps archived engagements readable but rejects new content
- `src/server/services/runbooks.integration.test.ts` (1 cases)
  - [ ] publishes, snapshots, executes, and audits a tenant-scoped runbook

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/planning-methodology.e2e.ts` (4 tests)
  - [ ] program creation and engagement assignment persist
  - [ ] runbook draft publishes, applies snapshot, and persists every execution state
  - [ ] engagement team persists ${role} role
  - [ ] rules draft stores testing restrictions and approval
- `tests/testerarmy/workflows.e2e.ts` (11 tests)
  - [ ] client creation persists full profile and report defaults
  - [ ] engagement creation supports ${type}
  - [ ] opportunity persists ${stage} stage and statement of work
  - [ ] asset persists ${criticality} criticality
  - [ ] ${kind} persists with ${visibility} visibility
  - [ ] task persists ${priority} priority, active workflow states and completion
  - [ ] cancelled task persists on engagement and leaves active task views
  - [ ] timeline and time log persist detailed entries
  - [ ] task board saved view restores board navigation
  - [ ] schedule previous next and today navigate correct months
  - [ ] audit filtering exports exactly filtered events

<!-- domain notes -->` marker; keep your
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
  - [ ] `createClient`
  - [ ] `saveClientDefaults`
- `src/server/actions/engagement-workspace.ts`
  - [ ] `createScopeDraftAction`
  - [ ] `addScopeItemAction`
  - [ ] `approveScopeVersionAction`
  - [ ] `updateScopeItemAction`
  - [ ] `createAssetAction`
  - [ ] `createRulesVersionAction`
  - [ ] `approveRulesAction`
  - [ ] `acknowledgeRulesAction`
  - [ ] `assignEngagementMemberAction`
  - [ ] `createWorkspaceNoteAction`
  - [ ] `createTimelineEntryAction`
  - [ ] `createWorkspaceTaskAction`
  - [ ] `logWorkspaceTimeAction`
  - [ ] `transitionEngagementAction`
- `src/server/actions/engagements.ts`
  - [ ] `createEngagement`
- `src/server/actions/planning.ts`
  - [ ] `updateTaskStatusAction`
  - [ ] `setEngagementRecurrenceAction`
  - [ ] `createNextOccurrenceAction`
  - [ ] `createProgramAction`
  - [ ] `assignEngagementProgramAction`
  - [ ] `createOpportunityAction`
  - [ ] `saveViewAction`
  - [ ] `upsertSlaPolicyAction`
  - [ ] `listSlaPolicies`
  - [ ] `listViews`
- `src/server/actions/runbooks.ts`
  - [ ] `createRunbookTemplateAction`
  - [ ] `publishRunbookTemplateAction`
  - [ ] `applyRunbookTemplateAction`
  - [ ] `updateEngagementRunbookStepAction`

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
  - [ ] applies page size and redaction only when the template left them empty
  - [ ] keeps an explicit template page size
  - [ ] rejects zero, blank, and non-numeric values
- `src/server/actions/planning.integration.test.ts` (3 cases)
  - [ ] denies task status changes to non-members and client users
  - [ ] lets the assignee move their own task
  - [ ] hides the source engagement from non-members creating the next occurrence
- `src/server/services/engagement-health.test.ts` (8 cases)
  - [ ] returns zero progress when every denominator is empty
  - [ ] averages only the ratios that have a denominator
  - [ ] ignores deleted findings in the progress denominator
  - [ ] rounds a single one-third ratio to 33
  - [ ] marks a non-terminal engagement past its end date at risk
  - [ ] does not treat terminal engagements as late
  - [ ] marks a non-finished overdue task at risk
  - [ ] marks open critical or high findings at risk only after the end date
- `src/server/services/engagement-workspace.integration.test.ts` (8 cases)
  - [ ] clones approved scope into a new immutable draft
  - [ ] enforces engagement roles and approved Rules of Engagement
  - [ ] prevents leads from promoting themselves to engagement manager
  - [ ] keeps private notes out of other members
  - [ ] stops service principals releasing timeline entries to the client
  - [ ] stops service principals uploading client-visible evidence
  - [ ] persists linked work records and audited status transitions
  - [ ] keeps archived engagements readable but rejects new content
- `src/server/services/runbooks.integration.test.ts` (1 cases)
  - [ ] publishes, snapshots, executes, and audits a tenant-scoped runbook

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/planning-methodology.e2e.ts` (4 tests)
  - [ ] program creation and engagement assignment persist
  - [ ] runbook draft publishes, applies snapshot, and persists every execution state
  - [ ] engagement team persists ${role} role
  - [ ] rules draft stores testing restrictions and approval
- `tests/testerarmy/workflows.e2e.ts` (11 tests)
  - [ ] client creation persists full profile and report defaults
  - [ ] engagement creation supports ${type}
  - [ ] opportunity persists ${stage} stage and statement of work
  - [ ] asset persists ${criticality} criticality
  - [ ] ${kind} persists with ${visibility} visibility
  - [ ] task persists ${priority} priority, active workflow states and completion
  - [ ] cancelled task persists on engagement and leaves active task views
  - [ ] timeline and time log persist detailed entries
  - [ ] task board saved view restores board navigation
  - [ ] schedule previous next and today navigate correct months
  - [ ] audit filtering exports exactly filtered events

<!-- domain notes -->

## Notes and progress (engagements agent)

Branch `rewrite/engagements`. Go: `internal/app/engagements`. Web:
`web/src/routes/engagements.tsx`, `web/src/domains/engagements/`.

Legend: `[x]` = implemented AND exercised by a test or a live request
(named in brackets). `[~]` = implemented, not exercised by a test.
`[ ]` = not done.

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
  `server.New` handler. **40/40 passed.**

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
- [x] `engagements/{id}/update-scope-item` [GoDB service-level]
- [x] `engagements/{id}/create-asset` (+ scopeItemIds links) [GoDB, PW]
- [x] `engagements/{id}/create-rules-version` [GoDB, PW]
- [x] `engagements/{id}/approve-rules` [GoDB, PW]
- [x] `engagements/{id}/acknowledge-rules` (must be approved; must be engagement member) [GoDB service-level]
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
- [~] `upsert-sla-policy` (client:manage; update-or-insert per severity/client) — no test
- [~] `listSlaPolicies` → `GET /api/app/engagements/sla-policies` — no test (consumer is platform's analytics page)
- [x] `listViews` → `GET /api/app/engagements/views?resource=` and embedded in tasks page data [GoDB via tasks page]

### Page data (`GET /api/app/engagements/...`) and SPA pages

- [x] `/clients` (internal ctx; client visibility; q filter on name/legal/industry; "N of M clients") [Live, PW]
- [x] `/clients/new` (client:manage guard) [PW]
- [x] `/clients/:id` (profile, contacts ≤20, engagement count, defaults form) [GoDB, Live, PW]
- [x] `/engagements` (q + filter active|at_risk|mine, Reset) [GoDB, Live, PW]
- [x] `/engagements/new` (engagement:create; client list; 9 assessment types) [Live, PW]
- [x] `/engagements/:id` header, breadcrumbs, health pill, "More actions" menu, `nav[aria-label="Engagement sections"]` with 17 tabs + `aria-current="page"`; health refreshed on load (repositories/tenant.ts parity) [Live, PW 10 own tabs]
- [x] Overview tab: 4 counters, "Engagement brief", "Delivery progress", "Delivery status" transition form [PW]
- [x] Scope, Assets, Rules of Engagement, Team, Methodology, Notes, Timeline (+ attack chain), Tasks, Time Tracking tabs [PW]
- [~] Findings, Evidence, Retesting, Client Portal tabs → lazy `@/domains/{findings,portal}/workspace` (owners' stubs today)
- [~] Reports, QA, Audit History tabs → lazy `@/domains/{reports,findings,platform}/workspace` per §9.2. The data services (engagement-panels.ts) are owned here: `GET …/engagements/{id}/reports|qa|audit` [GoDB] and ready-made components in `web/src/domains/engagements/panels.tsx` that the owners can re-export unchanged.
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
- [x] client-defaults: `ReadClientReportDefaults`, `RetentionUntilFromPolicy` exported [~ not separately tested]
- [x] policy.ts: `PositiveDays`, `RetainUntilFromDays`, `ApplyClientReportPreferences` (raw JSON definition) [GoU]
- [x] runbook-library seed: `RunbookLibrary()` (data exported verbatim to `runbook_library.json`, 12 templates/126 steps) + `SeedRunbookLibrary(ctx, q, org, user)` for tooling's Go seed [GoU + GoDB idempotency]
- [x] Audit rows: service-layer events are direct inserts (no ip/ua/request id, no SIEM forward) exactly like the TS `tx.insert(auditEvents)`; action names/target types/metadata keys identical [GoDB asserts actions]

### Ported unit/integration tests

- policy.test.ts: [x] applies page size and redaction only when empty; [x] keeps explicit page size; [x] rejects zero/blank/non-numeric (GoU `TestApplyClientReportPreferences`, `TestPositiveDays…`)
- engagement-health.test.ts: [x] all 8 (GoU `TestHealth*`)
- engagement-workspace.integration.test.ts: [x] clones approved scope; [x] roles + approved RoE; [x] leads can't self-promote; [x] private notes (workspace + `/api/v1/…/notes` via real API keys); [x] service principals can't release timeline entries (service + HTTP); [x] linked work records + audited transition; [x] archived readable/rejects new content (engagement-owned writes only). Not ported (other domains): globalSearch assertions (platform), evidence upload + `/api/v1/…/evidence` (findings), findings/comment/bulk writes on archived (findings).
- runbooks.integration.test.ts: [x] publish/snapshot/execute/audit (globalSearch part → platform)
- planning.integration.test.ts: [x] all 3, through the HTTP action endpoints with real sessions

### Acceptance suites (PW replay, not the Tester Army runner)

- planning-methodology.e2e.ts: [x] program creation + assignment; [x] runbook draft → publish → apply → 5 states → 100%; [x] team persists each of 5 roles; [x] rules draft + approval
- workflows.e2e.ts: [x] client creation + defaults; [x] engagement creation (API Assessment only — the other 8 types use the same code path, not replayed); [x] opportunity (won only); [x] asset (critical only); [x] note (testing_journal/private only); [x] task priority + states + completion (urgent only); [x] cancelled task; [x] timeline + time log; [x] saved board view; [x] schedule month nav; [ ] audit filtering export (platform's /audit page, not this domain)
- screens.e2e.ts (this domain's screens + 10 own tabs): [x] headings; [ ] `checkSelectOptions`, the "nav[aria-label='Primary']" assertion (platform shell) and the 7 tabs owned by other domains were not exercised.
- tests/e2e/platform.spec.ts: `/api/v1/{clients,engagements,tasks}` 401 [x GoDB]; runbook publish/execute flow [x equivalent in PW]; owner reaches workspaces [ ] needs platform shell + auth-core sign-in.

### Deviations / decisions

1. **Tenant scoping in actions.** TS actions used the global `db` on the owner pool (no `runInOrganisation`); Go runs every action/page query inside `RunInOrganisation` for the actor's org. Predicates are identical, RLS is an extra backstop. `organisation_members` / `users` have no RLS so reads there are unchanged.
2. **Server-action errors.** TS server actions threw (Next error boundary). Go returns typed 4xx envelopes (validation 400, permission 403, not-found 404, conflict 409) or 422 `action_failed`; the SPA `ActionForm` shows the message in a `role="alert"` paragraph under the form. Invalid ids in `scopeItemIds`/`assetIds` (TS: Postgres uuid cast error) return the generic fallback message.
3. **JSON.parse error text in `save-view`** differs (V8 message vs "Unexpected token in JSON").
4. **Panels.** `listEngagementReports/QaFindings/AuditEvents` and `engagement-panels.tsx` are engagements-owned in OWNERSHIP.md, but §9.2 assigns the Reports/QA/Audit History sections to reports/findings/platform. I kept the §9.2 lazy imports and shipped the data endpoints plus `panels.tsx`; owners can `export { EngagementReportsSection } from "@/domains/engagements/panels"` etc. Integrator to reconcile.
5. **PageHeader** is a local copy (platform owns `src/components/page-header.tsx`).
6. **Timestamps in /api/v1 bodies** are parsed with RFC 3339 after the zod-equivalent regex; every string the regex accepts parses, so the TS `Number.isNaN(date)` 500 branches are unreachable in both.
7. **uuidv7**: implemented locally (monotonic per ms) instead of adding `github.com/google/uuid`.
8. **Dependency adds:** `web/package.json` + `pnpm-lock.yaml`: `@dnd-kit/core@^6.3.1`, `@dnd-kit/sortable@^10.0.0` (already resolved for the root package; no new versions). No go.mod changes.
9. **Domain events:** none of the ported TS code emitted domain events, so no `d.Events.Emit` calls.

### Gaps / TODO for other domains

- TODO(auth-core): `GET /api/app/session` needed for any browser run of these pages.
- TODO(platform): shell nav (`nav[aria-label="Primary"]`), `/audit`, globalSearch; re-export `EngagementAuditSection` from `panels.tsx` or port it.
- TODO(reports/findings): re-export `EngagementReportsSection` / `EngagementQaSection` from `panels.tsx` or port them; findings' archived-engagement guards.
- TODO(tooling): Go seed should call `engagements.SeedRunbookLibrary`; Tester Army runner wiring.
