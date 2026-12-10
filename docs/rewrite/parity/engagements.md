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

## Notes and progress

_Domain agent: record decisions, deviations and verification here._
