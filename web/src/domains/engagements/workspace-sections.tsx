// Port of src/features/engagements/workspace-sections.tsx (sections owned by
// engagements) and attack-chain.tsx. Reports, QA and Audit History render
// engagements' own port of engagement-panels.tsx (./panels): OWNERSHIP.md
// assigns both that component and src/server/services/engagement-panels.ts
// to engagements, and the data endpoints are tested here. Findings and
// Evidence (findings) and Retesting and Client Portal (portal, whose
// client-portal.ts actions and services back those forms) are lazily
// imported from web/src/domains/<owner>/workspace.tsx (ARCHITECTURE.md §9.2).
import { CheckCircle2, Clock3, Download, Plus } from "lucide-react";
import { lazy, Suspense, useState, type ComponentType } from "react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { StatusPill } from "@/components/ui/status-pill";
import { countLabel } from "@/lib/utils";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import { AttackChain } from "./attack-chain";
import { CleanupSection } from "./cleanup-section";
import { Deconfliction } from "./deconfliction";
import { Detection } from "./detection";
import {
  EngagementAuditSection,
  EngagementQaSection,
  EngagementReportsSection,
} from "./panels";
import {
  allTaskStatuses,
  isOverdue,
  OverdueLabel,
  priorityTone,
  TaskStatusSelect,
} from "./task-board";
import type {
  EngagementRunbook,
  LinkOption,
  RunbookStep,
  RunbookTemplate,
  ScopeItem,
  TimelineEvent,
  Workspace,
} from "./types";
import {
  ActionDetails,
  ActionForm,
  area,
  CheckGroup,
  Field,
  field,
  formatDateTime,
  Item,
  Loading,
  LoadError,
  RecordList,
  SectionHeader,
  Stack,
  usePageData,
} from "./ui";

const P = "/api/app/engagements";

/** Names for everyone in the engagement's records, including people who left. */
function namesOf(workspace: Workspace) {
  return new Map(
    [
      ...(workspace.formerMembers ?? []),
      ...workspace.availableMembers,
      ...workspace.members,
    ].map((member) => [member.userId, member.name]),
  );
}

function lazySection(
  load: () => Promise<Record<string, unknown>>,
  name: string,
) {
  return lazy(() =>
    load().then((m) => ({
      default: m[name] as ComponentType<WorkspaceSectionProps>,
    })),
  );
}

const FindingsSection = lazySection(
  () => import("@/domains/findings/workspace"),
  "FindingsSection",
);
const EvidenceSection = lazySection(
  () => import("@/domains/findings/workspace"),
  "EvidenceSection",
);
const RetestingSection = lazySection(
  () => import("@/domains/portal/workspace"),
  "RetestingSection",
);
const ClientPortalSection = lazySection(
  () => import("@/domains/portal/workspace"),
  "ClientPortalSection",
);

export const external: Record<string, ComponentType<WorkspaceSectionProps>> = {
  Findings: FindingsSection,
  Evidence: EvidenceSection,
  Retesting: RetestingSection,
  "Client Portal": ClientPortalSection,
};

export const panels: Record<string, ComponentType<WorkspaceSectionProps>> = {
  Reports: EngagementReportsSection,
  QA: EngagementQaSection,
  "Audit History": EngagementAuditSection,
};

const managedSections = new Set([
  "Scope",
  "Assets",
  "Rules of Engagement",
  "Team",
  "Methodology",
  "Notes",
  "Timeline",
  "Tasks",
  "Time Tracking",
]);

type SectionProps = {
  workspace: Workspace;
  engagementId: string;
  userId: string;
  timeZone: string;
};

export function EngagementWorkspaceSection({
  title,
  ...props
}: WorkspaceSectionProps & { title: string }) {
  if (title === "Cleanup") return <CleanupSection {...props} />;
  const Panel = panels[title];
  if (Panel) return <Panel {...props} />;
  const External = external[title];
  if (External)
    return (
      <Suspense fallback={<Loading />}>
        <External {...props} />
      </Suspense>
    );
  if (!managedSections.has(title))
    return <UnimplementedSection title={title} />;
  return <ManagedSection title={title} {...props} />;
}

function ManagedSection({
  title,
  engagementId,
  userId,
  timeZone,
}: WorkspaceSectionProps & { title: string }) {
  const data = usePageData<Workspace>(
    `${P}/engagements/${encodeURIComponent(engagementId)}/workspace`,
  );
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const props: SectionProps = {
    workspace: data.data,
    engagementId,
    userId,
    timeZone,
  };
  switch (title) {
    case "Scope":
      return <ScopeSection {...props} />;
    case "Assets":
      return <AssetsSection {...props} />;
    case "Rules of Engagement":
      return <RulesSection {...props} />;
    case "Team":
      return <TeamSection {...props} />;
    case "Methodology":
      return <MethodologySection {...props} />;
    case "Notes":
      return <NotesSection {...props} />;
    case "Timeline":
      return <TimelineSection {...props} />;
    case "Tasks":
      return <TasksSection {...props} />;
    case "Time Tracking":
      return <TimeSection {...props} />;
    default:
      return null;
  }
}

function action(engagementId: string, name: string) {
  return `${P}/engagements/${encodeURIComponent(engagementId)}/${name}`;
}

function stepTone(status: string) {
  return status === "completed" || status === "complete"
    ? ("success" as const)
    : status === "blocked"
      ? ("danger" as const)
      : status === "in_progress"
        ? ("info" as const)
        : ("neutral" as const);
}

type MethodologyData = {
  runbooks: EngagementRunbook[];
  templates: RunbookTemplate[];
  links: {
    findings: LinkOption[];
    evidence: LinkOption[];
    tasks: LinkOption[];
  };
};

const finishedStep = (step: RunbookStep) =>
  ["completed", "not_applicable"].includes(step.status);

/** What was recorded against a step, for everyone who can see it. */
function StepRecord({
  step,
  links,
  completedBy,
  engagementId,
  timeZone,
}: {
  step: RunbookStep;
  links: MethodologyData["links"];
  completedBy?: string;
  engagementId: string;
  timeZone: string;
}) {
  const view = (name: string) =>
    `/engagements/${encodeURIComponent(engagementId)}?view=${name}`;
  const linked = [
    {
      kind: "Finding",
      id: step.findingId,
      options: links.findings,
      to: `${view("findings")}&finding=${encodeURIComponent(step.findingId ?? "")}`,
    },
    {
      kind: "Evidence",
      id: step.evidenceId,
      options: links.evidence,
      to: view("evidence"),
    },
    {
      kind: "Task",
      id: step.taskId,
      options: links.tasks,
      to: view("tasks"),
    },
  ].filter((item) => item.id);
  const completedAt = finishedStep(step) ? step.completedAt : null;
  if (!step.notes && !linked.length && !completedAt) return null;
  return (
    <div className="mt-3 max-w-3xl space-y-2 rounded-lg bg-muted p-3 text-sm">
      {step.notes ? (
        <p className="whitespace-pre-wrap wrap-anywhere">{step.notes}</p>
      ) : null}
      {linked.length ? (
        <ul className="space-y-1">
          {linked.map(({ kind, id, options, to }) => {
            const option = options.find((item) => item.id === id);
            return (
              <li key={kind}>
                {kind}:{" "}
                {option ? (
                  <Link
                    to={to}
                    className="font-medium text-[var(--harbour-700)] hover:underline"
                  >
                    {linkLabel(option)}
                  </Link>
                ) : (
                  "linked, but not available to you"
                )}
              </li>
            );
          })}
        </ul>
      ) : null}
      {completedAt ? (
        <p className="text-xs text-slate-600">
          {step.status === "completed" ? "Completed" : "Marked not applicable"}{" "}
          {formatDateTime(completedAt, timeZone)}
          {completedBy ? ` by ${completedBy}` : ""}
        </p>
      ) : null}
    </div>
  );
}

function linkLabel(option: LinkOption) {
  return option.title ? `${option.label} · ${option.title}` : option.label;
}

/** Drop-down options, including a current link the user cannot open. */
function LinkOptions({
  options,
  current,
}: {
  options: LinkOption[];
  current: string | null;
}) {
  return (
    <>
      <option value="">None</option>
      {current && !options.some((option) => option.id === current) ? (
        <option value={current}>Keep the current link</option>
      ) : null}
      {options.map((option) => (
        <option key={option.id} value={option.id}>
          {linkLabel(option)}
        </option>
      ))}
    </>
  );
}

function MethodologySection({
  workspace,
  engagementId,
  timeZone,
}: SectionProps) {
  const [outstandingOnly, setOutstandingOnly] = useState(false);
  const data = usePageData<MethodologyData>(
    `${P}/engagements/${encodeURIComponent(engagementId)}/methodology`,
  );
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const { runbooks, templates, links } = data.data;
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canApplyRunbook = (workspace.canEditEngagement ?? true) && !readOnly;
  const canUpdateStep = (workspace.canManageScope ?? true) && !readOnly;
  const memberNames = namesOf(workspace);
  const allSteps = runbooks.flatMap((runbook) => runbook.steps);
  const stepCount = allSteps.length;
  const finishedCount = allSteps.filter(finishedStep).length;
  return (
    <Stack>
      <SectionHeader
        title="Methodology runbooks"
        description="Apply a published procedure, record execution status, and connect each test to its evidence, finding, or follow-up task."
        state={`${runbooks.length} applied`}
      />
      {canApplyRunbook ? (
        <ActionDetails label="Apply published runbook" open={!runbooks.length}>
          {templates.length ? (
            <ActionForm
              path={action(engagementId, "apply-runbook-template")}
              className="flex flex-col gap-3 sm:flex-row sm:items-end"
            >
              <Field label="Runbook">
                <select className={field} name="templateId" required>
                  <option value="">Select procedure</option>
                  {templates.map((template) => (
                    <option key={template.id} value={template.id}>
                      {template.name} · v{template.version} ·{" "}
                      {template.steps.length} steps
                    </option>
                  ))}
                </select>
              </Field>
              <Button type="submit">Apply snapshot</Button>
            </ActionForm>
          ) : (
            <p className="text-sm text-slate-500">
              Publish a reusable procedure in Runbooks before applying it here.
            </p>
          )}
        </ActionDetails>
      ) : null}

      {finishedCount && stepCount > 5 ? (
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={outstandingOnly}
            onChange={(event) => setOutstandingOnly(event.target.checked)}
          />
          Show outstanding steps only ({stepCount - finishedCount} of{" "}
          {stepCount})
        </label>
      ) : null}

      {runbooks.map((runbook) => {
        const terminal = runbook.steps.filter(finishedStep).length;
        const steps = outstandingOnly
          ? runbook.steps.filter((step) => !finishedStep(step))
          : runbook.steps;
        const progress = runbook.steps.length
          ? Math.round((terminal / runbook.steps.length) * 100)
          : 0;
        return (
          <section key={runbook.id} className="rounded-xl border bg-paper">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b p-5">
              <div>
                <h3 className="font-semibold">{runbook.templateName}</h3>
                <p className="mt-1 text-xs text-slate-500">
                  Snapshot v{runbook.templateVersion} · {terminal}/
                  {runbook.steps.length} steps complete
                </p>
              </div>
              <div className="flex items-center gap-3">
                <span className="text-sm font-semibold tabular-nums">
                  {progress}%
                </span>
                <StatusPill tone={stepTone(runbook.status)}>
                  {runbook.status.replaceAll("_", " ")}
                </StatusPill>
              </div>
            </div>
            <ol className="divide-y">
              {!steps.length && runbook.steps.length ? (
                <li className="p-5 text-sm text-slate-600">
                  Every step in this runbook is finished.
                </li>
              ) : null}
              {steps.map((step) => (
                <li key={step.id} className="p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="max-w-3xl">
                      <h4 className="font-medium">
                        {step.position}. {step.title}
                      </h4>
                      {step.objective ? (
                        <p className="mt-1 text-sm text-slate-600">
                          {step.objective}
                        </p>
                      ) : null}
                      <p className="mt-3 whitespace-pre-wrap text-sm text-slate-700">
                        {step.procedure}
                      </p>
                      {step.expectedEvidence ? (
                        <p className="mt-2 text-xs text-slate-500">
                          Expected evidence: {step.expectedEvidence}
                        </p>
                      ) : null}
                    </div>
                    <StatusPill tone={stepTone(step.status)}>
                      {step.status.replaceAll("_", " ")}
                    </StatusPill>
                  </div>
                  <StepRecord
                    step={step}
                    links={links}
                    completedBy={
                      step.completedBy
                        ? memberNames.get(step.completedBy)
                        : undefined
                    }
                    engagementId={engagementId}
                    timeZone={timeZone}
                  />
                  {canUpdateStep ? (
                    <details className="mt-4 rounded-lg border bg-[var(--mist)]">
                      <summary className="cursor-pointer p-3 text-sm font-medium">
                        Update execution record
                      </summary>
                      <ActionForm
                        key={`${step.id}-${step.status}-${step.notes ?? ""}-${step.findingId ?? ""}-${step.evidenceId ?? ""}-${step.taskId ?? ""}`}
                        path={action(
                          engagementId,
                          `runbook-steps/${encodeURIComponent(step.id)}/update`,
                        )}
                        reset={false}
                        className="grid gap-3 border-t p-4 lg:grid-cols-2"
                      >
                        <Field label="Execution status">
                          <select
                            className={field}
                            name="status"
                            defaultValue={step.status}
                          >
                            <option value="not_started">Not started</option>
                            <option value="in_progress">In progress</option>
                            <option value="completed">Completed</option>
                            <option value="blocked">Blocked</option>
                            <option value="not_applicable">
                              Not applicable
                            </option>
                          </select>
                        </Field>
                        <Field label="Testing notes">
                          <textarea
                            className={area}
                            name="notes"
                            rows={3}
                            maxLength={10000}
                            defaultValue={step.notes ?? ""}
                          />
                        </Field>
                        <Field label="Linked finding">
                          <select
                            className={field}
                            name="findingId"
                            defaultValue={step.findingId ?? ""}
                          >
                            <LinkOptions
                              options={links.findings}
                              current={step.findingId}
                            />
                          </select>
                        </Field>
                        <Field label="Linked evidence">
                          <select
                            className={field}
                            name="evidenceId"
                            defaultValue={step.evidenceId ?? ""}
                          >
                            <LinkOptions
                              options={links.evidence}
                              current={step.evidenceId}
                            />
                          </select>
                        </Field>
                        <Field label="Linked task">
                          <select
                            className={field}
                            name="taskId"
                            defaultValue={step.taskId ?? ""}
                          >
                            <LinkOptions
                              options={links.tasks}
                              current={step.taskId}
                            />
                          </select>
                        </Field>
                        <div className="flex items-end">
                          <Button type="submit">Save execution record</Button>
                        </div>
                      </ActionForm>
                    </details>
                  ) : null}
                </li>
              ))}
            </ol>
          </section>
        );
      })}

      {!runbooks.length ? (
        <RecordList empty="No methodology runbooks applied yet.">
          {null}
        </RecordList>
      ) : null}
    </Stack>
  );
}

function AddScopeTargets({
  engagementId,
  draftId,
}: {
  engagementId: string;
  draftId: string;
}) {
  const [result, setResult] = useState<{
    added: number;
    skipped: number;
    assets: number;
  } | null>(null);
  return (
    <ActionDetails label="Add several targets">
      <ActionForm
        path={action(engagementId, "add-scope-targets")}
        reset
        onDone={(data) => setResult(data as typeof result)}
        className="grid gap-3 sm:grid-cols-2"
      >
        <input type="hidden" name="scopeVersionId" value={draftId} />
        <Field label="Targets, one per line" wide>
          <textarea
            className={`${area} font-mono`}
            name="targets"
            rows={6}
            placeholder={"10.20.0.0/24\nPayments API | https://api.example.com"}
            required
          />
        </Field>
        <p className="text-xs text-slate-600 sm:col-span-2">
          To give a target a name, write it before a | on the same line. All
          targets are added as in scope with the details below. Any already in
          this version are skipped.
        </p>
        <Field label="Type">
          <input
            className={field}
            name="type"
            placeholder="Host"
            minLength={2}
            maxLength={80}
            required
          />
        </Field>
        <Field label="Environment">
          <input className={field} name="environment" maxLength={80} />
        </Field>
        <Field label="Testing restrictions" wide>
          <textarea
            className={area}
            name="testingRestrictions"
            rows={2}
            maxLength={10000}
          />
        </Field>
        <Field label="Approved methods (comma-separated)" wide>
          <input className={field} name="approvedMethods" />
        </Field>
        <label className="flex items-center gap-2 text-sm sm:col-span-2">
          <input type="checkbox" name="createAssets" />
          Also add them to Assets
        </label>
        <Button type="submit">Add targets</Button>
      </ActionForm>
      {result ? (
        <p role="status" className="mt-3 text-sm text-slate-700">
          Added {countLabel(result.added, "target")}
          {result.assets ? ` and ${countLabel(result.assets, "asset")}` : ""}.
          {result.skipped
            ? ` Skipped ${result.skipped} already in this version.`
            : ""}
        </p>
      ) : null}
    </ActionDetails>
  );
}

function ScopeSection({ workspace, engagementId }: SectionProps) {
  const [search, setSearch] = useState("");
  const needle = search.trim().toLowerCase();
  const matches = (item: ScopeItem) =>
    [
      item.name,
      item.value,
      item.type,
      item.environment ?? "",
      item.testingRestrictions ?? "",
      item.scopeStatus.replaceAll("_", " "),
    ]
      .join(" ")
      .toLowerCase()
      .includes(needle);
  const itemCount = workspace.currentScopeItems.length;
  const shownCount = workspace.currentScopeItems.filter(matches).length;
  const current = workspace.currentScope;
  const draft = current?.status === "draft" ? current : null;
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canManageScope = (workspace.canManageScope ?? true) && !readOnly;
  const canEditEngagement = (workspace.canEditEngagement ?? true) && !readOnly;
  return (
    <Stack>
      <SectionHeader
        title="Scope"
        description="Every edit is made in a new immutable version and requires approval."
        state={
          current
            ? `Version ${current.version} · ${current.status}`
            : "No version"
        }
      />
      {draft && !canEditEngagement && !readOnly ? (
        <p className="rounded-md border bg-paper px-3 py-2 text-sm text-slate-600">
          Version {draft.version} waits for approval by an engagement manager or
          lead consultant other than its author.
        </p>
      ) : null}
      {!draft ? (
        canManageScope ? (
          <ActionDetails
            label={current ? "Create new version" : "Create scope"}
          >
            <ActionForm
              path={action(engagementId, "create-scope-draft")}
              className="space-y-3"
            >
              <Field label="Change summary">
                <input
                  className={field}
                  name="changeSummary"
                  required
                  minLength={3}
                  maxLength={500}
                />
              </Field>
              <Button type="submit">
                <Plus className="size-4" />
                Create draft
              </Button>
            </ActionForm>
          </ActionDetails>
        ) : null
      ) : canManageScope || canEditEngagement ? (
        <div
          className={
            canManageScope && canEditEngagement
              ? "grid grid-cols-1 items-start gap-4 xl:grid-cols-2"
              : "grid grid-cols-1 gap-4"
          }
        >
          {canManageScope ? (
            <div className="space-y-4">
              <ActionDetails label="Add scope item" open>
                <ActionForm
                  path={action(engagementId, "add-scope-item")}
                  reset
                  className="grid gap-3 sm:grid-cols-2"
                >
                  <input type="hidden" name="scopeVersionId" value={draft.id} />
                  <Field label="Name">
                    <input
                      className={field}
                      name="name"
                      maxLength={160}
                      required
                    />
                  </Field>
                  <Field label="Type">
                    <input
                      className={field}
                      name="type"
                      placeholder="Web application"
                      maxLength={80}
                      required
                    />
                  </Field>
                  <Field label="Target" wide>
                    <input
                      className={field}
                      name="value"
                      maxLength={2000}
                      required
                    />
                  </Field>
                  <Field label="Environment">
                    <input
                      className={field}
                      name="environment"
                      maxLength={80}
                    />
                  </Field>
                  <Field label="Scope state">
                    <select
                      className={field}
                      name="scopeStatus"
                      defaultValue="in_scope"
                    >
                      <option value="in_scope">In scope</option>
                      <option value="excluded">Excluded</option>
                    </select>
                  </Field>
                  <Field label="Exclusion reason" wide>
                    <textarea
                      className={area}
                      name="exclusionReason"
                      rows={2}
                      maxLength={10000}
                    />
                  </Field>
                  <Field label="Testing restrictions" wide>
                    <textarea
                      className={area}
                      name="testingRestrictions"
                      rows={2}
                      maxLength={10000}
                    />
                  </Field>
                  <Field label="Approved methods (comma-separated)" wide>
                    <input className={field} name="approvedMethods" />
                  </Field>
                  <Button type="submit">Add item</Button>
                </ActionForm>
              </ActionDetails>
              <AddScopeTargets engagementId={engagementId} draftId={draft.id} />
            </div>
          ) : null}
          {canEditEngagement ? (
            <div className="rounded-xl border bg-paper p-5">
              <h3 className="font-semibold">Approve version {draft.version}</h3>
              <p className="mt-1 text-sm text-slate-500">
                Approval freezes this version. Further changes create another
                version.
              </p>
              <ActionForm
                path={action(engagementId, "approve-scope-version")}
                className="mt-4"
              >
                <input type="hidden" name="scopeVersionId" value={draft.id} />
                <Button type="submit">
                  <CheckCircle2 className="size-4" />
                  Approve scope
                </Button>
              </ActionForm>
            </div>
          ) : null}
        </div>
      ) : null}
      {itemCount > 10 ? (
        <div className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4">
          <label className="block min-w-52 flex-1 text-xs font-medium text-slate-600">
            Search scope items
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Name, target, type, or restriction"
              className={`mt-1 ${field}`}
            />
          </label>
          <p role="status" className="text-xs text-slate-600">
            {needle
              ? `Showing ${shownCount} of ${countLabel(itemCount, "item")}`
              : countLabel(itemCount, "item")}
          </p>
        </div>
      ) : null}
      <RecordList empty="No scope items in this version.">
        {workspace.currentScopeItems.map((item) => (
          // Hidden, not removed, so a search cannot discard an open edit.
          <article
            key={item.id}
            hidden={!matches(item)}
            className="border-b p-4 last:border-b-0"
          >
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="font-medium">{item.name}</h3>
                <p className="mt-1 break-all font-mono text-xs text-slate-500">
                  {item.value}
                </p>
                <p className="mt-1 text-xs text-slate-600">
                  {[item.type, item.environment].filter(Boolean).join(" · ")}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill
                  tone={item.scopeStatus === "excluded" ? "warning" : "success"}
                >
                  {item.scopeStatus.replaceAll("_", " ")}
                </StatusPill>
                {draft && canManageScope ? (
                  <ActionForm
                    path={action(engagementId, "delete-scope-item")}
                    reset={false}
                  >
                    <input
                      type="hidden"
                      name="scopeVersionId"
                      value={draft.id}
                    />
                    <input type="hidden" name="itemId" value={item.id} />
                    <ConfirmButton
                      title="Remove scope item?"
                      description={`Remove "${item.name}" (${item.value}) from draft scope v${draft.version}?`}
                      confirmLabel="Remove item"
                      aria-label={`Remove ${item.name}`}
                    >
                      Remove
                    </ConfirmButton>
                  </ActionForm>
                ) : null}
              </div>
            </div>
            {item.exclusionReason ? (
              <p className="mt-2 text-sm text-slate-600">
                Reason: {item.exclusionReason}
              </p>
            ) : null}
            {item.testingRestrictions ? (
              <p className="mt-2 whitespace-pre-wrap text-sm text-slate-700">
                <span className="font-medium">Testing restrictions:</span>{" "}
                {item.testingRestrictions}
              </p>
            ) : null}
            {item.approvedMethods?.length ? (
              <p className="mt-2 text-sm text-slate-600">
                Approved methods: {item.approvedMethods.join(", ")}
              </p>
            ) : null}
            {draft && canManageScope ? (
              <details className="mt-3 rounded-md border p-3">
                <summary className="cursor-pointer text-sm font-medium">
                  Edit item
                </summary>
                <ActionForm
                  key={JSON.stringify(item)}
                  path={action(engagementId, "update-scope-item")}
                  reset={false}
                  className="mt-3 grid gap-3 sm:grid-cols-2"
                >
                  <input type="hidden" name="scopeVersionId" value={draft.id} />
                  <input type="hidden" name="itemId" value={item.id} />
                  <Field label="Name">
                    <input
                      className={field}
                      name="name"
                      maxLength={160}
                      defaultValue={item.name}
                      required
                    />
                  </Field>
                  <Field label="Target">
                    <input
                      className={field}
                      name="value"
                      maxLength={2000}
                      defaultValue={item.value}
                      required
                    />
                  </Field>
                  <Field label="Type">
                    <input
                      className={field}
                      name="type"
                      minLength={2}
                      maxLength={80}
                      defaultValue={item.type}
                      required
                    />
                  </Field>
                  <Field label="Environment">
                    <input
                      className={field}
                      name="environment"
                      maxLength={80}
                      defaultValue={item.environment ?? ""}
                    />
                  </Field>
                  <Field label="Scope state">
                    <select
                      className={field}
                      name="scopeStatus"
                      defaultValue={item.scopeStatus}
                    >
                      <option value="in_scope">In scope</option>
                      <option value="excluded">Excluded</option>
                    </select>
                  </Field>
                  <Field label="Exclusion reason">
                    <input
                      className={field}
                      name="exclusionReason"
                      maxLength={10000}
                      defaultValue={item.exclusionReason ?? ""}
                    />
                  </Field>
                  <Field label="Testing restrictions" wide>
                    <textarea
                      className={area}
                      name="testingRestrictions"
                      maxLength={10000}
                      defaultValue={item.testingRestrictions ?? ""}
                    />
                  </Field>
                  <Field label="Approved methods (comma-separated)" wide>
                    <input
                      className={field}
                      name="approvedMethods"
                      defaultValue={(item.approvedMethods ?? []).join(", ")}
                    />
                  </Field>
                  <Button type="submit">Save changes</Button>
                </ActionForm>
              </details>
            ) : null}
          </article>
        ))}
      </RecordList>
      {workspace.scopeVersions.length ? (
        <p className="text-xs text-slate-600">
          Version history:{" "}
          {workspace.scopeVersions
            .map((version) => `v${version.version} ${version.status}`)
            .join(" · ")}
        </p>
      ) : null}
    </Stack>
  );
}

function AssetsSection({ workspace, engagementId }: SectionProps) {
  const [search, setSearch] = useState("");
  const [criticalityFilter, setCriticalityFilter] = useState("");
  const [editingAsset, setEditingAsset] = useState<{
    id: string;
    updatedAt?: string;
  } | null>(null);
  const editingAssetId = editingAsset?.id ?? null;
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canManage = (workspace.canManageScope ?? true) && !readOnly;
  const needle = search.trim().toLowerCase();
  const hasFilter = Boolean(needle || criticalityFilter);
  const filteredAssets = hasFilter
    ? workspace.assets.filter((asset) => {
        // The row being edited stays in the list, so a filter cannot discard the edit.
        if (asset.id === editingAssetId) return true;
        if (criticalityFilter && asset.criticality !== criticalityFilter) {
          return false;
        }
        if (!needle) return true;
        return [
          asset.name,
          asset.identifier,
          asset.type,
          asset.environment ?? "",
          asset.owner ?? "",
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle);
      })
    : workspace.assets;
  return (
    <Stack>
      <SectionHeader
        title="Assets"
        description="Assets remain linked to the engagement and its versioned scope."
        state={countLabel(workspace.assets.length, "asset")}
      />
      {canManage ? (
        <ActionDetails label="Add asset" open>
          <ActionForm
            path={action(engagementId, "create-asset")}
            reset
            className="grid gap-3 sm:grid-cols-2"
          >
            <Field label="Name">
              <input className={field} name="name" maxLength={160} required />
            </Field>
            <Field label="Type">
              <input
                className={field}
                name="type"
                placeholder="Application, host, API"
                maxLength={80}
                required
              />
            </Field>
            <Field label="Identifier" wide>
              <input
                className={field}
                name="identifier"
                maxLength={2000}
                required
              />
            </Field>
            <Field label="Environment">
              <input className={field} name="environment" maxLength={80} />
            </Field>
            <Field label="Owner">
              <input className={field} name="owner" maxLength={160} />
            </Field>
            <Field label="Criticality">
              <select
                className={field}
                name="criticality"
                defaultValue="medium"
              >
                <option>low</option>
                <option>medium</option>
                <option>high</option>
                <option>critical</option>
              </select>
            </Field>
            {workspace.currentScopeItems.length ? (
              <CheckGroup
                label="Linked scope items"
                name="scopeItemIds"
                options={workspace.currentScopeItems.map((item) => ({
                  value: item.id,
                  label: `${item.name} (${item.value})`,
                }))}
              />
            ) : null}
            <Button type="submit">Add asset</Button>
          </ActionForm>
        </ActionDetails>
      ) : null}
      {workspace.assets.length ? (
        <section
          aria-label="Asset filters"
          className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
        >
          <div className="min-w-52 flex-1">
            <label
              htmlFor="asset-search-filter"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Search assets
            </label>
            <input
              id="asset-search-filter"
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Name, identifier, type, or owner"
              className={field}
            />
          </div>
          <div className="w-full sm:w-44">
            <label
              htmlFor="asset-risk-filter"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Risk level
            </label>
            <select
              id="asset-risk-filter"
              value={criticalityFilter}
              onChange={(event) => setCriticalityFilter(event.target.value)}
              className={field}
            >
              <option value="">All levels</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          {hasFilter ? (
            <>
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setSearch("");
                  setCriticalityFilter("");
                }}
              >
                Reset
              </Button>
              <p className="w-full text-xs text-slate-500">
                Showing {filteredAssets.length} of{" "}
                {countLabel(workspace.assets.length, "asset")}
              </p>
            </>
          ) : null}
        </section>
      ) : null}
      <RecordList
        empty={
          hasFilter
            ? "No assets match the active filter."
            : "No assets recorded."
        }
      >
        {filteredAssets.map((asset) => {
          const metaParts = [
            asset.environment ? asset.environment : "",
            asset.owner ? `Owner: ${asset.owner}` : "",
          ].filter(Boolean);
          const isEditing = canManage && editingAssetId === asset.id;
          const standardCriticalities = ["low", "medium", "high", "critical"];
          const customCriticality =
            asset.criticality &&
            !standardCriticalities.includes(asset.criticality)
              ? asset.criticality
              : null;
          return (
            <article key={asset.id} className="border-b p-4 last:border-b-0">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <h3 className="font-medium">{asset.name}</h3>
                  <p className="mt-1 break-all font-mono text-xs text-slate-500">
                    {asset.identifier}
                  </p>
                  {metaParts.length ? (
                    <p className="mt-1 text-xs text-slate-500">
                      {metaParts.join(" · ")}
                    </p>
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill tone="neutral">{asset.type}</StatusPill>
                  {asset.criticality ? (
                    <StatusPill
                      tone={
                        asset.criticality === "critical" ||
                        asset.criticality === "high"
                          ? "danger"
                          : "info"
                      }
                    >
                      {asset.criticality}
                    </StatusPill>
                  ) : null}
                  {canManage ? (
                    <>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        aria-label={`Edit ${asset.name}`}
                        aria-expanded={isEditing}
                        onClick={() =>
                          setEditingAsset(
                            isEditing
                              ? null
                              : { id: asset.id, updatedAt: asset.updatedAt },
                          )
                        }
                      >
                        {isEditing ? "Close" : "Edit"}
                      </Button>
                      <ActionForm
                        path={action(engagementId, "delete-asset")}
                        reset={false}
                        onDone={() => {
                          if (editingAssetId === asset.id) {
                            setEditingAsset(null);
                          }
                        }}
                      >
                        <input type="hidden" name="assetId" value={asset.id} />
                        <ConfirmButton
                          title="Remove asset?"
                          description={`Remove ${asset.name} (${asset.identifier}) from this engagement?`}
                          confirmLabel="Remove asset"
                          aria-label={`Remove ${asset.name}`}
                        >
                          Remove
                        </ConfirmButton>
                      </ActionForm>
                    </>
                  ) : null}
                </div>
              </div>
              {isEditing ? (
                <ActionForm
                  key={asset.id}
                  path={action(engagementId, "update-asset")}
                  reset={false}
                  onDone={() => setEditingAsset(null)}
                  aria-label={`Edit ${asset.name}`}
                  className="mt-4 grid gap-3 rounded-lg border bg-[var(--mist)] p-4 sm:grid-cols-2"
                >
                  <input type="hidden" name="assetId" value={asset.id} />
                  {editingAsset?.updatedAt ? (
                    <input
                      type="hidden"
                      name="expectedUpdatedAt"
                      value={editingAsset.updatedAt}
                    />
                  ) : null}
                  <Field label="Name">
                    <input
                      className={field}
                      name="name"
                      maxLength={160}
                      defaultValue={asset.name}
                      required
                    />
                  </Field>
                  <Field label="Type">
                    <input
                      className={field}
                      name="type"
                      maxLength={80}
                      defaultValue={asset.type}
                      required
                    />
                  </Field>
                  <Field label="Identifier" wide>
                    <input
                      className={field}
                      name="identifier"
                      maxLength={2000}
                      defaultValue={asset.identifier}
                      required
                    />
                  </Field>
                  <Field label="Environment">
                    <input
                      className={field}
                      name="environment"
                      maxLength={80}
                      defaultValue={asset.environment ?? ""}
                    />
                  </Field>
                  <Field label="Owner">
                    <input
                      className={field}
                      name="owner"
                      maxLength={160}
                      defaultValue={asset.owner ?? ""}
                    />
                  </Field>
                  <Field label="Criticality">
                    <select
                      className={field}
                      name="criticality"
                      defaultValue={asset.criticality ?? ""}
                    >
                      <option value="">Unspecified</option>
                      {customCriticality ? (
                        <option value={customCriticality}>
                          {customCriticality}
                        </option>
                      ) : null}
                      <option value="low">low</option>
                      <option value="medium">medium</option>
                      <option value="high">high</option>
                      <option value="critical">critical</option>
                    </select>
                  </Field>
                  <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
                    <Button type="submit" size="sm">
                      Save changes
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => setEditingAsset(null)}
                    >
                      Cancel
                    </Button>
                  </div>
                </ActionForm>
              ) : null}
            </article>
          );
        })}
      </RecordList>
    </Stack>
  );
}

function RulesSection({ workspace, engagementId, userId }: SectionProps) {
  const latest = workspace.rules[0];
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canManageScope = (workspace.canManageScope ?? true) && !readOnly;
  const canEditEngagement = (workspace.canEditEngagement ?? true) && !readOnly;
  const isAssignedMember = workspace.members.some(
    (member) => member.userId === userId,
  );
  const acknowledged = latest
    ? workspace.ruleAcknowledgements.some(
        (entry) => entry.rulesId === latest.id && entry.userId === userId,
      )
    : false;
  const showRulesAction = latest
    ? !latest.approvedAt
      ? canEditEngagement
      : acknowledged || (canManageScope && isAssignedMember)
    : false;
  return (
    <Stack>
      <SectionHeader
        title="Rules of Engagement"
        description="Structured rules are versioned, approved, and acknowledged by assigned team members."
        state={
          latest
            ? `Version ${latest.version} · ${latest.approvedAt ? "approved" : "draft"}`
            : "No rules"
        }
      />
      {latest ? (
        <article className="rounded-xl border bg-paper p-5">
          <dl className="grid gap-4 sm:grid-cols-2">
            <Item
              label="Permitted test times"
              value={latest.permittedTestTimes ?? "Not specified"}
            />
            <Item
              label="Source IP addresses"
              value={latest.sourceIpAddresses.join(", ") || "None"}
            />
            <Item
              label="Approved tooling"
              value={latest.approvedTooling.join(", ") || "None"}
            />
            <Item
              label="Prohibited techniques"
              value={latest.prohibitedTechniques.join(", ") || "None"}
            />
            <Item
              label="Stop-testing procedure"
              value={latest.stopTestingProcedure ?? "Not specified"}
            />
            <Item
              label="Escalation procedure"
              value={latest.escalationProcedure ?? "Not specified"}
            />
            <Item
              label="Evidence handling"
              value={latest.evidenceHandling ?? "Not specified"}
            />
            <Item
              label="Data destruction"
              value={latest.dataDestruction ?? "Not specified"}
            />
          </dl>
          {showRulesAction ? (
            <div className="mt-4 flex flex-wrap gap-2">
              {!latest.approvedAt ? (
                <ActionForm path={action(engagementId, "approve-rules")}>
                  <input type="hidden" name="rulesId" value={latest.id} />
                  <Button type="submit">Approve rules</Button>
                </ActionForm>
              ) : !acknowledged ? (
                <ActionForm path={action(engagementId, "acknowledge-rules")}>
                  <input type="hidden" name="rulesId" value={latest.id} />
                  <Button type="submit">Acknowledge rules</Button>
                </ActionForm>
              ) : (
                <StatusPill tone="success">Acknowledged</StatusPill>
              )}
            </div>
          ) : null}
        </article>
      ) : null}
      {(latest?.approvedAt || !latest) && canManageScope ? (
        <ActionDetails
          label={latest ? "Create new version" : "Create rules"}
          open={!latest}
        >
          <ActionForm
            path={action(engagementId, "create-rules-version")}
            preserveOnAuthError
            warnUnsaved
            className="grid gap-3 sm:grid-cols-2"
          >
            <Field label="Permitted test times" wide>
              <input
                className={field}
                name="permittedTestTimes"
                maxLength={10000}
              />
            </Field>
            <Field label="Source IP addresses">
              <textarea className={area} name="sourceIpAddresses" rows={3} />
            </Field>
            <Field label="Approved tooling">
              <textarea className={area} name="approvedTooling" rows={3} />
            </Field>
            <Field label="Prohibited techniques" wide>
              <textarea className={area} name="prohibitedTechniques" rows={3} />
            </Field>
            <Field label="Stop-testing procedure" wide>
              <textarea
                className={area}
                name="stopTestingProcedure"
                rows={3}
                maxLength={10000}
                required
              />
            </Field>
            <Field label="Escalation procedure" wide>
              <textarea
                className={area}
                name="escalationProcedure"
                rows={3}
                maxLength={10000}
                required
              />
            </Field>
            <Field label="Evidence handling" wide>
              <textarea
                className={area}
                name="evidenceHandling"
                rows={3}
                maxLength={10000}
                required
              />
            </Field>
            <Field label="Data destruction" wide>
              <textarea
                className={area}
                name="dataDestruction"
                rows={3}
                maxLength={10000}
                required
              />
            </Field>
            <Button type="submit">Save draft version</Button>
          </ActionForm>
        </ActionDetails>
      ) : null}
    </Stack>
  );
}

function TeamSection({ workspace, engagementId }: SectionProps) {
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canManage = (workspace.canManageMembers ?? true) && !readOnly;
  const assignedUserIds = new Set(
    workspace.members.map((member) => member.userId),
  );
  return (
    <Stack>
      <SectionHeader
        title="Team assignments"
        description="Only active organisation members can receive engagement-level roles."
        state={`${workspace.members.length} assigned`}
      />
      {canManage ? (
        <ActionDetails label="Assign team member" open>
          <ActionForm
            path={action(engagementId, "assign-engagement-member")}
            className="grid gap-3 sm:grid-cols-2"
          >
            <Field label="Organisation member">
              <select className={field} name="userId" required>
                <option value="">Select a member</option>
                {workspace.availableMembers.map((member) => (
                  <option key={member.userId} value={member.userId}>
                    {member.name} ({member.email})
                    {assignedUserIds.has(member.userId) ? " · assigned" : ""}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Engagement role">
              <select className={field} name="role" defaultValue="consultant">
                <option value="engagement_manager">Engagement manager</option>
                <option value="lead_consultant">Lead consultant</option>
                <option value="consultant">Consultant</option>
                <option value="reviewer">Reviewer</option>
                <option value="read_only">Read only</option>
              </select>
            </Field>
            <Button type="submit" disabled={!workspace.availableMembers.length}>
              Assign member
            </Button>
            {!workspace.availableMembers.length ? (
              <p className="text-sm text-slate-500 sm:col-span-2">
                No active organisation members are available.
              </p>
            ) : null}
          </ActionForm>
        </ActionDetails>
      ) : null}
      <RecordList empty="No team members assigned.">
        {workspace.members.map((member) => (
          <article
            key={member.id}
            className="flex flex-wrap items-center justify-between gap-3 border-b p-4 last:border-b-0"
          >
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-medium">{member.name}</h3>
                <StatusPill tone="info">
                  {member.role.replaceAll("_", " ")}
                </StatusPill>
              </div>
              <p className="text-xs text-slate-500">{member.email}</p>
            </div>
            {canManage ? (
              <div className="flex flex-wrap items-center gap-2">
                <ActionForm
                  key={`${member.id}:${member.role}`}
                  path={action(engagementId, "assign-engagement-member")}
                  reset={false}
                  className="flex items-center gap-2"
                >
                  <input type="hidden" name="userId" value={member.userId} />
                  <select
                    name="role"
                    aria-label={`Role for ${member.name}`}
                    defaultValue={member.role}
                    className="h-9 rounded-md border bg-paper px-2.5 text-xs"
                  >
                    <option value="engagement_manager">
                      Engagement manager
                    </option>
                    <option value="lead_consultant">Lead consultant</option>
                    <option value="consultant">Consultant</option>
                    <option value="reviewer">Reviewer</option>
                    <option value="read_only">Read only</option>
                  </select>
                  <Button type="submit" size="sm" variant="secondary">
                    Update
                  </Button>
                </ActionForm>
                <ActionForm
                  path={action(engagementId, "remove-engagement-member")}
                  reset={false}
                >
                  <input type="hidden" name="userId" value={member.userId} />
                  <ConfirmButton
                    title="Remove team member?"
                    description={`Removing ${member.name} revokes their engagement-level access to this workspace.`}
                    confirmLabel="Remove member"
                    aria-label={`Remove ${member.name}`}
                  >
                    Remove
                  </ConfirmButton>
                </ActionForm>
              </div>
            ) : null}
          </article>
        ))}
      </RecordList>
    </Stack>
  );
}

function contentText(content: Record<string, unknown> | null | undefined) {
  if (!content) return "";
  return typeof content.text === "string"
    ? content.text
    : JSON.stringify(content);
}

function NotesSection({
  workspace,
  engagementId,
  userId,
  timeZone,
}: SectionProps) {
  const [search, setSearch] = useState("");
  const [kindFilter, setKindFilter] = useState("");
  const [visibilityFilter, setVisibilityFilter] = useState("");
  const [editingNoteId, setEditingNoteId] = useState<string | null>(null);
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canWrite = (workspace.canManageScope ?? true) && !readOnly;
  const canEditEngagement = Boolean(workspace.canEditEngagement);
  const canApproveFindings = Boolean(workspace.canApproveFindings);
  const memberNames = namesOf(workspace);
  const needle = search.trim().toLowerCase();
  const hasFilter = Boolean(needle || kindFilter || visibilityFilter);
  const filteredNotes = hasFilter
    ? workspace.notes.filter((note) => {
        // The row being edited stays in the list, so a filter cannot discard the edit.
        if (note.id === editingNoteId) return true;
        if (kindFilter && note.kind !== kindFilter) return false;
        if (visibilityFilter && note.visibility !== visibilityFilter) {
          return false;
        }
        if (!needle) return true;
        return `${note.title} ${contentText(note.content)}`
          .toLowerCase()
          .includes(needle);
      })
    : workspace.notes;
  return (
    <Stack>
      <SectionHeader
        title="Notes and testing journal"
        description="Internal working notes and client-visible updates are stored separately by visibility."
        state={countLabel(workspace.notes.length, "entry", "entries")}
      />
      {canWrite ? (
        <ActionDetails label="Add note or journal entry" open>
          <ActionForm
            path={action(engagementId, "create-workspace-note")}
            reset
            preserveOnAuthError
            warnUnsaved
            className="grid gap-3 sm:grid-cols-2"
          >
            <Field label="Type">
              <select className={field} name="kind">
                <option value="note">Note</option>
                <option value="testing_journal">Testing journal</option>
              </select>
            </Field>
            <Field label="Visibility">
              <select className={field} name="visibility">
                <option value="private">Private</option>
                <option value="team">Team</option>
                {workspace.canApproveFindings === false ? null : (
                  <option value="client">Client visible</option>
                )}
              </select>
            </Field>
            <Field label="Title" wide>
              <input className={field} name="title" maxLength={200} required />
            </Field>
            <Field label="Content" wide>
              <textarea
                className={area}
                name="body"
                rows={5}
                maxLength={10000}
                required
              />
            </Field>
            {workspace.assets.length ? (
              <CheckGroup
                label="Linked assets"
                name="assetIds"
                options={workspace.assets.map((asset) => ({
                  value: asset.id,
                  label: asset.name,
                }))}
              />
            ) : null}
            <Button type="submit">Save entry</Button>
          </ActionForm>
        </ActionDetails>
      ) : null}
      {workspace.notes.length ? (
        <section
          aria-label="Note filters"
          className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
        >
          <div className="min-w-52 flex-1">
            <label
              htmlFor="note-search-filter"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Search notes
            </label>
            <input
              id="note-search-filter"
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Title or content"
              className={field}
            />
          </div>
          <div className="w-full sm:w-44">
            <label
              htmlFor="note-kind-filter"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Entry kind
            </label>
            <select
              id="note-kind-filter"
              value={kindFilter}
              onChange={(event) => setKindFilter(event.target.value)}
              className={field}
            >
              <option value="">All kinds</option>
              <option value="note">Note</option>
              <option value="testing_journal">Testing journal</option>
            </select>
          </div>
          <div className="w-full sm:w-44">
            <label
              htmlFor="note-audience-filter"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Audience
            </label>
            <select
              id="note-audience-filter"
              value={visibilityFilter}
              onChange={(event) => setVisibilityFilter(event.target.value)}
              className={field}
            >
              <option value="">All audiences</option>
              <option value="private">Private</option>
              <option value="team">Team</option>
              <option value="client">Client visible</option>
            </select>
          </div>
          {hasFilter ? (
            <>
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setSearch("");
                  setKindFilter("");
                  setVisibilityFilter("");
                }}
              >
                Reset
              </Button>
              <p className="w-full text-xs text-slate-500">
                Showing {filteredNotes.length} of{" "}
                {countLabel(workspace.notes.length, "entry", "entries")}
              </p>
            </>
          ) : null}
        </section>
      ) : null}
      <RecordList
        empty={
          hasFilter
            ? "No notes match the active filter."
            : "No notes or journal entries."
        }
      >
        {filteredNotes.map((note) => {
          const isAuthor = Boolean(note.authorId) && note.authorId === userId;
          const canManageNote =
            canWrite &&
            (note.visibility === "private"
              ? isAuthor
              : (isAuthor || canEditEngagement) &&
                (note.visibility !== "client" || canApproveFindings));
          const isEditing = canManageNote && editingNoteId === note.id;
          const authorName = note.authorId
            ? memberNames.get(note.authorId)
            : undefined;
          const metaParts = [
            authorName ?? "",
            note.updatedAt ? formatDateTime(note.updatedAt, timeZone) : "",
          ].filter(Boolean);
          return (
            <article key={note.id} className="border-b p-4 last:border-b-0">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="font-medium">{note.title}</h3>
                  {metaParts.length ? (
                    <p className="mt-0.5 text-xs text-slate-500">
                      {metaParts.join(" · ")}
                    </p>
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill tone="neutral">
                    {note.kind.replaceAll("_", " ")}
                  </StatusPill>
                  <StatusPill
                    tone={note.visibility === "client" ? "info" : "neutral"}
                  >
                    {note.visibility}
                  </StatusPill>
                  {canManageNote ? (
                    <>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        aria-label={`Edit ${note.title}`}
                        aria-expanded={isEditing}
                        onClick={() =>
                          setEditingNoteId(isEditing ? null : note.id)
                        }
                      >
                        {isEditing ? "Close" : "Edit"}
                      </Button>
                      <ActionForm
                        path={action(engagementId, "delete-workspace-note")}
                        reset={false}
                        onDone={() => {
                          if (editingNoteId === note.id) setEditingNoteId(null);
                        }}
                      >
                        <input type="hidden" name="noteId" value={note.id} />
                        <ConfirmButton
                          title="Remove note?"
                          description={`Remove "${note.title}" from this engagement?`}
                          confirmLabel="Remove note"
                          aria-label={`Remove ${note.title}`}
                        >
                          Remove
                        </ConfirmButton>
                      </ActionForm>
                    </>
                  ) : null}
                </div>
              </div>
              <p className="mt-2 whitespace-pre-wrap text-sm text-slate-600">
                {contentText(note.content)}
              </p>
              {isEditing ? (
                <ActionForm
                  key={`${note.id}:${note.title}:${note.kind}:${note.visibility}:${contentText(note.content)}`}
                  path={action(engagementId, "update-workspace-note")}
                  reset={false}
                  preserveOnAuthError
                  warnUnsaved
                  onDone={() => setEditingNoteId(null)}
                  aria-label={`Edit ${note.title}`}
                  className="mt-4 grid gap-3 rounded-lg border bg-[var(--mist)] p-4 sm:grid-cols-2"
                >
                  <input type="hidden" name="noteId" value={note.id} />
                  <Field label="Type">
                    <select
                      className={field}
                      name="kind"
                      defaultValue={note.kind}
                    >
                      <option value="note">Note</option>
                      <option value="testing_journal">Testing journal</option>
                    </select>
                  </Field>
                  <Field label="Visibility">
                    <select
                      className={field}
                      name="visibility"
                      defaultValue={note.visibility}
                    >
                      <option value="private">Private</option>
                      <option value="team">Team</option>
                      {canApproveFindings || note.visibility === "client" ? (
                        <option value="client">Client visible</option>
                      ) : null}
                    </select>
                  </Field>
                  <Field label="Title" wide>
                    <input
                      className={field}
                      name="title"
                      maxLength={200}
                      defaultValue={note.title}
                      required
                    />
                  </Field>
                  <Field label="Content" wide>
                    <textarea
                      className={area}
                      name="body"
                      rows={4}
                      maxLength={10000}
                      defaultValue={contentText(note.content)}
                      required
                    />
                  </Field>
                  <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
                    <Button type="submit" size="sm">
                      Save changes
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => setEditingNoteId(null)}
                    >
                      Cancel
                    </Button>
                  </div>
                </ActionForm>
              ) : null}
            </article>
          );
        })}
      </RecordList>
    </Stack>
  );
}

const DETECTION_STATUS_OPTIONS = [
  { value: "", label: "Not recorded" },
  { value: "detected", label: "Detected" },
  { value: "alerted", label: "Alerted" },
  { value: "blocked", label: "Blocked" },
  { value: "missed", label: "Missed" },
  { value: "not_tested", label: "Not tested" },
] as const;

function detectionTone(status: string) {
  if (status === "blocked") return "success" as const;
  if (status === "detected" || status === "alerted") return "warning" as const;
  if (status === "missed") return "danger" as const;
  return "neutral" as const;
}

const noValue = "__none__";

/** One way to narrow the log, offering the values the entries hold. */
function TimelineValueFilter({
  label,
  id,
  values,
  value,
  onChange,
}: {
  label: string;
  id: string;
  values: string[];
  value: string;
  onChange: (value: string) => void;
}) {
  const known = [...new Map(values.map((v) => [v.toLowerCase(), v])).values()]
    .filter(Boolean)
    .sort((a, b) => a.localeCompare(b, "en-AU", { numeric: true }));
  return (
    <div className="w-full sm:w-44">
      <label
        htmlFor={id}
        className="mb-1 block text-xs font-medium text-slate-600"
      >
        {label}
      </label>
      <select
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className={field}
      >
        <option value="">All</option>
        {known.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
        {values.some((v) => !v) ? (
          <option value={noValue}>Not recorded</option>
        ) : null}
      </select>
    </div>
  );
}

function TimelineFields({
  entry,
  evidenceOptions,
  canShare,
  timeZone,
}: {
  entry?: TimelineEvent;
  evidenceOptions: LinkOption[];
  canShare: boolean;
  timeZone: string;
}) {
  const linked = new Set(entry?.evidence?.map((file) => file.id));
  const hasOplog = Boolean(
    entry?.endedAt ||
    entry?.operator ||
    entry?.sourceHost ||
    entry?.destinationHost ||
    entry?.tool ||
    entry?.commandOutput ||
    entry?.detectionStatus ||
    entry?.detectionNotes ||
    entry?.timeToDetectSeconds != null,
  );
  return (
    <>
      <Field label="Occurred at">
        <input
          className={field}
          name="occurredAt"
          type="datetime-local"
          defaultValue={toDateTimeLocalValue(
            entry?.occurredAt ?? null,
            timeZone,
          )}
          required
        />
      </Field>
      <Field label="Phase">
        <input
          className={field}
          name="phase"
          maxLength={120}
          defaultValue={entry?.phase}
          required
        />
      </Field>
      <Field label="Description" wide>
        <textarea
          className={area}
          name="description"
          rows={4}
          maxLength={20000}
          defaultValue={entry?.description}
          required
        />
      </Field>
      <Field label="Commands" wide>
        <textarea
          className={area}
          name="commands"
          rows={3}
          maxLength={20000}
          defaultValue={entry?.commands ?? ""}
        />
      </Field>
      <Field label="ATT&CK IDs" wide>
        <input
          className={field}
          name="attackMappings"
          maxLength={2000}
          placeholder="T1566, T1566.001"
          defaultValue={entry?.attackMappings.join(", ")}
        />
      </Field>
      <details
        open={hasOplog}
        className="rounded-lg border bg-[var(--mist)] p-3 sm:col-span-2"
      >
        <summary className="cursor-pointer text-sm font-medium text-slate-700">
          Red-team oplog and detection details
        </summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <Field label="Operator">
            <input
              className={field}
              name="operator"
              maxLength={120}
              placeholder="Operator handle or name"
              defaultValue={entry?.operator ?? ""}
            />
          </Field>
          <Field label="End time">
            <input
              className={field}
              name="endedAt"
              type="datetime-local"
              defaultValue={toDateTimeLocalValue(
                entry?.endedAt ?? null,
                timeZone,
              )}
            />
          </Field>
          <Field label="Source host or IP">
            <input
              className={field}
              name="sourceHost"
              maxLength={240}
              placeholder="203.0.113.10 or redirector-01"
              defaultValue={entry?.sourceHost ?? ""}
            />
          </Field>
          <Field label="Destination host or IP">
            <input
              className={field}
              name="destinationHost"
              maxLength={240}
              placeholder="dc01.corp.local"
              defaultValue={entry?.destinationHost ?? ""}
            />
          </Field>
          <Field label="Tool">
            <input
              className={field}
              name="tool"
              maxLength={120}
              placeholder="Sliver, Impacket, BloodHound"
              defaultValue={entry?.tool ?? ""}
            />
          </Field>
          <Field label="Detection outcome">
            <select
              className={field}
              name="detectionStatus"
              defaultValue={entry?.detectionStatus ?? ""}
            >
              {DETECTION_STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Time to detect (seconds)">
            <input
              className={field}
              name="timeToDetectSeconds"
              type="number"
              min={0}
              max={315360000}
              step={1}
              placeholder="e.g. 120"
              defaultValue={
                entry?.timeToDetectSeconds != null
                  ? String(entry.timeToDetectSeconds)
                  : ""
              }
            />
          </Field>
          <Field label="Command output" wide>
            <textarea
              className={area}
              name="commandOutput"
              rows={3}
              maxLength={20000}
              defaultValue={entry?.commandOutput ?? ""}
            />
          </Field>
          <Field label="Detection notes" wide>
            <textarea
              className={area}
              name="detectionNotes"
              rows={2}
              maxLength={20000}
              placeholder="SIEM alert ID, EDR telemetry, or analyst response"
              defaultValue={entry?.detectionNotes ?? ""}
            />
          </Field>
        </div>
      </details>
      {evidenceOptions.length ? (
        <>
          <input type="hidden" name="evidenceLinks" value="1" />
          <CheckGroup
            label="Evidence and recordings"
            name="evidenceIds"
            options={evidenceOptions.map((option) => ({
              value: option.id,
              label: option.label,
              checked: linked.has(option.id),
            }))}
          />
        </>
      ) : (
        <p className="text-xs text-slate-500 sm:col-span-2">
          To link a screenshot or recording, upload it under Evidence first.
        </p>
      )}
      {entry?.unavailableEvidence ? (
        <p className="text-xs text-slate-600 sm:col-span-2">
          {countLabel(entry.unavailableEvidence, "other linked file")} you
          can&apos;t open will stay linked.
        </p>
      ) : null}
      {canShare ? (
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            name="clientVisible"
            defaultChecked={entry?.clientVisible}
          />
          Client visible
        </label>
      ) : null}
    </>
  );
}

/**
 * The version this form was opened with. A background refresh does not replace
 * it, so saving over somebody else's correction is refused.
 */
function OpenedVersion({ version }: { version?: number }) {
  const [opened] = useState(version);
  return opened ? (
    <input type="hidden" name="expectedVersion" value={opened} />
  ) : null;
}

function TimelineSection({
  workspace,
  engagementId,
  userId,
  timeZone,
}: SectionProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [visibilityFilter, setVisibilityFilter] = useState<
    "" | "client" | "internal"
  >("");
  const [detectionFilter, setDetectionFilter] = useState("");
  const [operatorFilter, setOperatorFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [destinationFilter, setDestinationFilter] = useState("");
  const [toolFilter, setToolFilter] = useState("");
  const [view, setView] = useState<"log" | "deconfliction" | "detection">(
    "log",
  );
  const [importCsv, setImportCsv] = useState("");
  const [importSummary, setImportSummary] = useState("");
  const [importFileError, setImportFileError] = useState("");
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canWrite = (workspace.canManageScope ?? true) && !readOnly;
  const canEditEngagement = Boolean(workspace.canEditEngagement);
  const canApproveFindings = Boolean(workspace.canApproveFindings);
  const memberNames = namesOf(workspace);
  const evidenceOptions = workspace.evidenceOptions ?? [];
  const operatorOf = (entry: TimelineEvent) =>
    (
      entry.operator ||
      (entry.consultantId && memberNames.get(entry.consultantId)) ||
      ""
    ).trim();
  const valueFilters = [
    {
      label: "Operator",
      value: operatorFilter,
      set: setOperatorFilter,
      of: operatorOf,
    },
    {
      label: "Source host",
      value: sourceFilter,
      set: setSourceFilter,
      of: (entry: TimelineEvent) => (entry.sourceHost ?? "").trim(),
    },
    {
      label: "Destination host",
      value: destinationFilter,
      set: setDestinationFilter,
      of: (entry: TimelineEvent) => (entry.destinationHost ?? "").trim(),
    },
    {
      label: "Tool used",
      value: toolFilter,
      set: setToolFilter,
      of: (entry: TimelineEvent) => (entry.tool ?? "").trim(),
    },
  ];
  const needle = search.trim().toLowerCase();
  const hasFilter = Boolean(
    needle ||
    visibilityFilter ||
    detectionFilter ||
    valueFilters.some((filter) => filter.value),
  );
  const filteredTimeline = hasFilter
    ? workspace.timeline.filter((entry) => {
        if (entry.id === editingId) return true;
        if (visibilityFilter === "client" && !entry.clientVisible) return false;
        if (visibilityFilter === "internal" && entry.clientVisible) {
          return false;
        }
        if (
          detectionFilter &&
          (entry.detectionStatus || noValue) !== detectionFilter
        ) {
          return false;
        }
        for (const filter of valueFilters) {
          if (!filter.value) continue;
          const wanted = filter.value === noValue ? "" : filter.value;
          if (filter.of(entry).toLowerCase() !== wanted.toLowerCase()) {
            return false;
          }
        }
        if (!needle) return true;
        return [
          entry.phase,
          operatorOf(entry),
          ...(entry.evidence ?? []).map((file) => file.filename),
          entry.sourceHost ?? "",
          entry.destinationHost ?? "",
          entry.tool ?? "",
          entry.description,
          entry.commands ?? "",
          entry.commandOutput ?? "",
          entry.detectionStatus ?? "",
          entry.detectionNotes ?? "",
          ...entry.attackMappings,
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle);
      })
    : workspace.timeline;
  return (
    <Stack>
      <SectionHeader
        title="Attack timeline"
        description="Timestamped testing activity and red-team oplog preserving commands, hosts, tools, detections, and client visibility."
        state={countLabel(workspace.timeline.length, "event")}
        actions={
          workspace.timeline.length ? (
            <Button asChild size="sm" variant="secondary">
              <a
                href={`/api/app/engagements/engagements/${encodeURIComponent(engagementId)}/oplog.csv`}
              >
                <Download className="size-4" />
                Download oplog CSV
              </a>
            </Button>
          ) : undefined
        }
      />
      <div role="group" aria-label="Timeline view" className="flex gap-2">
        {(
          [
            ["log", "Log"],
            ["deconfliction", "Deconfliction"],
            ["detection", "Detection"],
          ] as const
        ).map(([value, label]) => (
          <Button
            key={value}
            type="button"
            size="sm"
            variant={view === value ? "primary" : "secondary"}
            aria-pressed={view === value}
            onClick={() => setView(value)}
          >
            {label}
          </Button>
        ))}
      </div>
      {view === "deconfliction" ? (
        <Deconfliction
          timeline={workspace.timeline}
          engagementId={engagementId}
          timeZone={timeZone}
          operatorOf={operatorOf}
        />
      ) : null}
      {view === "detection" ? (
        <Detection summary={workspace.detection} />
      ) : null}
      {/* Hidden, not removed, so a half-written entry survives the switch. */}
      <div hidden={view !== "log"} className="space-y-5 [&[hidden]]:hidden">
        <AttackChain timeline={workspace.timeline} />
        {canWrite ? (
          <ActionDetails label="Add timeline event" open>
            <ActionForm
              path={action(engagementId, "create-timeline-entry")}
              reset
              preserveOnAuthError
              warnUnsaved
              className="grid gap-3 sm:grid-cols-2"
            >
              <TimelineFields
                evidenceOptions={evidenceOptions}
                canShare={workspace.canApproveFindings !== false}
                timeZone={timeZone}
              />
              <Button type="submit">Add event</Button>
            </ActionForm>
          </ActionDetails>
        ) : null}
        {canWrite ? (
          <ActionDetails label="Import oplog CSV">
            <ActionForm
              path={action(engagementId, "import-oplog")}
              reset={false}
              onDone={(data) => {
                const summary = data as
                  | { imported?: number; skipped?: number; format?: string }
                  | undefined;
                const imported = summary?.imported ?? 0;
                const skipped = summary?.skipped ?? 0;
                const format = summary?.format ?? "csv";
                setImportCsv("");
                setImportFileError("");
                setImportSummary(
                  `Imported ${countLabel(imported, "event")} (${format} format${skipped ? `, ${skipped} blank skipped` : ""}).`,
                );
              }}
              className="grid gap-3"
            >
              <p className="text-xs text-slate-600">
                Supports DingoDocs oplog CSV and Ghostwriter oplog CSV exports.
                Imported entries start as internal only.
              </p>
              <Field label="Choose CSV file (optional)">
                <input
                  type="file"
                  accept=".csv,text/csv"
                  className="block w-full text-xs text-slate-600 file:mr-3 file:rounded-md file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-700"
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    if (!file) return;
                    setImportFileError("");
                    setImportSummary("");
                    file
                      .text()
                      .then((text) => setImportCsv(text))
                      .catch(() =>
                        setImportFileError(
                          "Could not read the selected CSV file.",
                        ),
                      );
                  }}
                />
              </Field>
              <Field label="Oplog CSV content">
                <textarea
                  className={area}
                  name="csv"
                  rows={5}
                  value={importCsv}
                  onChange={(event) => setImportCsv(event.target.value)}
                  placeholder="start_date,end_date,source_ip,dest_ip,tool,command,description,output,operator_name,tags"
                  required
                />
              </Field>
              {importFileError ? (
                <p role="alert" className="text-xs text-red-700">
                  {importFileError}
                </p>
              ) : null}
              {importSummary ? (
                <p
                  role="status"
                  className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800"
                >
                  {importSummary}
                </p>
              ) : null}
              <Button type="submit" size="sm" className="w-fit">
                Import oplog CSV
              </Button>
            </ActionForm>
          </ActionDetails>
        ) : null}
        {workspace.timeline.length ? (
          <section
            aria-label="Timeline filters"
            className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
          >
            <div className="min-w-52 flex-1">
              <label
                htmlFor="timeline-search-filter"
                className="mb-1 block text-xs font-medium text-slate-600"
              >
                Search timeline
              </label>
              <input
                id="timeline-search-filter"
                type="search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Phase, operator, host, tool, command, or ATT&CK ID"
                className={field}
              />
            </div>
            <div className="w-full sm:w-44">
              <label
                htmlFor="timeline-audience-filter"
                className="mb-1 block text-xs font-medium text-slate-600"
              >
                Audience
              </label>
              <select
                id="timeline-audience-filter"
                value={visibilityFilter}
                onChange={(event) =>
                  setVisibilityFilter(
                    event.target.value as "" | "client" | "internal",
                  )
                }
                className={field}
              >
                <option value="">All events</option>
                <option value="client">Client visible</option>
                <option value="internal">Internal only</option>
              </select>
            </div>
            <div className="w-full sm:w-44">
              <label
                htmlFor="timeline-detection-filter"
                className="mb-1 block text-xs font-medium text-slate-600"
              >
                Detection
              </label>
              <select
                id="timeline-detection-filter"
                value={detectionFilter}
                onChange={(event) => setDetectionFilter(event.target.value)}
                className={field}
              >
                <option value="">All outcomes</option>
                {DETECTION_STATUS_OPTIONS.filter((opt) => opt.value !== "").map(
                  (opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ),
                )}
                <option value={noValue}>Not recorded</option>
              </select>
            </div>
            {valueFilters.map((filter) => (
              <TimelineValueFilter
                key={filter.label}
                label={filter.label}
                id={`timeline-${filter.label.toLowerCase().replaceAll(" ", "-")}-filter`}
                values={workspace.timeline.map(filter.of)}
                value={filter.value}
                onChange={filter.set}
              />
            ))}
            {hasFilter ? (
              <>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setSearch("");
                    setVisibilityFilter("");
                    setDetectionFilter("");
                    for (const filter of valueFilters) filter.set("");
                  }}
                >
                  Reset
                </Button>
                <p className="w-full text-xs text-slate-500">
                  Showing {filteredTimeline.length} of{" "}
                  {countLabel(workspace.timeline.length, "event")}
                </p>
              </>
            ) : null}
          </section>
        ) : null}
        <RecordList
          empty={
            hasFilter
              ? "No timeline events match the active filter."
              : "No timeline events."
          }
        >
          {filteredTimeline.map((entry) => {
            const isAuthor =
              Boolean(entry.consultantId) && entry.consultantId === userId;
            const canDelete =
              canWrite &&
              (isAuthor || canEditEngagement) &&
              (!entry.clientVisible || canApproveFindings);
            return (
              <article key={entry.id} className="border-b p-4 last:border-b-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-medium">{entry.phase}</h3>
                    {entry.clientVisible ? (
                      <StatusPill tone="info">client visible</StatusPill>
                    ) : null}
                    {entry.detectionStatus ? (
                      <StatusPill tone={detectionTone(entry.detectionStatus)}>
                        {entry.detectionStatus.replaceAll("_", " ")}
                        {entry.timeToDetectSeconds != null
                          ? ` (${entry.timeToDetectSeconds}s)`
                          : ""}
                      </StatusPill>
                    ) : null}
                    {entry.rulesCheck?.source === "unlisted" ? (
                      <StatusPill tone="warning">
                        unlisted RoE source
                      </StatusPill>
                    ) : null}
                    {entry.rulesCheck?.time === "outside" ? (
                      <StatusPill tone="warning">
                        outside permitted times
                      </StatusPill>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <time className="text-xs text-slate-500">
                      {formatDateTime(entry.occurredAt, timeZone)}
                      {entry.endedAt
                        ? ` to ${formatDateTime(entry.endedAt, timeZone)}`
                        : ""}
                      {operatorOf(entry) ? ` · ${operatorOf(entry)}` : ""}
                    </time>
                    {canDelete ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        aria-label={`Edit ${entry.phase} event`}
                        aria-expanded={editingId === entry.id}
                        onClick={() =>
                          setEditingId(editingId === entry.id ? null : entry.id)
                        }
                      >
                        {editingId === entry.id ? "Close" : "Edit"}
                      </Button>
                    ) : null}
                    {canDelete ? (
                      <ActionForm
                        path={action(engagementId, "delete-timeline-entry")}
                        reset={false}
                      >
                        <input type="hidden" name="entryId" value={entry.id} />
                        <ConfirmButton
                          title="Remove timeline event?"
                          description={`Remove "${entry.phase}" from the attack timeline?`}
                          confirmLabel="Remove event"
                          aria-label={`Remove ${entry.phase} event`}
                        >
                          Remove
                        </ConfirmButton>
                      </ActionForm>
                    ) : null}
                  </div>
                </div>
                {entry.tool || entry.sourceHost || entry.destinationHost ? (
                  <p className="mt-1 font-mono text-xs text-slate-500">
                    {[
                      entry.tool ? `tool: ${entry.tool}` : "",
                      entry.sourceHost || entry.destinationHost
                        ? `${entry.sourceHost || "?"} -> ${entry.destinationHost || "?"}`
                        : "",
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </p>
                ) : null}
                <p className="mt-2 whitespace-pre-wrap text-sm text-slate-600">
                  {entry.description}
                </p>
                {entry.attackMappings.length ? (
                  <div className="mt-2 flex flex-wrap gap-2">
                    {entry.attackMappings.map((mapping, index) => (
                      <StatusPill key={`${mapping}-${index}`} tone="neutral">
                        {mapping}
                      </StatusPill>
                    ))}
                  </div>
                ) : null}
                {entry.commands ? (
                  <pre className="mt-2 overflow-x-auto rounded-md bg-slate-950 p-3 text-xs text-white">
                    {entry.commands}
                  </pre>
                ) : null}
                {entry.commandOutput ? (
                  <details className="mt-2 rounded-md border bg-[var(--mist)] p-2 text-xs">
                    <summary className="cursor-pointer font-medium text-slate-700">
                      Command output
                    </summary>
                    <pre className="mt-2 overflow-x-auto whitespace-pre-wrap font-mono text-xs text-slate-800">
                      {entry.commandOutput}
                    </pre>
                  </details>
                ) : null}
                {entry.detectionNotes ? (
                  <p className="mt-2 rounded-md border border-slate-200 bg-[var(--mist)] p-2 text-xs text-slate-700">
                    <span className="font-medium">Detection notes:</span>{" "}
                    {entry.detectionNotes}
                  </p>
                ) : null}
                {entry.evidence?.length || entry.unavailableEvidence ? (
                  <div className="mt-2 text-xs text-slate-700">
                    <span className="font-medium">Evidence:</span>
                    <ul className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
                      {entry.evidence?.map((file) => (
                        <li key={file.id} className="wrap-anywhere">
                          <a
                            className="inline-flex min-h-6 items-center text-[var(--harbour-700)] underline"
                            href={`/api/v1/evidence/${encodeURIComponent(file.id)}/preview`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {file.filename}
                          </a>
                        </li>
                      ))}
                      {entry.unavailableEvidence ? (
                        <li>
                          {countLabel(entry.unavailableEvidence, "linked file")}{" "}
                          not available to you
                        </li>
                      ) : null}
                    </ul>
                  </div>
                ) : null}
                {canDelete && editingId === entry.id ? (
                  <ActionForm
                    path={action(engagementId, "update-timeline-entry")}
                    reset={false}
                    preserveOnAuthError
                    warnUnsaved
                    onDone={() => setEditingId(null)}
                    aria-label={`Edit ${entry.phase} event`}
                    className="mt-4 grid gap-3 rounded-lg border bg-[var(--mist)] p-4 sm:grid-cols-2"
                  >
                    <input type="hidden" name="entryId" value={entry.id} />
                    <OpenedVersion version={entry.version} />
                    <TimelineFields
                      entry={entry}
                      evidenceOptions={evidenceOptions}
                      canShare={canApproveFindings}
                      timeZone={timeZone}
                    />
                    <Button type="submit" size="sm" className="sm:w-fit">
                      Save changes
                    </Button>
                  </ActionForm>
                ) : null}
              </article>
            );
          })}
        </RecordList>
      </div>
    </Stack>
  );
}

function toDateTimeLocalValue(iso: string | null, timeZone: string): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  try {
    const parts = new Intl.DateTimeFormat("en-GB", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    }).formatToParts(date);
    const get = (type: string) =>
      parts.find((part) => part.type === type)?.value ?? "";
    const year = get("year");
    const month = get("month");
    const day = get("day");
    const hour = get("hour");
    const minute = get("minute");
    if (year && month && day && hour && minute) {
      return `${year}-${month}-${day}T${hour}:${minute}`;
    }
  } catch {
    // Fall back to UTC slice when timeZone is unsupported.
  }
  return date.toISOString().slice(0, 16);
}

function TasksSection({
  workspace,
  engagementId,
  timeZone,
  userId,
}: SectionProps) {
  const [search, setSearch] = useState("");
  const [stateFilter, setStateFilter] = useState("");
  const [urgencyFilter, setUrgencyFilter] = useState("");
  const [ownerFilter, setOwnerFilter] = useState("");
  const [editingTaskId, setEditingTaskId] = useState<string | null>(null);
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canCreate = (workspace.canManageScope ?? true) && !readOnly;
  const memberNames = namesOf(workspace);
  const formerIds = new Set(
    (workspace.formerMembers ?? []).map((member) => member.userId),
  );
  const assigneeName = (id: string) =>
    formerIds.has(id)
      ? `${memberNames.get(id)} (former member)`
      : memberNames.get(id);
  const filterAssignees = Array.from(
    new Map([
      ...workspace.members.map((m) => [m.userId, m.name] as const),
      ...workspace.tasks
        .filter((t) => Boolean(t.assigneeId))
        .map(
          (t) =>
            [
              t.assigneeId!,
              assigneeName(t.assigneeId!) ?? "Team member",
            ] as const,
        ),
    ]).entries(),
  );
  const needle = search.trim().toLowerCase();
  const hasFilter = Boolean(
    needle || stateFilter || urgencyFilter || ownerFilter,
  );
  const filteredTasks = hasFilter
    ? workspace.tasks.filter((task) => {
        // The row being edited stays in the list, so a filter cannot discard the edit.
        if (task.id === editingTaskId) return true;
        if (stateFilter === "open") {
          if (task.status === "done" || task.status === "cancelled") {
            return false;
          }
        } else if (stateFilter && task.status !== stateFilter) {
          return false;
        }
        if (urgencyFilter && task.priority !== urgencyFilter) {
          return false;
        }
        if (ownerFilter === "unassigned") {
          if (task.assigneeId) return false;
        } else if (ownerFilter && task.assigneeId !== ownerFilter) {
          return false;
        }
        if (!needle) return true;
        const assigneeName = task.assigneeId
          ? (memberNames.get(task.assigneeId) ?? "")
          : "unassigned";
        return `${task.title} ${task.description ?? ""} ${assigneeName}`
          .toLowerCase()
          .includes(needle);
      })
    : workspace.tasks;
  return (
    <Stack>
      <SectionHeader
        title="Tasks"
        description="Tasks are scoped to this engagement and can only be assigned to its team."
        state={countLabel(workspace.tasks.length, "task")}
      />
      {canCreate ? (
        <ActionDetails label="Add task" open>
          <ActionForm
            path={action(engagementId, "create-workspace-task")}
            reset
            preserveOnAuthError
            warnUnsaved
            className="grid gap-3 sm:grid-cols-2"
          >
            <Field label="Title" wide>
              <input className={field} name="title" maxLength={200} required />
            </Field>
            <Field label="Priority">
              <select className={field} name="priority" defaultValue="normal">
                <option>low</option>
                <option>normal</option>
                <option>high</option>
                <option>urgent</option>
              </select>
            </Field>
            <Field label="Assignee">
              <select className={field} name="assigneeId">
                <option value="">Unassigned</option>
                {workspace.members.map((member) => (
                  <option key={member.userId} value={member.userId}>
                    {member.name}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Due">
              <input className={field} name="dueAt" type="datetime-local" />
            </Field>
            <Field label="Description" wide>
              <textarea
                className={area}
                name="description"
                rows={3}
                maxLength={10000}
              />
            </Field>
            {workspace.assets.length ? (
              <CheckGroup
                label="Linked assets"
                name="assetIds"
                options={workspace.assets.map((asset) => ({
                  value: asset.id,
                  label: asset.name,
                }))}
              />
            ) : null}
            <Button type="submit">Create task</Button>
          </ActionForm>
        </ActionDetails>
      ) : null}
      {workspace.tasks.length ? (
        <section
          aria-label="Task filters"
          className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
        >
          <div className="min-w-52 flex-1">
            <label
              htmlFor="engagement-task-search"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Search tasks
            </label>
            <input
              id="engagement-task-search"
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Title, description, or member"
              className={field}
            />
          </div>
          <div className="w-full sm:w-40">
            <label
              htmlFor="engagement-task-state"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Workflow state
            </label>
            <select
              id="engagement-task-state"
              value={stateFilter}
              onChange={(event) => setStateFilter(event.target.value)}
              className={field}
            >
              <option value="">All states</option>
              <option value="open">Open only</option>
              {allTaskStatuses.map((status) => (
                <option key={status} value={status}>
                  {status.replaceAll("_", " ")}
                </option>
              ))}
            </select>
          </div>
          <div className="w-full sm:w-36">
            <label
              htmlFor="engagement-task-urgency"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Urgency
            </label>
            <select
              id="engagement-task-urgency"
              value={urgencyFilter}
              onChange={(event) => setUrgencyFilter(event.target.value)}
              className={field}
            >
              <option value="">All levels</option>
              <option value="urgent">urgent</option>
              <option value="high">high</option>
              <option value="normal">normal</option>
              <option value="low">low</option>
            </select>
          </div>
          <div className="w-full sm:w-44">
            <label
              htmlFor="engagement-task-owner"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Owner filter
            </label>
            <select
              id="engagement-task-owner"
              value={ownerFilter}
              onChange={(event) => setOwnerFilter(event.target.value)}
              className={field}
            >
              <option value="">Everyone</option>
              <option value="unassigned">Unassigned</option>
              {filterAssignees.map(([id, name]) => (
                <option key={id} value={id}>
                  {name}
                </option>
              ))}
            </select>
          </div>
          {hasFilter ? (
            <>
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setSearch("");
                  setStateFilter("");
                  setUrgencyFilter("");
                  setOwnerFilter("");
                }}
              >
                Reset
              </Button>
              <p className="w-full text-xs text-slate-500">
                Showing {filteredTasks.length} of{" "}
                {countLabel(workspace.tasks.length, "task")}
              </p>
            </>
          ) : null}
        </section>
      ) : null}
      <RecordList
        empty={hasFilter ? "No tasks match the active filter." : "No tasks."}
      >
        {filteredTasks.map((task) => {
          const assigneeLabel = task.assigneeId
            ? `Assigned to ${assigneeName(task.assigneeId) ?? "team member"}`
            : "Unassigned";
          const isEditing = canCreate && editingTaskId === task.id;
          return (
            <article key={task.id} className="border-b p-4 last:border-b-0">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <h3 className="font-medium">{task.title}</h3>
                  {task.description ? (
                    <p className="mt-1 text-sm text-slate-500">
                      {task.description}
                    </p>
                  ) : null}
                  <p className="mt-1.5 text-xs text-slate-500">
                    {assigneeLabel}
                    {task.dueAt
                      ? ` · Due ${formatDateTime(task.dueAt, timeZone)}`
                      : ""}
                    {isOverdue(task) ? (
                      <span>
                        {" "}
                        · <OverdueLabel />
                      </span>
                    ) : null}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {readOnly ||
                  (!canCreate &&
                    (!task.assigneeId || task.assigneeId !== userId)) ? (
                    <StatusPill tone="neutral">
                      {task.status.replaceAll("_", " ")}
                    </StatusPill>
                  ) : (
                    <TaskStatusSelect
                      taskId={task.id}
                      status={task.status}
                      statuses={allTaskStatuses}
                    />
                  )}
                  <StatusPill tone={priorityTone(task.priority)}>
                    {task.priority}
                  </StatusPill>
                  {canCreate ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      aria-label={`Edit ${task.title}`}
                      aria-expanded={isEditing}
                      onClick={() =>
                        setEditingTaskId(isEditing ? null : task.id)
                      }
                    >
                      {isEditing ? "Close" : "Edit"}
                    </Button>
                  ) : null}
                </div>
              </div>
              {isEditing ? (
                <ActionForm
                  key={`${task.id}:${task.title}:${task.priority}:${task.assigneeId ?? ""}:${task.dueAt ?? ""}:${task.description ?? ""}`}
                  path={action(engagementId, "update-workspace-task")}
                  reset={false}
                  preserveOnAuthError
                  warnUnsaved
                  onDone={() => setEditingTaskId(null)}
                  aria-label={`Edit ${task.title}`}
                  className="mt-4 grid gap-3 rounded-lg border bg-[var(--mist)] p-4 sm:grid-cols-2"
                >
                  <input type="hidden" name="taskId" value={task.id} />
                  <Field label="Title" wide>
                    <input
                      className={field}
                      name="title"
                      maxLength={200}
                      defaultValue={task.title}
                      required
                    />
                  </Field>
                  <Field label="Priority">
                    <select
                      className={field}
                      name="priority"
                      defaultValue={task.priority}
                    >
                      <option value="low">low</option>
                      <option value="normal">normal</option>
                      <option value="high">high</option>
                      <option value="urgent">urgent</option>
                    </select>
                  </Field>
                  <Field label="Assignee">
                    <select
                      className={field}
                      name="assigneeId"
                      defaultValue={task.assigneeId ?? ""}
                    >
                      <option value="">Unassigned</option>
                      {task.assigneeId &&
                      !workspace.members.some(
                        (member) => member.userId === task.assigneeId,
                      ) ? (
                        <option value={task.assigneeId}>
                          {memberNames.get(task.assigneeId) ??
                            "Former team member"}{" "}
                          (former member)
                        </option>
                      ) : null}
                      {workspace.members.map((member) => (
                        <option key={member.userId} value={member.userId}>
                          {member.name}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="Due">
                    <input
                      className={field}
                      name="dueAt"
                      type="datetime-local"
                      defaultValue={toDateTimeLocalValue(task.dueAt, timeZone)}
                    />
                  </Field>
                  <Field label="Description" wide>
                    <textarea
                      className={area}
                      name="description"
                      rows={3}
                      maxLength={10000}
                      defaultValue={task.description ?? ""}
                    />
                  </Field>
                  <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
                    <Button type="submit" size="sm">
                      Save changes
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() => setEditingTaskId(null)}
                    >
                      Cancel
                    </Button>
                  </div>
                </ActionForm>
              ) : null}
            </article>
          );
        })}
      </RecordList>
    </Stack>
  );
}

function TimeFields({
  entry,
  timeZone,
}: {
  entry?: Workspace["timeEntries"][number];
  timeZone: string;
}) {
  return (
    <>
      <Field label="Category">
        <input
          className={field}
          name="category"
          placeholder="Testing"
          maxLength={80}
          defaultValue={entry?.category}
          required
        />
      </Field>
      <Field label="Hours">
        <input
          className={field}
          name="hours"
          type="number"
          min="0.01"
          max="24"
          step="0.01"
          defaultValue={entry?.hours}
          required
        />
      </Field>
      <Field label="Started at">
        <input
          className={field}
          name="startedAt"
          type="datetime-local"
          defaultValue={toDateTimeLocalValue(
            entry?.startedAt ?? null,
            timeZone,
          )}
          required
        />
      </Field>
      <Field label="Description">
        <input
          className={field}
          name="description"
          maxLength={10000}
          defaultValue={entry?.description ?? ""}
        />
      </Field>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          name="billable"
          defaultChecked={entry?.billable ?? true}
        />
        Billable
      </label>
    </>
  );
}

function TimeSection({
  workspace,
  engagementId,
  userId,
  timeZone,
}: SectionProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const readOnly =
    Boolean(workspace.engagement.archivedAt) ||
    workspace.engagement.status === "archived" ||
    workspace.engagement.status === "cancelled";
  const canLog = (workspace.canManageScope ?? true) && !readOnly;
  const canEditEngagement = Boolean(workspace.canEditEngagement);
  const memberNames = namesOf(workspace);
  let total = 0;
  let billableHours = 0;
  let nonBillableHours = 0;
  for (const entry of workspace.timeEntries) {
    const hours = Number(entry.hours);
    if (!Number.isFinite(hours)) continue;
    total += hours;
    if (entry.billable) {
      billableHours += hours;
    } else {
      nonBillableHours += hours;
    }
  }
  return (
    <Stack>
      <SectionHeader
        title="Time tracking"
        description="Consultant time is recorded against the engagement with billable state."
        state={`${total.toFixed(2)} hours`}
      />
      {workspace.timeEntries.length ? (
        <>
          <section
            aria-label="Time summary"
            className="grid gap-3 sm:grid-cols-3"
          >
            <div className="rounded-xl border bg-paper p-4">
              <p className="text-xs font-medium text-slate-500">Total logged</p>
              <p className="mt-1 text-lg font-semibold tabular-nums">
                {total.toFixed(2)}h
              </p>
            </div>
            <div className="rounded-xl border bg-paper p-4">
              <p className="text-xs font-medium text-slate-500">Billable</p>
              <p className="mt-1 text-lg font-semibold tabular-nums text-emerald-700">
                {billableHours.toFixed(2)}h
              </p>
            </div>
            <div className="rounded-xl border bg-paper p-4">
              <p className="text-xs font-medium text-slate-500">Non-billable</p>
              <p className="mt-1 text-lg font-semibold tabular-nums text-slate-700">
                {nonBillableHours.toFixed(2)}h
              </p>
            </div>
          </section>
          <Button asChild variant="secondary">
            <a
              href={`/api/app/engagements/engagements/${encodeURIComponent(engagementId)}/time.csv`}
            >
              <Download className="size-4" />
              Download CSV
            </a>
          </Button>
        </>
      ) : null}
      {canLog ? (
        <ActionDetails label="Log time" open>
          <ActionForm
            path={action(engagementId, "log-workspace-time")}
            reset
            className="grid gap-3 sm:grid-cols-2"
          >
            <TimeFields timeZone={timeZone} />
            <Button type="submit">Log time</Button>
          </ActionForm>
        </ActionDetails>
      ) : null}
      <RecordList empty="No time entries.">
        {workspace.timeEntries.map((entry) => {
          const authorName = entry.userId
            ? memberNames.get(entry.userId)
            : undefined;
          const canDelete =
            canLog &&
            (canEditEngagement ||
              (Boolean(entry.userId) && entry.userId === userId));
          return (
            <article
              key={entry.id}
              className="flex flex-wrap items-center justify-between gap-3 border-b p-4 last:border-b-0"
            >
              <div className="min-w-0">
                <h3 className="font-medium">{entry.category}</h3>
                <p className="text-xs text-slate-500">
                  {formatDateTime(entry.startedAt, timeZone)}
                  {authorName ? ` · ${authorName}` : ""} ·{" "}
                  {entry.description || "No description"}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill tone={entry.billable ? "success" : "neutral"}>
                  {entry.hours}h ·{" "}
                  {entry.billable ? "billable" : "non-billable"}
                </StatusPill>
                {canDelete ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    aria-label={`Edit ${entry.category} entry`}
                    aria-expanded={editingId === entry.id}
                    onClick={() =>
                      setEditingId(editingId === entry.id ? null : entry.id)
                    }
                  >
                    {editingId === entry.id ? "Close" : "Edit"}
                  </Button>
                ) : null}
                {canDelete ? (
                  <ActionForm
                    path={action(engagementId, "delete-time-entry")}
                    reset={false}
                  >
                    <input type="hidden" name="entryId" value={entry.id} />
                    <ConfirmButton
                      title="Remove time entry?"
                      description={`Remove ${entry.hours}h logged under ${entry.category}?`}
                      confirmLabel="Remove entry"
                      aria-label={`Remove ${entry.category} entry`}
                    >
                      Remove
                    </ConfirmButton>
                  </ActionForm>
                ) : null}
              </div>
              {canDelete && editingId === entry.id ? (
                <ActionForm
                  path={action(engagementId, "update-time-entry")}
                  reset={false}
                  onDone={() => setEditingId(null)}
                  aria-label={`Edit ${entry.category} entry`}
                  className="grid w-full gap-3 rounded-lg border bg-[var(--mist)] p-4 sm:grid-cols-2"
                >
                  <input type="hidden" name="entryId" value={entry.id} />
                  <TimeFields entry={entry} timeZone={timeZone} />
                  <Button type="submit" size="sm" className="sm:w-fit">
                    Save changes
                  </Button>
                </ActionForm>
              ) : null}
            </article>
          );
        })}
      </RecordList>
    </Stack>
  );
}

function UnimplementedSection({ title }: { title: string }) {
  return (
    <section className="rounded-xl border bg-paper">
      <div className="border-b p-5">
        <h2 className="text-base font-semibold">{title}</h2>
        <p className="mt-1 text-sm text-slate-500">
          This workspace is scoped to the active engagement and organisation.
        </p>
      </div>
      <div className="px-5 py-14 text-center">
        <Clock3 className="mx-auto size-7 text-slate-400" />
        <p className="mt-3 text-sm font-medium">
          No {title.toLowerCase()} records yet
        </p>
      </div>
    </section>
  );
}
