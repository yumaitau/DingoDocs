// Port of src/features/findings/findings-section.tsx.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown,
  GitCompareArrows,
  MessageSquareText,
  Plus,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { CheckboxList } from "@/components/ui/checkbox-list";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { CommentActions } from "@/components/ui/comment-actions";
import { SeverityPill, StatusPill } from "@/components/ui/status-pill";
import { WorkspaceRefreshWarning } from "@/components/ui/workspace-refresh-warning";
import { api } from "@/lib/api";
import { useUnsavedChangesWarning } from "@/lib/use-unsaved-changes";
import { countLabel } from "@/lib/utils";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import { FindingAssistPanel } from "./assist-panel";
import { MarkdownField } from "./markdown-field";
import {
  ActionError,
  area,
  Area,
  editableFindingStatuses,
  field,
  Field,
  formatDateTime,
  mappingText,
  permittedBulkStatuses,
  permittedTransitions,
  refreshEngagementQueries,
  severities,
  statuses,
  useFormAction,
  type Mapping,
} from "./ui";

const complianceOptions = [
  "PCI DSS",
  "ISO 27001",
  "SOC 2",
  "NIST CSF",
  "CMMC",
  "DORA",
  "ASD ISM",
  "Essential Eight",
  "Essential Eight ML1",
  "Essential Eight ML2",
  "Essential Eight ML3",
] as const;

type Comment = {
  id: string;
  body: string;
  visibility: string;
  parentId: string | null;
  authorName: string | null;
  fromClient: boolean;
  createdAt: string;
  editedAt?: string | null;
  canEdit?: boolean;
  canRemove?: boolean;
};

type RemediationUpdate = {
  id: string;
  status: string;
  owner: string | null;
  note: string | null;
  submittedByName: string | null;
  createdAt: string;
};

export type FindingRow = {
  id: string;
  engagementId: string;
  identifier: string;
  title: string;
  status: string;
  severity: string;
  severityLocked?: boolean;
  version: number;
  templateVersion: number | null;
  approvedVersion: number | null;
  publishedAt?: string | null;
  cve: string | null;
  epssScore: string | null;
  kev: boolean;
  cvssScore: string | null;
  cvssVector: string | null;
  likelihood: string | null;
  impact: string | null;
  cwe: string | null;
  owasp: string | null;
  attackTechniques: string[];
  complianceTags: string[];
  executiveSummary: string | null;
  technicalDetail: string | null;
  reproductionSteps: string | null;
  proofOfConcept: string | null;
  businessImpact: string | null;
  technicalImpact: string | null;
  remediation: string | null;
  verificationGuidance: string | null;
  references: string[];
  mappings: Mapping[];
  clientOwner: string | null;
  dueAt: string | null;
  evidenceIds: string[];
  assetIds?: string[];
  comments: Comment[];
  remediationUpdates: RemediationUpdate[];
  comparison: {
    latest: { version: number };
    changes: Array<{ field: string }>;
  } | null;
  /** Set when the stored score differs from the one of the vector. */
  cvssCheck?: {
    storedScore: string | null;
    calculatedScore?: string;
    rating?: string;
    problem?: string;
  } | null;
};

type RemovedFindingRow = {
  id: string;
  identifier: string;
  title: string;
  severity: string;
  status: string;
  deletedAt: string;
  canRestore: boolean;
};

type SectionData = {
  findings: FindingRow[];
  removedFindings?: RemovedFindingRow[];
  templates: Array<{ id: string; title: string; version: number }>;
  evidence: Array<{
    id: string;
    originalFilename: string;
    version: number;
    classification: string;
  }>;
  assets: Array<{ id: string; name: string }>;
  qaIssues: Array<{ code: string; findingId?: string; message: string }>;
  captionImages: Record<string, Array<{ id: string; name: string }>>;
  timeZone: string;
  canAuthorFindings?: boolean;
  canApproveFindings?: boolean;
};

/** Up to this many findings, every card starts open. */
const openByDefaultLimit = 3;

export function FindingsSection({ engagementId }: WorkspaceSectionProps) {
  const encodedEngagementId = encodeURIComponent(engagementId);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [showAllIssues, setShowAllIssues] = useState(false);
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const { data, error, isFetching, refetch } = useQuery({
    // A background failure must not unmount local drafts.
    throwOnError: (_, query) => query.state.data === undefined,
    queryKey: ["findings", "engagement", engagementId, "findings"],
    queryFn: () =>
      api<SectionData>(
        `/api/app/findings/engagements/${encodedEngagementId}/findings`,
      ),
  });
  // A link to one finding (?finding=id) opens it and scrolls to it.
  const linkedId = useSearchParams()[0].get("finding");
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  // Findings with edits stay mounted when a filter hides them, so a filter
  // never discards what someone typed.
  const [editedIds, setEditedIds] = useState<Set<string>>(() => new Set());
  // Keep the version and editor defaults from the first keystroke. A comment
  // or a save on another card refetches the whole engagement.
  const [drafts, setDrafts] = useState<Map<string, FindingRow>>(
    () => new Map(),
  );
  useUnsavedChangesWarning(
    Boolean(data?.findings.some((row) => drafts.has(row.id))),
  );
  // Decided once per engagement, so adding a finding does not close the others.
  const [first, setFirst] = useState<{
    engagementId: string;
    ids: Set<string>;
  } | null>(null);
  if (data && first?.engagementId !== engagementId) {
    setFirst({ engagementId, ids: new Set(data.findings.map((f) => f.id)) });
    setToggled({});
    setEditedIds(new Set());
    setDrafts(new Map());
  }
  const isOpen = (id: string) =>
    toggled[id] ??
    (id === linkedId ||
      !first ||
      first.ids.size <= openByDefaultLimit ||
      !first.ids.has(id));
  const create = useFormAction(
    `/api/app/findings/engagements/${encodedEngagementId}/findings`,
    undefined,
    { preserveOnAuthError: true },
  );
  const createCustom = useFormAction(
    `/api/app/findings/engagements/${encodedEngagementId}/custom-finding`,
    undefined,
    { preserveOnAuthError: true },
  );
  const bulk = useFormAction(
    `/api/app/findings/engagements/${encodedEngagementId}/bulk-update`,
    undefined,
    { onSuccess: () => setSelectedIds(new Set()) },
  );
  if (!data) return null;
  const { findings: rows, templates, evidence, qaIssues } = data;
  const issuePreview = 5;
  const remainingIssues = qaIssues.length - issuePreview;
  const canAuthor = data.canAuthorFindings ?? true;
  const canApprove = data.canApproveFindings ?? true;
  const canTransition = canAuthor || canApprove;
  const normalisedSearch = search.trim().toLowerCase();
  const filteredRows = rows.filter((finding) => {
    if (severityFilter && finding.severity !== severityFilter) return false;
    if (statusFilter && finding.status !== statusFilter) return false;
    if (!normalisedSearch) return true;
    const haystack = [
      finding.identifier,
      finding.title,
      finding.cve ?? "",
      finding.cwe ?? "",
      finding.owasp ?? "",
      finding.clientOwner ?? "",
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(normalisedSearch);
  });
  const hasFilter =
    normalisedSearch !== "" || severityFilter !== "" || statusFilter !== "";
  const activeSelectedIds = rows
    .filter((row) => selectedIds.has(row.id))
    .map((row) => row.id);
  const activeSelectedSet = new Set(activeSelectedIds);
  const visibleIds = filteredRows.map((row) => row.id);
  const visibleSet = new Set(visibleIds);
  const visibleSelectedCount = visibleIds.filter((id) =>
    activeSelectedSet.has(id),
  ).length;
  const hiddenSelectedCount = activeSelectedIds.length - visibleSelectedCount;
  const toggleSelect = (findingId: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) next.delete(findingId);
      else next.add(findingId);
      return next;
    });
  };

  return (
    <div className="space-y-6">
      {error ? (
        <WorkspaceRefreshWarning
          section="findings"
          error={error}
          fetching={isFetching}
          retry={() => void refetch()}
        />
      ) : null}
      {qaIssues.length ? (
        <section className="rounded-xl border border-amber-200 bg-amber-50 p-5">
          <h2 className="font-semibold text-amber-950">QA lint</h2>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-amber-950">
            {(showAllIssues ? qaIssues : qaIssues.slice(0, issuePreview)).map(
              (issue) => (
                <li
                  key={`${issue.code}:${issue.findingId ?? ""}:${issue.message}`}
                >
                  {issue.message}
                </li>
              ),
            )}
          </ul>
          {remainingIssues > 0 ? (
            <button
              type="button"
              className="mt-2 text-sm font-medium underline"
              aria-expanded={showAllIssues}
              onClick={() => setShowAllIssues(!showAllIssues)}
            >
              {showAllIssues
                ? "Show fewer issues"
                : `Show ${remainingIssues} more ${remainingIssues === 1 ? "issue" : "issues"}`}
            </button>
          ) : null}
        </section>
      ) : null}

      {rows.length ? (
        <section
          aria-label="Filter engagement findings"
          className="filter-row scroll-mt-20 lg:scroll-mt-4"
        >
          <label className="block">
            Filter findings
            <input
              type="search"
              className={field}
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Identifier, title, CVE, or CWE"
            />
          </label>
          <label className="block">
            Filter severity
            <select
              className={field}
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value)}
            >
              <option value="">All severities</option>
              {severities.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            Filter status
            <select
              className={field}
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
            >
              <option value="">All statuses</option>
              {statuses.map((status) => (
                <option key={status} value={status}>
                  {status.replaceAll("_", " ")}
                </option>
              ))}
            </select>
          </label>
          {hasFilter ? (
            <Button
              type="button"
              variant="secondary"
              onClick={() => {
                setSearch("");
                setSeverityFilter("");
                setStatusFilter("");
              }}
            >
              Reset
            </Button>
          ) : null}
          <p role="status" className="col-span-full text-xs text-slate-500">
            {hasFilter
              ? `Showing ${filteredRows.length} of ${rows.length} findings`
              : `${rows.length} ${rows.length === 1 ? "finding" : "findings"}`}
          </p>
        </section>
      ) : null}

      <div
        className={
          canAuthor && rows.length && canTransition
            ? "grid items-start gap-6 xl:grid-cols-2"
            : "contents"
        }
      >
        {canAuthor ? (
          <section className="min-w-0">
            <h2 className="font-semibold">Create engagement finding</h2>
            <p className="mt-1 text-sm text-slate-500">
              New findings snapshot the approved template, so later library
              edits cannot silently change assessment content.
            </p>
            <form
              onSubmit={create.onSubmit}
              className="mt-4 grid items-end gap-4 md:grid-cols-2"
            >
              <Field label="Approved template">
                <select
                  name="templateId"
                  className={field}
                  required
                  defaultValue=""
                >
                  <option value="" disabled>
                    Select a template
                  </option>
                  {templates.map((template) => (
                    <option key={template.id} value={template.id}>
                      {template.title} · v{template.version}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Finding identifier">
                <input
                  className={field}
                  name="identifier"
                  maxLength={80}
                  placeholder="F-001"
                  required
                />
              </Field>
              {data.assets.length ? (
                <fieldset className="md:col-span-2">
                  <legend className="text-sm font-medium">
                    Affected assets
                  </legend>
                  <CheckboxList
                    label="Affected assets"
                    name="assetIds"
                    options={data.assets.map((asset) => ({
                      value: asset.id,
                      label: asset.name,
                    }))}
                    listClassName="flex flex-wrap gap-3"
                  />
                </fieldset>
              ) : null}
              <div className="empty:hidden md:col-span-2">
                <ActionError
                  error={create.error}
                  authRecovery={create.authRecovery}
                />
              </div>
              <Button
                type="submit"
                variant={rows.length ? "secondary" : "primary"}
                disabled={!templates.length || create.pending}
                className="md:col-span-2 md:w-fit"
              >
                <Plus className="size-4" />
                Create finding
              </Button>
            </form>
            {!templates.length ? (
              <p className="mt-3 text-sm text-amber-700">
                Approve a finding template in the library before creating an
                engagement finding.
              </p>
            ) : null}
            <details className="mt-4 border-t pt-4">
              <summary className="cursor-pointer text-sm font-medium">
                Or create a blank finding without a template
              </summary>
              <p className="mt-1 text-xs text-slate-500">
                Creates a draft finding directly on this engagement so you can
                author bespoke issues without adding a library template first.
              </p>
              <form
                onSubmit={createCustom.onSubmit}
                className="mt-3 grid gap-3 md:grid-cols-3"
              >
                <Field label="Blank finding identifier">
                  <input
                    className={field}
                    name="identifier"
                    maxLength={80}
                    placeholder="WEB-002"
                    required
                  />
                </Field>
                <Field label="Finding title">
                  <input
                    className={field}
                    name="title"
                    minLength={2}
                    maxLength={240}
                    placeholder="Business logic bypass in payment flow"
                    required
                  />
                </Field>
                <Field label="Severity">
                  <select
                    className={field}
                    name="severity"
                    defaultValue="medium"
                  >
                    {severities.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </Field>
                {data.assets.length ? (
                  <fieldset className="md:col-span-3">
                    <legend className="text-sm font-medium">
                      Affected assets
                    </legend>
                    <CheckboxList
                      label="Affected assets"
                      name="assetIds"
                      options={data.assets.map((asset) => ({
                        value: asset.id,
                        label: asset.name,
                      }))}
                      listClassName="flex flex-wrap gap-3"
                    />
                  </fieldset>
                ) : null}
                <div className="md:col-span-3">
                  <ActionError
                    error={createCustom.error}
                    authRecovery={createCustom.authRecovery}
                  />
                </div>
                <Button
                  type="submit"
                  variant="secondary"
                  disabled={createCustom.pending}
                  className="md:col-span-3 md:w-fit"
                >
                  <Plus className="size-4" />
                  Create blank finding
                </Button>
              </form>
            </details>
          </section>
        ) : null}

        {rows.length && canTransition ? (
          <section className="rounded-lg bg-[var(--mist)] p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="font-semibold">Bulk update</h2>
                <p className="mt-1 text-sm text-slate-500">
                  Select findings below, choose an action, then submit. Status
                  changes use the same workflow rules as single transitions.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-xs text-slate-600">
                  {activeSelectedIds.length} selected
                  {hiddenSelectedCount > 0
                    ? ` (${hiddenSelectedCount} outside filter)`
                    : ""}
                </p>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={
                    bulk.pending ||
                    visibleIds.length === 0 ||
                    visibleSelectedCount === visibleIds.length
                  }
                  onClick={() =>
                    setSelectedIds((prev) => new Set([...prev, ...visibleIds]))
                  }
                >
                  Select visible
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={bulk.pending || activeSelectedIds.length === 0}
                  onClick={() => setSelectedIds(new Set())}
                >
                  Clear selection
                </Button>
              </div>
            </div>
            <form
              id="bulk-findings"
              onSubmit={bulk.onSubmit}
              className="mt-4 grid gap-4 md:grid-cols-3"
            >
              {activeSelectedIds.map((id) => (
                <input key={id} type="hidden" name="ids" value={id} />
              ))}
              <Field label="Status">
                <select className={field} name="status" defaultValue="">
                  <option value="">No change</option>
                  {permittedBulkStatuses(canAuthor, canApprove).map(
                    (status) => (
                      <option key={status} value={status}>
                        {status.replaceAll("_", " ")}
                      </option>
                    ),
                  )}
                </select>
              </Field>
              {canAuthor ? (
                <Field label="Severity">
                  <select className={field} name="severity" defaultValue="">
                    <option value="">No change</option>
                    {severities.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </Field>
              ) : null}
              {canApprove ? (
                <Field label="Client visible">
                  <select
                    className={field}
                    name="clientVisible"
                    defaultValue=""
                  >
                    <option value="">No change</option>
                    <option value="true">Visible</option>
                    <option value="false">Hidden</option>
                  </select>
                </Field>
              ) : null}
              <div className="empty:hidden md:col-span-3">
                <ActionError error={bulk.error} />
              </div>
              <Button
                type="submit"
                variant="secondary"
                disabled={bulk.pending || activeSelectedIds.length === 0}
                className="md:col-span-3 md:w-fit"
              >
                Apply bulk update
              </Button>
            </form>
            {canAuthor ? (
              <details className="mt-4 border-t pt-4">
                <summary className="cursor-pointer text-sm font-medium">
                  Remove selected findings
                </summary>
                <RemoveFindings
                  engagementId={engagementId}
                  ids={activeSelectedIds}
                  subject={countLabel(activeSelectedIds.length, "finding")}
                  onRemoved={() => setSelectedIds(new Set())}
                />
              </details>
            ) : null}
          </section>
        ) : null}
      </div>

      <div className="space-y-4">
        {rows
          .filter(
            (row) =>
              visibleSet.has(row.id) ||
              editedIds.has(row.id) ||
              drafts.has(row.id),
          )
          .map((finding) => (
            <FindingRecord
              key={finding.id}
              hidden={!visibleSet.has(finding.id)}
              draft={drafts.get(finding.id)}
              onEdit={() =>
                setEditedIds((prev) =>
                  prev.has(finding.id) ? prev : new Set(prev).add(finding.id),
                )
              }
              onNarrativeEdit={() =>
                setDrafts((prev) =>
                  prev.has(finding.id)
                    ? prev
                    : new Map(prev).set(finding.id, finding),
                )
              }
              onSaved={() =>
                setDrafts((prev) => {
                  if (!prev.has(finding.id)) return prev;
                  const next = new Map(prev);
                  next.delete(finding.id);
                  return next;
                })
              }
              finding={finding}
              engagementId={engagementId}
              evidence={evidence}
              assets={data.assets}
              images={data.captionImages[finding.id] ?? []}
              selected={activeSelectedSet.has(finding.id)}
              onToggleSelect={toggleSelect}
              canAuthor={canAuthor}
              canTransition={canTransition}
              canApprove={canApprove}
              timeZone={data.timeZone}
              linked={finding.id === linkedId}
              open={isOpen(finding.id)}
              onOpenChange={(open) =>
                setToggled((prev) => ({ ...prev, [finding.id]: open }))
              }
            />
          ))}
        {!rows.length ? (
          <div className="rounded-xl border bg-paper p-12 text-center text-sm text-slate-500">
            No findings have been created for this engagement.
          </div>
        ) : !filteredRows.length ? (
          <div className="rounded-xl border bg-paper p-12 text-center text-sm text-slate-500">
            No findings match the active filter.
          </div>
        ) : null}
      </div>

      {data.removedFindings && data.removedFindings.length > 0 ? (
        <RemovedFindingsPanel
          engagementId={engagementId}
          items={data.removedFindings}
          timeZone={data.timeZone}
        />
      ) : null}
    </div>
  );
}

function FindingRecord({
  finding,
  engagementId,
  evidence,
  assets,
  images,
  selected,
  onToggleSelect,
  canAuthor,
  canTransition,
  canApprove,
  timeZone,
  linked,
  open,
  onOpenChange,
  hidden,
  draft,
  onEdit,
  onNarrativeEdit,
  onSaved,
}: {
  finding: FindingRow;
  engagementId: string;
  evidence: SectionData["evidence"];
  assets: SectionData["assets"];
  images: Array<{ id: string; name: string }>;
  selected: boolean;
  onToggleSelect: (findingId: string) => void;
  canAuthor: boolean;
  canTransition: boolean;
  canApprove: boolean;
  timeZone: string;
  linked: boolean;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  hidden: boolean;
  draft: FindingRow | undefined;
  onEdit: () => void;
  onNarrativeEdit: () => void;
  onSaved: () => void;
}) {
  const initial = draft ?? finding;
  const conflict = initial.version !== finding.version;
  const card = useRef<HTMLElement>(null);
  useEffect(() => {
    if (linked) card.current?.scrollIntoView?.({ block: "start" });
  }, [linked]);
  // Closing a card only hides it, so unsaved edits are still there on reopening.
  const [opened, setOpened] = useState(open);
  if (open && !opened) setOpened(true);
  const bodyId = `finding-${finding.id}`;
  const base = `/api/app/findings/findings/${encodeURIComponent(finding.id)}`;
  const bound = { engagementId };
  // A write can succeed even when the subsequent list refresh fails.
  // Remember the submitted version even if another request refreshes the card.
  const submittedVersion = useRef(initial.version);
  const [savedFrom, setSavedFrom] = useState<number | null>(null);
  const startSave = () => {
    onEdit();
    submittedVersion.current = initial.version;
  };
  const finishSave = () => {
    setSavedFrom(submittedVersion.current);
    onSaved();
  };
  const narrative = useFormAction(`${base}/narrative`, bound, {
    reset: false,
    preserveOnAuthError: true,
    onSuccess: finishSave,
  });
  const applyTemplate = useFormAction(`${base}/apply-template`, bound, {
    preserveOnAuthError: true,
    onSuccess: finishSave,
  });
  const cvssCheck = finding.cvssCheck;
  const acceptScore = useFormAction(
    `${base}/accept-cvss-score`,
    {
      ...bound,
      expectedVersion: String(finding.version),
      calculatedScore: cvssCheck?.calculatedScore ?? "",
    },
    { preserveOnAuthError: true, onSuccess: finishSave },
  );
  const link = useFormAction(`${base}/evidence-links`, bound, {
    preserveOnAuthError: true,
  });
  const affected = useFormAction(`${base}/assets`, bound, {
    preserveOnAuthError: true,
  });
  const [assetsOpened, setAssetsOpened] = useState(false);
  const assetIds = finding.assetIds ?? [];
  const affectedAssets = assets.filter((asset) => assetIds.includes(asset.id));
  const comment = useFormAction(`${base}/comments`, bound, {
    preserveOnAuthError: true,
  });
  const queryClient = useQueryClient();
  const comparison = finding.comparison;
  const linkedEvidence = evidence.filter((item) =>
    finding.evidenceIds.includes(item.id),
  );
  const canEditContent =
    canAuthor && editableFindingStatuses.includes(finding.status);
  const pending =
    narrative.pending || applyTemplate.pending || acceptScore.pending;
  const waitingForVersion = savedFrom !== null && finding.version <= savedFrom;
  const saving = pending || waitingForVersion;
  const locked = !canEditContent || saving;
  return (
    <article
      ref={card}
      hidden={hidden}
      className="finding-editor scroll-mt-20 lg:scroll-mt-4 rounded-xl border bg-paper"
    >
      <header
        className={`flex flex-wrap items-start justify-between gap-3 rounded-t-xl bg-paper p-4 ${open ? "finding-heading border-b" : ""}`}
      >
        <div>
          <div className="flex flex-wrap items-center gap-2">
            {canTransition ? (
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={selected}
                  onChange={() => onToggleSelect(finding.id)}
                />
                Select
              </label>
            ) : null}
            <ShieldCheck className="size-4 text-slate-400" />
            <span className="font-mono text-xs font-medium text-slate-700">
              {finding.identifier}
            </span>
            <h2 className="font-semibold">{finding.title}</h2>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Finding v{finding.version} ·{" "}
            {finding.templateVersion
              ? `template v${finding.templateVersion}`
              : "no template"}
            {finding.approvedVersion
              ? ` · approved v${finding.approvedVersion}`
              : ""}
            {finding.cve ? ` · ${finding.cve}` : ""}
            {finding.epssScore ? ` · EPSS ${finding.epssScore}` : ""}
            {finding.kev ? " · KEV" : ""}
            {cvssCheck ? " · check the CVSS score" : ""}
            {affectedAssets.length
              ? ` · ${countLabel(affectedAssets.length, "asset")}`
              : ""}
            {finding.remediationUpdates.length
              ? ` · ${countLabel(finding.remediationUpdates.length, "client update")}`
              : ""}
            {finding.comments.length
              ? ` · ${countLabel(finding.comments.length, "comment")}`
              : ""}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {draft ? (
            <StatusPill tone="warning">Unsaved changes</StatusPill>
          ) : null}
          <SeverityPill value={finding.severity} />
          <StatusPill tone="info">
            {finding.status.replaceAll("_", " ")}
          </StatusPill>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            aria-expanded={open}
            aria-controls={opened ? bodyId : undefined}
            aria-label={`Details for ${finding.identifier}`}
            onClick={(event) => {
              const heading = event.currentTarget.closest("header");
              if (
                open &&
                card.current &&
                heading &&
                card.current.getBoundingClientRect().top <
                  heading.getBoundingClientRect().top - 1
              ) {
                card.current.scrollIntoView?.({ block: "start" });
              }
              onOpenChange(!open);
            }}
          >
            <ChevronDown
              className={`size-4 ${open ? "rotate-180" : ""}`}
              aria-hidden
            />
            Details
          </Button>
        </div>
      </header>
      {opened ? (
        <div
          id={bodyId}
          onInput={onEdit}
          hidden={!open}
          className={`${open ? "grid" : "hidden"} grid-cols-1 gap-6 p-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(320px,1fr)]`}
        >
          <details open>
            <summary className="cursor-pointer font-semibold">
              Authoring and scoring
            </summary>
            {waitingForVersion && !pending ? (
              <p role="status" className="mt-3 text-sm text-amber-900">
                Saved. Load the new version before editing again.{" "}
                <button
                  type="button"
                  className="font-medium underline"
                  onClick={() => void refreshEngagementQueries(queryClient)}
                >
                  Load saved version
                </button>
              </p>
            ) : null}
            {canAuthor && !canEditContent ? (
              <p className="mt-3 rounded-md border border-slate-200 bg-muted px-3 py-2 text-xs text-slate-600">
                Content can only be edited while the finding is in draft, in
                progress, or changes requested.
              </p>
            ) : null}
            {draft && (conflict || !canEditContent) ? (
              <p role="alert" className="mt-3 text-sm text-amber-900">
                This finding changed while you were editing v{initial.version}.
                Copy your unsaved text, then reload and compare it with the
                latest version.
              </p>
            ) : null}
            <form
              key={`${initial.id}:${initial.version}`}
              onInput={canEditContent ? onNarrativeEdit : undefined}
              onSubmitCapture={startSave}
              onSubmit={narrative.onSubmit}
              className="mt-4 grid gap-4 sm:grid-cols-2"
            >
              <input
                type="hidden"
                name="expectedVersion"
                value={initial.version}
              />
              <fieldset disabled={locked} className="contents">
                <Field label="Title" wide>
                  <input
                    className={field}
                    name="title"
                    minLength={2}
                    maxLength={240}
                    defaultValue={initial.title}
                    required
                  />
                </Field>
                <div className="sm:col-span-2">
                  <Area
                    label="Executive summary"
                    name="executiveSummary"
                    value={initial.executiveSummary}
                  />
                </div>
                <div className="sm:col-span-2">
                  <MarkdownField
                    name="technicalDetail"
                    label="Technical detail"
                    defaultValue={initial.technicalDetail}
                    disabled={locked}
                    onEdit={onNarrativeEdit}
                  />
                </div>
                <Area
                  label="Reproduction steps"
                  name="reproductionSteps"
                  value={initial.reproductionSteps}
                />
                <Area
                  label="Proof of concept"
                  name="proofOfConcept"
                  value={initial.proofOfConcept}
                />
                <Area
                  label="Business impact"
                  name="businessImpact"
                  value={initial.businessImpact}
                />
                <Area
                  label="Technical impact"
                  name="technicalImpact"
                  value={initial.technicalImpact}
                />
                <div className="sm:col-span-2">
                  <MarkdownField
                    name="remediation"
                    label="Remediation"
                    defaultValue={initial.remediation}
                    disabled={locked}
                    onEdit={onNarrativeEdit}
                  />
                </div>
                <Area
                  label="Verification guidance"
                  name="verificationGuidance"
                  value={initial.verificationGuidance}
                />
                <Area
                  label="References"
                  name="references"
                  value={initial.references.join("\n")}
                  hint="One URL or reference per line"
                />
                <Field label="Severity">
                  <select
                    className={field}
                    name="severity"
                    defaultValue={initial.severity}
                  >
                    {severities.map((item) => (
                      <option key={item}>{item}</option>
                    ))}
                  </select>
                </Field>
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    name="severityLocked"
                    defaultChecked={Boolean(initial.severityLocked)}
                  />
                  Lock severity (skip risk-matrix override)
                </label>
                <Field label="CVSS score">
                  <input
                    className={field}
                    name="cvssScore"
                    inputMode="decimal"
                    defaultValue={initial.cvssScore ?? ""}
                    placeholder="Auto from vector if empty"
                  />
                </Field>
                <Field label="CVSS vector">
                  <input
                    className={field}
                    name="cvssVector"
                    maxLength={180}
                    defaultValue={initial.cvssVector ?? ""}
                    placeholder="CVSS:3.1/… or CVSS:4.0/…"
                  />
                </Field>
                <Field label="Likelihood">
                  <input
                    className={field}
                    name="likelihood"
                    maxLength={120}
                    defaultValue={initial.likelihood ?? ""}
                  />
                </Field>
                <Field label="Impact">
                  <input
                    className={field}
                    name="impact"
                    maxLength={120}
                    defaultValue={initial.impact ?? ""}
                  />
                </Field>
                <Field label="CWE">
                  <input
                    className={field}
                    name="cwe"
                    defaultValue={initial.cwe ?? ""}
                    placeholder="CWE-287"
                  />
                </Field>
                <Field label="OWASP">
                  <input
                    className={field}
                    name="owasp"
                    defaultValue={initial.owasp ?? ""}
                    placeholder="A01:2021"
                  />
                </Field>
                <Field label="ATT&CK techniques" wide>
                  <input
                    className={field}
                    name="attackTechniques"
                    defaultValue={initial.attackTechniques.join(", ")}
                    placeholder="T1190, T1059"
                  />
                </Field>
                <Field label="CVE">
                  <input
                    className={field}
                    name="cve"
                    defaultValue={initial.cve ?? ""}
                    placeholder="CVE-2024-1234"
                  />
                </Field>
                <fieldset className="sm:col-span-2">
                  <legend className="text-sm font-medium">
                    Framework references (tags only)
                  </legend>
                  <div className="mt-2 flex flex-wrap gap-3">
                    {complianceOptions.map((tag) => (
                      <label
                        key={tag}
                        className="flex items-center gap-2 text-sm"
                      >
                        <input
                          type="checkbox"
                          name="complianceTags"
                          value={tag}
                          defaultChecked={initial.complianceTags.includes(tag)}
                        />
                        {tag}
                      </label>
                    ))}
                  </div>
                </fieldset>
                <Area
                  label="Framework mappings"
                  name="mappings"
                  value={mappingText(initial.mappings)}
                  hint="Framework | Reference | Optional title"
                />
                <Field label="Client owner">
                  <input
                    className={field}
                    name="clientOwner"
                    defaultValue={initial.clientOwner ?? ""}
                  />
                </Field>
                <Field label="Due date">
                  <input
                    className={field}
                    name="dueAt"
                    type="date"
                    defaultValue={initial.dueAt?.slice(0, 10) ?? ""}
                  />
                </Field>
                {canEditContent ? (
                  <Field label="Change summary" wide>
                    <input
                      className={field}
                      name="changeSummary"
                      required
                      minLength={3}
                    />
                  </Field>
                ) : null}
              </fieldset>
              {canEditContent ? (
                <>
                  <div className="sm:col-span-2">
                    <ActionError
                      error={narrative.error}
                      authRecovery={narrative.authRecovery}
                    />
                  </div>
                  <Button
                    type="submit"
                    className="sm:col-span-2 sm:w-fit"
                    disabled={saving || conflict}
                  >
                    Save new version
                  </Button>
                </>
              ) : null}
            </form>
          </details>
          <div className="space-y-4">
            {cvssCheck ? (
              <section
                aria-label="CVSS score check"
                className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-950"
              >
                <h3 className="font-medium">Check the CVSS score</h3>
                {cvssCheck.problem ? (
                  <p className="mt-2">
                    The stored vector is not valid, so its score can&apos;t be
                    checked. {cvssCheck.problem}
                  </p>
                ) : (
                  <p className="mt-2">
                    {cvssCheck.storedScore
                      ? `The stored score is ${cvssCheck.storedScore}.`
                      : "No score is stored."}{" "}
                    The vector gives{" "}
                    <strong>
                      {cvssCheck.calculatedScore} ({cvssCheck.rating})
                    </strong>
                    . The severity of this finding is {finding.severity} and
                    does not change by itself.
                  </p>
                )}
                {canEditContent ? (
                  cvssCheck.problem ? null : (
                    <form
                      onSubmitCapture={startSave}
                      onSubmit={acceptScore.onSubmit}
                      className="mt-3"
                    >
                      <ActionError
                        error={acceptScore.error}
                        authRecovery={acceptScore.authRecovery}
                      />
                      <Button
                        type="submit"
                        size="sm"
                        disabled={saving || Boolean(draft)}
                      >
                        Use {cvssCheck.calculatedScore}
                      </Button>
                    </form>
                  )
                ) : (
                  <p className="mt-2">
                    The score can be changed once the finding is back in changes
                    requested. Reports already issued stay as they are.
                  </p>
                )}
              </section>
            ) : null}
            {comparison ? (
              <section className="rounded-lg border border-blue-200 bg-blue-50 p-4">
                <div className="flex items-center gap-2 font-medium text-blue-950">
                  <GitCompareArrows className="size-4" />
                  Template v{comparison.latest.version} available
                </div>
                <ul className="mt-2 text-xs text-blue-900">
                  {comparison.changes.map((change) => (
                    <li key={change.field}>Changed: {change.field}</li>
                  ))}
                </ul>
                {canEditContent ? (
                  <form
                    onSubmitCapture={startSave}
                    onSubmit={applyTemplate.onSubmit}
                    className="mt-3"
                  >
                    <ActionError
                      error={applyTemplate.error}
                      authRecovery={applyTemplate.authRecovery}
                    />
                    <Button
                      type="submit"
                      size="sm"
                      disabled={saving || Boolean(draft)}
                    >
                      Apply latest approved template
                    </Button>
                  </form>
                ) : null}
              </section>
            ) : null}
            {canAuthor ? (
              <FindingAssistPanel
                images={images}
                engagementId={engagementId}
                findingId={finding.id}
                canEditContent={canEditContent}
              />
            ) : null}
            {canTransition ? (
              <TransitionForm
                engagementId={engagementId}
                findingId={finding.id}
                currentStatus={finding.status}
                canAuthor={canAuthor}
                canApprove={canApprove}
              />
            ) : null}
            {canAuthor &&
            !finding.publishedAt &&
            (canApprove || removableByAuthor.includes(finding.status)) ? (
              <details className="rounded-lg border p-4">
                <summary className="cursor-pointer font-medium">
                  Remove finding
                </summary>
                <RemoveFindings
                  engagementId={engagementId}
                  ids={[finding.id]}
                  subject={finding.identifier}
                />
              </details>
            ) : null}
            <details
              className="rounded-lg border p-4"
              onToggle={() => setAssetsOpened(true)}
            >
              <summary className="cursor-pointer font-medium">
                Affected assets ({affectedAssets.length})
              </summary>
              {!assetsOpened ? null : canAuthor && assets.length ? (
                <form
                  key={[...assetIds].sort().join(",")}
                  onSubmit={affected.onSubmit}
                  className="mt-3 space-y-3"
                >
                  {affectedAssets.map((asset) => (
                    <input
                      key={asset.id}
                      type="hidden"
                      name="shownAssetIds"
                      value={asset.id}
                    />
                  ))}
                  <CheckboxList
                    label="Affected assets"
                    name="assetIds"
                    options={assets.map((asset) => ({
                      value: asset.id,
                      label: asset.name,
                      checked: assetIds.includes(asset.id),
                    }))}
                    listClassName="space-y-2"
                  />
                  <ActionError
                    error={affected.error}
                    authRecovery={affected.authRecovery}
                  />
                  <Button type="submit" size="sm" disabled={affected.pending}>
                    Save affected assets
                  </Button>
                </form>
              ) : affectedAssets.length ? (
                <ul className="mt-3 max-h-56 space-y-1 overflow-y-auto text-sm">
                  {affectedAssets.map((asset) => (
                    <li key={asset.id} className="wrap-anywhere">
                      {asset.name}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-3 text-sm text-slate-500">
                  {assets.length
                    ? "No assets linked."
                    : "Add assets on the Assets tab first."}
                </p>
              )}
            </details>
            <details className="rounded-lg border p-4">
              <summary className="cursor-pointer font-medium">
                Linked evidence and screenshots ({finding.evidenceIds.length})
              </summary>
              {canAuthor ? (
                <form
                  key={[...finding.evidenceIds].sort().join(",")}
                  onSubmit={link.onSubmit}
                  className="mt-3 space-y-3"
                >
                  {linkedEvidence.map((item) => (
                    <input
                      key={item.id}
                      type="hidden"
                      name="shownEvidenceIds"
                      value={item.id}
                    />
                  ))}
                  {evidence.length ? (
                    <CheckboxList
                      label="Evidence"
                      name="evidenceIds"
                      options={evidence.map((item) => ({
                        value: item.id,
                        label: item.originalFilename,
                        detail: `v${item.version} · ${item.classification}`,
                        checked: finding.evidenceIds.includes(item.id),
                      }))}
                      listClassName="space-y-2"
                    />
                  ) : (
                    <p className="text-sm text-slate-500">
                      Upload evidence first.
                    </p>
                  )}
                  <ActionError
                    error={link.error}
                    authRecovery={link.authRecovery}
                  />
                  <Button
                    type="submit"
                    size="sm"
                    disabled={!evidence.length || link.pending}
                  >
                    Link selected evidence
                  </Button>
                </form>
              ) : (
                <div className="mt-3 space-y-2">
                  {linkedEvidence.length ? (
                    <ul className="space-y-2 text-sm">
                      {linkedEvidence.map((item) => (
                        <li key={item.id}>
                          {item.originalFilename}
                          <span className="block text-xs text-slate-500">
                            v{item.version} · {item.classification}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-sm text-slate-500">
                      No evidence linked.
                    </p>
                  )}
                </div>
              )}
            </details>
            {finding.remediationUpdates.length ? (
              <details open className="rounded-lg border p-4">
                <summary className="cursor-pointer font-medium">
                  Client remediation ({finding.remediationUpdates.length})
                </summary>
                <ul className="mt-3 space-y-2">
                  {finding.remediationUpdates.map((update) => (
                    <li
                      key={update.id}
                      className="rounded bg-muted p-3 text-sm"
                    >
                      <p className="font-medium first-letter:uppercase">
                        {update.status.replaceAll("_", " ")}
                      </p>
                      {update.note ? (
                        <p className="mt-1 whitespace-pre-wrap wrap-anywhere">
                          {update.note}
                        </p>
                      ) : null}
                      <p className="mt-1 text-xs text-slate-600">
                        {update.submittedByName ?? "Client contact"} ·{" "}
                        {formatDateTime(update.createdAt, timeZone)}
                        {update.owner ? ` · owner ${update.owner}` : ""}
                      </p>
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
            <details className="rounded-lg border p-4">
              <summary className="cursor-pointer font-medium">
                Comments ({finding.comments.length})
              </summary>
              <div className="mt-3 space-y-2">
                {threads(finding.comments).map(({ root, replies }) => (
                  <div key={root.id} className="space-y-2">
                    {[root, ...replies].map((item) => (
                      <div
                        key={item.id}
                        className={`rounded bg-muted p-3 text-sm ${item.parentId ? "ml-4" : ""}`}
                      >
                        <p className="text-xs text-slate-600">
                          <span className="font-medium text-slate-800">
                            {item.authorName ?? "Former member"}
                          </span>
                          {item.fromClient ? " (client)" : ""} ·{" "}
                          {formatDateTime(item.createdAt, timeZone)}
                          {item.editedAt ? " · edited" : ""}
                        </p>
                        <p className="mt-1 whitespace-pre-wrap wrap-anywhere">
                          {item.body}
                        </p>
                        <p className="mt-1 text-xs text-slate-500">
                          {item.visibility}
                        </p>
                        <CommentActions
                          comment={item}
                          onChanged={() =>
                            refreshEngagementQueries(queryClient)
                          }
                        />
                      </div>
                    ))}
                    {canAuthor &&
                    (root.visibility !== "client" || canApprove) ? (
                      <CommentReply
                        path={`${base}/comments`}
                        bound={{ ...bound, parentId: root.id }}
                      />
                    ) : null}
                  </div>
                ))}
                {!finding.comments.length && !canAuthor ? (
                  <p className="text-sm text-slate-500">No comments yet.</p>
                ) : null}
              </div>
              {canAuthor ? (
                <form onSubmit={comment.onSubmit} className="mt-3 space-y-2">
                  <textarea
                    className={area}
                    name="body"
                    aria-label="Finding comment"
                    required
                    placeholder="Review note or implementation comment"
                  />
                  <select
                    className={field}
                    name="visibility"
                    aria-label="Comment visibility"
                    defaultValue="team"
                  >
                    <option value="private">Private</option>
                    <option value="team">Team</option>
                    {canApprove ? <option value="client">Client</option> : null}
                  </select>
                  <ActionError
                    error={comment.error}
                    authRecovery={comment.authRecovery}
                  />
                  <Button type="submit" size="sm" disabled={comment.pending}>
                    <MessageSquareText className="size-4" />
                    Add comment
                  </Button>
                </form>
              ) : null}
            </details>
          </div>
        </div>
      ) : null}
    </article>
  );
}

/** Each comment with its replies, in the order they were written. */
function threads(comments: Comment[]) {
  const ids = new Set(comments.map((item) => item.id));
  return comments
    .filter((item) => !item.parentId || !ids.has(item.parentId))
    .map((root) => ({
      root,
      replies: comments.filter((item) => item.parentId === root.id),
    }));
}

function CommentReply({
  path,
  bound,
}: {
  path: string;
  bound: Record<string, string>;
}) {
  const [open, setOpen] = useState(false);
  const reply = useFormAction(path, bound, { onSuccess: () => setOpen(false) });
  if (!open)
    return (
      <Button
        type="button"
        size="sm"
        variant="ghost"
        className="ml-4"
        onClick={() => setOpen(true)}
      >
        Reply
      </Button>
    );
  return (
    <form onSubmit={reply.onSubmit} className="ml-4 space-y-2">
      <textarea
        className={area}
        name="body"
        aria-label="Reply to comment"
        required
        autoFocus
      />
      <ActionError error={reply.error} />
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={reply.pending}>
          Send reply
        </Button>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          disabled={reply.pending}
          onClick={() => setOpen(false)}
        >
          Cancel
        </Button>
      </div>
    </form>
  );
}

/** Statuses in which an author may remove a finding without an approver. */
const removableByAuthor = ["draft", "in_progress", "changes_requested"];

function RemoveFindings({
  engagementId,
  ids,
  subject,
  onRemoved,
}: {
  engagementId: string;
  ids: string[];
  subject: string;
  onRemoved?: () => void;
}) {
  const remove = useFormAction(
    `/api/app/findings/engagements/${encodeURIComponent(engagementId)}/remove-findings`,
    undefined,
    { onSuccess: onRemoved },
  );
  return (
    <form onSubmit={remove.onSubmit} className="mt-3 grid gap-3">
      <p className="text-sm text-slate-600">
        For false positives and mistakes. Published findings, and any in a
        report that has been issued, are kept.
      </p>
      {ids.map((id) => (
        <input key={id} type="hidden" name="ids" value={id} />
      ))}
      <Field label="Reason (optional)">
        <input
          className={field}
          name="reason"
          maxLength={500}
          placeholder="False positive"
        />
      </Field>
      <ActionError error={remove.error} />
      <ConfirmButton
        title={`Remove ${subject}?`}
        description="Removed findings are hidden from the engagement and future reports; select Refresh findings on existing draft reports to update them. You can restore them from Removed findings below; while removed, the identifier stays reserved and later scans skip the same scanner record."
        confirmLabel="Remove"
        className="w-fit"
        disabled={remove.pending || ids.length === 0}
      >
        Remove {subject}
      </ConfirmButton>
    </form>
  );
}

function RemovedFindingsPanel({
  engagementId,
  items,
  timeZone,
}: {
  engagementId: string;
  items: RemovedFindingRow[];
  timeZone: string;
}) {
  const restore = useFormAction(
    `/api/app/findings/engagements/${encodeURIComponent(engagementId)}/restore-findings`,
  );
  return (
    <details className="rounded-xl border bg-paper p-4">
      <summary className="cursor-pointer text-sm font-semibold">
        Removed findings ({items.length})
      </summary>
      <p className="mt-1 text-sm text-slate-500">
        Soft-deleted draft and review findings stay here so accidental removals
        can be restored with their narrative and links intact.
      </p>
      <ActionError error={restore.error} />
      <ul className="mt-3 divide-y">
        {items.map((item) => (
          <li
            key={item.id}
            className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm"
          >
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-slate-600">
                  {item.identifier}
                </span>
                <span className="font-medium">{item.title}</span>
                <SeverityPill value={item.severity} />
                <StatusPill>{item.status.replaceAll("_", " ")}</StatusPill>
              </div>
              <p className="mt-0.5 text-xs text-slate-500">
                Removed {formatDateTime(item.deletedAt, timeZone)}
              </p>
            </div>
            {item.canRestore ? (
              <form onSubmit={restore.onSubmit}>
                <input type="hidden" name="ids" value={item.id} />
                <Button
                  type="submit"
                  size="sm"
                  variant="secondary"
                  aria-label={`Restore ${item.identifier}`}
                  disabled={restore.pending}
                >
                  Restore
                </Button>
              </form>
            ) : (
              <span className="text-xs text-slate-500">
                Approver required to restore
              </span>
            )}
          </li>
        ))}
      </ul>
    </details>
  );
}

function TransitionForm({
  engagementId,
  findingId,
  currentStatus,
  canAuthor,
  canApprove,
}: {
  engagementId: string;
  findingId: string;
  currentStatus: string;
  canAuthor: boolean;
  canApprove: boolean;
}) {
  const [override, setOverride] = useState(false);
  const options = permittedTransitions(
    currentStatus,
    canAuthor,
    canApprove,
    override,
  );
  const [selectedStatus, setSelectedStatus] = useState(options[0] ?? "");
  const effectiveStatus = options.includes(selectedStatus)
    ? selectedStatus
    : (options[0] ?? "");
  const transition = useFormAction(
    `/api/app/findings/findings/${encodeURIComponent(findingId)}/transition`,
    { engagementId },
    {
      onSuccess: () => {
        setOverride(false);
        setSelectedStatus("");
      },
    },
  );
  return (
    <details className="rounded-lg border p-4">
      <summary className="cursor-pointer font-medium">
        Workflow transition
      </summary>
      {!canApprove && options.length === 0 ? (
        <p className="mt-3 text-sm text-slate-500">
          No transitions are available for your role from this status.
        </p>
      ) : (
        <form
          onSubmit={(event) => {
            if (options.length === 0) {
              event.preventDefault();
              return;
            }
            void transition.onSubmit(event);
          }}
          className="mt-3 space-y-3"
        >
          <Field label="Move to">
            <select
              className={field}
              name="toStatus"
              value={effectiveStatus}
              disabled={options.length === 0}
              onChange={(event) => setSelectedStatus(event.target.value)}
            >
              {options.length ? (
                options.map((status) => (
                  <option key={status} value={status}>
                    {status.replaceAll("_", " ")}
                  </option>
                ))
              ) : (
                <option value="">
                  Tick Authorised workflow override to choose a status
                </option>
              )}
            </select>
          </Field>
          <Field label="Comment">
            <textarea className={area} name="comment" />
          </Field>
          {canApprove ? (
            <>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  name="override"
                  checked={override}
                  onChange={(event) => setOverride(event.target.checked)}
                />
                Authorised workflow override
              </label>
              <Field label="Override reason">
                <textarea className={area} name="overrideReason" />
              </Field>
            </>
          ) : null}
          <ActionError error={transition.error} />
          <Button
            type="submit"
            size="sm"
            disabled={transition.pending || options.length === 0}
          >
            Apply transition
          </Button>
        </form>
      )}
    </details>
  );
}
