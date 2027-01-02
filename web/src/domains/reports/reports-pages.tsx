// OWNED BY reports. Ports of src/app/(app)/reports/{page,[id]/page,[id]/edit/page}.tsx.
import {
  keepPreviousData,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  Download,
  Eye,
  FileOutput,
  FileText,
  GitBranch,
  MessageSquare,
  Plus,
  Search,
} from "lucide-react";
import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { CommentActions } from "@/components/ui/comment-actions";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { StatusPill } from "@/components/ui/status-pill";
import {
  ApiError,
  action,
  api,
  browserNavigation,
  fitsKeepalive,
  formObject,
  redirectOnAuthError,
  type ActionResult,
} from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { holdSession } from "@/lib/session-activity";
import { cn, countLabel } from "@/lib/utils";
import {
  CleanupCoverageNotice,
  type CleanupCoverage,
} from "./cleanup-coverage";
import {
  DetectionCoverageNotice,
  type DetectionCoverage,
} from "./detection-coverage";
import { ReportLayoutEditor } from "./layout-editor";
import {
  field,
  formatDateTime,
  PageHeader,
  PageLoading,
  safeExternalHttpUrl,
  throwIfNotFound,
  type ReportExam,
  type ReportTemplateDefinition,
} from "./lib";

const area = `${field} min-h-24 py-2`;

/**
 * Runs a server-action replacement for a <form>, then refreshes data.
 *
 * The POST is sent with `keepalive` so a navigation right after the click
 * (a reload, as the acceptance suites do after "Queue generation") cannot
 * cancel it before it leaves the browser; a Next server action posted by a
 * native <form> survived that. keepalive bodies are capped at 64 KiB, which
 * these small forms never approach (layout saves use the editor instead).
 */
export function submitFormAction(path: string, form: HTMLFormElement) {
  const payload = formObject(form);
  return api<ActionResult>(path, {
    method: "POST",
    body: payload,
    keepalive: fitsKeepalive(payload),
  });
}

function useFormAction(invalidate: readonly unknown[][]) {
  const client = useQueryClient();
  const [error, setError] = useState<unknown>(null);
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  async function run(event: FormEvent<HTMLFormElement>, path: string) {
    event.preventDefault();
    if (inFlight.current) return;
    const form = event.currentTarget;
    inFlight.current = true;
    setError(null);
    setPending(true);
    try {
      const result = await submitFormAction(path, form);
      form.reset();
      await Promise.all(
        invalidate.map((queryKey) => client.invalidateQueries({ queryKey })),
      );
      const redirect = safeInternalPath(result.redirect, "");
      if (redirect) browserNavigation.assign(redirect);
    } catch (caught) {
      if (redirectOnAuthError(caught)) return;
      setError(caught ?? new Error("The action could not be completed"));
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }
  return { run, error, pending };
}

function ActionError({ error }: { error: unknown }) {
  if (!error) return null;
  const message =
    error instanceof ApiError || error instanceof Error
      ? error.message
      : "The action could not be completed";
  return (
    <p
      role="alert"
      className="mt-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
    >
      {message}
    </p>
  );
}

const DEFAULT_REPORT_STATUSES = [
  "draft",
  "internal_review",
  "changes_requested",
  "qa_approved",
  "client_review",
  "approved",
  "published",
  "superseded",
  "archived",
] as const;

type ReportPagination = { page: number; pageSize: number; total: number };

type ListData = {
  timeZone: string;
  reports: Array<{
    id: string;
    title: string;
    status: string;
    currentVersion: number;
    updatedAt: string;
    engagementId?: string;
    engagementName?: string;
    engagementReference?: string;
    clientName?: string;
    clientVisible?: boolean;
  }>;
  engagements: Array<{ id: string; name: string }>;
  templates: Array<{ id: string; name: string; version: number }>;
  statuses?: string[];
  pagination?: ReportPagination;
  canCreateReport?: boolean;
};

function reportsHref(q: string, status: string, page?: number) {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (status) params.set("status", status);
  if (page && page > 1) params.set("page", String(page));
  const suffix = params.toString();
  return suffix ? `/reports?${suffix}` : "/reports";
}

function reportPageRange({ page, pageSize, total }: ReportPagination) {
  if (total <= pageSize) return countLabel(total, "report");
  const first = (page - 1) * pageSize + 1;
  return `${first} to ${Math.min(first + pageSize - 1, total)} of ${total} reports`;
}

export function ReportsPage() {
  usePageTitle("Reports");
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const q = (params.get("q") ?? "").trim();
  const status = (params.get("status") ?? "").trim();
  const page = (params.get("page") ?? "").trim();
  const requestedEngagementId = (params.get("engagementId") ?? "").trim();
  const queryParams: Record<string, string> = {};
  if (q) queryParams.q = q;
  if (status) queryParams.status = status;
  if (page) queryParams.page = page;

  const { data, error, isPlaceholderData } = useQuery({
    queryKey: ["reports", "list", q, status, page],
    queryFn: () =>
      api<ListData>("/api/app/reports/reports", { query: queryParams }),
    placeholderData: keepPreviousData,
  });
  const defaultEngagementId =
    requestedEngagementId &&
    data?.engagements.some((eng) => eng.id === requestedEngagementId)
      ? requestedEngagementId
      : "";
  const listRef = useRef<HTMLDivElement>(null);
  const shownPage = useRef(page);
  useEffect(() => {
    if (shownPage.current === page) return;
    shownPage.current = page;
    listRef.current?.scrollIntoView?.({ block: "start" });
  }, [page]);
  throwIfNotFound(error);
  const create = useFormAction([["reports"]]);
  const statuses = data?.statuses ?? [...DEFAULT_REPORT_STATUSES];
  const pagination: ReportPagination = data?.pagination ?? {
    page: 1,
    pageSize: Math.max(data?.reports.length ?? 0, 25),
    total: data?.reports.length ?? 0,
  };
  const lastPage = Math.ceil(pagination.total / pagination.pageSize);
  const hasFilters = Boolean(q || status);
  const canCreateReport = data ? (data.canCreateReport ?? true) : false;

  function onFilterSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formData = new FormData(event.currentTarget);
    const nextQ = String(formData.get("q") ?? "").trim();
    const nextStatus = String(formData.get("status") ?? "").trim();
    navigate(reportsHref(nextQ, nextStatus));
  }

  return (
    <>
      <PageHeader
        title="Reports"
        description="Build, preview, review, approve, and publish immutable assessment reports."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        {canCreateReport ? (
          <section className="rounded-xl border bg-paper p-5">
            <div className="flex items-center gap-2">
              <Plus className="size-4" />
              <h2 className="font-semibold">New report</h2>
            </div>
            <form
              onSubmit={(event) =>
                void create.run(event, "/api/app/reports/create-report")
              }
              className="mt-4 grid gap-3 md:grid-cols-3"
            >
              <label className="text-sm font-medium">
                Engagement
                <select
                  key={defaultEngagementId}
                  className={field}
                  name="engagementId"
                  required
                  defaultValue={defaultEngagementId}
                >
                  <option value="" disabled>
                    Select engagement
                  </option>
                  {data?.engagements.map((engagement) => (
                    <option key={engagement.id} value={engagement.id}>
                      {engagement.name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-sm font-medium">
                Template
                <select
                  className={field}
                  name="templateId"
                  required
                  defaultValue=""
                >
                  <option value="" disabled>
                    Select template
                  </option>
                  {data?.templates.map((template) => (
                    <option key={template.id} value={template.id}>
                      {template.name} · v{template.version}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-sm font-medium">
                Report title
                <input
                  className={field}
                  name="title"
                  required
                  minLength={2}
                  maxLength={240}
                  placeholder="Assessment report"
                />
              </label>
              <Button
                type="submit"
                className="md:col-span-3 md:w-fit"
                disabled={
                  !data?.engagements.length ||
                  !data?.templates.length ||
                  create.pending
                }
              >
                Create report
              </Button>
              <div className="md:col-span-3">
                <ActionError error={create.error} />
              </div>
            </form>
          </section>
        ) : null}

        <div ref={listRef} className="space-y-3">
          <form
            action="/reports"
            method="get"
            onSubmit={onFilterSubmit}
            key={`${q}:${status}`}
            className="flex flex-wrap items-center gap-2"
          >
            <label className="relative block basis-full sm:max-w-sm sm:basis-auto sm:flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-400" />
              <span className="sr-only">Search reports</span>
              <input
                name="q"
                type="search"
                maxLength={200}
                defaultValue={q}
                placeholder="Search reports, engagements, or clients"
                className="h-9 w-full rounded-md border bg-paper pl-9 pr-3 text-sm"
              />
            </label>
            <label className="block">
              <span className="sr-only">Report status</span>
              <select
                name="status"
                defaultValue={status}
                className="h-9 rounded-md border bg-paper px-2.5 text-sm outline-none focus:border-[var(--harbour-500)]"
              >
                <option value="">All statuses</option>
                {statuses.map((option) => (
                  <option key={option} value={option}>
                    {option.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
            </label>
            <Button type="submit" variant="secondary">
              Filter
            </Button>
            {hasFilters ? (
              <Link
                to="/reports"
                className="px-2 text-xs font-medium text-[var(--harbour-700)] hover:underline"
              >
                Reset
              </Link>
            ) : null}
          </form>

          {data?.reports.length ? (
            <p className="text-sm text-slate-600" role="status">
              {reportPageRange(pagination)}
            </p>
          ) : null}

          <div
            aria-busy={isPlaceholderData}
            className={cn(
              "overflow-hidden rounded-xl border bg-paper",
              isPlaceholderData && "opacity-60",
            )}
          >
            {!data ? (
              <PageLoading />
            ) : data.reports.length ? (
              <div className="divide-y">
                {data.reports.map((report) => (
                  <div
                    key={report.id}
                    className="grid gap-3 p-4 sm:grid-cols-[minmax(0,1fr)_160px_110px] sm:items-center"
                  >
                    <div className="flex min-w-0 gap-3">
                      <span className="grid size-9 shrink-0 place-items-center rounded-md bg-muted">
                        <FileText className="size-4 text-slate-500" />
                      </span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <p className="truncate text-sm font-medium">
                            {report.title}
                          </p>
                          {report.clientVisible ? (
                            <StatusPill tone="success">
                              Shared in portal
                            </StatusPill>
                          ) : null}
                        </div>
                        {report.clientName || report.engagementName ? (
                          <p className="mt-0.5 break-words text-xs text-slate-600">
                            {report.clientName ? `${report.clientName} · ` : ""}
                            {report.engagementReference
                              ? `${report.engagementReference} · `
                              : ""}
                            {report.engagementId && report.engagementName ? (
                              <Link
                                to={`/engagements/${encodeURIComponent(report.engagementId)}?view=reports`}
                                className="font-medium text-[var(--harbour-700)] hover:underline"
                              >
                                {report.engagementName}
                              </Link>
                            ) : (
                              report.engagementName
                            )}
                          </p>
                        ) : null}
                        <p className="mt-1 text-xs text-slate-500">
                          Version {report.currentVersion} · Updated{" "}
                          {formatDateTime(report.updatedAt, data.timeZone)}
                        </p>
                      </div>
                    </div>
                    <StatusPill
                      tone={
                        report.status === "published"
                          ? "success"
                          : report.status === "changes_requested"
                            ? "warning"
                            : "info"
                      }
                    >
                      {report.status.replaceAll("_", " ")}
                    </StatusPill>
                    <Button asChild variant="secondary" size="sm">
                      <Link to={`/reports/${encodeURIComponent(report.id)}`}>
                        Open
                      </Link>
                    </Button>
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-14 text-center text-sm text-slate-500">
                {hasFilters
                  ? "No reports match the active filter."
                  : canCreateReport
                    ? "No reports yet. Create one from an engagement and a versioned template."
                    : "No reports yet."}
              </div>
            )}
          </div>

          {lastPage > 1 ? (
            <nav
              aria-label="Report pages"
              className="flex items-center justify-between gap-3 text-sm"
            >
              {pagination.page > 1 ? (
                <Button asChild variant="secondary">
                  <Link
                    to={reportsHref(q, status, pagination.page - 1)}
                    preventScrollReset
                  >
                    Previous
                  </Link>
                </Button>
              ) : (
                <Button variant="secondary" disabled>
                  Previous
                </Button>
              )}
              <span className="text-slate-600">
                Page {pagination.page} of {lastPage}
              </span>
              {pagination.page < lastPage ? (
                <Button asChild variant="secondary">
                  <Link
                    to={reportsHref(q, status, pagination.page + 1)}
                    preventScrollReset
                  >
                    Next
                  </Link>
                </Button>
              ) : (
                <Button variant="secondary" disabled>
                  Next
                </Button>
              )}
            </nav>
          ) : null}
        </div>
      </div>
    </>
  );
}

type VersionSummary = {
  id: string;
  version: number;
  status: string;
  immutable: boolean;
  clientVisible?: boolean;
  renderStatus: string;
  renderError: string | null;
  renderedAt: string | null;
  checksum: string | null;
  approvedAt: string | null;
  clientApprovedAt?: string | null;
  createdAt: string;
  exportFormats: Record<string, string>;
};

type ReportComment = {
  id: string;
  body: string;
  visibility: string;
  parentId: string | null;
  authorName?: string | null;
  createdAt: string;
  editedAt: string | null;
  canEdit?: boolean;
  canRemove?: boolean;
};

type TemplateRef = {
  id: string;
  name: string;
  version: number;
};

type TemplateSwitchSectionChange = {
  id: string;
  title: string;
  type: string;
  preservedWords: number;
};

type TemplateSwitchPreview = {
  currentTemplate: TemplateRef | null;
  targetTemplate: TemplateRef;
  expectedRevision: string;
  keptSections: TemplateSwitchSectionChange[];
  addedSections: TemplateSwitchSectionChange[];
  preservedCustomSections: TemplateSwitchSectionChange[];
  removedEmptySections: TemplateSwitchSectionChange[];
  styleChanges: string[];
  redactionTermsAdded: string[];
  totalPreservedWords: number;
};

type TemplateSwitchUndoSummary = {
  fromTemplate: TemplateRef | null;
  toTemplate: TemplateRef;
  switchedAt: string;
};

type ReportData = {
  timeZone: string;
  report: { id: string; title: string; status: string; engagementId: string };
  current: VersionSummary;
  versions: VersionSummary[];
  transitions: Array<{
    id: string;
    fromStatus: string;
    toStatus: string;
    comment: string | null;
    createdAt: string;
  }>;
  diff: {
    added: string[];
    removed: string[];
    changed: string[];
    changedSections: string[];
  } | null;
  reviewDiff?: {
    added: string[];
    removed: string[];
    changed: string[];
    changedSections: string[];
  } | null;
  exam: ReportExam | null;
  examIssues: string[];
  examStem: string;
  guideUrl: string;
  formats: string[];
  nextStatuses: string[];
  findings?: FindingCoverage;
  cleanup?: CleanupCoverage;
  detection?: DetectionCoverage;
  workflowNotes?: string[];
  comments?: ReportComment[];
  canEdit?: boolean;
  canExport?: boolean;
  canQueueGeneration?: boolean;
  canCreateRevision?: boolean;
  canDiscard?: boolean;
  canComment?: boolean;
  canPostClientComment?: boolean;
  currentTemplate?: TemplateRef | null;
  availableTemplates?: TemplateRef[];
  expectedRevision?: string;
  templateSwitchUndo?: TemplateSwitchUndoSummary | null;
};

export function reportPollInterval(
  renderStatus: string | undefined,
): number | false {
  return renderStatus === "queued" ||
    renderStatus === "running" ||
    renderStatus === "retrying"
    ? 2000
    : false;
}

function TransitionForm({
  statuses,
  pending,
  error,
  onSubmit,
}: {
  statuses: string[];
  pending: boolean;
  error: unknown;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const [status, setStatus] = useState(statuses[0]);
  const needsComment = status === "changes_requested";
  return (
    <form onSubmit={onSubmit} className="mt-4 space-y-3">
      <label className="block text-sm font-medium">
        Move to
        <select
          className={field}
          name="toStatus"
          value={status}
          onChange={(event) => setStatus(event.target.value)}
        >
          {statuses.map((item) => (
            <option key={item} value={item}>
              {item.replaceAll("_", " ")}
            </option>
          ))}
        </select>
      </label>
      <label className="block text-sm font-medium">
        Review comment{needsComment ? "" : " (optional)"}
        <textarea
          className={area}
          name="comment"
          maxLength={4000}
          required={needsComment}
        />
      </label>
      <Button type="submit" disabled={pending}>
        Apply transition
      </Button>
      <ActionError error={error} />
    </form>
  );
}

type CoveredFinding = { identifier: string; title: string; status: string };

type FindingCoverage = {
  included: number;
  hidden: CoveredFinding[];
  added: CoveredFinding[];
  waiting: CoveredFinding[];
  /** CVSS scores in this version that differ from their vector. */
  scores?: Array<{
    identifier: string;
    title: string;
    reported: string;
    calculated: string;
    problem: string;
  }>;
};

/** Says what this version, and the client's copy of it, leave out. */
function FindingCoverageSection({
  coverage,
  version,
  canRefresh,
  portalHref,
}: {
  coverage: FindingCoverage;
  version: number;
  canRefresh: boolean;
  portalHref: string;
}) {
  const { included, hidden, added, waiting, scores = [] } = coverage;
  const renderItem = (finding: CoveredFinding, showStatus: boolean) => (
    <li key={finding.identifier} className="wrap-anywhere">
      <span className="font-mono text-xs text-slate-600">
        {finding.identifier}
      </span>{" "}
      {finding.title}
      {showStatus ? (
        <span className="text-slate-600">
          {" "}
          ({finding.status.replaceAll("_", " ")})
        </span>
      ) : null}
    </li>
  );
  const group = (
    label: string,
    findings: CoveredFinding[],
    explanation: ReactNode,
    showStatus = false,
  ) =>
    findings.length ? (
      <div className="border-t pt-3">
        <h3 className="text-sm font-medium">
          {label}
          {findings.length > 5 ? ` (${findings.length})` : ""}
        </h3>
        <p className="mt-1 text-sm text-slate-600">{explanation}</p>
        <ul className="mt-2 space-y-1 text-sm">
          {findings
            .slice(0, 5)
            .map((finding) => renderItem(finding, showStatus))}
        </ul>
        {findings.length > 5 ? (
          <details className="mt-2">
            <summary className="cursor-pointer text-xs font-medium text-[var(--harbour-700)] hover:underline">
              Show {findings.length - 5} more findings ({findings.length} total)
            </summary>
            <ul className="mt-2 space-y-1 text-sm">
              {findings
                .slice(5)
                .map((finding) => renderItem(finding, showStatus))}
            </ul>
          </details>
        ) : null}
      </div>
    ) : null;
  return (
    <section
      aria-labelledby="report-findings-heading"
      className="rounded-xl border bg-paper p-5"
    >
      <h2 id="report-findings-heading" className="font-semibold">
        Findings in this report
      </h2>
      <p className="mt-1 text-sm text-slate-600">
        Version {version} includes {countLabel(included, "finding")}.
        {hidden.length + added.length + waiting.length === 0 && included
          ? " Every finding on this engagement is included and shared with the client."
          : ""}
      </p>
      {scores.length ? (
        <div className="mt-3 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-950">
          <h3 className="font-medium">Check the CVSS scores</h3>
          <p className="mt-1">
            {canRefresh
              ? "This version prints scores that differ from their vectors. Correct them in the findings and use Refresh findings before you issue the report."
              : "This version prints scores that differ from their vectors. Correct them in the findings first. The report then needs refreshed findings or a new revision."}
          </p>
          <ul className="mt-2 space-y-1">
            {scores.map((score) => (
              <li key={score.identifier} className="wrap-anywhere">
                <span className="font-mono text-xs">{score.identifier}</span>{" "}
                {score.title}: {score.reported || "no score"} in the report,{" "}
                {score.problem
                  ? "but its vector is not valid"
                  : `${score.calculated} by its vector`}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <div className="mt-3 space-y-3 empty:hidden">
        {group(
          "Hidden from the client",
          hidden,
          <>
            These are in the report but not shared in the client portal, so the
            client's preview and downloads leave them out.{" "}
            <Link
              to={portalHref}
              className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline"
            >
              Choose what to share
            </Link>
          </>,
        )}
        {group(
          "Ready, but not in this version",
          added,
          canRefresh
            ? "These passed QA after this version was written. Use Refresh findings to add them."
            : "These passed QA after this version was written. A new revision will include them.",
        )}
        {group(
          "Not ready for a report",
          waiting,
          "Reports include findings once they pass QA.",
          true,
        )}
      </div>
    </section>
  );
}

function commentVisibilityTone(visibility: string) {
  if (visibility === "client") return "success" as const;
  if (visibility === "team") return "info" as const;
  return "neutral" as const;
}

function commentVisibilityLabel(visibility: string) {
  if (visibility === "client") return "Client visible";
  if (visibility === "team") return "Team";
  return "Private";
}

function ReportCommentReplyForm({
  commentPath,
  parentId,
  queryKey,
}: {
  commentPath: string;
  parentId: string;
  queryKey: unknown[];
}) {
  const reply = useFormAction([queryKey]);
  return (
    <form
      onSubmit={(event) => void reply.run(event, commentPath)}
      className="mt-3 space-y-2"
    >
      <input type="hidden" name="parentId" value={parentId} />
      <div className="flex flex-wrap gap-2">
        <input
          name="body"
          required
          maxLength={5000}
          aria-label="Reply to comment"
          placeholder="Write a reply"
          className="h-9 min-w-44 flex-1 rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]"
        />
        <Button
          type="submit"
          size="sm"
          variant="secondary"
          disabled={reply.pending}
        >
          Reply
        </Button>
      </div>
      <ActionError error={reply.error} />
    </form>
  );
}

function ReportDiscussionCard({
  comments,
  canComment,
  canPostClientComment,
  commentPath,
  timeZone,
  queryKey,
}: {
  comments: ReportComment[];
  canComment: boolean;
  canPostClientComment: boolean;
  commentPath: string;
  timeZone: string;
  queryKey: unknown[];
}) {
  const create = useFormAction([queryKey]);
  const client = useQueryClient();
  const refresh = () => client.invalidateQueries({ queryKey });
  const roots = comments.filter((item) => !item.parentId);
  const repliesFor = (parentId: string) =>
    comments.filter((item) => item.parentId === parentId);

  return (
    <section className="rounded-xl border bg-paper p-5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <MessageSquare className="size-4" />
          <h2 className="font-semibold">Discussion</h2>
        </div>
        <span className="text-xs text-slate-500">
          {countLabel(comments.length, "comment")}
        </span>
      </div>
      <p className="mt-1 text-xs text-slate-500">
        Review feedback, internal notes, and client portal review comments.
      </p>
      {roots.length ? (
        <ul className="mt-4 space-y-3">
          {roots.map((item) => {
            const replies = repliesFor(item.id);
            const canReply =
              item.visibility === "client" ? canPostClientComment : canComment;
            return (
              <li key={item.id} className="rounded-lg border bg-muted/50 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">
                      {item.authorName ?? "Team member"}
                    </span>
                    <StatusPill tone={commentVisibilityTone(item.visibility)}>
                      {commentVisibilityLabel(item.visibility)}
                    </StatusPill>
                  </div>
                  <time className="text-xs text-slate-500">
                    {formatDateTime(item.createdAt, timeZone)}
                    {item.editedAt ? " · edited" : ""}
                  </time>
                </div>
                <p className="mt-2 whitespace-pre-wrap text-sm text-slate-700">
                  {item.body}
                </p>
                <CommentActions comment={item} onChanged={refresh} />
                {replies.length ? (
                  <ul className="mt-3 space-y-2 border-l-2 pl-3">
                    {replies.map((reply) => (
                      <li
                        key={reply.id}
                        className="rounded-md border bg-paper p-3 text-sm"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-medium text-slate-700">
                            {reply.authorName ?? "Team member"}
                          </span>
                          <time className="text-[11px] text-slate-500">
                            {formatDateTime(reply.createdAt, timeZone)}
                            {reply.editedAt ? " · edited" : ""}
                          </time>
                        </div>
                        <p className="mt-1 whitespace-pre-wrap text-slate-700">
                          {reply.body}
                        </p>
                        <CommentActions comment={reply} onChanged={refresh} />
                      </li>
                    ))}
                  </ul>
                ) : null}
                {canReply ? (
                  <ReportCommentReplyForm
                    commentPath={commentPath}
                    parentId={item.id}
                    queryKey={queryKey}
                  />
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="mt-4 text-sm text-slate-500">No comments yet.</p>
      )}
      {canComment ? (
        <form
          onSubmit={(event) => void create.run(event, commentPath)}
          className="mt-5 space-y-3 border-t pt-4"
        >
          <div className="grid gap-3 sm:grid-cols-[200px_minmax(0,1fr)]">
            <label className="block text-sm font-medium">
              Comment visibility
              <select className={field} name="visibility" defaultValue="team">
                <option value="team">Team</option>
                <option value="private">Private</option>
                {canPostClientComment ? (
                  <option value="client">Client visible</option>
                ) : null}
              </select>
            </label>
            <label className="block text-sm font-medium">
              Comment
              <textarea
                className={area}
                name="body"
                rows={3}
                maxLength={5000}
                required
                placeholder="Share review feedback, client responses, or revision notes"
              />
            </label>
          </div>
          <Button type="submit" size="sm" disabled={create.pending}>
            Post comment
          </Button>
          <ActionError error={create.error} />
        </form>
      ) : null}
    </section>
  );
}

function ReportTemplateCard({
  base,
  reportId,
  currentTemplate,
  availableTemplates,
  expectedRevision,
  templateSwitchUndo,
  canEdit,
  isRendering,
  canSwitch,
  timeZone,
  queryKey,
}: {
  base: string;
  reportId: string;
  currentTemplate?: TemplateRef | null;
  availableTemplates?: TemplateRef[];
  expectedRevision?: string;
  templateSwitchUndo?: TemplateSwitchUndoSummary | null;
  canEdit: boolean;
  isRendering: boolean;
  canSwitch: boolean;
  timeZone: string;
  queryKey: unknown[];
}) {
  const client = useQueryClient();
  const previewRef = useRef<HTMLDivElement | null>(null);
  const previewSeqRef = useRef(0);
  const options = availableTemplates ?? [];
  const newerRevision = currentTemplate
    ? options.find(
        (t) =>
          t.name === currentTemplate.name &&
          t.version > currentTemplate.version,
      )
    : undefined;
  const [selectedId, setSelectedId] = useState(
    () => newerRevision?.id ?? options[0]?.id ?? "",
  );
  const effectiveSelectedId = options.some((t) => t.id === selectedId)
    ? selectedId
    : (newerRevision?.id ?? options[0]?.id ?? "");
  const [preview, setPreview] = useState<TemplateSwitchPreview | null>(null);
  const [previewPending, setPreviewPending] = useState(false);
  const [previewError, setPreviewError] = useState<unknown>(null);
  const [applyPending, setApplyPending] = useState(false);
  const [applyError, setApplyError] = useState<unknown>(null);
  const [undoPending, setUndoPending] = useState(false);
  const [undoError, setUndoError] = useState<unknown>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    if (preview) {
      previewRef.current?.focus();
    }
  }, [preview]);

  async function refreshReportQueries() {
    // Drop any cached edit-page query so opening Write report after a switch or
    // undo always loads the fresh merged definition instead of mounting stale
    // sections into editor state.
    client.removeQueries({ queryKey: ["reports", "edit", reportId] });
    await Promise.all([
      client.invalidateQueries({ queryKey }),
      client.invalidateQueries({ queryKey: ["reports", "list"] }),
    ]);
  }

  async function loadPreview() {
    if (!effectiveSelectedId || previewPending) return;
    const seq = ++previewSeqRef.current;
    setPreviewPending(true);
    setPreviewError(null);
    setApplyError(null);
    setStatusMessage(null);
    try {
      const result = await api<TemplateSwitchPreview>(
        `${base}/template-switch-preview?templateId=${encodeURIComponent(effectiveSelectedId)}`,
      );
      if (previewSeqRef.current !== seq) return;
      setPreview(result);
    } catch (err) {
      if (previewSeqRef.current !== seq) return;
      setPreview(null);
      setPreviewError(err);
    } finally {
      if (previewSeqRef.current === seq) {
        setPreviewPending(false);
      }
    }
  }

  async function applySwitch() {
    if (!preview || applyPending) return;
    previewSeqRef.current++;
    setApplyPending(true);
    setApplyError(null);
    setStatusMessage(null);
    try {
      await action(`${base}/switch-template`, {
        templateId: preview.targetTemplate.id,
        expectedRevision: preview.expectedRevision,
      });
      setPreview(null);
      setStatusMessage(
        `Switched template to ${preview.targetTemplate.name} (v${preview.targetTemplate.version}). Authored prose and screenshots were kept.`,
      );
      await refreshReportQueries();
    } catch (err) {
      setApplyError(err);
    } finally {
      setApplyPending(false);
    }
  }

  async function undoSwitch() {
    if (!expectedRevision || undoPending) return;
    setUndoPending(true);
    setUndoError(null);
    setStatusMessage(null);
    try {
      await action(`${base}/undo-template-switch`, { expectedRevision });
      setPreview(null);
      setStatusMessage("Template switch undone.");
      await refreshReportQueries();
    } catch (err) {
      setUndoError(err);
    } finally {
      setUndoPending(false);
    }
  }

  if (!currentTemplate && !canSwitch && !templateSwitchUndo) return null;

  return (
    <section
      aria-labelledby="report-template-heading"
      className="rounded-xl border bg-paper p-5"
    >
      <h2 id="report-template-heading" className="font-semibold">
        Report template
      </h2>
      <p className="mt-1 text-sm text-slate-600">
        {currentTemplate
          ? `${currentTemplate.name} · v${currentTemplate.version}`
          : "No template recorded"}
      </p>
      {canSwitch && newerRevision ? (
        <p className="mt-2 rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-900">
          A newer revision of this template is available (
          <strong>
            {newerRevision.name} · v{newerRevision.version}
          </strong>
          ).
        </p>
      ) : null}
      {statusMessage ? (
        <p
          role="status"
          className="mt-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
        >
          {statusMessage}
        </p>
      ) : null}
      {canSwitch && templateSwitchUndo ? (
        <div className="mt-3 space-y-2 rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950">
          <p>
            Moved from{" "}
            <strong>
              {templateSwitchUndo.fromTemplate
                ? `${templateSwitchUndo.fromTemplate.name} v${templateSwitchUndo.fromTemplate.version}`
                : "the previous template"}
            </strong>{" "}
            to{" "}
            <strong>
              {templateSwitchUndo.toTemplate.name} v
              {templateSwitchUndo.toTemplate.version}
            </strong>{" "}
            ({formatDateTime(templateSwitchUndo.switchedAt, timeZone)}). Undo is
            available until you edit the draft, refresh findings, or publish the
            report.
          </p>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            disabled={undoPending}
            onClick={() => void undoSwitch()}
          >
            {undoPending ? "Undoing…" : "Undo template switch"}
          </Button>
          <ActionError error={undoError} />
        </div>
      ) : null}
      {canSwitch ? (
        options.length > 0 ? (
          <div className="mt-4 space-y-3 border-t pt-4">
            <label className="block text-sm font-medium">
              Move draft to another template
              <select
                className={field}
                aria-label="Target report template"
                value={effectiveSelectedId}
                onChange={(event) => {
                  previewSeqRef.current++;
                  setSelectedId(event.target.value);
                  setPreview(null);
                  setPreviewPending(false);
                  setPreviewError(null);
                  setApplyError(null);
                }}
              >
                {options.map((template) => (
                  <option key={template.id} value={template.id}>
                    {template.name} · v{template.version}
                  </option>
                ))}
              </select>
            </label>
            <p className="text-xs text-slate-500">
              Preview what changes before applying. Authored prose, renamed
              headings, and uploaded screenshots are kept while untouched
              template boilerplate updates to the target template. You can undo
              the switch before editing, refreshing findings, or publishing.
            </p>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={!effectiveSelectedId || previewPending}
              onClick={() => void loadPreview()}
            >
              {previewPending ? "Checking changes…" : "Preview template switch"}
            </Button>
            <ActionError error={previewError} />
            {preview ? (
              <div
                ref={previewRef}
                role="region"
                tabIndex={-1}
                aria-label="Template switch preview"
                className="space-y-3 rounded-lg border bg-muted/60 p-3 text-xs text-slate-800 outline-none focus:ring-2 focus:ring-[var(--harbour-500)]"
              >
                <p className="font-semibold">
                  Preview: {preview.targetTemplate.name} · v
                  {preview.targetTemplate.version}
                </p>
                <p>
                  Preserved written prose:{" "}
                  <strong>
                    {countLabel(preview.totalPreservedWords, "word")}
                  </strong>{" "}
                  across{" "}
                  {preview.keptSections.filter((s) => s.preservedWords > 0)
                    .length + preview.preservedCustomSections.length}{" "}
                  section(s).
                </p>
                {preview.keptSections.length > 0 ? (
                  <div>
                    <p className="font-medium text-slate-700">
                      Matched sections kept ({preview.keptSections.length})
                    </p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {preview.keptSections.map((s) => (
                        <li key={s.id}>
                          {s.title}
                          {s.preservedWords > 0
                            ? ` (${countLabel(s.preservedWords, "word")} kept)`
                            : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {preview.addedSections.length > 0 ? (
                  <div>
                    <p className="font-medium text-slate-700">
                      New sections added ({preview.addedSections.length})
                    </p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {preview.addedSections.map((s) => (
                        <li key={s.id}>{s.title}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {preview.preservedCustomSections.length > 0 ? (
                  <div>
                    <p className="font-medium text-slate-700">
                      Custom written sections preserved (
                      {preview.preservedCustomSections.length})
                    </p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {preview.preservedCustomSections.map((s) => (
                        <li key={s.id}>
                          {s.title} ({countLabel(s.preservedWords, "word")}{" "}
                          appended)
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {preview.removedEmptySections.length > 0 ? (
                  <div>
                    <p className="font-medium text-slate-700">
                      Empty or structural blocks removed (
                      {preview.removedEmptySections.length})
                    </p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {preview.removedEmptySections.map((s) => (
                        <li key={s.id}>{s.title}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {preview.styleChanges.length > 0 ? (
                  <div>
                    <p className="font-medium text-slate-700">
                      Layout and branding changes
                    </p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {preview.styleChanges.map((change) => (
                        <li key={change}>{change}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <Button
                    type="button"
                    size="sm"
                    disabled={applyPending}
                    onClick={() => void applySwitch()}
                  >
                    {applyPending ? "Applying…" : "Apply template"}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={applyPending}
                    onClick={() => {
                      setPreview(null);
                      setApplyError(null);
                    }}
                  >
                    Cancel
                  </Button>
                </div>
                <ActionError error={applyError} />
              </div>
            ) : null}
          </div>
        ) : (
          <p className="mt-3 border-t pt-3 text-xs text-slate-500">
            No other active templates are available for this report.
          </p>
        )
      ) : (
        <p className="mt-2 text-xs text-slate-500">
          {!canEdit
            ? "You do not have permission to change this report's template."
            : isRendering
              ? "Wait for report generation to finish before changing the template."
              : "Published, shared, or in-review versions stay locked to their template."}
        </p>
      )}
    </section>
  );
}

export function ReportPage() {
  const { id = "" } = useParams();
  const encodedId = encodeURIComponent(id);
  const key = ["reports", "report", id];
  const pollingRef = useRef(false);
  useEffect(() => {
    pollingRef.current = false;
  }, [id]);
  const { data, error } = useQuery({
    queryKey: key,
    queryFn: () =>
      api<ReportData>(
        `/api/app/reports/reports/${encodedId}`,
        pollingRef.current
          ? { headers: { "X-DingoDocs-Background": "1" } }
          : undefined,
      ),
    refetchInterval: (query) => {
      const interval = reportPollInterval(
        query.state.data?.current.renderStatus,
      );
      pollingRef.current = interval !== false;
      return interval;
    },
  });
  usePageTitle(data?.report.title ?? "Report");
  throwIfNotFound(error);
  const refresh = useFormAction([key, ["reports", "list"]]);
  const generate = useFormAction([key]);
  // Generation somebody started here counts as activity until it is done.
  const [generationStarted, setGenerationStarted] = useState(false);
  const generating =
    generationStarted &&
    reportPollInterval(data?.current.renderStatus) !== false;
  useEffect(() => (generating ? holdSession() : undefined), [generating]);
  const revision = useFormAction([key, ["reports", "list"]]);
  const discard = useFormAction([key, ["reports", "list"]]);
  const transition = useFormAction([key, ["reports", "list"]]);
  if (!data) return <PageLoading />;
  const {
    report,
    current,
    versions,
    transitions,
    diff: versionDiff,
    exam,
  } = data;
  const encodedReportId = encodeURIComponent(report.id);
  const base = `/api/app/reports/reports/${encodedReportId}`;
  const guideHref = safeExternalHttpUrl(data.guideUrl);
  const portalHref = `/engagements/${encodeURIComponent(report.engagementId)}?view=client-portal`;
  const sharedVersions = versions.filter((version) => version.clientVisible);
  const sharedEarlier = sharedVersions.filter(
    (version) => version.id !== current.id,
  );
  const workflowNotes = data.workflowNotes ?? [];
  const canEdit = data.canEdit ?? true;
  const canExport = data.canExport ?? true;
  const canQueueGeneration = data.canQueueGeneration ?? true;
  const canCreateRevision = data.canCreateRevision ?? true;
  return (
    <>
      <PageHeader
        title={report.title}
        description={`Version ${current.version} · ${current.status.replaceAll("_", " ")}`}
        breadcrumbs={[
          { label: "Reports", href: "/reports" },
          { label: report.title },
        ]}
        actions={
          <>
            {canEdit &&
              !current.immutable &&
              ["draft", "changes_requested"].includes(current.status) && (
                <>
                  <Button asChild>
                    <Link to={`/reports/${encodedId}/edit`}>Write report</Link>
                  </Button>
                  <form
                    onSubmit={(event) =>
                      void refresh.run(event, `${base}/refresh-findings`)
                    }
                  >
                    <Button
                      type="submit"
                      variant="secondary"
                      disabled={refresh.pending}
                    >
                      Refresh findings
                    </Button>
                  </form>
                </>
              )}
            <StatusPill
              tone={report.status === "published" ? "success" : "info"}
            >
              {report.status.replaceAll("_", " ")}
            </StatusPill>
            {canExport ? (
              <Button asChild variant="secondary">
                <a
                  href={`/api/v1/reports/${encodedReportId}/preview`}
                  target="_blank"
                  rel="noreferrer"
                >
                  <Eye className="size-4" />
                  Live preview
                </a>
              </Button>
            ) : null}
          </>
        }
      />
      <div className="px-4 pt-3 sm:px-6">
        <ActionError error={refresh.error} />
      </div>
      <div className="grid grid-cols-1 gap-6 px-4 py-6 sm:px-6 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="space-y-6">
          {data.findings && !exam ? (
            <FindingCoverageSection
              coverage={data.findings}
              version={current.version}
              canRefresh={
                canEdit &&
                !current.immutable &&
                ["draft", "changes_requested"].includes(current.status)
              }
              portalHref={portalHref}
            />
          ) : null}
          {data.cleanup ? (
            <CleanupCoverageNotice
              coverage={data.cleanup}
              engagementId={data.report.engagementId}
              canRefresh={
                canEdit &&
                !current.immutable &&
                ["draft", "changes_requested"].includes(current.status)
              }
            />
          ) : null}
          {data.detection ? (
            <DetectionCoverageNotice
              coverage={data.detection}
              engagementId={data.report.engagementId}
              canRefresh={
                canEdit &&
                !current.immutable &&
                ["draft", "changes_requested"].includes(current.status)
              }
            />
          ) : null}
          {data.reviewDiff ? (
            <section
              aria-labelledby="review-diff-heading"
              className="rounded-xl border border-sky-200 bg-sky-50/70 p-5"
            >
              <h2
                id="review-diff-heading"
                className="font-semibold text-slate-900"
              >
                Changes since last review request
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Compares findings, section text and screenshots, section order,
                and report details against the snapshot captured when changes
                were requested. Review the live preview or exports as well
                before approving.
              </p>
              {data.reviewDiff.added.length === 0 &&
              data.reviewDiff.removed.length === 0 &&
              data.reviewDiff.changed.length === 0 &&
              data.reviewDiff.changedSections.length === 0 ? (
                <p className="mt-3 text-sm text-slate-700">
                  No findings or report sections have changed since changes were
                  requested.
                </p>
              ) : (
                <ul className="mt-3 space-y-1 text-sm text-slate-800">
                  <li>
                    Added findings: {data.reviewDiff.added.join(", ") || "none"}
                  </li>
                  <li>
                    Removed findings:{" "}
                    {data.reviewDiff.removed.join(", ") || "none"}
                  </li>
                  <li>
                    Changed findings:{" "}
                    {data.reviewDiff.changed.join(", ") || "none"}
                  </li>
                  <li>
                    Changed sections:{" "}
                    {data.reviewDiff.changedSections.join(", ") || "none"}
                  </li>
                </ul>
              )}
            </section>
          ) : null}
          {exam && (
            <section className="rounded-xl border border-sky-200 bg-sky-50 p-5 text-slate-900">
              <h2 className="font-semibold">OSAI submission preparation</h2>
              <p className="mt-2 text-sm">
                {exam.candidateName} · {exam.osid || "OSID not entered"} ·{" "}
                {exam.candidateEmail}
              </p>
              {data.examIssues.length > 0 && (
                <ul className="mt-3 list-disc space-y-1 pl-5 text-sm">
                  {data.examIssues.map((issue) => (
                    <li key={issue}>{issue}</li>
                  ))}
                </ul>
              )}
              <p className="mt-3 text-sm">
                Save edits, generate the PDF below and inspect every page.
                Commands and queries must be selectable text; screenshots
                support each attack stage. The checklist cannot verify
                completeness or guarantee a score.
              </p>
              <p className="mt-3 text-sm">
                On Kali, create an unencrypted archive containing only your PDF.
                Keep the archive under 100 MB and submit within 24 hours after
                the exam ends.
              </p>
              <pre className="mt-3 overflow-x-auto rounded bg-white p-3 text-xs">{`7z a ${data.examStem}.7z ${data.examStem}.pdf\n7z l ${data.examStem}.7z\nstat -c %s ${data.examStem}.7z\nmd5sum ${data.examStem}.7z`}</pre>
              <p className="mt-2 text-sm">
                Compare the local archive MD5 with the portal hash after upload.{" "}
                {guideHref ? (
                  <a
                    className="underline"
                    href={guideHref}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Check the current OffSec guide
                  </a>
                ) : (
                  <span>Check the current OffSec guide</span>
                )}{" "}
                before final submission.
              </p>
            </section>
          )}
          <section className="rounded-xl border bg-paper p-5">
            <div className="flex items-center gap-2">
              <FileOutput className="size-4" />
              <h2 className="font-semibold">Server-side exports</h2>
            </div>
            <p className="mt-1 text-sm text-slate-500">
              PDF, DOCX, XLSX, PPTX, HTML, Markdown, and JSON use the same
              immutable report model as live preview.
            </p>
            {canQueueGeneration ? (
              <form
                onSubmit={(event) => {
                  setGenerationStarted(true);
                  void generate.run(event, `${base}/queue-generation`);
                }}
                className="mt-4 space-y-3"
              >
                <fieldset>
                  <legend className="text-sm font-medium">Formats</legend>
                  <div className="mt-2 flex flex-wrap gap-3">
                    {data.formats.map((format) => (
                      <label
                        key={format}
                        className="flex items-center gap-2 text-sm"
                      >
                        <input
                          type="checkbox"
                          name="formats"
                          value={format}
                          defaultChecked
                        />
                        {format.toUpperCase()}
                      </label>
                    ))}
                  </div>
                </fieldset>
                <Button
                  type="submit"
                  disabled={
                    current.immutable ||
                    current.status === "archived" ||
                    current.status === "superseded" ||
                    report.status === "archived" ||
                    report.status === "superseded" ||
                    generate.pending
                  }
                >
                  Queue generation
                </Button>
                <ActionError error={generate.error} />
              </form>
            ) : (
              <p className="mt-4 text-xs text-slate-500">
                {current.status === "archived" || report.status === "archived"
                  ? "Archived report versions cannot generate exports."
                  : current.status === "superseded" ||
                      report.status === "superseded"
                    ? "Superseded report versions cannot generate exports."
                    : "Export generation requires export permissions on an active engagement."}
              </p>
            )}
            <div className="mt-5 rounded-lg bg-muted p-4 text-sm">
              <p>
                <strong>Status:</strong>{" "}
                {current.renderStatus.replaceAll("_", " ")}
              </p>
              {current.renderError ? (
                <p className="mt-1 text-red-700">{current.renderError}</p>
              ) : null}
              {current.renderStatus === "retrying" ? (
                <p role="status" className="mt-1 text-sm">
                  The last attempt failed. Generation will retry automatically.
                  This page updates when the files are ready.
                </p>
              ) : null}
              {current.renderStatus === "completed" && current.renderedAt ? (
                <p className="mt-1 text-xs text-slate-500">
                  Rendered {formatDateTime(current.renderedAt, data.timeZone)}
                </p>
              ) : null}
            </div>
            {current.renderStatus === "completed" && canExport ? (
              <div className="mt-4 flex flex-wrap gap-2">
                {data.formats
                  .filter((format) => current.exportFormats[format])
                  .map((format) => (
                    <form
                      key={format}
                      action={`/api/v1/reports/${encodedReportId}/exports/${encodeURIComponent(format)}`}
                      method="post"
                    >
                      <Button type="submit" size="sm" variant="secondary">
                        <Download className="size-4" />
                        {format.toUpperCase()}
                      </Button>
                    </form>
                  ))}
              </div>
            ) : null}
          </section>
          <section className="rounded-xl border bg-paper p-5">
            <h2 className="font-semibold">Version history</h2>
            <div className="mt-3 divide-y">
              {versions.map((version) => (
                <div
                  key={version.id}
                  className="flex items-center justify-between gap-3 py-3 text-sm"
                >
                  <span className="flex flex-wrap items-center gap-2">
                    <span>
                      Version {version.version} ·{" "}
                      {version.status.replaceAll("_", " ")}
                    </span>
                    {version.clientVisible ? (
                      <StatusPill tone="success">Shared in portal</StatusPill>
                    ) : null}
                  </span>
                  <span className="text-xs text-slate-500">
                    {version.immutable
                      ? "Immutable"
                      : ["draft", "changes_requested"].includes(version.status)
                        ? "Editable"
                        : "Locked"}{" "}
                    · {formatDateTime(version.createdAt, data.timeZone)}
                  </span>
                </div>
              ))}
            </div>
            {versionDiff ? (
              <div className="mt-4 rounded-lg border bg-muted p-3 text-sm">
                <p className="font-medium">
                  Diff vs version {current.version - 1}
                </p>
                <ul className="mt-2 space-y-1 text-slate-600">
                  <li>
                    Added findings: {versionDiff.added.join(", ") || "none"}
                  </li>
                  <li>
                    Removed findings: {versionDiff.removed.join(", ") || "none"}
                  </li>
                  <li>
                    Changed findings: {versionDiff.changed.join(", ") || "none"}
                  </li>
                  <li>
                    Changed sections:{" "}
                    {versionDiff.changedSections.join(", ") || "none"}
                  </li>
                </ul>
              </div>
            ) : null}
            {current.immutable && canCreateRevision ? (
              <form
                onSubmit={(event) =>
                  void revision.run(event, `${base}/create-revision`)
                }
                className="mt-4"
              >
                <Button type="submit" disabled={revision.pending}>
                  <GitBranch className="size-4" />
                  Create new revision
                </Button>
                <ActionError error={revision.error} />
              </form>
            ) : null}
            {data.canDiscard ? (
              <form
                onSubmit={(event) =>
                  void discard.run(event, `${base}/discard-draft`)
                }
                className="mt-4"
              >
                {versions.length > 1 ? (
                  <ConfirmButton
                    title={`Discard version ${current.version}?`}
                    description="What was written in this version is deleted, and the report goes back to the version before it."
                    confirmLabel="Discard version"
                    disabled={discard.pending}
                  >
                    Discard version {current.version}
                  </ConfirmButton>
                ) : (
                  <ConfirmButton
                    title="Discard this draft?"
                    description="The report is archived. It stays in the list for reference, but cannot be edited or published."
                    confirmLabel="Discard draft"
                    disabled={discard.pending}
                  >
                    Discard draft
                  </ConfirmButton>
                )}
                <ActionError error={discard.error} />
              </form>
            ) : null}
          </section>
          <ReportDiscussionCard
            comments={data.comments ?? []}
            canComment={Boolean(data.canComment)}
            canPostClientComment={Boolean(data.canPostClientComment)}
            commentPath={`${base}/comments`}
            timeZone={data.timeZone}
            queryKey={key}
          />
          <section className="rounded-xl border bg-paper p-5">
            <h2 className="font-semibold">Audit trail</h2>
            <div className="mt-3 space-y-3">
              {transitions.map((item) => (
                <div key={item.id} className="border-l-2 pl-3 text-sm">
                  <p>
                    {item.fromStatus.replaceAll("_", " ")} →{" "}
                    {item.toStatus.replaceAll("_", " ")}
                  </p>
                  {item.comment ? (
                    <p className="mt-1 text-slate-600">{item.comment}</p>
                  ) : null}
                  <p className="mt-1 text-xs text-slate-500">
                    {formatDateTime(item.createdAt, data.timeZone)}
                  </p>
                </div>
              ))}
              {!transitions.length ? (
                <p className="text-sm text-slate-500">
                  No transitions recorded.
                </p>
              ) : null}
            </div>
          </section>
        </div>
        <aside className="space-y-6">
          <section className="rounded-xl border bg-paper p-5">
            <h2 className="font-semibold">Workflow</h2>
            <p className="mt-1 text-xs text-slate-500">
              Now: {report.status.replaceAll("_", " ")}. Every move is recorded
              in the audit trail.
            </p>
            {workflowNotes.length ? (
              <ul className="mt-3 space-y-1 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                {workflowNotes.map((note) => (
                  <li key={note}>{note}</li>
                ))}
              </ul>
            ) : null}
            {data.nextStatuses.length ? (
              <TransitionForm
                key={`${report.status}:${data.nextStatuses.join(",")}`}
                statuses={data.nextStatuses}
                pending={transition.pending}
                error={transition.error}
                onSubmit={(event) =>
                  void transition.run(event, `${base}/transition`)
                }
              />
            ) : (
              <p className="mt-4 text-sm text-slate-600">
                There is no further step you can take for this report.
              </p>
            )}
          </section>
          <ReportTemplateCard
            base={base}
            reportId={report.id}
            currentTemplate={data.currentTemplate}
            availableTemplates={data.availableTemplates}
            expectedRevision={data.expectedRevision}
            templateSwitchUndo={data.templateSwitchUndo}
            canEdit={canEdit}
            isRendering={
              current.renderStatus === "queued" ||
              current.renderStatus === "running"
            }
            canSwitch={
              canEdit &&
              !current.immutable &&
              !current.clientVisible &&
              ["draft", "changes_requested"].includes(current.status) &&
              ["draft", "changes_requested"].includes(report.status) &&
              current.renderStatus !== "queued" &&
              current.renderStatus !== "running"
            }
            timeZone={data.timeZone}
            queryKey={key}
          />
          <section className="rounded-xl border bg-paper p-5">
            <h2 className="font-semibold">Model snapshot</h2>
            <dl className="mt-3 space-y-2 text-sm">
              <div>
                <dt className="text-xs text-slate-500">Checksum</dt>
                <dd className="break-all font-mono text-xs">
                  {current.checksum ?? "Generate exports to calculate"}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Created</dt>
                <dd>{formatDateTime(current.createdAt, data.timeZone)}</dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Approval</dt>
                <dd>
                  {current.approvedAt
                    ? formatDateTime(current.approvedAt, data.timeZone)
                    : "Pending"}
                </dd>
              </div>
              {current.clientApprovedAt ? (
                <div>
                  <dt className="text-xs text-slate-500">Client approval</dt>
                  <dd>
                    {formatDateTime(current.clientApprovedAt, data.timeZone)}
                  </dd>
                </div>
              ) : null}
            </dl>
          </section>
          <section className="rounded-xl border bg-paper p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-semibold">Client portal</h2>
              <StatusPill
                tone={
                  current.clientVisible || sharedEarlier.length
                    ? "success"
                    : "neutral"
                }
              >
                {current.clientVisible
                  ? "Shared"
                  : sharedEarlier.length === 1
                    ? `v${sharedEarlier[0].version} shared`
                    : sharedEarlier.length > 1
                      ? `${sharedEarlier.length} versions shared`
                      : "Not shared"}
              </StatusPill>
            </div>
            <p className="mt-2 text-xs text-slate-500">
              {current.clientVisible
                ? `Version ${current.version} is visible to authorised contacts in the client portal.`
                : sharedEarlier.length === 1
                  ? `Version ${sharedEarlier[0].version} is visible in the client portal; version ${current.version} is not shared.`
                  : sharedEarlier.length > 1
                    ? `Versions ${sharedEarlier.map((v) => v.version).join(", ")} are visible in the client portal; version ${current.version} is not shared.`
                    : "No version of this report is currently shared in the client portal."}
            </p>
            <Button asChild variant="secondary" size="sm" className="mt-3">
              <Link to={portalHref}>Manage portal sharing</Link>
            </Button>
          </section>
        </aside>
      </div>
    </>
  );
}

type EditData = {
  report: { id: string; title: string };
  versionId: string;
  expectedRevision: string;
  editable: boolean;
  definition: ReportTemplateDefinition;
  customCss: string;
  cleanup?: CleanupCoverage;
  detection?: DetectionCoverage;
};

export function EditReportPage() {
  const { id = "" } = useParams();
  const encodedId = encodeURIComponent(id);
  const key = ["reports", "edit", id];
  const client = useQueryClient();
  const { data, error } = useQuery({
    queryKey: key,
    queryFn: () => api<EditData>(`/api/app/reports/reports/${encodedId}/edit`),
    refetchOnWindowFocus: false,
  });
  usePageTitle(data ? `Write ${data.report.title}` : "Write report");
  throwIfNotFound(error);
  if (!data) return <PageLoading />;
  return (
    <>
      <PageHeader
        title={`Write ${data.report.title}`}
        description="Write your report, add screenshots and exact commands, then save and regenerate exports."
        breadcrumbs={[
          { label: "Reports", href: "/reports" },
          { label: data.report.title, href: `/reports/${encodedId}` },
          { label: "Write report" },
        ]}
      />
      <div className="px-4 py-6 sm:px-6">
        {data.cleanup ? (
          <div className="mb-5 max-w-2xl">
            <CleanupCoverageNotice
              coverage={data.cleanup}
              canRefresh={data.editable}
            />
          </div>
        ) : null}
        {data.detection ? (
          <div className="mb-5 max-w-2xl">
            <DetectionCoverageNotice
              coverage={data.detection}
              canRefresh={data.editable}
            />
          </div>
        ) : null}
        {data.editable ? (
          <ReportLayoutEditor
            key={data.versionId}
            initialDefinition={data.definition}
            onSave={async (body) => {
              await action(
                `/api/app/reports/reports/${encodedId}/save-draft`,
                body,
              );
              // router.refresh(): new expectedRevision, same editor state.
              await Promise.all([
                client.invalidateQueries({ queryKey: key }),
                client.invalidateQueries({
                  queryKey: ["reports", "report", id],
                }),
                client.invalidateQueries({ queryKey: ["reports", "list"] }),
              ]);
            }}
            submitLabel="Save report draft"
            customCss={data.customCss}
            allowDefaultPageSize={false}
          >
            <input type="hidden" name="versionId" value={data.versionId} />
            <input
              type="hidden"
              name="expectedRevision"
              value={data.expectedRevision}
            />
            <label className="block max-w-2xl text-sm font-medium">
              Report title
              <input
                className={field}
                name="title"
                required
                minLength={2}
                maxLength={240}
                defaultValue={data.report.title}
              />
              <span className="mt-1 block text-xs font-normal text-slate-600">
                Clients see this on the report and in the portal once this
                version is shared. Text already written in the sections keeps
                the wording it has.
              </span>
            </label>
          </ReportLayoutEditor>
        ) : (
          <section className="max-w-2xl rounded-xl border bg-paper p-5">
            <p className="text-sm leading-6 text-slate-700">
              This version is in review or published. Request changes or create
              a revision before editing.
            </p>
            <Button asChild variant="secondary" className="mt-4">
              <Link to={`/reports/${encodedId}`}>Open report</Link>
            </Button>
          </section>
        )}
      </div>
    </>
  );
}
