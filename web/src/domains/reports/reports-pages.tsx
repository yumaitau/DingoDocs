// OWNED BY reports. Ports of src/app/(app)/reports/{page,[id]/page,[id]/edit/page}.tsx.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Download,
  Eye,
  FileOutput,
  FileText,
  GitBranch,
  Plus,
} from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { Button } from "@/components/ui/button";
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

type ListData = {
  timeZone: string;
  reports: Array<{
    id: string;
    title: string;
    status: string;
    currentVersion: number;
    updatedAt: string;
  }>;
  engagements: Array<{ id: string; name: string }>;
  templates: Array<{ id: string; name: string; version: number }>;
};

export function ReportsPage() {
  usePageTitle("Reports");
  const { data, error } = useQuery({
    queryKey: ["reports", "list"],
    queryFn: () => api<ListData>("/api/app/reports/reports"),
  });
  throwIfNotFound(error);
  const create = useFormAction([["reports"]]);
  return (
    <>
      <PageHeader
        title="Reports"
        description="Build, preview, review, approve, and publish immutable assessment reports."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6 lg:px-8">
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
                className={field}
                name="engagementId"
                required
                defaultValue=""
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
        <div className="overflow-hidden rounded-xl border bg-paper">
          {!data ? (
            <PageLoading />
          ) : data.reports.length ? (
            <div className="divide-y">
              {data.reports.map((report) => (
                <div
                  key={report.id}
                  className="grid gap-3 p-4 sm:grid-cols-[minmax(0,1fr)_160px_110px] sm:items-center"
                >
                  <div className="flex gap-3">
                    <span className="grid size-9 shrink-0 place-items-center rounded-md bg-muted">
                      <FileText className="size-4 text-slate-500" />
                    </span>
                    <div>
                      <p className="text-sm font-medium">{report.title}</p>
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
              No reports yet. Create one from an engagement and a versioned
              template.
            </div>
          )}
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
  exam: ReportExam | null;
  examIssues: string[];
  examStem: string;
  guideUrl: string;
  formats: string[];
  nextStatuses: string[];
  workflowNotes?: string[];
};

export function reportPollInterval(
  renderStatus: string | undefined,
): number | false {
  return renderStatus === "queued" || renderStatus === "running" ? 2000 : false;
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

export function ReportPage() {
  const { id = "" } = useParams();
  const encodedId = encodeURIComponent(id);
  const key = ["reports", "report", id];
  const { data, error } = useQuery({
    queryKey: key,
    queryFn: () => api<ReportData>(`/api/app/reports/reports/${encodedId}`),
    refetchInterval: (query) =>
      reportPollInterval(query.state.data?.current.renderStatus),
  });
  usePageTitle(data?.report.title ?? "Report");
  throwIfNotFound(error);
  const refresh = useFormAction([key, ["reports", "list"]]);
  const generate = useFormAction([key]);
  const revision = useFormAction([key, ["reports", "list"]]);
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
            {!current.immutable &&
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
          </>
        }
      />
      <div className="px-4 pt-3 sm:px-6 lg:px-8">
        <ActionError error={refresh.error} />
      </div>
      <div className="grid grid-cols-1 gap-6 px-4 py-6 sm:px-6 lg:px-8 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="space-y-6">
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
              PDF, DOCX, HTML, Markdown, and JSON use the same immutable report
              model as live preview.
            </p>
            <form
              onSubmit={(event) =>
                void generate.run(event, `${base}/queue-generation`)
              }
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
                disabled={current.immutable || generate.pending}
              >
                Queue generation
              </Button>
              <ActionError error={generate.error} />
            </form>
            <div className="mt-5 rounded-lg bg-muted p-4 text-sm">
              <p>
                <strong>Status:</strong>{" "}
                {current.renderStatus.replaceAll("_", " ")}
              </p>
              {current.renderError ? (
                <p className="mt-1 text-red-700">{current.renderError}</p>
              ) : null}
              {current.renderedAt ? (
                <p className="mt-1 text-xs text-slate-500">
                  Rendered {formatDateTime(current.renderedAt, data.timeZone)}
                </p>
              ) : null}
            </div>
            {current.renderStatus === "completed" ? (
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
            {current.immutable ? (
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
          </section>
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
      <div className="px-4 py-6 sm:px-6 lg:px-8">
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
              ]);
            }}
            submitLabel="Save report draft"
            customCss={data.customCss}
          >
            <input type="hidden" name="versionId" value={data.versionId} />
            <input
              type="hidden"
              name="expectedRevision"
              value={data.expectedRevision}
            />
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
