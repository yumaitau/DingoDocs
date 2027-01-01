// Port of src/app/(portal)/portal/engagements/[id]/page.tsx.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  FileCheck2,
  FileText,
  MessageSquare,
  RefreshCcw,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { NotFound } from "@/app/router";
import { Button } from "@/components/ui/button";
import { CommentActions } from "@/components/ui/comment-actions";
import { Loading } from "@/components/ui/loading";
import { SeverityPill } from "@/components/ui/status-pill";
import { Markdown } from "@/components/ui/markdown";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { canInlinePreviewEvidence } from "@/lib/evidence";
import { api, ApiError } from "@/lib/api";
import type { AuthRecovery } from "@/lib/use-unsaved-changes";
import { usePageTitle } from "@/lib/head";
import { useSession } from "@/lib/session";
import { PortalCleanup } from "./cleanup";
import { formatDateTime, humanise } from "./format";
import type { PortalComment, PortalEngagementData } from "./types";
import { usePortalAction } from "./use-action";

export const portalEngagementKey = (id: string) =>
  ["portal", "engagement", id] as const;

const PORTAL_SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
] as const;

const PORTAL_FINDING_STATUSES = [
  "published",
  "remediation_in_progress",
  "ready_for_retest",
  "retested",
  "resolved",
  "risk_accepted",
  "closed",
] as const;

function canWritePortal(accessLevel: string, status: string) {
  if (status === "archived" || status === "cancelled") return false;
  return accessLevel === "standard" || accessLevel === "administrator";
}

export default function PortalEngagementPage() {
  const { id = "" } = useParams();
  const session = useSession().data;
  const timeZone =
    session?.organisation?.timeZone ?? session?.user.timeZone ?? "UTC";
  const query = useQuery({
    queryKey: portalEngagementKey(id),
    queryFn: () =>
      api<PortalEngagementData>(
        `/api/app/portal/engagements/${encodeURIComponent(id)}`,
      ),
    retry: (count, error) =>
      !(error instanceof ApiError && error.status < 500) && count < 2,
  });
  usePageTitle(query.data?.engagement.name ?? null);
  if (query.isError) {
    if (query.error instanceof ApiError && query.error.status === 404)
      return <NotFound />;
    throw query.error;
  }
  if (!query.data) return <Loading />;
  return (
    <EngagementView key={id} portal={query.data} id={id} timeZone={timeZone} />
  );
}

function EngagementView({
  portal,
  id,
  timeZone,
}: {
  portal: PortalEngagementData;
  id: string;
  timeZone: string;
}) {
  const { engagement } = portal;
  const isClosed =
    engagement.status === "archived" || engagement.status === "cancelled";
  const canWrite = canWritePortal(engagement.accessLevel, engagement.status);
  const key = portalEngagementKey(id);
  const [findingQuery, setFindingQuery] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("");
  const [findingStatus, setFindingStatus] = useState("");
  // A filter should hide edited forms without dropping questions, updates or files.
  const [edited, setEdited] = useState<Set<string>>(() => new Set());
  const ownersByFinding = new Map<string, string[]>();
  for (const update of portal.remediationUpdates) {
    if (!update.owner) continue;
    const list = ownersByFinding.get(update.findingId);
    if (list) list.push(update.owner);
    else ownersByFinding.set(update.findingId, [update.owner]);
  }
  const statusOptions = Array.from(
    new Set<string>([
      ...PORTAL_FINDING_STATUSES,
      ...portal.findings.map((finding) => finding.status),
    ]),
  );
  const needle = findingQuery.trim().toLowerCase();
  const hasFindingFilter = Boolean(needle || findingSeverity || findingStatus);
  const filteredFindings = hasFindingFilter
    ? portal.findings.filter((finding) => {
        if (findingSeverity && finding.severity !== findingSeverity) {
          return false;
        }
        if (findingStatus && finding.status !== findingStatus) {
          return false;
        }
        if (!needle) return true;
        const fields = [
          finding.identifier,
          finding.title,
          finding.clientOwner ?? "",
          ...(ownersByFinding.get(finding.id) ?? []),
          ...(finding.affectedAssets ?? []),
        ];
        return fields.some((value) => value.toLowerCase().includes(needle));
      })
    : portal.findings;
  const visible = new Set(filteredFindings.map((finding) => finding.id));
  return (
    <div className="space-y-8">
      <div>
        <Link
          to="/portal"
          className="inline-flex items-center gap-2 text-sm font-medium text-[var(--harbour-700)] hover:underline"
        >
          <ArrowLeft className="size-4" /> All engagements
        </Link>
        <div className="mt-5 flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-xs font-medium uppercase tracking-wide text-slate-600">
              {engagement.clientName} · {engagement.reference}
            </p>
            <h1 className="mt-1 text-2xl font-semibold tracking-tight">
              {engagement.name}
            </h1>
            <p className="mt-2 text-sm text-slate-600">
              {engagement.type} ·{" "}
              <span className="capitalize">{humanise(engagement.status)}</span>
            </p>
          </div>
          <span className="rounded-full bg-primary-soft px-3 py-1.5 text-xs font-semibold text-[var(--harbour-700)]">
            {engagement.accessLevel} access
          </span>
        </div>
        {engagement.objectives && (
          <p className="mt-4 max-w-3xl text-sm leading-6 text-slate-600">
            {engagement.objectives}
          </p>
        )}
        {isClosed && (
          <p
            role="status"
            className="mt-4 rounded-lg border border-slate-200 bg-muted px-4 py-3 text-sm text-slate-700"
          >
            This engagement is {engagement.status}. Shared records remain
            available for review and download, and new updates are disabled.
          </p>
        )}
      </div>

      <section className="rounded-xl border bg-paper">
        <SectionHeading
          icon={ShieldCheck}
          title="Approved scope"
          description={
            portal.approvedScope
              ? `Scope version ${portal.approvedScope.version}, approved ${portal.approvedScope.approvedAt ? formatDateTime(portal.approvedScope.approvedAt, timeZone) : "without a recorded date"}.`
              : "No approved scope has been shared yet."
          }
        />
        {portal.scope.length > 0 && (
          <ul className="divide-y">
            {portal.scope.map((item) => (
              <li
                key={item.id}
                className="grid gap-2 p-5 sm:grid-cols-[minmax(0,1fr)_auto]"
              >
                <div>
                  <p className="font-medium">{item.name}</p>
                  <p className="mt-1 break-all font-mono text-xs text-slate-500">
                    {item.value}
                  </p>
                  {item.testingRestrictions && (
                    <p className="mt-2 text-sm text-slate-600">
                      Restriction: {item.testingRestrictions}
                    </p>
                  )}
                </div>
                <span className="text-xs font-medium capitalize text-slate-500">
                  {humanise(item.scopeStatus)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded-xl border bg-paper">
        <SectionHeading
          icon={ShieldCheck}
          title="Engagement analytics"
          description="Open findings, remediation progress, retest outcomes, and overdue items from shared portal data."
        />
        <div className="grid gap-x-10 gap-y-4 border-t p-5 sm:grid-cols-2 lg:grid-cols-4">
          <AnalyticsStat
            label="Open findings"
            value={String(portal.analytics.openCount)}
          />
          <AnalyticsStat
            label="Overdue"
            value={String(portal.analytics.overdueCount)}
          />
          <div>
            <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Open by severity
            </p>
            <ul className="mt-2 space-y-1 text-sm text-slate-700">
              {Object.keys(portal.analytics.openBySeverity).length ? (
                Object.entries(portal.analytics.openBySeverity).map(
                  ([severity, count]) => (
                    <li key={severity} className="flex justify-between gap-3">
                      <span className="capitalize">{severity}</span>
                      <span className="font-medium">{count}</span>
                    </li>
                  ),
                )
              ) : (
                <li className="text-slate-500">None open</li>
              )}
            </ul>
          </div>
          <div>
            <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Remediation status
            </p>
            <ul className="mt-2 space-y-1 text-sm text-slate-700">
              {Object.keys(portal.analytics.remediationStatusCounts).length ? (
                Object.entries(portal.analytics.remediationStatusCounts).map(
                  ([status, count]) => (
                    <li key={status} className="flex justify-between gap-3">
                      <span className="capitalize">{humanise(status)}</span>
                      <span className="font-medium">{count}</span>
                    </li>
                  ),
                )
              ) : (
                <li className="text-slate-500">No updates yet</li>
              )}
            </ul>
          </div>
        </div>
        {Object.keys(portal.analytics.retestOutcomeCounts).length > 0 && (
          <div className="border-t p-5">
            <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Retest outcomes
            </p>
            <ul className="mt-2 flex flex-wrap gap-3 text-sm text-slate-700">
              {Object.entries(portal.analytics.retestOutcomeCounts).map(
                ([outcome, count]) => (
                  <li
                    key={outcome}
                    className="rounded-full bg-muted px-3 py-1 capitalize"
                  >
                    {humanise(outcome)} · {count}
                  </li>
                ),
              )}
            </ul>
          </div>
        )}
      </section>

      <section className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-xl font-semibold">Published findings</h2>
            <p className="mt-1 text-sm text-slate-600">
              Track ownership, submit remediation evidence, and request
              verification.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="secondary">
              <a
                href={`/api/portal/engagements/${encodeURIComponent(id)}/findings/export?format=csv`}
              >
                Download CSV
              </a>
            </Button>
            <Button asChild size="sm" variant="secondary">
              <a
                href={`/api/portal/engagements/${encodeURIComponent(id)}/findings/export?format=xlsx`}
              >
                Download XLSX
              </a>
            </Button>
          </div>
        </div>
        {portal.findings.length ? (
          <>
            <div className="min-w-0">
              <div className="filter-row">
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-600">
                    Filter published findings
                  </span>
                  <input
                    type="search"
                    value={findingQuery}
                    onChange={(event) => setFindingQuery(event.target.value)}
                    placeholder="Identifier, title, owner, or asset"
                    className="h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-600">
                    Filter severity
                  </span>
                  <select
                    value={findingSeverity}
                    onChange={(event) => setFindingSeverity(event.target.value)}
                    className="h-9 w-full rounded-md border bg-paper px-2.5 text-sm capitalize"
                  >
                    <option value="">All severities</option>
                    {PORTAL_SEVERITIES.map((severity) => (
                      <option key={severity} value={severity}>
                        {severity}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-slate-600">
                    Filter status
                  </span>
                  <select
                    value={findingStatus}
                    onChange={(event) => setFindingStatus(event.target.value)}
                    className="h-9 w-full rounded-md border bg-paper px-2.5 text-sm capitalize"
                  >
                    <option value="">All statuses</option>
                    {statusOptions.map((status) => (
                      <option key={status} value={status}>
                        {humanise(status)}
                      </option>
                    ))}
                  </select>
                </label>
                {hasFindingFilter ? (
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => {
                      setFindingQuery("");
                      setFindingSeverity("");
                      setFindingStatus("");
                    }}
                  >
                    Reset
                  </Button>
                ) : null}
              </div>
              {hasFindingFilter ? (
                <p role="status" className="mt-2.5 text-xs text-slate-600">
                  Showing {filteredFindings.length} of {portal.findings.length}{" "}
                  published{" "}
                  {portal.findings.length === 1 ? "finding" : "findings"}.
                </p>
              ) : null}
            </div>
            {portal.findings.map((finding) =>
              visible.has(finding.id) || edited.has(finding.id) ? (
                <FindingCard
                  key={finding.id}
                  hidden={!visible.has(finding.id)}
                  onEdit={() =>
                    setEdited((ids) =>
                      ids.has(finding.id) ? ids : new Set(ids).add(finding.id),
                    )
                  }
                  portal={portal}
                  finding={finding}
                  id={id}
                  timeZone={timeZone}
                  canWrite={canWrite}
                  queryKey={[...key]}
                />
              ) : null,
            )}
            {!filteredFindings.length ? (
              <EmptyState message="No published findings match the active filter." />
            ) : null}
          </>
        ) : (
          <EmptyState message="No published findings have been shared." />
        )}
      </section>

      <ReportsSection
        portal={portal}
        id={id}
        timeZone={timeZone}
        canWrite={canWrite}
        queryKey={[...key]}
      />

      {portal.cleanup?.length ? (
        <PortalCleanup items={portal.cleanup} timeZone={timeZone} />
      ) : null}

      <section className="rounded-xl border bg-paper">
        <SectionHeading
          icon={FileText}
          title="Shared evidence"
          description="Only evidence explicitly classified as client visible appears here."
        />
        {portal.evidence.length ? (
          <ul className="divide-y">
            {portal.evidence.map((item) => (
              <li
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-3 p-5"
              >
                <div className="min-w-0">
                  <p className="break-all text-sm font-medium">
                    {item.originalFilename}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    {item.mediaType} · version {item.version} ·{" "}
                    {formatDateTime(item.createdAt, timeZone)}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <code className="text-[10px] text-slate-500">
                    SHA-256 {item.sha256.slice(0, 12)}…
                  </code>
                  {canInlinePreviewEvidence(item.mediaType) ? (
                    <Button asChild size="sm" variant="secondary">
                      <a
                        href={`/api/v1/evidence/${encodeURIComponent(item.id)}/preview`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Preview
                      </a>
                    </Button>
                  ) : null}
                  <form
                    action={`/api/v1/evidence/${encodeURIComponent(item.id)}/download`}
                    method="post"
                  >
                    <Button type="submit" size="sm" variant="secondary">
                      Download
                    </Button>
                  </form>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <div className="border-t p-5 text-sm text-slate-500">
            No client-visible evidence has been shared.
          </div>
        )}
      </section>
    </div>
  );
}

type CardProps = {
  portal: PortalEngagementData;
  id: string;
  timeZone: string;
  canWrite: boolean;
  queryKey: unknown[];
};

function ActionError({
  error,
  authRecovery,
}: {
  error: string | null;
  authRecovery?: AuthRecovery | null;
}) {
  if (authRecovery) return <SessionRecoveryAlert recovery={authRecovery} />;
  if (!error) return null;
  return (
    <p role="alert" className="text-xs text-red-700">
      {error}
    </p>
  );
}

function FindingCard({
  hidden,
  onEdit,
  portal,
  finding,
  id,
  timeZone,
  canWrite,
  queryKey,
}: CardProps & {
  hidden: boolean;
  onEdit: () => void;
  finding: PortalEngagementData["findings"][number];
}) {
  const updates = portal.remediationUpdates.filter(
    (update) => update.findingId === finding.id,
  );
  const attempts = portal.retestAttempts.filter(
    (attempt) => attempt.findingId === finding.id,
  );
  const openRetest = attempts.find((attempt) =>
    ["requested", "scheduled"].includes(attempt.status),
  );
  const comments = portal.comments.filter(
    (comment) =>
      comment.targetType === "finding" && comment.targetId === finding.id,
  );
  const linkedEvidence = portal.evidence.filter((file) =>
    finding.evidenceIds?.includes(file.id),
  );
  const remediation = usePortalAction([queryKey], {
    preserveOnAuthError: true,
  });
  const upload = usePortalAction([queryKey], { preserveOnAuthError: true });
  const retest = usePortalAction([queryKey], { preserveOnAuthError: true });
  const cancelRetest = usePortalAction([queryKey]);
  const comment = usePortalAction([queryKey], { preserveOnAuthError: true });
  const jira = usePortalAction([queryKey]);
  const [jiraStatus, setJiraStatus] = useState<string | null>(null);
  const isFinalised =
    finding.status === "closed" || finding.status === "resolved";
  const base = `/api/app/portal/engagements/${encodeURIComponent(id)}`;
  return (
    <article
      hidden={hidden}
      onInput={onEdit}
      className="rounded-xl border bg-paper"
    >
      <div className="border-b p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              {finding.identifier} · version {finding.version}
            </p>
            <h3 className="mt-1 text-lg font-semibold">{finding.title}</h3>
          </div>
          <div className="flex gap-2">
            <SeverityPill value={finding.severity} />
            <span className="rounded-full bg-muted px-2.5 py-1 text-xs font-medium capitalize">
              {humanise(finding.status)}
            </span>
          </div>
        </div>
        {finding.executiveSummary && (
          <Markdown className="mt-4 text-slate-700">
            {finding.executiveSummary}
          </Markdown>
        )}
      </div>
      <div className={canWrite ? "grid gap-6 p-5 lg:grid-cols-2" : "p-5"}>
        <div className="space-y-4">
          {finding.affectedAssets?.length ? (
            <div>
              <h4 className="text-sm font-semibold">
                Affected assets ({finding.affectedAssets.length})
              </h4>
              <ul className="mt-1 max-h-56 space-y-1 overflow-y-auto text-sm text-slate-600">
                {finding.affectedAssets.map((name, index) => (
                  <li key={`${index}:${name}`} className="wrap-anywhere">
                    {name}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {finding.businessImpact && (
            <TextBlock title="Business impact" body={finding.businessImpact} />
          )}
          {finding.remediation && (
            <TextBlock
              title="Recommended remediation"
              body={finding.remediation}
            />
          )}
          {finding.verificationGuidance && (
            <TextBlock
              title="Verification guidance"
              body={finding.verificationGuidance}
            />
          )}
          {updates.length > 0 && (
            <div>
              <h4 className="text-sm font-semibold">Remediation history</h4>
              <ul className="mt-2 space-y-2 border-l pl-3">
                {updates.map((update) => (
                  <li key={update.id} className="text-xs text-slate-600">
                    <span className="font-semibold capitalize text-slate-800">
                      {humanise(update.status)}
                    </span>
                    {update.owner ? ` · ${update.owner}` : ""} ·{" "}
                    {formatDateTime(update.createdAt, timeZone)}
                    {update.note && <p className="mt-1">{update.note}</p>}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {attempts.length > 0 && (
            <div>
              <h4 className="text-sm font-semibold">Retesting</h4>
              <ul className="mt-2 space-y-2">
                {attempts.map((attempt) => (
                  <li
                    key={attempt.id}
                    className="rounded-lg bg-muted p-3 text-xs text-slate-600"
                  >
                    <span className="font-semibold capitalize text-slate-800">
                      {attempt.status}
                    </span>
                    {attempt.outcome ? ` · ${humanise(attempt.outcome)}` : ""}
                    {attempt.scheduledFor
                      ? ` · scheduled ${formatDateTime(attempt.scheduledFor, timeZone)}`
                      : ""}
                    {portal.retestNotes
                      .filter((note) => note.retestAttemptId === attempt.id)
                      .map((note) => (
                        <p key={note.id} className="mt-2">
                          {note.body}
                        </p>
                      ))}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <CommentList
            comments={comments}
            timeZone={timeZone}
            engagementId={id}
            targetType="finding"
            targetId={finding.id}
            canWrite={canWrite}
            canEdit={canWrite && !isFinalised}
            queryKey={queryKey}
          />
        </div>
        {canWrite ? (
          <div className="space-y-4">
            {isFinalised ? (
              <div className="space-y-2 rounded-lg border p-4">
                <h4 className="text-sm font-semibold">Update remediation</h4>
                <p className="text-sm text-slate-600">
                  This finding is {finding.status}, so remediation updates are
                  closed.
                </p>
                <p className="text-xs text-slate-500">
                  If you disagree with closure or need to share late remediation
                  details, post a comment below to ask the assessment team to
                  reopen it.
                </p>
              </div>
            ) : (
              <form
                key={`${finding.id}:${finding.clientOwner ?? ""}`}
                onSubmit={remediation.submit(`${base}/submit-remediation`, {
                  findingId: finding.id,
                })}
                className="space-y-3 rounded-lg border p-4"
              >
                <h4 className="text-sm font-semibold">Update remediation</h4>
                <label className="block text-xs font-medium text-slate-600">
                  Status
                  <select
                    name="status"
                    required
                    className="mt-1 min-h-10 w-full rounded-md border bg-paper px-3 text-sm"
                  >
                    <option value="in_progress">In progress</option>
                    <option value="remediated">
                      Remediated (ready for retest)
                    </option>
                    <option value="partially_remediated">
                      Partially remediated
                    </option>
                    <option value="not_remediated">Not remediated</option>
                    <option value="risk_accepted">Risk accepted</option>
                    <option value="open">Open</option>
                  </select>
                </label>
                <label className="block text-xs font-medium text-slate-600">
                  Owner
                  <input
                    name="owner"
                    defaultValue={finding.clientOwner ?? ""}
                    maxLength={200}
                    className="mt-1 min-h-10 w-full rounded-md border px-3 text-sm"
                  />
                </label>
                <label className="block text-xs font-medium text-slate-600">
                  Update note
                  <textarea
                    name="note"
                    rows={3}
                    maxLength={5000}
                    className="mt-1 w-full rounded-md border p-3 text-sm"
                  />
                </label>
                <ActionError
                  error={remediation.error}
                  authRecovery={remediation.authRecovery}
                />
                <Button type="submit" disabled={remediation.pending}>
                  Save update
                </Button>
              </form>
            )}
            {isFinalised ? (
              <div className="space-y-2 rounded-lg border p-4">
                <h4 className="text-sm font-semibold">Remediation evidence</h4>
                {linkedEvidence.length ? (
                  <ul className="space-y-1 text-xs text-slate-700">
                    {linkedEvidence.map((file) => (
                      <li key={file.id} className="wrap-anywhere">
                        {file.originalFilename} ·{" "}
                        {formatDateTime(file.createdAt, timeZone)}
                      </li>
                    ))}
                  </ul>
                ) : null}
                <p className="text-sm text-slate-600">
                  This finding is {finding.status}, so remediation evidence
                  uploads are closed.
                </p>
                <p className="text-xs text-slate-500">
                  Post a comment below if you need the assessment team to reopen
                  it for additional evidence.
                </p>
              </div>
            ) : (
              <form
                onSubmit={upload.submitMultipart(
                  `${base}/upload-remediation-evidence`,
                  { findingId: finding.id },
                )}
                className="space-y-3 rounded-lg border p-4"
              >
                <h4 className="text-sm font-semibold">Remediation evidence</h4>
                <p className="text-xs text-slate-500">
                  Uploads are shared with your organisation and linked to this
                  finding.
                </p>
                {linkedEvidence.length ? (
                  <ul className="space-y-1 text-xs text-slate-700">
                    {linkedEvidence.map((file) => (
                      <li key={file.id} className="wrap-anywhere">
                        {file.originalFilename} ·{" "}
                        {formatDateTime(file.createdAt, timeZone)}
                      </li>
                    ))}
                  </ul>
                ) : null}
                <input
                  name="file"
                  aria-label={`Remediation evidence for ${finding.identifier}`}
                  type="file"
                  required
                  className="block w-full text-sm"
                />
                <ActionError
                  error={upload.error}
                  authRecovery={upload.authRecovery}
                />
                <Button
                  type="submit"
                  variant="secondary"
                  disabled={upload.pending}
                >
                  Upload evidence
                </Button>
              </form>
            )}
            <form
              onSubmit={
                openRetest
                  ? cancelRetest.submit(`${base}/cancel-retest`, {
                      attemptId: openRetest.id,
                    })
                  : retest.submit(`${base}/request-retest`, {
                      findingId: finding.id,
                    })
              }
              className="space-y-3 rounded-lg border p-4"
            >
              <h4 className="flex items-center gap-2 text-sm font-semibold">
                <RefreshCcw className="size-4" /> Request retest
              </h4>
              {openRetest ? (
                <>
                  <p className="text-sm text-slate-600">
                    {openRetest.scheduledFor
                      ? `A retest is scheduled for ${formatDateTime(openRetest.scheduledFor, timeZone)}.`
                      : "A retest has been requested. The assessment team will schedule it."}
                  </p>
                  <ActionError error={cancelRetest.error} />
                  <ConfirmButton
                    title="Cancel this retest?"
                    description="The assessment team is told. You can request another retest at any time."
                    confirmLabel="Cancel retest"
                    disabled={cancelRetest.pending}
                  >
                    Cancel retest
                  </ConfirmButton>
                </>
              ) : finding.status === "closed" ? (
                <div className="space-y-1">
                  <p className="text-sm text-slate-600">
                    This finding is closed, so it cannot be retested.
                  </p>
                  <p className="text-xs text-slate-500">
                    Post a comment below if you believe it should be reopened.
                  </p>
                </div>
              ) : (
                <>
                  <textarea
                    name="note"
                    rows={2}
                    maxLength={5000}
                    aria-label={`Retest note for ${finding.identifier}`}
                    placeholder="What changed and what should be verified?"
                    className="w-full rounded-md border p-3 text-sm"
                  />
                  <ActionError
                    error={retest.error}
                    authRecovery={retest.authRecovery}
                  />
                  <Button
                    type="submit"
                    variant="secondary"
                    disabled={retest.pending}
                  >
                    Request retest
                  </Button>
                </>
              )}
            </form>
            <form
              onSubmit={comment.submit(`${base}/add-comment`, {
                targetType: "finding",
                targetId: finding.id,
              })}
              className="space-y-3 rounded-lg border p-4"
            >
              <h4 className="flex items-center gap-2 text-sm font-semibold">
                <MessageSquare className="size-4" /> Add comment
              </h4>
              <textarea
                aria-label={`Add comment on ${finding.identifier}`}
                name="body"
                required
                rows={2}
                maxLength={5000}
                className="w-full rounded-md border p-3 text-sm"
              />
              <ActionError
                error={comment.error}
                authRecovery={comment.authRecovery}
              />
              <Button
                type="submit"
                variant="secondary"
                disabled={comment.pending}
              >
                Post comment
              </Button>
            </form>
            {portal.jiraConnected ? (
              <form
                onSubmit={(event) => {
                  if (!jira.pending) setJiraStatus(null);
                  void jira.submit(
                    `${base}/push-finding-to-jira`,
                    { findingId: finding.id },
                    (data) =>
                      setJiraStatus(
                        typeof data === "string" && data.trim()
                          ? data
                          : "Pushed to Jira",
                      ),
                  )(event);
                }}
                className="rounded-lg border p-4"
              >
                <h4 className="text-sm font-semibold">Jira</h4>
                <p className="mt-1 text-xs text-slate-500">
                  Push this finding to the connected Jira project when
                  available.
                </p>
                <ActionError error={jira.error} />
                {!jira.error && jiraStatus ? (
                  <p role="status" className="mt-2 text-xs text-slate-600">
                    {jiraStatus}
                  </p>
                ) : null}
                <Button
                  type="submit"
                  variant="secondary"
                  className="mt-3"
                  disabled={jira.pending}
                >
                  Push to Jira
                </Button>
              </form>
            ) : null}
          </div>
        ) : null}
      </div>
    </article>
  );
}

function ReportsSection({
  portal,
  id,
  timeZone,
  canWrite,
  queryKey,
}: CardProps) {
  return (
    <section className="rounded-xl border bg-paper">
      <SectionHeading
        icon={FileCheck2}
        title="Reports"
        description="Review report drafts explicitly shared for client review and published report history."
      />
      {portal.reports.length ? (
        <ul className="divide-y">
          {portal.reports.map((report) => (
            <ReportItem
              key={report.versionId}
              report={report}
              portal={portal}
              id={id}
              timeZone={timeZone}
              canWrite={canWrite}
              queryKey={queryKey}
            />
          ))}
        </ul>
      ) : (
        <div className="border-t p-5 text-sm text-slate-500">
          No reports have been shared.
        </div>
      )}
    </section>
  );
}

function ReportItem({
  report,
  portal,
  id,
  timeZone,
  canWrite,
  queryKey,
}: CardProps & { report: PortalEngagementData["reports"][number] }) {
  const approve = usePortalAction([queryKey]);
  const comment = usePortalAction([queryKey], { preserveOnAuthError: true });
  const base = `/api/app/portal/engagements/${encodeURIComponent(id)}`;
  const reportComments = portal.comments.filter(
    (item) => item.targetType === "report" && item.targetId === report.id,
  );
  return (
    <li className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-medium">{report.title}</p>
          <p className="mt-1 text-xs text-slate-500">
            Version {report.version} ·{" "}
            <span className="capitalize">{humanise(report.versionStatus)}</span>
            {report.publishedAt
              ? ` · published ${formatDateTime(report.publishedAt, timeZone)}`
              : ""}
            {report.clientApprovedAt
              ? ` · approved ${formatDateTime(report.clientApprovedAt, timeZone)}`
              : ""}
          </p>
        </div>
        {canWrite &&
          report.reportStatus === "client_review" &&
          report.versionStatus === "client_review" && (
            <form
              onSubmit={approve.submit(`${base}/approve-report`, {
                reportId: report.id,
                versionId: report.versionId,
                revision: report.reviewRevision,
              })}
            >
              <ConfirmButton
                disabled={approve.pending}
                variant="primary"
                size="md"
                tone="primary"
                title="Approve this report?"
                description={`Approving "${report.title}" (version ${report.version}) records your formal sign-off in the audit log.`}
                confirmLabel="Approve report"
              >
                Approve report
              </ConfirmButton>
              <ActionError error={approve.error} />
            </form>
          )}
        <div className="flex flex-wrap gap-2">
          <Button asChild variant="secondary">
            <a
              href={`/api/portal/reports/${encodeURIComponent(report.versionId)}/preview`}
              target="_blank"
              rel="noreferrer"
            >
              View report
            </a>
          </Button>
          <Button asChild variant="secondary">
            <a
              href={`/api/portal/reports/${encodeURIComponent(report.versionId)}/export?format=pdf`}
            >
              PDF
            </a>
          </Button>
          <Button asChild variant="secondary">
            <a
              href={`/api/portal/reports/${encodeURIComponent(report.versionId)}/export?format=docx`}
            >
              DOCX
            </a>
          </Button>
        </div>
      </div>
      <div className="mt-4">
        <CommentList
          comments={reportComments}
          timeZone={timeZone}
          engagementId={id}
          targetType="report"
          targetId={report.id}
          canWrite={canWrite && report.versionStatus === "client_review"}
          queryKey={queryKey}
        />
      </div>
      {canWrite && report.versionStatus === "client_review" ? (
        <form
          onSubmit={comment.submit(`${base}/add-comment`, {
            targetType: "report",
            targetId: report.id,
          })}
          className="mt-4 space-y-2"
        >
          <div className="flex flex-wrap gap-2">
            <input
              name="body"
              required
              maxLength={5000}
              aria-label="Comment on this report"
              placeholder="Comment on this report"
              className="min-h-10 min-w-44 flex-1 rounded-md border px-3 text-sm"
            />
            <Button
              type="submit"
              variant="secondary"
              disabled={comment.pending}
            >
              Comment
            </Button>
          </div>
          <ActionError
            error={comment.error}
            authRecovery={comment.authRecovery}
          />
        </form>
      ) : canWrite ? (
        <p className="mt-3 text-xs text-slate-500">
          This report version is finalised and locked for comments. To request a
          correction or follow-up revision, contact the assessment team or
          comment on an affected finding.
        </p>
      ) : null}
    </li>
  );
}

function SectionHeading({
  icon: Icon,
  title,
  description,
}: {
  icon: typeof ShieldCheck;
  title: string;
  description: string;
}) {
  return (
    <div className="flex gap-3 p-5">
      <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary-soft text-[var(--harbour-700)]">
        <Icon className="size-5" />
      </span>
      <div>
        <h2 className="font-semibold">{title}</h2>
        <p className="mt-1 text-sm text-slate-500">{description}</p>
      </div>
    </div>
  );
}

function TextBlock({ title, body }: { title: string; body: string }) {
  return (
    <div>
      <h4 className="text-sm font-semibold">{title}</h4>
      <Markdown className="mt-1 text-slate-600">{body}</Markdown>
    </div>
  );
}

function CommentList({
  comments,
  timeZone,
  engagementId,
  targetType,
  targetId,
  canWrite,
  canEdit = canWrite,
  queryKey,
}: {
  comments: PortalComment[];
  timeZone: string;
  engagementId: string;
  targetType: "finding" | "report";
  targetId: string;
  canWrite: boolean;
  canEdit?: boolean;
  queryKey: unknown[];
}) {
  const client = useQueryClient();
  const refresh = () => client.invalidateQueries({ queryKey });
  const roots = comments.filter((comment) => !comment.parentId);
  const repliesFor = (parentId: string) =>
    comments.filter((comment) => comment.parentId === parentId);
  if (!roots.length && !canWrite) return null;
  return (
    <div>
      <h4 className="text-sm font-semibold">Client discussion</h4>
      {roots.length ? (
        <ul className="mt-2 space-y-2">
          {roots.map((comment) => (
            <li
              key={comment.id}
              className="rounded-lg bg-muted p-3 text-sm text-slate-700"
            >
              {comment.body}
              <p className="mt-1 text-[11px] text-slate-600">
                {comment.contactName ?? "Assessment team"} ·{" "}
                {formatDateTime(comment.createdAt, timeZone)}
                {comment.editedAt ? " · edited" : ""}
              </p>
              {canEdit ? (
                <CommentActions comment={comment} onChanged={refresh} />
              ) : null}
              {repliesFor(comment.id).length > 0 && (
                <ul className="mt-2 space-y-2 border-l pl-3">
                  {repliesFor(comment.id).map((reply) => (
                    <li
                      key={reply.id}
                      className="rounded-md bg-paper p-2 text-sm text-slate-700"
                    >
                      {reply.body}
                      <p className="mt-1 text-[11px] text-slate-500">
                        {reply.contactName ?? "Assessment team"} ·{" "}
                        {formatDateTime(reply.createdAt, timeZone)}
                        {reply.editedAt ? " · edited" : ""}
                      </p>
                      {canEdit ? (
                        <CommentActions comment={reply} onChanged={refresh} />
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
              {canWrite && (
                <ReplyForm
                  engagementId={engagementId}
                  targetType={targetType}
                  targetId={targetId}
                  parentId={comment.id}
                  queryKey={queryKey}
                />
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-xs text-slate-500">No comments yet.</p>
      )}
    </div>
  );
}

function ReplyForm({
  engagementId,
  targetType,
  targetId,
  parentId,
  queryKey,
}: {
  engagementId: string;
  targetType: string;
  targetId: string;
  parentId: string;
  queryKey: unknown[];
}) {
  const reply = usePortalAction([queryKey], { preserveOnAuthError: true });
  return (
    <form
      onSubmit={reply.submit(
        `/api/app/portal/engagements/${encodeURIComponent(engagementId)}/add-comment`,
        { targetType, targetId },
      )}
      className="mt-3 space-y-2"
    >
      <input type="hidden" name="parentId" value={parentId} />
      <div className="flex flex-wrap gap-2">
        <input
          name="body"
          required
          maxLength={5000}
          aria-label="Reply"
          placeholder="Reply"
          className="min-h-9 min-w-40 flex-1 rounded-md border bg-paper px-3 text-sm"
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
      <ActionError error={reply.error} authRecovery={reply.authRecovery} />
    </form>
  );
}

function AnalyticsStat({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
        {label}
      </p>
      <p className="metric-value mt-1">{value}</p>
    </div>
  );
}

function EmptyState({ message }: { message: string }) {
  return (
    <div className="rounded-xl border border-dashed bg-paper p-8 text-center text-sm text-slate-500">
      {message}
    </div>
  );
}
