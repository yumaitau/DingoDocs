// Port of src/features/engagements/engagement-panels.tsx (owned by
// engagements per OWNERSHIP.md, as is engagement-panels.ts). The engagement
// page renders these directly for the Reports, QA and Audit History tabs;
// ARCHITECTURE.md §9.2 also asked reports/findings/platform to export
// same-named sections, which the integrator can drop or re-point here.
import { CircleAlert } from "lucide-react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import { countLabel } from "@/lib/utils";
import {
  formatDateTime,
  Loading,
  LoadError,
  RecordList,
  SectionHeader,
  Stack,
  usePageData,
} from "./ui";

const P = "/api/app/engagements";

type ReportRow = {
  id: string;
  title: string;
  status: string;
  currentVersion?: number;
  clientVisible?: boolean;
  updatedAt: string;
};
type QaRow = {
  id: string;
  identifier: string;
  title: string;
  severity: string;
  status: string;
};
type AuditRow = {
  id: string;
  createdAt: string;
  action: string;
  targetType: string;
  actorName: string | null;
};

function severityTone(severity: string) {
  if (severity === "critical") return "danger" as const;
  if (severity === "high" || severity === "medium") return "warning" as const;
  return "info" as const;
}

export function EngagementReportsSection({
  engagementId,
  timeZone,
}: WorkspaceSectionProps) {
  const data = usePageData<{ rows: ReportRow[]; canCreateReport?: boolean }>(
    `${P}/engagements/${encodeURIComponent(engagementId)}/reports`,
  );
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const rows = data.data.rows;
  const canCreateReport = data.data.canCreateReport ?? true;
  const newReportHref = `/reports?engagementId=${encodeURIComponent(engagementId)}`;
  return (
    <Stack>
      <SectionHeader
        title="Reports"
        description="Reports produced for this engagement."
        state={countLabel(rows.length, "report")}
        actions={
          rows.length && canCreateReport ? (
            <Button asChild size="sm" variant="secondary">
              <Link to={newReportHref}>New report</Link>
            </Button>
          ) : undefined
        }
      />
      {rows.length ? (
        <RecordList empty="No reports for this engagement yet">
          {rows.map((report) => (
            <article
              key={report.id}
              className="flex flex-wrap items-start justify-between gap-3 border-b p-4 last:border-b-0"
            >
              <div>
                <h3 className="font-medium">
                  <Link
                    to={`/reports/${encodeURIComponent(report.id)}`}
                    className="hover:underline"
                  >
                    {report.title}
                  </Link>
                </h3>
                <p className="mt-1 text-xs text-slate-500">
                  {report.currentVersion
                    ? `Version ${report.currentVersion} · `
                    : ""}
                  Updated {formatDateTime(report.updatedAt, timeZone)}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {report.clientVisible ? (
                  <StatusPill tone="success">Shared in portal</StatusPill>
                ) : null}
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
              </div>
            </article>
          ))}
        </RecordList>
      ) : (
        <section className="overflow-hidden rounded-xl border bg-paper">
          <div className="p-10 text-center">
            <CircleAlert className="mx-auto size-5 text-slate-400" />
            <p className="mt-2 text-sm text-slate-500">
              No reports for this engagement yet
            </p>
            {canCreateReport ? (
              <Link
                to={newReportHref}
                className="mt-3 inline-block text-sm font-medium text-[var(--harbour-700)] hover:underline"
              >
                Create a report
              </Link>
            ) : null}
          </div>
        </section>
      )}
    </Stack>
  );
}

export function EngagementQaSection({ engagementId }: WorkspaceSectionProps) {
  const data = usePageData<{ rows: QaRow[] }>(
    `${P}/engagements/${encodeURIComponent(engagementId)}/qa`,
  );
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const rows = data.data.rows;
  return (
    <Stack>
      <SectionHeader
        title="QA"
        description="Findings in review, changes requested, peer review, or QA approval."
        state={countLabel(rows.length, "finding")}
      />
      <RecordList empty="No findings are in QA review.">
        {rows.map((finding) => (
          <article
            key={finding.id}
            className="flex flex-wrap items-start justify-between gap-3 border-b p-4 last:border-b-0"
          >
            <div>
              <h3 className="font-medium">
                <Link
                  to={`/engagements/${encodeURIComponent(engagementId)}?view=findings&finding=${encodeURIComponent(finding.id)}`}
                  className="hover:underline"
                >
                  {finding.identifier}
                </Link>
              </h3>
              <p className="mt-1 text-sm text-slate-600">{finding.title}</p>
            </div>
            <div className="flex gap-2">
              <StatusPill tone={severityTone(finding.severity)}>
                {finding.severity}
              </StatusPill>
              <StatusPill tone="info">
                {finding.status.replaceAll("_", " ")}
              </StatusPill>
            </div>
          </article>
        ))}
      </RecordList>
    </Stack>
  );
}

export function EngagementAuditSection({
  engagementId,
  timeZone,
}: WorkspaceSectionProps) {
  const data = usePageData<{ rows: AuditRow[] }>(
    `${P}/engagements/${encodeURIComponent(engagementId)}/audit`,
  );
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const rows = data.data.rows;
  return (
    <Stack>
      <SectionHeader
        title="Audit History"
        description="Recent audit events for this engagement and its findings, reports, evidence, tasks, and assets."
        state={countLabel(rows.length, "event")}
      />
      <RecordList empty="No audit history for this engagement.">
        {rows.map((event) => (
          <article key={event.id} className="border-b p-4 last:border-b-0">
            <div className="flex flex-wrap justify-between gap-2">
              <h3 className="font-medium">{event.action}</h3>
              <time className="text-xs text-slate-500">
                {formatDateTime(event.createdAt, timeZone)}
              </time>
            </div>
            <p className="mt-1 text-xs text-slate-500">
              {event.targetType}
              {event.actorName ? ` · ${event.actorName}` : ""}
            </p>
          </article>
        ))}
      </RecordList>
    </Stack>
  );
}
