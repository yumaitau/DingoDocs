// OWNED BY reports. Engagement workspace sections exported to the engagements
// page (ARCHITECTURE.md §9.2). Port of EngagementReportsSection
// (src/features/engagements/engagement-panels.tsx).
import { useQuery } from "@tanstack/react-query";
import { CircleAlert, Plus } from "lucide-react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { api } from "@/lib/api";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import { countLabel } from "@/lib/utils";
import { formatDateTime, throwIfNotFound } from "./lib";

type Row = {
  id: string;
  title: string;
  status: string;
  currentVersion?: number;
  clientVisible?: boolean;
  updatedAt: string;
};

export function EngagementReportsSection({
  engagementId,
  timeZone,
}: WorkspaceSectionProps) {
  const { data, error, isPending } = useQuery({
    queryKey: ["reports", "engagement", engagementId],
    queryFn: () =>
      api<{ reports: Row[]; canCreateReport?: boolean }>(
        `/api/app/reports/engagements/${encodeURIComponent(engagementId)}/reports`,
      ),
  });
  throwIfNotFound(error);
  const rows = data?.reports ?? [];
  const canCreateReport = data?.canCreateReport ?? true;
  const newReportHref = `/reports?engagementId=${encodeURIComponent(engagementId)}`;
  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3 rounded-xl border bg-paper p-5">
        <div>
          <h2 className="text-base font-semibold">Reports</h2>
          <p className="mt-1 text-sm text-slate-500">
            Reports produced for this engagement.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill tone="info">
            {isPending ? "Loading…" : countLabel(rows.length, "report")}
          </StatusPill>
          {!isPending && canCreateReport ? (
            <Button asChild size="sm">
              <Link to={newReportHref}>
                <Plus className="size-4" />
                New report
              </Link>
            </Button>
          ) : null}
        </div>
      </header>
      {isPending ? (
        <section className="overflow-hidden rounded-xl border bg-paper">
          <p className="p-6 text-sm text-slate-500">Loading reports…</p>
        </section>
      ) : rows.length ? (
        <section className="overflow-hidden rounded-xl border bg-paper">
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
        </section>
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
    </div>
  );
}
