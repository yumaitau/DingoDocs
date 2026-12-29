// Port of src/app/(app)/dashboard/page.tsx.
import {
  AlertTriangle,
  ArrowRight,
  CalendarDays,
  CheckSquare,
  FileCheck2,
  ShieldAlert,
} from "lucide-react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { PageHeader } from "./page-header";
import { PageLoading, usePageData } from "./ui";

type Severity = "informational" | "low" | "medium" | "high" | "critical";

type DashboardData = {
  greeting: string;
  canCreateEngagement?: boolean;
  metrics: {
    activeEngagements: number;
    reportsInReview: number;
    highRiskFindings: number;
    overdueTasks: number;
  };
  upcoming: Array<{
    id: string;
    name: string;
    reference: string;
    health: string;
    progress: number;
    client: string;
    startDateLabel: string;
  }>;
  recentFindings: Array<{
    id: string;
    engagementId: string;
    engagementName?: string;
    clientName?: string;
    identifier: string;
    title: string;
    severity: Severity;
    status: string;
    updatedAtLabel: string;
  }>;
  assignedTasks: Array<{
    id: string;
    engagementId?: string | null;
    engagementName?: string | null;
    title: string;
    priority: string;
    dueLabel: string;
    overdue?: boolean;
  }>;
};

export default function DashboardPage() {
  usePageTitle(null);
  const { data } = usePageData<DashboardData>(
    ["platform", "dashboard"],
    "/api/app/platform/dashboard",
  );
  if (!data) return <PageLoading />;
  const canCreateEngagement = data.canCreateEngagement ?? true;
  const metrics = [
    {
      label: "Active engagements",
      value: data.metrics.activeEngagements,
      icon: CalendarDays,
      href: "/engagements",
      note: "currently in delivery",
    },
    {
      label: "Reports in review",
      value: data.metrics.reportsInReview,
      icon: FileCheck2,
      href: "/reports",
      note: "need a decision",
    },
    {
      label: "High-risk findings",
      value: data.metrics.highRiskFindings,
      icon: ShieldAlert,
      href: "/analytics?severity=high_risk&status=open",
      note: "published and open",
    },
    {
      label: "Overdue tasks",
      value: data.metrics.overdueTasks,
      icon: AlertTriangle,
      href: "/tasks",
      note: "past their due date",
    },
  ];

  return (
    <>
      <PageHeader
        title={data.greeting}
        description="Here is what needs attention across your security assessment work."
        actions={
          canCreateEngagement ? (
            <Button asChild>
              <Link to="/engagements/new">New engagement</Link>
            </Button>
          ) : undefined
        }
      />
      <div className="space-y-8 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
        <section
          aria-labelledby="operational-summary"
          className="overflow-hidden rounded-xl border bg-paper"
        >
          <h2 id="operational-summary" className="sr-only">
            Operational summary
          </h2>
          <div className="grid divide-y sm:grid-cols-2 sm:divide-x sm:divide-y-0 xl:grid-cols-4">
            {metrics.map(({ label, value, icon: Icon, href, note }) => (
              <Link
                to={href}
                key={label}
                className="group flex min-h-28 items-start gap-3 p-4 hover:bg-[var(--harbour-50)] sm:p-5"
              >
                <span className="mt-0.5 grid size-8 place-items-center rounded-md bg-[var(--mist)] text-slate-500 group-hover:bg-[var(--harbour-100)] group-hover:text-[var(--harbour-700)]">
                  <Icon className="size-4" />
                </span>
                <span>
                  <span className="block text-2xl font-semibold tabular-nums tracking-[-0.03em]">
                    {value}
                  </span>
                  <span className="mt-0.5 block text-sm font-medium">
                    {label}
                  </span>
                  <span className="mt-1 block text-xs text-slate-500">
                    {note}
                  </span>
                </span>
              </Link>
            ))}
          </div>
        </section>

        <div className="grid grid-cols-1 gap-8 xl:grid-cols-[minmax(0,1.55fr)_minmax(320px,0.8fr)]">
          <section aria-labelledby="upcoming-heading">
            <div className="mb-3 flex items-center justify-between">
              <h2 id="upcoming-heading" className="text-base font-semibold">
                Upcoming engagements
              </h2>
              <Link
                to="/engagements"
                className="flex items-center gap-1 text-xs font-medium text-[var(--harbour-700)] hover:underline"
              >
                View all <ArrowRight className="size-3" />
              </Link>
            </div>
            <div className="overflow-hidden rounded-xl border bg-paper">
              {data.upcoming.length ? (
                <div className="divide-y">
                  {data.upcoming.map((engagement) => (
                    <Link
                      to={`/engagements/${encodeURIComponent(engagement.id)}`}
                      key={engagement.id}
                      className="grid gap-3 p-4 hover:bg-[var(--harbour-50)] sm:grid-cols-[minmax(0,1fr)_140px_90px] sm:items-center"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-sm font-medium">
                            {engagement.name}
                          </span>
                          <StatusPill
                            tone={
                              engagement.health === "at_risk"
                                ? "warning"
                                : "success"
                            }
                          >
                            {engagement.health === "at_risk"
                              ? "At risk"
                              : "On track"}
                          </StatusPill>
                        </div>
                        <p className="mt-1 truncate text-xs text-slate-500">
                          {engagement.client} · {engagement.reference}
                        </p>
                      </div>
                      <div className="text-xs text-slate-600">
                        <span className="block font-medium text-slate-800">
                          {engagement.startDateLabel}
                        </span>
                        Starts in schedule
                      </div>
                      <div>
                        <div className="mb-1 flex justify-between text-[11px] text-slate-500">
                          <span>Progress</span>
                          <span>{clampProgress(engagement.progress)}%</span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-[var(--mist-strong)]">
                          <div
                            className="h-full rounded-full bg-[var(--harbour-500)]"
                            style={{
                              width: `${clampProgress(engagement.progress)}%`,
                            }}
                          />
                        </div>
                      </div>
                    </Link>
                  ))}
                </div>
              ) : (
                <EmptyState
                  title="No engagements start in the next 30 days"
                  action={
                    canCreateEngagement ? "Plan an engagement" : undefined
                  }
                  href={canCreateEngagement ? "/engagements/new" : undefined}
                />
              )}
            </div>
          </section>

          <section aria-labelledby="tasks-heading">
            <div className="mb-3 flex items-center justify-between">
              <h2 id="tasks-heading" className="text-base font-semibold">
                Your task queue
              </h2>
              <Link
                to="/tasks?filter=mine"
                className="text-xs font-medium text-[var(--harbour-700)] hover:underline"
              >
                View all
              </Link>
            </div>
            <div className="rounded-xl border bg-paper p-2">
              {data.assignedTasks.length ? (
                <ul className="space-y-1">
                  {data.assignedTasks.map((task) => (
                    <li key={task.id}>
                      <Link
                        to={
                          task.engagementId
                            ? `/engagements/${encodeURIComponent(task.engagementId)}?view=tasks`
                            : "/tasks?filter=mine"
                        }
                        className="flex items-start gap-3 rounded-lg p-3 hover:bg-muted"
                      >
                        <CheckSquare className="mt-0.5 size-4 text-slate-400" />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium">
                            {task.title}
                          </span>
                          {task.engagementName ? (
                            <span className="mt-0.5 block truncate text-xs text-slate-600">
                              {task.engagementName}
                            </span>
                          ) : null}
                          <span className="mt-0.5 block text-xs text-slate-500">
                            {task.overdue ? (
                              <>
                                <span className="font-medium text-red-700">
                                  Overdue
                                </span>{" "}
                                ·{" "}
                              </>
                            ) : null}
                            <span>{task.dueLabel}</span>
                          </span>
                        </span>
                        <StatusPill
                          tone={
                            task.priority === "urgent"
                              ? "danger"
                              : task.priority === "high"
                                ? "warning"
                                : "neutral"
                          }
                        >
                          {task.priority}
                        </StatusPill>
                      </Link>
                    </li>
                  ))}
                </ul>
              ) : (
                <EmptyState title="Your task queue is clear" />
              )}
            </div>
          </section>
        </div>

        <section aria-labelledby="findings-heading">
          <div className="mb-3 flex items-center justify-between">
            <h2 id="findings-heading" className="text-base font-semibold">
              Recently updated findings
            </h2>
            <Link
              to="/findings-library"
              className="text-xs font-medium text-[var(--harbour-700)] hover:underline"
            >
              Open library
            </Link>
          </div>
          <div className="overflow-x-auto rounded-xl border bg-paper">
            <table className="w-full min-w-[680px] text-left text-sm">
              <thead className="border-b bg-[var(--mist)] text-xs font-medium text-slate-600">
                <tr>
                  <th className="px-4 py-3">Finding</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Workflow</th>
                  <th className="px-4 py-3">Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {data.recentFindings.map((finding) => (
                  <tr key={finding.id} className="hover:bg-[var(--harbour-50)]">
                    <td className="px-4 py-3">
                      <Link
                        to={`/engagements/${encodeURIComponent(finding.engagementId)}?view=findings&finding=${encodeURIComponent(finding.id)}`}
                        className="group inline-flex items-baseline"
                      >
                        <span className="whitespace-nowrap font-mono text-xs text-slate-500">
                          {finding.identifier}
                        </span>
                        <span className="ml-3 font-medium group-hover:underline">
                          {finding.title}
                        </span>
                      </Link>
                      {finding.clientName || finding.engagementName ? (
                        <p className="mt-0.5 text-xs text-slate-500">
                          {[finding.clientName, finding.engagementName]
                            .filter(Boolean)
                            .join(" · ")}
                        </p>
                      ) : null}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityPill value={finding.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <StatusPill tone="info">
                        {finding.status.replaceAll("_", " ")}
                      </StatusPill>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-500">
                      {finding.updatedAtLabel}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.recentFindings.length ? (
              <EmptyState
                title="No findings have been created yet"
                action="Open findings library"
                href="/findings-library"
              />
            ) : null}
          </div>
        </section>
      </div>
    </>
  );
}

function clampProgress(value: number) {
  const numeric = Number(value);
  return Number.isFinite(numeric) ? Math.min(100, Math.max(0, numeric)) : 0;
}

function SeverityPill({ value }: { value: Severity }) {
  const tone =
    value === "critical"
      ? "danger"
      : value === "high" || value === "medium"
        ? "warning"
        : value === "low"
          ? "info"
          : "neutral";
  return <StatusPill tone={tone}>{value}</StatusPill>;
}

function EmptyState({
  title,
  action,
  href,
}: {
  title: string;
  action?: string;
  href?: string;
}) {
  return (
    <div className="px-5 py-10 text-center">
      <p className="text-sm font-medium">{title}</p>
      {action && href ? (
        <Link
          to={href}
          className="mt-2 inline-block text-xs font-medium text-[var(--harbour-700)] hover:underline"
        >
          {action}
        </Link>
      ) : (
        <p className="mt-1 text-xs text-slate-500">You are all caught up.</p>
      )}
    </div>
  );
}
