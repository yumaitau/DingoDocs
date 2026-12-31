import { FilterRow } from "@/components/ui/filter-row";
// Port of src/app/(app)/analytics/page.tsx.
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ShieldAlert,
  Target,
  X,
} from "lucide-react";
import type { FormEvent, ReactNode } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { isSafeInternalPath } from "@/lib/internal-path";
import { formatDate } from "@/lib/utils";
import { AnalyticsCharts, TimeRollupTable } from "./analytics-charts";
import { PageHeader } from "./page-header";
import {
  field,
  Filter,
  InlineError,
  PageLoading,
  severityTone,
  titleCase,
  useFormAction,
  usePageData,
} from "./ui";

const severities = ["informational", "low", "medium", "high", "critical"];

type NamedCount = { key: string; label: string; value: number };
type Filters = {
  period: string;
  severity: string;
  status: string;
  clientId?: string;
};
type AnalyticsData = {
  filters: Filters;
  clientOptions: Array<{ id: string; name: string }>;
  summary: {
    total: number;
    highRisk: number;
    pastDue: number;
    remediated: number;
  };
  severityCounts: NamedCount[];
  statusCounts: NamedCount[];
  workflowCounts: NamedCount[];
  ageBands: NamedCount[];
  monthlyCounts: Array<{ month: string; label: string; value: number }>;
  metrics: {
    meanRemediationDays: number | null;
    retestPassRate: number | null;
    retestTotal: number;
    slaOverdue: number;
    topCwes: Array<{ cwe: string; count: number }>;
  };
  timeByUser: Array<{
    userId: string;
    userName: string;
    hours: number;
    billable: number;
    nonBillable: number;
  }>;
  timeByEngagement: Array<{
    engagementId: string;
    engagementName: string;
    hours: number;
    billable: number;
    nonBillable: number;
  }>;
  clients: Array<{
    id: string;
    name: string;
    total: number;
    highRisk: number;
    pastDue: number;
  }>;
  findings: Array<{
    id: string;
    identifier: string;
    title: string;
    severity: string;
    status: string;
    dueAt: string | null;
    engagementId: string;
    engagementName: string;
    clientName: string;
  }>;
  views: Array<{ id: string; name: string; href: string }>;
  slaPolicies: Array<{
    id: string;
    severity: string;
    days: number;
    clientName: string | null;
  }>;
  canManageSla?: boolean;
};

// saveViewAction / upsertSlaPolicyAction (planning.ts) are engagements'
// endpoints (internal/app/engagements/actions.go).
const SAVE_VIEW_ACTION = "/api/app/engagements/save-view";
const DELETE_VIEW_ACTION = "/api/app/engagements/delete-view";
const UPSERT_SLA_ACTION = "/api/app/engagements/upsert-sla-policy";
const DELETE_SLA_ACTION = "/api/app/engagements/delete-sla-policy";

export default function AnalyticsPage() {
  usePageTitle(null);
  const { search } = useLocation();
  const navigate = useNavigate();
  const queryKey = ["platform", "analytics", search];
  const { data } = usePageData<AnalyticsData>(
    queryKey,
    `/api/app/platform/analytics${search}`,
  );
  const saveView = useFormAction(SAVE_VIEW_ACTION, ["platform", "analytics"]);
  const deleteView = useFormAction(
    DELETE_VIEW_ACTION,
    ["platform", "analytics"],
    { reset: false },
  );
  const saveSla = useFormAction(UPSERT_SLA_ACTION, ["platform", "analytics"]);
  const deleteSla = useFormAction(
    DELETE_SLA_ACTION,
    ["platform", "analytics"],
    { reset: false },
  );
  if (!data) return <PageLoading />;
  const filters = data.filters;
  const metrics = [
    {
      label: "Filtered findings",
      value: data.summary.total,
      note: "matching this view",
      icon: Target,
    },
    {
      label: "Critical or high",
      value: data.summary.highRisk,
      note: "need priority attention",
      icon: ShieldAlert,
    },
    {
      label: "Past due",
      value: data.summary.pastDue,
      note: "open beyond target date",
      icon: AlertTriangle,
    },
    {
      label: "Remediated",
      value: data.summary.remediated,
      note: "resolved or closed",
      icon: CheckCircle2,
    },
  ];
  const filterSnapshot = {
    period: filters.period,
    severity: filters.severity,
    status: filters.status,
    ...(filters.clientId ? { clientId: filters.clientId } : {}),
  };

  // <form method="get">: serialise every control (empty values included).
  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const params = new URLSearchParams();
    for (const [key, value] of new FormData(event.currentTarget).entries())
      params.append(key, String(value));
    const suffix = params.toString();
    navigate(suffix ? `/analytics?${suffix}` : "/analytics");
  }

  return (
    <>
      <PageHeader
        title="Risk analytics"
        description="Filter, compare, and drill into the findings driving client risk and remediation workload."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        <form
          // Remount when the server-normalised filters change (not on the
          // URL alone: placeholder data still holds the previous filters).
          key={JSON.stringify(filters)}
          aria-label="Analytics filters"
          className="analytics-filter"
          method="get"
          action="/analytics"
          onSubmit={applyFilters}
        >
          <FilterRow
            criteria={[
              {
                name: "severity",
                label: "Severity",
                value:
                  filters.severity === "all"
                    ? ""
                    : filters.severity === "high_risk"
                      ? "High & critical"
                      : titleCase(filters.severity),
              },
              {
                name: "clientId",
                label: "Client",
                value: filters.clientId
                  ? (data.clientOptions.find(
                      (client) => client.id === filters.clientId,
                    )?.name ?? "Unavailable client")
                  : "",
              },
            ]}
            extra={
              <>
                <Filter label="Severity">
                  <select
                    className={field}
                    defaultValue={filters.severity}
                    name="severity"
                  >
                    <option value="all">All severities</option>
                    <option value="high_risk">High &amp; critical</option>
                    {severities.map((severity) => (
                      <option key={severity} value={severity}>
                        {titleCase(severity)}
                      </option>
                    ))}
                  </select>
                </Filter>
                <Filter label="Client">
                  <select
                    className={field}
                    defaultValue={filters.clientId ?? ""}
                    name="clientId"
                  >
                    <option value="">All clients</option>
                    {filters.clientId &&
                    !data.clientOptions.some(
                      (client) => client.id === filters.clientId,
                    ) ? (
                      <option value={filters.clientId}>
                        Unavailable client
                      </option>
                    ) : null}
                    {data.clientOptions.map((client) => (
                      <option key={client.id} value={client.id}>
                        {client.name}
                      </option>
                    ))}
                  </select>
                </Filter>
              </>
            }
            actions={
              <>
                <Button type="submit">Apply filters</Button>
                <Button asChild type="button" variant="ghost">
                  <Link to="/analytics">Reset</Link>
                </Button>
              </>
            }
          >
            <Filter label="Period">
              <select
                className={field}
                defaultValue={filters.period}
                name="period"
              >
                <option value="30">Last 30 days</option>
                <option value="90">Last 90 days</option>
                <option value="180">Last 180 days</option>
                <option value="365">Last 12 months</option>
                <option value="all">All time</option>
              </select>
            </Filter>
            <Filter label="Workflow">
              <select
                className={field}
                defaultValue={filters.status}
                name="status"
              >
                <option value="open">Open findings</option>
                <option value="remediated">Resolved or closed</option>
                <option value="risk_accepted">Risk accepted</option>
                <option value="all">All workflow states</option>
              </select>
            </Filter>
          </FilterRow>
        </form>

        <section className="rounded-xl border bg-paper p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">Saved views</h2>
              <p className="mt-1 text-xs text-slate-500">
                Store the current filter query for quick return.
              </p>
            </div>
            <form
              onSubmit={saveView.onSubmit}
              className="flex w-full items-center gap-2 sm:w-auto"
            >
              <input type="hidden" name="resource" value="analytics" />
              <input
                type="hidden"
                name="filtersJson"
                value={JSON.stringify(filterSnapshot)}
              />
              <input
                className={`${field} min-w-0 sm:w-56`}
                name="name"
                placeholder="View name"
                required
                maxLength={120}
              />
              <Button
                type="submit"
                variant="secondary"
                className="shrink-0"
                disabled={saveView.pending}
              >
                Save view
              </Button>
            </form>
          </div>
          <InlineError message={saveView.error ?? deleteView.error} />
          {data.views.length ? (
            <ul className="mt-3 flex flex-wrap gap-2">
              {data.views.map((view) => (
                <li
                  key={view.id}
                  className="inline-flex items-stretch overflow-hidden rounded-md border"
                >
                  <Link
                    className="inline-flex items-center px-2.5 py-1.5 text-xs font-medium hover:bg-[var(--harbour-50)]"
                    to={
                      isSafeInternalPath(view.href) ? view.href : "/analytics"
                    }
                  >
                    {view.name}
                  </Link>
                  <form onSubmit={deleteView.onSubmit} className="inline-flex">
                    <input type="hidden" name="viewId" value={view.id} />
                    <button
                      type="submit"
                      disabled={deleteView.pending}
                      aria-label={`Remove view ${view.name}`}
                      title={`Remove view ${view.name}`}
                      className="inline-flex items-center border-l px-1.5 text-slate-400 hover:bg-red-50 hover:text-red-700 disabled:opacity-50"
                    >
                      <X className="size-3.5" aria-hidden="true" />
                    </button>
                  </form>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-3 text-xs text-slate-500">No saved views yet.</p>
          )}
        </section>

        <section className="rounded-xl border bg-paper p-4">
          <h2 className="text-sm font-semibold">SLA by severity</h2>
          <p className="mt-1 text-xs text-slate-500">
            New findings take a due date from the client policy, then the
            organisation policy. Open findings past that window count as SLA
            overdue ({data.metrics.slaOverdue}).
          </p>
          {data.canManageSla ? (
            <form
              onSubmit={saveSla.onSubmit}
              className="mt-3 grid gap-3 md:grid-cols-[1fr_1fr_8rem_auto] md:items-end"
            >
              <label className="text-xs font-medium text-slate-500">
                Severity
                <select className={`${field} mt-1`} name="severity" required>
                  {severities.map((severity) => (
                    <option key={severity} value={severity}>
                      {titleCase(severity)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-xs font-medium text-slate-500">
                Client
                <select className={`${field} mt-1`} name="clientId">
                  <option value="">Organisation default</option>
                  {data.clientOptions.map((client) => (
                    <option key={client.id} value={client.id}>
                      {client.name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-xs font-medium text-slate-500">
                Days
                <input
                  className={`${field} mt-1`}
                  min={1}
                  max={3650}
                  step={1}
                  name="days"
                  required
                  type="number"
                />
              </label>
              <Button
                type="submit"
                variant="secondary"
                disabled={saveSla.pending}
              >
                Save SLA
              </Button>
            </form>
          ) : null}
          <InlineError message={saveSla.error ?? deleteSla.error} />
          {data.slaPolicies.length ? (
            <ul className="mt-3 divide-y text-sm">
              {data.slaPolicies.map((policy) => {
                const scopeLabel = policy.clientName ?? "Organisation";
                return (
                  <li
                    key={policy.id}
                    className="flex flex-wrap items-center justify-between gap-3 py-2"
                  >
                    <span>
                      {titleCase(policy.severity)} · {scopeLabel}
                    </span>
                    <div className="flex items-center gap-3">
                      <span className="tabular-nums">{policy.days} days</span>
                      {data.canManageSla ? (
                        <form onSubmit={deleteSla.onSubmit}>
                          <input
                            type="hidden"
                            name="policyId"
                            value={policy.id}
                          />
                          <ConfirmButton
                            disabled={deleteSla.pending}
                            title="Remove SLA policy?"
                            description={`Removing the ${policy.severity} SLA policy for ${scopeLabel} (${policy.days} days) stops new findings from using this target window.`}
                            confirmLabel="Remove SLA"
                            aria-label={`Remove ${titleCase(policy.severity)} SLA for ${scopeLabel}`}
                          >
                            Remove
                          </ConfirmButton>
                        </form>
                      ) : null}
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="mt-3 text-xs text-slate-500">No SLA policies yet.</p>
          )}
        </section>

        <section aria-labelledby="analytics-summary">
          <h2 id="analytics-summary" className="sr-only">
            Risk summary
          </h2>
          <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
            {metrics.map(({ label, value, note, icon: Icon }) => (
              <div className="relative rounded-xl border p-4" key={label}>
                <Icon className="absolute right-4 top-4 size-4 text-slate-500" />
                <span>
                  <span className="metric-value block pr-5">{value}</span>
                  <span className="mt-1.5 block text-sm font-medium">
                    {label}
                  </span>
                  <span className="mt-1 block text-xs text-slate-500">
                    {note}
                  </span>
                </span>
              </div>
            ))}
          </div>
        </section>

        <AnalyticsCharts
          severityCounts={data.severityCounts}
          statusCounts={
            data.statusCounts.length ? data.statusCounts : data.workflowCounts
          }
          monthlyCounts={data.monthlyCounts}
        />

        <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
          <ChartCard title="Finding age">
            <BarList
              rows={data.ageBands}
              colour={(key) =>
                key === "180_plus"
                  ? "bg-rose-500"
                  : key === "90_179"
                    ? "bg-amber-500"
                    : "bg-slate-400"
              }
            />
          </ChartCard>
          <ChartCard title="Remediation and SLA">
            <dl className="space-y-3 text-sm">
              <div className="flex justify-between gap-4">
                <dt className="text-slate-600">Mean days to remediate</dt>
                <dd className="font-semibold tabular-nums">
                  {data.metrics.meanRemediationDays ?? "N/A"}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-slate-600">Retest pass rate</dt>
                <dd className="font-semibold tabular-nums">
                  {data.metrics.retestPassRate === null
                    ? "N/A"
                    : `${data.metrics.retestPassRate}% (${data.metrics.retestTotal})`}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-slate-600">Overdue vs org SLA</dt>
                <dd className="font-semibold tabular-nums">
                  {data.metrics.slaOverdue}
                </dd>
              </div>
            </dl>
          </ChartCard>
          <ChartCard title="Top recurring CWE">
            {data.metrics.topCwes.length ? (
              <ul className="space-y-2 text-sm">
                {data.metrics.topCwes.map((row) => (
                  <li
                    key={row.cwe}
                    className="flex justify-between gap-4 border-b pb-2 last:border-b-0 last:pb-0"
                  >
                    <span className="font-mono text-xs">{row.cwe}</span>
                    <span className="tabular-nums font-semibold">
                      {row.count}
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-slate-500">No CWE values in view.</p>
            )}
          </ChartCard>
        </div>

        <section aria-labelledby="client-risk-heading">
          <div className="mb-3 flex items-end justify-between gap-4">
            <div>
              <h2 id="client-risk-heading" className="text-base font-semibold">
                Client risk comparison
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Ranked by critical and high findings, then missed target dates.
              </p>
            </div>
          </div>
          <div className="overflow-x-auto rounded-xl border bg-paper">
            <table className="w-full min-w-[620px] text-left text-sm">
              <thead className="border-b bg-[var(--mist)] text-xs font-medium text-slate-600">
                <tr>
                  <th className="px-4 py-3">Client</th>
                  <th className="px-4 py-3">Findings</th>
                  <th className="px-4 py-3">Critical / high</th>
                  <th className="px-4 py-3">Past due</th>
                  <th className="px-4 py-3 text-right">Drill down</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {data.clients.map((client) => (
                  <tr key={client.id}>
                    <td className="px-4 py-3 font-medium">{client.name}</td>
                    <td className="px-4 py-3 tabular-nums">{client.total}</td>
                    <td className="px-4 py-3 tabular-nums">
                      {client.highRisk}
                    </td>
                    <td className="px-4 py-3 tabular-nums">{client.pastDue}</td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        className="inline-flex items-center gap-1 text-xs font-medium text-[var(--harbour-700)] hover:underline"
                        to={analyticsClientHref(filters, client.id)}
                      >
                        Filter client <ArrowRight className="size-3" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.clients.length ? (
              <EmptyState message="No clients have findings in this view." />
            ) : null}
          </div>
        </section>

        <section aria-labelledby="time-rollups-heading">
          <div className="mb-3">
            <h2 id="time-rollups-heading" className="text-base font-semibold">
              Time rollups
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Hours logged by consultant and by engagement.
            </p>
          </div>
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
            <TimeRollupTable
              nameHeader="User"
              rows={data.timeByUser.map((row) => ({
                id: row.userId,
                name: row.userName,
                hours: row.hours,
                billable: row.billable,
                nonBillable: row.nonBillable,
              }))}
            />
            <TimeRollupTable
              nameHeader="Engagement"
              rows={data.timeByEngagement.map((row) => ({
                id: row.engagementId,
                name: row.engagementName,
                hours: row.hours,
                billable: row.billable,
                nonBillable: row.nonBillable,
              }))}
            />
          </div>
        </section>

        <section aria-labelledby="analytics-findings-heading">
          <div className="mb-3">
            <h2
              id="analytics-findings-heading"
              className="text-base font-semibold"
            >
              Findings in this view
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Most recently updated 50 results. Open an engagement to review the
              full record.
            </p>
          </div>
          <div className="overflow-x-auto rounded-xl border bg-paper">
            <table className="w-full min-w-[840px] text-left text-sm">
              <thead className="border-b bg-[var(--mist)] text-xs font-medium text-slate-600">
                <tr>
                  <th className="px-4 py-3">Finding</th>
                  <th className="px-4 py-3">Client / engagement</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Workflow</th>
                  <th className="px-4 py-3">Target date</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {data.findings.map((finding) => (
                  <tr key={finding.id} className="hover:bg-[var(--harbour-50)]">
                    <td className="px-4 py-3">
                      <Link
                        className="font-medium hover:underline"
                        to={`/engagements/${encodeURIComponent(finding.engagementId)}?view=findings&finding=${encodeURIComponent(finding.id)}`}
                      >
                        {finding.title}
                      </Link>
                      <span className="mt-1 block font-mono text-xs text-slate-500">
                        {finding.identifier}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="block font-medium">
                        {finding.clientName}
                      </span>
                      <span className="mt-1 block text-xs text-slate-500">
                        {finding.engagementName}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <StatusPill tone={severityTone(finding.severity)}>
                        {finding.severity}
                      </StatusPill>
                    </td>
                    <td className="px-4 py-3">
                      <StatusPill tone="info">
                        {titleCase(finding.status)}
                      </StatusPill>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600">
                      {finding.dueAt ? formatDate(finding.dueAt) : "Not set"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.findings.length ? (
              <EmptyState message="No findings match these filters." />
            ) : null}
          </div>
        </section>
      </div>
    </>
  );
}

function ChartCard({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="rounded-xl border bg-paper p-5">
      <h2 className="text-sm font-semibold">{title}</h2>
      <div className="mt-5">{children}</div>
    </section>
  );
}

function BarList({
  rows,
  colour,
}: {
  rows: NamedCount[];
  colour: (key: string) => string;
}) {
  const maximum = Math.max(...rows.map((row) => row.value), 1);
  return (
    <ul className="space-y-3">
      {rows.map((row) => (
        <li key={row.key}>
          <div className="mb-1 flex justify-between gap-4 text-xs">
            <span className="text-slate-600">{row.label}</span>
            <span className="font-semibold tabular-nums">{row.value}</span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-[var(--mist-strong)]">
            <div
              aria-hidden="true"
              className={`h-full rounded-full ${colour(row.key)}`}
              style={{
                width: `${Math.min(100, Math.max(0, (row.value / maximum) * 100))}%`,
              }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

function EmptyState({ message }: { message: string }) {
  return (
    <p className="px-5 py-10 text-center text-sm text-slate-500">{message}</p>
  );
}

export function analyticsClientHref(filters: Filters, clientId: string) {
  const query = new URLSearchParams({
    period: filters.period,
    severity: filters.severity,
    status: filters.status,
    clientId,
  });
  return `/analytics?${query}`;
}
