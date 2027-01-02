// Port of src/app/(app)/audit/page.tsx.
import { useEffect, useRef, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { Button } from "@/components/ui/button";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { cn, countLabel } from "@/lib/utils";
import { PageHeader } from "./page-header";
import { field, Filter, PageLoading, usePageData } from "./ui";

type AuditPagination = { page: number; pageSize: number; total: number };

type AuditSIEMStatus = {
  configured: boolean;
  waiting: number;
  deadLetter: number;
  lastConfirmedDeliveryAt?: string | null;
  lastFailureAt?: string | null;
  lastError?: string | null;
};

type AuditData = {
  filters: { q: string; action: string; targetType: string; format: string };
  csvHref: string;
  exportLimit?: number;
  siem?: AuditSIEMStatus | null;
  pagination?: AuditPagination;
  rows: Array<{
    id: string;
    action: string;
    targetType: string;
    targetId: string | null;
    actorId: string | null;
    actorName?: string | null;
    actorEmail?: string | null;
    impersonatedUserId?: string | null;
    impersonatedUserName?: string | null;
    impersonatedUserEmail?: string | null;
    apiKeyId?: string | null;
    apiKeyKind?: string | null;
    apiKeyPrefix?: string | null;
    serviceAccountId?: string | null;
    serviceAccountName?: string | null;
    requestId: string | null;
    createdAtLabel: string;
  }>;
};

const DEFAULT_EXPORT_LIMIT = 10_000;

function auditHref(filters: AuditData["filters"], page?: number) {
  const params = new URLSearchParams();
  if (filters.q) params.set("q", filters.q);
  if (filters.action) params.set("action", filters.action);
  if (filters.targetType) params.set("targetType", filters.targetType);
  if (page && page > 1) params.set("page", String(page));
  const suffix = params.toString();
  return suffix ? `/audit?${suffix}` : "/audit";
}

function auditPageRange({ page, pageSize, total }: AuditPagination) {
  if (total <= pageSize) return countLabel(total, "event");
  const first = (page - 1) * pageSize + 1;
  return `${first} to ${Math.min(first + pageSize - 1, total)} of ${total} events`;
}

/** Navigation seam used by CSV redirects so tests do not redefine jsdom's unforgeable window.location. */
export const auditNavigation = {
  replace(url: string) {
    window.location.replace(url);
  },
};

export default function AuditPage() {
  usePageTitle(null);
  const { search } = useLocation();
  const navigate = useNavigate();
  const urlParams = new URLSearchParams(search);
  const wantsCsv = urlParams.get("format")?.trim() === "csv";
  const pageParam = urlParams.get("page")?.trim() ?? "";
  const { data, isPlaceholderData } = usePageData<AuditData>(
    ["platform", "audit", search],
    `/api/app/platform/audit${search}`,
  );
  const listRef = useRef<HTMLDivElement>(null);
  const shownPage = useRef(pageParam);
  useEffect(() => {
    if (shownPage.current === pageParam) return;
    shownPage.current = pageParam;
    listRef.current?.scrollIntoView?.({ block: "start" });
  }, [pageParam]);
  const csvHref = data
    ? safeInternalPath(data.csvHref, "/api/exports/audit?format=csv")
    : null;
  // ?format=csv redirected to the export route in the Next page.
  useEffect(() => {
    if (wantsCsv && csvHref && !isPlaceholderData) {
      auditNavigation.replace(csvHref);
    }
  }, [wantsCsv, csvHref, isPlaceholderData]);
  if (!data || wantsCsv) return <PageLoading />;
  const { filters, rows, siem } = data;
  const exportLimit = data.exportLimit ?? DEFAULT_EXPORT_LIMIT;
  const pagination: AuditPagination = data.pagination ?? {
    page: 1,
    pageSize: Math.max(rows.length, 50),
    total: rows.length,
  };
  const lastPage = Math.ceil(pagination.total / pagination.pageSize);
  const hasFilters = Boolean(filters.q || filters.action || filters.targetType);
  const exportWillTruncate = pagination.total > exportLimit;
  const siemHasWarning = Boolean(
    siem &&
    (siem.deadLetter > 0 || (siem.lastError && siem.lastError.length > 0)),
  );

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const params = new URLSearchParams();
    for (const [key, value] of new FormData(event.currentTarget).entries()) {
      const trimmed = String(value).trim();
      if (trimmed) params.append(key, trimmed);
    }
    const suffix = params.toString();
    navigate(suffix ? `/audit?${suffix}` : "/audit");
  }

  return (
    <>
      <PageHeader
        title="Audit Log"
        description="Append-only security and business events for the active organisation."
      />
      <div ref={listRef} className="space-y-4 px-4 py-6 sm:px-6">
        {siem ? (
          <section
            aria-label="SIEM delivery status"
            className={cn(
              "rounded-xl border px-4 py-3 text-xs",
              siemHasWarning
                ? "border-amber-300 bg-amber-50 text-amber-950"
                : "border-slate-200 bg-paper text-slate-700",
            )}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-medium">
                SIEM forwarding:{" "}
                {siem.configured ? "Configured" : "Not configured"}
              </div>
              <div className="flex flex-wrap items-center gap-4">
                <span>Waiting: {siem.waiting}</span>
                <span>Given up: {siem.deadLetter}</span>
                <span>
                  Last confirmed delivery:{" "}
                  {siem.lastConfirmedDeliveryAt || "None yet"}
                </span>
              </div>
            </div>
            {siemHasWarning ? (
              <p className="mt-2 font-medium text-amber-900" role="alert">
                {siem.deadLetter > 0
                  ? `SIEM delivery warning: ${siem.deadLetter} event(s) given up. The operator can send them again with dingodocs siem-resend.`
                  : "SIEM delivery warning: events are waiting and will be tried again."}
                {siem.lastError ? ` · Last error: ${siem.lastError}` : ""}
                {siem.lastFailureAt
                  ? ` · Last failure: ${siem.lastFailureAt}`
                  : ""}
              </p>
            ) : null}
          </section>
        ) : null}
        <form
          key={JSON.stringify(filters)}
          action="/audit"
          aria-label="Audit filters"
          className="filter-row audit-filters"
          method="get"
          onSubmit={apply}
        >
          <Filter label="Search">
            <input
              className={field}
              defaultValue={filters.q}
              maxLength={200}
              name="q"
              placeholder="Action, target, actor, or key"
              type="search"
            />
          </Filter>
          <Filter label="Action">
            <input
              className={field}
              defaultValue={filters.action}
              maxLength={200}
              name="action"
              placeholder="Exact action"
            />
          </Filter>
          <Filter label="Target type">
            <input
              className={field}
              defaultValue={filters.targetType}
              maxLength={200}
              name="targetType"
              placeholder="Exact target type"
            />
          </Filter>
          <div className="col-span-full flex flex-wrap items-center gap-2 md:col-auto">
            <Button type="submit">Apply</Button>
            {hasFilters ? (
              <Button asChild variant="secondary">
                <Link to="/audit">Reset</Link>
              </Button>
            ) : null}
            <Button asChild variant="secondary">
              <a href={csvHref ?? "/api/exports/audit?format=csv"}>
                Export CSV
              </a>
            </Button>
          </div>
        </form>
        {exportWillTruncate ? (
          <div
            className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950"
            role="alert"
          >
            CSV export is limited to {exportLimit.toLocaleString()} events (
            {pagination.total.toLocaleString()} matching). Narrow the filters to
            export all matching events.
          </div>
        ) : null}
        {rows.length ? (
          <p className="text-sm text-slate-600" role="status">
            {auditPageRange(pagination)}
          </p>
        ) : null}
        <div
          aria-busy={isPlaceholderData}
          className={cn(
            "overflow-x-auto rounded-xl border bg-paper",
            isPlaceholderData && "opacity-60",
          )}
        >
          <table className="w-full min-w-[660px] text-left text-sm">
            <thead className="border-b bg-muted text-xs text-slate-600">
              <tr>
                <th className="px-2 py-3 xl:px-4">Event</th>
                <th className="px-2 py-3 xl:px-4">Target</th>
                <th className="px-2 py-3 xl:px-4">Actor</th>
                <th className="px-2 py-3 xl:px-4">Time</th>
                <th className="px-2 py-3 xl:px-4">Request</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {rows.map((row) => (
                <tr key={row.id}>
                  <td className="px-2 py-3 xl:px-4 font-medium">
                    {row.action}
                  </td>
                  <td className="px-2 py-3 xl:px-4 text-xs text-slate-500">
                    {row.targetType} · {row.targetId?.slice(0, 8) || "system"}
                  </td>
                  <td className="px-2 py-3 xl:px-4 text-xs text-slate-600">
                    {row.actorName || row.actorEmail ? (
                      <div>
                        <p className="font-medium text-slate-800">
                          {row.actorName || row.actorEmail}
                        </p>
                        {row.actorName && row.actorEmail ? (
                          <p className="text-[11px] text-slate-500">
                            {row.actorEmail}
                          </p>
                        ) : null}
                      </div>
                    ) : (
                      <span className="font-mono text-slate-500">
                        {row.actorId?.slice(0, 8) || "system"}
                      </span>
                    )}
                    {row.apiKeyKind === "service" ? (
                      <p className="mt-0.5 text-[11px] text-sky-900">
                        Service key:{" "}
                        {row.serviceAccountName ||
                          row.serviceAccountId?.slice(0, 8) ||
                          "Service account"}
                        {row.apiKeyPrefix ? ` (${row.apiKeyPrefix})` : ""}
                      </p>
                    ) : row.apiKeyKind === "personal" && row.apiKeyPrefix ? (
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        Personal API key ({row.apiKeyPrefix})
                      </p>
                    ) : null}
                    {row.impersonatedUserName ||
                    row.impersonatedUserEmail ||
                    row.impersonatedUserId ? (
                      <p className="mt-0.5 text-[11px] text-amber-800">
                        Acting as{" "}
                        {row.impersonatedUserName ||
                          row.impersonatedUserEmail ||
                          row.impersonatedUserId?.slice(0, 8)}
                      </p>
                    ) : null}
                  </td>
                  <td className="px-2 py-3 xl:px-4 text-xs text-slate-500">
                    {row.createdAtLabel}
                  </td>
                  <td className="px-2 py-3 xl:px-4 font-mono text-xs text-slate-500">
                    {row.requestId?.slice(0, 12) || "n/a"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!rows.length ? (
            <div className="p-12 text-center text-sm text-slate-500">
              No audit events recorded yet.
            </div>
          ) : null}
        </div>
        {lastPage > 1 ? (
          <nav
            aria-label="Audit pages"
            className="flex items-center justify-between gap-3 text-sm"
          >
            {pagination.page > 1 ? (
              <Button asChild variant="secondary">
                <Link
                  to={auditHref(filters, pagination.page - 1)}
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
                  to={auditHref(filters, pagination.page + 1)}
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
    </>
  );
}
