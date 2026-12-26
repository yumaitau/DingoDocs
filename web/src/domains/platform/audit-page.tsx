// Port of src/app/(app)/audit/page.tsx.
import { useEffect, type FormEvent } from "react";
import { useLocation, useNavigate } from "react-router";
import { Button } from "@/components/ui/button";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { PageHeader } from "./page-header";
import { field, Filter, PageLoading, usePageData } from "./ui";

type AuditData = {
  filters: { q: string; action: string; targetType: string; format: string };
  csvHref: string;
  rows: Array<{
    id: string;
    action: string;
    targetType: string;
    targetId: string | null;
    actorId: string | null;
    requestId: string | null;
    createdAtLabel: string;
  }>;
};

export default function AuditPage() {
  usePageTitle(null);
  const { search } = useLocation();
  const navigate = useNavigate();
  const wantsCsv = new URLSearchParams(search).get("format")?.trim() === "csv";
  const { data } = usePageData<AuditData>(
    ["platform", "audit", search],
    `/api/app/platform/audit${search}`,
  );
  const csvHref = data
    ? safeInternalPath(data.csvHref, "/api/exports/audit?format=csv")
    : null;
  // ?format=csv redirected to the export route in the Next page.
  useEffect(() => {
    if (wantsCsv && csvHref) window.location.replace(csvHref);
  }, [wantsCsv, csvHref]);
  if (!data || wantsCsv) return <PageLoading />;
  const { filters, rows } = data;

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
      <div className="space-y-4 px-4 py-6 sm:px-6 lg:px-8">
        <form
          key={JSON.stringify(filters)}
          action="/audit"
          aria-label="Audit filters"
          className="grid gap-4 rounded-xl border bg-paper p-4 md:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_auto] xl:items-end"
          method="get"
          onSubmit={apply}
        >
          <Filter label="Search">
            <input
              className={field}
              defaultValue={filters.q}
              maxLength={200}
              name="q"
              placeholder="Action, target type, or target id"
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
          <div className="flex gap-2">
            <Button type="submit">Apply</Button>
            <Button asChild variant="secondary">
              <a href={csvHref ?? "/api/exports/audit?format=csv"}>
                Export CSV
              </a>
            </Button>
          </div>
        </form>
        <div className="overflow-x-auto rounded-xl border bg-paper">
          <table className="w-full min-w-[760px] text-left text-sm">
            <thead className="border-b bg-muted text-xs text-slate-500">
              <tr>
                <th className="px-4 py-3">Event</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Request</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {rows.map((row) => (
                <tr key={row.id}>
                  <td className="px-4 py-3 font-medium">{row.action}</td>
                  <td className="px-4 py-3 text-xs text-slate-500">
                    {row.targetType} · {row.targetId?.slice(0, 8) ?? "system"}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-500">
                    {row.actorId?.slice(0, 8) ?? "system"}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500">
                    {row.createdAtLabel}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-500">
                    {row.requestId?.slice(0, 12) ?? "n/a"}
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
      </div>
    </>
  );
}
