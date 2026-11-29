import { and, eq, isNull } from "drizzle-orm";
import { CalendarDays, Plus, Search } from "lucide-react";
import Link from "next/link";
import { db } from "@/db";
import { engagementMembers } from "@/db/schema";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { requireOrganisationContext } from "@/lib/permissions/require";
import { cn, formatDate } from "@/lib/utils";
import { listEngagements } from "@/server/repositories/tenant";

const ACTIVE_STATUSES = new Set([
  "scoping",
  "ready",
  "testing",
  "reporting",
  "peer_review",
  "quality_assurance",
  "client_review",
  "retesting",
]);

const FILTERS = [
  { key: "active", label: "Active" },
  { key: "at_risk", label: "At risk" },
  { key: "mine", label: "Mine" },
] as const;

type FilterKey = (typeof FILTERS)[number]["key"];

function firstParam(value: string | string[] | undefined) {
  return (Array.isArray(value) ? value[0] : value)?.trim() ?? "";
}

function engagementsHref(query: string, filter: FilterKey | "") {
  const params = new URLSearchParams();
  if (query) params.set("q", query);
  if (filter) params.set("filter", filter);
  const suffix = params.toString();
  return suffix ? `/engagements?${suffix}` : "/engagements";
}

export default async function EngagementsPage({
  searchParams,
}: {
  searchParams: Promise<{
    q?: string | string[];
    filter?: string | string[];
  }>;
}) {
  const context = await requireOrganisationContext();
  const raw = await searchParams;
  const query = firstParam(raw.q);
  const rawFilter = firstParam(raw.filter);
  const activeFilter: FilterKey | "" = FILTERS.some((f) => f.key === rawFilter)
    ? (rawFilter as FilterKey)
    : "";

  const [allRows, myMemberships] = await Promise.all([
    listEngagements(context),
    activeFilter === "mine"
      ? db
          .select({ engagementId: engagementMembers.engagementId })
          .from(engagementMembers)
          .where(
            and(
              eq(engagementMembers.organisationId, context.organisationId),
              eq(engagementMembers.userId, context.userId),
              isNull(engagementMembers.deletedAt),
            ),
          )
      : Promise.resolve([]),
  ]);

  const myEngagementIds = new Set(myMemberships.map((m) => m.engagementId));
  const needle = query.toLowerCase();
  const rows = allRows.filter((engagement) => {
    if (
      needle &&
      ![engagement.name, engagement.reference, engagement.type]
        .filter(Boolean)
        .some((field) => field.toLowerCase().includes(needle))
    ) {
      return false;
    }
    if (activeFilter === "active")
      return ACTIVE_STATUSES.has(engagement.status);
    if (activeFilter === "at_risk") return engagement.health === "at_risk";
    if (activeFilter === "mine") return myEngagementIds.has(engagement.id);
    return true;
  });

  return (
    <>
      <PageHeader
        title="Engagements"
        description="Plan, deliver, review, and close professional security assessments."
        actions={
          <Button asChild>
            <Link href="/engagements/new">
              <Plus className="size-4" />
              New engagement
            </Link>
          </Button>
        }
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <form
            action="/engagements"
            method="get"
            className="mr-auto flex w-full max-w-md items-center gap-2"
          >
            {activeFilter ? (
              <input type="hidden" name="filter" value={activeFilter} />
            ) : null}
            <label className="relative block flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-400" />
              <span className="sr-only">Search engagements</span>
              <input
                name="q"
                type="search"
                defaultValue={query}
                placeholder="Search engagements"
                className="h-9 w-full rounded-md border bg-paper pl-9 pr-3 text-sm"
              />
            </label>
            <Button type="submit" size="sm" variant="secondary">
              Search
            </Button>
          </form>
          {FILTERS.map((filter) => {
            const selected = activeFilter === filter.key;
            return (
              <Link
                key={filter.key}
                href={engagementsHref(query, selected ? "" : filter.key)}
                aria-current={selected ? "true" : undefined}
                className={cn(
                  "inline-flex h-9 items-center rounded-md border px-3 text-xs font-medium",
                  selected
                    ? "border-[var(--harbour-500)] bg-[var(--harbour-50)] text-[var(--harbour-700)]"
                    : "bg-paper text-slate-600 hover:bg-muted",
                )}
              >
                {filter.label}
              </Link>
            );
          })}
          {query || activeFilter ? (
            <Link
              href="/engagements"
              className="px-2 text-xs font-medium text-[var(--harbour-700)] hover:underline"
            >
              Reset
            </Link>
          ) : null}
        </div>
        <div className="overflow-x-auto rounded-xl border bg-paper">
          <table className="w-full min-w-[780px] text-left">
            <thead className="border-b bg-[var(--mist)] text-xs text-slate-500">
              <tr>
                <th className="px-4 py-3 font-medium">Engagement</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Dates</th>
                <th className="px-4 py-3 font-medium">Health</th>
                <th className="px-4 py-3 font-medium">Progress</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {rows.map((engagement) => (
                <tr
                  key={engagement.id}
                  className="hover:bg-[var(--harbour-50)]"
                >
                  <td className="px-4 py-3">
                    <Link
                      href={`/engagements/${engagement.id}`}
                      className="font-medium hover:underline"
                    >
                      {engagement.name}
                    </Link>
                    <div className="mt-1 font-mono text-xs text-slate-500">
                      {engagement.reference} · {engagement.type}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <StatusPill tone="info">
                      {engagement.status.replaceAll("_", " ")}
                    </StatusPill>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-600">
                    <CalendarDays className="mr-1.5 inline size-3.5" />
                    {formatDate(engagement.startDate)} –{" "}
                    {formatDate(engagement.endDate)}
                  </td>
                  <td className="px-4 py-3">
                    <StatusPill
                      tone={
                        engagement.health === "at_risk" ? "warning" : "success"
                      }
                    >
                      {engagement.health.replaceAll("_", " ")}
                    </StatusPill>
                  </td>
                  <td className="px-4 py-3">
                    <div className="w-28">
                      <div className="mb-1 flex justify-between text-[11px] text-slate-500">
                        <span>{engagement.progress}%</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-muted">
                        <div
                          className="h-full rounded-full bg-[var(--harbour-500)]"
                          style={{ width: `${engagement.progress}%` }}
                        />
                      </div>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!rows.length ? (
            <div className="px-5 py-16 text-center text-sm text-slate-500">
              {query || activeFilter
                ? "No engagements match the active filter."
                : "No engagements yet. Create one to begin scoping."}
            </div>
          ) : null}
        </div>
      </div>
    </>
  );
}
