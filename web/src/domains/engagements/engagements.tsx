// Ports of src/app/(app)/engagements/{page,new/page}.tsx.
import { CalendarDays, Plus, Search } from "lucide-react";
import { useEffect, useRef, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { cn, formatDate } from "@/lib/utils";
import type { Engagement, Pagination } from "./types";
import {
  ActionForm,
  ListPagination,
  Loading,
  LoadError,
  PageHeader,
  pageRange,
  usePageData,
} from "./ui";

const P = "/api/app/engagements";

const FILTERS = [
  { key: "active", label: "Active" },
  { key: "at_risk", label: "At risk" },
  { key: "mine", label: "Mine" },
] as const;

function engagementsHref(query: string, filter: string, page?: number) {
  const params = new URLSearchParams();
  if (query) params.set("q", query);
  if (filter) params.set("filter", filter);
  if (page && page > 1) params.set("page", String(page));
  const suffix = params.toString();
  return suffix ? `/engagements?${suffix}` : "/engagements";
}

export function EngagementsPage() {
  usePageTitle(null);
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const query = (params.get("q") ?? "").trim();
  const rawFilter = (params.get("filter") ?? "").trim();
  const activeFilter = FILTERS.some((f) => f.key === rawFilter)
    ? rawFilter
    : "";
  const page = (params.get("page") ?? "").trim();
  const data = usePageData<{
    rows: Engagement[];
    pagination?: Pagination;
    canCreateEngagement?: boolean;
  }>(
    `${P}/engagements`,
    page
      ? { q: query, filter: activeFilter, page }
      : { q: query, filter: activeFilter },
    { keepPreviousData: true },
  );
  const listRef = useRef<HTMLDivElement>(null);
  const shownPage = useRef(page);
  useEffect(() => {
    if (shownPage.current === page) return;
    shownPage.current = page;
    listRef.current?.scrollIntoView?.({ block: "start" });
  }, [page]);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const rows = data.data.rows;
  const canCreateEngagement = data.data.canCreateEngagement ?? true;
  const pagination = data.data.pagination ?? {
    page: 1,
    pageSize: Math.max(rows.length, 25),
    total: rows.length,
  };

  function onSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextQuery = String(
      new FormData(event.currentTarget).get("q") ?? "",
    ).trim();
    navigate(engagementsHref(nextQuery, activeFilter));
  }
  return (
    <>
      <PageHeader
        title="Engagements"
        description="Plan, deliver, review, and close professional security assessments."
        actions={
          canCreateEngagement ? (
            <Button asChild>
              <Link to="/engagements/new">
                <Plus className="size-4" />
                New engagement
              </Link>
            </Button>
          ) : undefined
        }
      />
      <div className="px-4 py-6 sm:px-6">
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <form
            action="/engagements"
            method="get"
            onSubmit={onSearch}
            className="flex min-w-0 basis-full items-center gap-2 sm:mr-auto sm:max-w-xl sm:flex-1"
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
                maxLength={200}
                defaultValue={query}
                key={query}
                placeholder="Search engagements"
                className="h-9 w-full rounded-md border bg-paper pl-9 pr-3 text-sm"
              />
            </label>
            <Button type="submit" variant="secondary">
              Search
            </Button>
          </form>
          {FILTERS.map((filter) => {
            const selected = activeFilter === filter.key;
            return (
              <Link
                key={filter.key}
                to={engagementsHref(query, selected ? "" : filter.key)}
                aria-current={selected ? "true" : undefined}
                className={cn(
                  "inline-flex h-10 items-center rounded-md border border-control px-3 text-sm font-medium",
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
              to="/engagements"
              className="px-2 text-xs font-medium text-[var(--harbour-700)] hover:underline"
            >
              Reset
            </Link>
          ) : null}
        </div>
        <div ref={listRef}>
          {rows.length ? (
            <p className="mb-3 text-sm text-slate-600" role="status">
              {pageRange(pagination, "engagement")}
            </p>
          ) : null}
          <div
            aria-busy={data.isPlaceholderData}
            className={cn(
              "overflow-x-auto rounded-xl border bg-paper",
              data.isPlaceholderData && "opacity-60",
            )}
          >
            <table className="w-full min-w-[700px] text-left">
              <thead className="border-b bg-[var(--mist)] text-xs text-slate-600">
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
                        to={`/engagements/${encodeURIComponent(engagement.id)}`}
                        className="font-medium hover:underline"
                      >
                        {engagement.name}
                      </Link>
                      <div className="mt-1 font-mono text-xs text-slate-500">
                        {engagement.clientName
                          ? `${engagement.clientName} · `
                          : ""}
                        <span className="whitespace-nowrap">
                          {engagement.reference}
                        </span>{" "}
                        · {engagement.type}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusPill tone="info">
                        {engagement.status.replaceAll("_", " ")}
                      </StatusPill>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600">
                      <CalendarDays className="mr-1.5 inline size-3.5" />
                      {formatDate(engagement.startDate)} –{" "}
                      {formatDate(engagement.endDate)}
                    </td>
                    <td className="px-4 py-3">
                      <StatusPill
                        tone={
                          engagement.health === "at_risk"
                            ? "warning"
                            : "success"
                        }
                      >
                        {engagement.health.replaceAll("_", " ")}
                      </StatusPill>
                    </td>
                    <td className="px-4 py-3">
                      <div className="w-20 xl:w-28">
                        <div className="mb-1 flex justify-between text-[11px] text-slate-500">
                          <span>{engagement.progress}%</span>
                        </div>
                        <div className="h-1.5 rounded-full bg-muted">
                          <div
                            className="h-full rounded-full bg-[var(--harbour-500)]"
                            style={{
                              width: `${Math.max(0, Math.min(100, Number(engagement.progress) || 0))}%`,
                            }}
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
          <ListPagination
            pagination={pagination}
            label="Engagement pages"
            pageHref={(target) => engagementsHref(query, activeFilter, target)}
          />
        </div>
      </div>
    </>
  );
}

export const assessmentTypes = [
  "External Penetration Test",
  "Internal Penetration Test",
  "Web Application Assessment",
  "API Assessment",
  "Mobile Application Assessment",
  "Cloud Security Review",
  "Red Team Exercise",
  "Purple Team Exercise",
  "Vulnerability Assessment",
];

function DateOrTextField({
  label,
  name,
  type,
  placeholder,
  defaultValue,
}: {
  label: string;
  name: string;
  type?: string;
  placeholder?: string;
  defaultValue?: string;
}) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium">{label}</span>
      <input
        required
        name={name}
        type={type}
        placeholder={placeholder}
        defaultValue={defaultValue}
        className="h-11 w-full rounded-md border bg-paper px-3 text-sm"
      />
    </label>
  );
}

export function NewEngagementPage() {
  usePageTitle(null);
  const [params] = useSearchParams();
  const requestedClientId = (params.get("clientId") ?? "").trim();
  const requestedName = (params.get("name") ?? "").trim().slice(0, 160);
  const data = usePageData<{ clients: Array<{ id: string; name: string }> }>(
    `${P}/new-engagement`,
  );
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const clientRows = data.data.clients;
  const defaultClientId =
    requestedClientId &&
    clientRows.some((client) => client.id === requestedClientId)
      ? requestedClientId
      : "";
  return (
    <>
      <PageHeader
        title="New engagement"
        description="Create the assessment record now; scope, rules, team, and reporting can be completed in the workspace."
        breadcrumbs={[
          { label: "Engagements", href: "/engagements" },
          { label: "New engagement" },
        ]}
      />
      <div className="px-4 py-6 sm:px-6">
        <ActionForm
          path={`${P}/create-engagement`}
          className="max-w-2xl space-y-6"
        >
          <fieldset className="space-y-4">
            <legend className="text-base font-semibold">
              Engagement details
            </legend>
            <DateOrTextField
              key={`name:${requestedName}`}
              label="Engagement name"
              name="name"
              placeholder="Northstar external penetration test"
              defaultValue={requestedName}
            />
            <label className="block">
              <span className="mb-1.5 block text-sm font-medium">Client</span>
              <select
                key={defaultClientId}
                required
                name="clientId"
                defaultValue={defaultClientId}
                className="h-11 w-full rounded-md border bg-paper px-3 text-sm"
              >
                <option value="">Select a client</option>
                {clientRows.map((client) => (
                  <option key={client.id} value={client.id}>
                    {client.name}
                  </option>
                ))}
              </select>
              {!clientRows.length ? (
                <span className="mt-1.5 block text-xs text-amber-700">
                  Create a client before creating an engagement.
                </span>
              ) : null}
            </label>
            <label className="block">
              <span className="mb-1.5 block text-sm font-medium">
                Assessment type
              </span>
              <select
                required
                name="type"
                className="h-11 w-full rounded-md border bg-paper px-3 text-sm"
              >
                <option value="">Select assessment type</option>
                {assessmentTypes.map((type) => (
                  <option key={type}>{type}</option>
                ))}
              </select>
            </label>
            <div className="grid gap-4 sm:grid-cols-2">
              <DateOrTextField
                label="Start date"
                name="startDate"
                type="date"
              />
              <DateOrTextField label="End date" name="endDate" type="date" />
            </div>
            <label className="block">
              <span className="mb-1.5 block text-sm font-medium">
                Reference (optional)
              </span>
              <input
                name="reference"
                maxLength={80}
                placeholder="ENG-2027-014"
                className="h-11 w-full rounded-md border bg-paper px-3 text-sm"
              />
              <span className="mt-1.5 block text-xs text-slate-600">
                Leave blank to use the next number.
              </span>
            </label>
          </fieldset>
          <div className="flex justify-end border-t pt-5">
            <Button disabled={!clientRows.length}>Create engagement</Button>
          </div>
        </ActionForm>
      </div>
    </>
  );
}
