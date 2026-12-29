// Port of src/app/(portal)/portal/page.tsx.
import { useQuery } from "@tanstack/react-query";
import {
  ArrowRight,
  CalendarDays,
  Download,
  RefreshCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Loading } from "@/components/ui/loading";
import { api } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { formatDate } from "@/lib/utils";
import { humanise } from "./format";
import type { PortalListData, PortalPosture } from "./types";

export const portalListKey = (query: string) =>
  ["portal", "engagements", query] as const;

const severityOrder = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
] as const;

const severityBadge: Record<string, string> = {
  critical: "bg-red-100 text-red-900 border-red-200",
  high: "bg-orange-100 text-orange-900 border-orange-200",
  medium: "bg-amber-100 text-amber-900 border-amber-200",
  low: "bg-sky-100 text-sky-900 border-sky-200",
  informational: "bg-slate-100 text-slate-700 border-slate-200",
};

function recurringReasonLabel(reason: string): string {
  if (reason === "recurring_and_failed_retest")
    return "Recurring across tests and failed retest";
  if (reason === "recurring_across_assessments")
    return "Recurring across shared tests";
  return "Returned after failed retest";
}

export default function PortalPage() {
  usePageTitle(null);
  const [params] = useSearchParams();
  const query = params.get("q")?.trim() ?? "";
  const navigate = useNavigate();
  const [draft, setDraft] = useState(query);
  const [lastQuery, setLastQuery] = useState(query);
  if (lastQuery !== query) {
    setLastQuery(query);
    setDraft(query);
  }
  const data = useQuery({
    queryKey: portalListKey(query),
    queryFn: () =>
      api<PortalListData>("/api/app/portal/engagements", {
        query: { q: query },
      }),
  });
  if (data.isError) throw data.error;

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = draft.trim();
    navigate(
      trimmed
        ? `/portal?${new URLSearchParams({ q: trimmed }).toString()}`
        : "/portal",
    );
  }

  const engagements = data.data?.engagements ?? [];
  const results = data.data?.results ?? [];
  const posture = data.data?.posture;

  return (
    <div className="space-y-6">
      <div>
        <p className="text-sm font-medium text-[var(--harbour-700)]">
          Client portal
        </p>
        <h1 className="mt-1 text-3xl font-semibold tracking-tight">
          Your engagements
        </h1>
        <p className="mt-2 max-w-2xl text-sm text-slate-600">
          Review approved scope, published findings, remediation, and reports
          shared with your account.
        </p>
      </div>
      <form
        className="flex max-w-2xl flex-wrap gap-2"
        action="/portal"
        onSubmit={search}
      >
        <label className="sr-only" htmlFor="portal-search">
          Search shared records
        </label>
        <input
          id="portal-search"
          name="q"
          maxLength={200}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          placeholder="Search shared engagements, findings, scope, evidence, reports, and tasks"
          className="min-h-11 min-w-0 flex-1 rounded-md border bg-paper px-3 text-sm"
        />
        <button className="min-h-11 rounded-md bg-primary px-4 text-sm font-medium text-white">
          Search
        </button>
        {query ? (
          <Link
            to="/portal"
            className="inline-flex min-h-11 items-center rounded-md border bg-paper px-4 text-sm font-medium text-slate-700 hover:bg-muted"
          >
            Reset
          </Link>
        ) : null}
      </form>
      {query && data.data && (
        <section className="rounded-xl border bg-paper">
          <div className="border-b p-4">
            <h2 className="font-semibold">Search results</h2>
            <p className="text-xs text-slate-500">
              Only explicitly shared records are searched.
            </p>
          </div>
          {results.length ? (
            <ul className="divide-y">
              {results.map((result) => (
                <li key={`${result.type}-${result.id}`}>
                  <ResultLink href={result.href}>
                    <span>
                      <span className="block text-sm font-medium">
                        {result.title}
                      </span>
                      <span className="block text-xs text-slate-500">
                        {result.subtitle}
                      </span>
                    </span>
                    <span className="text-[10px] uppercase text-slate-500">
                      {result.type}
                    </span>
                  </ResultLink>
                </li>
              ))}
            </ul>
          ) : (
            <p className="p-4 text-sm text-slate-500">
              No shared records match “{query}”.
            </p>
          )}
        </section>
      )}
      {!query && posture && posture.totalFindings > 0 ? (
        <PostureSummary posture={posture} />
      ) : null}
      {!data.data ? (
        <Loading />
      ) : engagements.length ? (
        <ul className="grid gap-4 md:grid-cols-2">
          {engagements.map((engagement) => (
            <li key={engagement.id}>
              <Link
                to={`/portal/engagements/${encodeURIComponent(engagement.id)}`}
                className="group block h-full rounded-xl border bg-paper p-5 shadow-sm transition hover:border-[var(--harbour-300)] hover:shadow-md"
              >
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                      {engagement.clientName} · {engagement.reference}
                    </p>
                    <h2 className="mt-2 text-lg font-semibold">
                      {engagement.name}
                    </h2>
                    <p className="mt-1 text-sm text-slate-600">
                      {engagement.type}
                    </p>
                  </div>
                  <ArrowRight className="mt-1 size-5 text-slate-400 transition group-hover:translate-x-1 group-hover:text-[var(--harbour-600)]" />
                </div>
                <div className="mt-5 flex flex-wrap items-center gap-3 text-xs text-slate-500">
                  <span className="rounded-full bg-muted px-2.5 py-1 font-medium capitalize text-slate-700">
                    {humanise(engagement.status)}
                  </span>
                  {engagement.findingSummary &&
                  engagement.findingSummary.total > 0 ? (
                    <>
                      <span className="rounded-full bg-slate-100 px-2.5 py-1 font-medium text-slate-700">
                        {engagement.findingSummary.open} open
                        {engagement.findingSummary.criticalHighOpen > 0
                          ? ` (${engagement.findingSummary.criticalHighOpen} critical/high)`
                          : ""}
                      </span>
                      {engagement.findingSummary.riskAccepted > 0 ? (
                        <span className="rounded-full bg-amber-50 px-2.5 py-1 font-medium text-amber-900">
                          {engagement.findingSummary.riskAccepted} risk accepted
                        </span>
                      ) : null}
                      {engagement.findingSummary.resolved > 0 ? (
                        <span className="rounded-full bg-emerald-50 px-2.5 py-1 font-medium text-emerald-800">
                          {engagement.findingSummary.resolved} resolved
                        </span>
                      ) : null}
                    </>
                  ) : null}
                  {(engagement.startDate || engagement.endDate) && (
                    <span className="flex items-center gap-1.5">
                      <CalendarDays className="size-3.5" />
                      {engagement.startDate
                        ? formatDate(engagement.startDate)
                        : "TBC"}{" "}
                      –{" "}
                      {engagement.endDate
                        ? formatDate(engagement.endDate)
                        : "TBC"}
                    </span>
                  )}
                </div>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <section className="rounded-xl border border-dashed bg-paper p-10 text-center">
          <ShieldCheck className="mx-auto size-9 text-slate-400" />
          <h2 className="mt-3 font-semibold">
            No engagements have been shared
          </h2>
          <p className="mt-1 text-sm text-slate-500">
            Ask your security contact to grant this account access.
          </p>
        </section>
      )}
    </div>
  );
}

function PostureSummary({ posture }: { posture: PortalPosture }) {
  const critHigh =
    (posture.openBySeverity.critical ?? 0) + (posture.openBySeverity.high ?? 0);

  return (
    <section
      aria-labelledby="portal-posture-heading"
      className="space-y-4 rounded-xl border bg-paper p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="portal-posture-heading" className="text-lg font-semibold">
            Security posture across shared tests
          </h2>
          <p className="mt-1 max-w-3xl text-xs text-slate-600">
            {posture.openDefinition}
          </p>
        </div>
        <a
          href="/api/portal/posture/export"
          className="inline-flex min-h-10 items-center gap-2 rounded-md border bg-paper px-3 py-2 text-xs font-medium text-slate-700 hover:bg-muted"
        >
          <Download className="size-3.5" />
          Download posture summary (CSV)
        </a>
      </div>

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border bg-muted/40 p-3.5">
          <dt className="text-xs font-medium text-slate-600">
            Open across {posture.sharedEngagements}{" "}
            {posture.sharedEngagements === 1 ? "test" : "tests"}
          </dt>
          <dd className="mt-1 text-2xl font-semibold text-slate-900">
            {posture.openFindings}
          </dd>
          <p className="mt-0.5 text-xs text-slate-500">
            {critHigh} critical or high
          </p>
        </div>
        <div className="rounded-lg border bg-muted/40 p-3.5">
          <dt className="text-xs font-medium text-slate-600">
            Returned or recurring
          </dt>
          <dd className="mt-1 text-2xl font-semibold text-slate-900">
            {posture.recurringTotal}
          </dd>
          <p className="mt-0.5 text-xs text-slate-500">
            Failed retests or multi-test repeats
          </p>
        </div>
        <div className="rounded-lg border bg-muted/40 p-3.5">
          <dt className="text-xs font-medium text-slate-600">Risk accepted</dt>
          <dd className="mt-1 text-2xl font-semibold text-slate-900">
            {posture.riskAcceptedCount}
          </dd>
          <p className="mt-0.5 text-xs text-slate-500">
            Tracked separately from open findings
          </p>
        </div>
        <div className="rounded-lg border bg-muted/40 p-3.5">
          <dt className="text-xs font-medium text-slate-600">
            Resolved or closed
          </dt>
          <dd className="mt-1 text-2xl font-semibold text-slate-900">
            {posture.resolvedFindings}
          </dd>
          <p className="mt-0.5 text-xs text-slate-500">
            Of {posture.totalFindings} shared findings total
          </p>
        </div>
      </dl>

      <div
        aria-label="Open findings by severity"
        className="flex flex-wrap items-center gap-2 text-xs"
      >
        <span className="font-medium text-slate-600">Open by severity:</span>
        {severityOrder.map((sev) => (
          <span
            key={sev}
            className={`rounded-full border px-2.5 py-0.5 font-medium capitalize ${severityBadge[sev]}`}
          >
            {sev}: {posture.openBySeverity[sev] ?? 0}
          </span>
        ))}
      </div>

      {posture.recurringFindings.length > 0 ? (
        <div className="border-t pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <RefreshCcw className="size-4 text-slate-600" />
              Returned and recurring findings
            </h3>
            {posture.recurringTotal > posture.recurringFindings.length ? (
              <p className="text-xs text-slate-500">
                Showing top {posture.recurringFindings.length} of{" "}
                {posture.recurringTotal}. Download the posture CSV for the full
                list.
              </p>
            ) : null}
          </div>
          <ul className="mt-2 divide-y rounded-lg border">
            {posture.recurringFindings.map((item) => (
              <li key={item.title} className="p-3 text-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-slate-900">
                    {item.title}
                  </span>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={`rounded-full border px-2 py-0.5 font-medium capitalize ${severityBadge[item.severity] ?? severityBadge.informational}`}
                    >
                      {item.severity}
                    </span>
                    <span className="text-slate-600">
                      {recurringReasonLabel(item.reason)}
                    </span>
                  </div>
                </div>
                <div className="mt-2 flex flex-wrap gap-2 text-xs">
                  {item.occurrences.map((occ) => (
                    <Link
                      key={occ.findingId}
                      to={`/portal/engagements/${encodeURIComponent(occ.engagementId)}`}
                      className="inline-flex items-center gap-1 rounded border bg-muted/40 px-2 py-1 text-slate-700 hover:border-[var(--harbour-400)] hover:bg-muted"
                    >
                      <span className="font-medium">{occ.engagementName}</span>
                      <span>· {occ.identifier}</span>
                      <span className="capitalize text-slate-500">
                        ({humanise(occ.status)}
                        {occ.failedRetests > 0
                          ? `, ${occ.failedRetests} failed retest${occ.failedRetests === 1 ? "" : "s"}`
                          : ""}
                        )
                      </span>
                    </Link>
                  ))}
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {posture.riskAcceptedItems.length > 0 ? (
        <div className="border-t pt-4">
          <h3 className="flex items-center gap-2 text-sm font-semibold">
            <ShieldAlert className="size-4 text-amber-700" />
            Risk-accepted register
          </h3>
          <ul className="mt-2 divide-y rounded-lg border">
            {posture.riskAcceptedItems.map((item) => (
              <li key={item.findingId} className="p-3 text-sm">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <Link
                      to={`/portal/engagements/${encodeURIComponent(item.engagementId)}`}
                      className="font-medium text-slate-900 hover:underline"
                    >
                      {item.identifier}: {item.title}
                    </Link>
                    <p className="mt-0.5 text-xs text-slate-600">
                      {item.engagementName}
                      {item.clientOwner ? ` · Owner: ${item.clientOwner}` : ""}
                      {item.acceptedBy
                        ? ` · Recorded by: ${item.acceptedBy}`
                        : ""}
                      {item.acceptedAt
                        ? ` · ${formatDate(item.acceptedAt)}`
                        : ""}
                    </p>
                    {item.rationale ? (
                      <p className="mt-1 text-xs text-slate-700">
                        {item.rationale}
                      </p>
                    ) : null}
                  </div>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-xs font-medium capitalize ${severityBadge[item.severity] ?? severityBadge.informational}`}
                  >
                    {item.severity}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}

const resultClass =
  "flex items-center justify-between gap-3 p-4 hover:bg-muted";

/** API hrefs (evidence/report previews) are full-page links, not SPA routes. */
function ResultLink({
  href,
  children,
}: {
  href: string;
  children: React.ReactNode;
}) {
  const safeHref = safeInternalPath(href, "/portal");
  if (safeHref.startsWith("/api/"))
    return (
      <a href={safeHref} className={resultClass}>
        {children}
      </a>
    );
  return (
    <Link to={safeHref} className={resultClass}>
      {children}
    </Link>
  );
}
