// Port of src/app/(portal)/portal/page.tsx.
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, CalendarDays, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Loading } from "@/components/ui/loading";
import { api } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { formatDate } from "@/lib/utils";
import { humanise } from "./format";
import type { PortalListData } from "./types";

export const portalListKey = (query: string) =>
  ["portal", "engagements", query] as const;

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
