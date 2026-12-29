// Port of src/app/(app)/imports/page.tsx.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { Loading } from "@/components/ui/loading";
import { StatusPill } from "@/components/ui/status-pill";
import { action, api, ApiError, redirectOnAuthError } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { isSafeInternalPath } from "@/lib/internal-path";
import { countLabel } from "@/lib/utils";
import {
  endpoints,
  importsKey,
  type ImportsPageData,
  type RecentImportRun,
} from "./api";
import { OrganisationImportForm } from "./organisation-import-form";
import { PageHeader } from "./page-header";
import { newAttemptId } from "./uuid";

function formatRunDate(value: string, timeZone: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  try {
    return new Intl.DateTimeFormat("en-AU", {
      day: "numeric",
      month: "short",
      year: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZone,
      timeZoneName: "short",
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

function DiscardRunButton({ run }: { run: RecentImportRun }) {
  const queryClient = useQueryClient();
  const inFlight = useRef(false);
  const discard = useMutation({
    mutationFn: () => action(endpoints.discardScannerImport(run.id), {}),
    onError: (caught) => {
      redirectOnAuthError(caught);
    },
    onSettled: () => {
      inFlight.current = false;
      return queryClient.invalidateQueries({ queryKey: importsKey });
    },
  });
  return (
    <div className="flex flex-col items-end gap-1">
      <ConfirmButton
        title="Discard import preview?"
        description={`Discarding ${run.sourceFilename} removes its unapplied preview records. The uploaded source file remains preserved in internal evidence.`}
        confirmLabel="Discard preview"
        aria-label={`Discard ${run.sourceFilename}`}
        disabled={discard.isPending}
        onConfirm={() => {
          if (inFlight.current || discard.isPending) return;
          inFlight.current = true;
          discard.mutate();
        }}
      >
        Discard
      </ConfirmButton>
      {discard.isError ? (
        <p role="alert" className="text-xs text-red-700">
          {discard.error instanceof ApiError
            ? discard.error.message
            : "Scanner import preview could not be discarded"}
        </p>
      ) : null}
    </div>
  );
}

export default function ImportsPage() {
  usePageTitle(null);
  const navigate = useNavigate();
  const [runQuery, setRunQuery] = useState("");
  const [runStatus, setRunStatus] = useState<"" | "previewed" | "applied">("");
  const query = useQuery({
    queryKey: importsKey,
    queryFn: () => api<ImportsPageData>(endpoints.importsPage),
  });
  // One attempt id per rendered form, like randomUUID() in the server page.
  const [attemptId, setAttemptId] = useState(newAttemptId);
  const inFlight = useRef(false);
  const preview = useMutation({
    mutationFn: (data: FormData) =>
      action(endpoints.previewScannerImport, data),
    onSuccess: (result) => {
      setAttemptId(newAttemptId());
      if (result.redirect && isSafeInternalPath(result.redirect))
        navigate(result.redirect);
    },
    onError: (caught) => {
      redirectOnAuthError(caught);
    },
    onSettled: () => {
      inFlight.current = false;
    },
  });
  if (query.isPending) return <Loading />;
  if (query.isError) throw query.error;
  const { engagements, adapters, canExport } = query.data;
  const recentRuns = query.data.recentRuns ?? [];
  const timeZone = query.data.timeZone || "UTC";
  const needle = runQuery.trim().toLowerCase();
  const hasRunFilter = Boolean(needle || runStatus);
  const filteredRuns = hasRunFilter
    ? recentRuns.filter((run) => {
        if (runStatus && run.status !== runStatus) return false;
        if (!needle) return true;
        return `${run.sourceFilename} ${run.adapter} ${run.engagementReference} ${run.engagementName}`
          .toLowerCase()
          .includes(needle);
      })
    : recentRuns;

  const onPreview = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (inFlight.current || preview.isPending) return;
    inFlight.current = true;
    preview.mutate(new FormData(event.currentTarget));
  };

  return (
    <>
      <PageHeader
        title="Imports and exports"
        description="Preview scanner data before selective import, or export organisation data."
      />
      <div className="grid grid-cols-1 gap-6 px-4 py-6 sm:px-6 lg:grid-cols-2 lg:px-8">
        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Scanner import</h2>
          <p className="mt-1 text-sm text-slate-500">
            The original file is preserved as internal evidence. Preview remains
            selective in the UI. Scanner MCP ingest auto-applies new records as
            draft findings and writes a testing-journal note; nothing is
            published to the client.
          </p>
          <form onSubmit={onPreview} className="mt-5 space-y-4">
            <input type="hidden" name="attemptId" value={attemptId} />
            <label className="block text-sm font-medium">
              Engagement
              <select
                name="engagementId"
                required
                className="mt-1 min-h-11 w-full rounded-md border bg-paper px-3"
              >
                <option value="">Select engagement</option>
                {engagements.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.reference} · {item.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm font-medium">
              Source format
              <select
                name="adapter"
                required
                className="mt-1 min-h-11 w-full rounded-md border bg-paper px-3"
              >
                {adapters.map((name) => (
                  <option key={name} value={name}>
                    {name.toUpperCase()}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm font-medium">
              Scanner file
              <input
                type="file"
                name="file"
                required
                accept=".xml,.nessus,.csv,.json,.jsonl,.sarif,.txt"
                className="mt-1 block w-full text-sm"
              />
            </label>
            <Button
              type="submit"
              disabled={preview.isPending || engagements.length === 0}
            >
              Validate and preview
            </Button>
            {engagements.length === 0 ? (
              <p className="text-xs text-slate-500">
                No active engagements available for scanner imports.
              </p>
            ) : null}
            {preview.isError ? (
              <p
                role="alert"
                className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800"
              >
                {preview.error instanceof ApiError
                  ? preview.error.message
                  : "Scanner import could not be previewed"}
              </p>
            ) : null}
          </form>
        </section>
        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Organisation exports</h2>
          <p className="mt-1 text-sm text-slate-500">
            Data exports include operational records and evidence metadata.
            Migration exports add templates, notes, and member mappings.
          </p>
          {canExport ? (
            <div className="mt-5 flex flex-wrap gap-3">
              {/* Native form posts: the response is a file download. */}
              <form action={endpoints.organisationExport("data")} method="post">
                <Button type="submit" variant="secondary">
                  Download data export
                </Button>
              </form>
              <form
                action={endpoints.organisationExport("migration")}
                method="post"
              >
                <Button type="submit">Download migration export</Button>
              </form>
            </div>
          ) : (
            <p className="mt-5 rounded-md border bg-muted px-3 py-2 text-xs text-slate-600">
              Organisation exports require administrator or owner access.
            </p>
          )}
        </section>
        <section className="rounded-xl border bg-paper lg:col-span-2">
          <div className="border-b p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="font-semibold">Recent scanner imports</h2>
                <p className="mt-1 text-sm text-slate-500">
                  Resume or discard staged previews, or inspect applied scanner
                  runs for your engagements.
                </p>
              </div>
              {recentRuns.length ? (
                <p role="status" className="text-xs text-slate-500">
                  {hasRunFilter
                    ? `Showing ${filteredRuns.length} of ${recentRuns.length} ${recentRuns.length === 1 ? "import" : "imports"}`
                    : countLabel(recentRuns.length, "import")}
                </p>
              ) : null}
            </div>
            {recentRuns.length ? (
              <div className="mt-4 flex flex-wrap items-end gap-3">
                <div className="min-w-52 flex-1">
                  <label
                    htmlFor="recent-imports-search"
                    className="mb-1 block text-xs font-medium text-slate-600"
                  >
                    Filter imports
                  </label>
                  <input
                    id="recent-imports-search"
                    type="search"
                    value={runQuery}
                    onChange={(event) => setRunQuery(event.target.value)}
                    placeholder="Filename, format, or engagement"
                    className="h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </div>
                <div className="w-full sm:w-44">
                  <label
                    htmlFor="recent-imports-status"
                    className="mb-1 block text-xs font-medium text-slate-600"
                  >
                    Import status
                  </label>
                  <select
                    id="recent-imports-status"
                    value={runStatus}
                    onChange={(event) =>
                      setRunStatus(
                        event.target.value as "" | "previewed" | "applied",
                      )
                    }
                    className="h-9 w-full rounded-md border bg-paper px-2.5 text-sm"
                  >
                    <option value="">All statuses</option>
                    <option value="previewed">Previewed</option>
                    <option value="applied">Applied</option>
                  </select>
                </div>
                {hasRunFilter ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    className="h-9"
                    onClick={() => {
                      setRunQuery("");
                      setRunStatus("");
                    }}
                  >
                    Reset
                  </Button>
                ) : null}
              </div>
            ) : null}
          </div>
          {filteredRuns.length ? (
            <ul className="divide-y">
              {filteredRuns.map((run) => (
                <li
                  key={run.id}
                  className="flex flex-wrap items-center justify-between gap-3 p-4"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="truncate text-sm font-medium">
                        {run.sourceFilename}
                      </p>
                      <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] uppercase text-slate-600">
                        {run.adapter}
                      </span>
                      <StatusPill
                        tone={run.status === "applied" ? "success" : "warning"}
                      >
                        {run.status}
                      </StatusPill>
                    </div>
                    <p className="mt-1 text-xs text-slate-500">
                      {run.engagementReference} · {run.engagementName} ·{" "}
                      {run.status === "applied"
                        ? `${run.summary.selected} imported of ${run.summary.total}`
                        : `${run.summary.new} new · ${run.summary.duplicate} duplicates`}{" "}
                      · {formatRunDate(run.createdAt, timeZone)}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button asChild size="sm" variant="secondary">
                      <Link to={`/imports/${encodeURIComponent(run.id)}`}>
                        {run.status === "previewed" ? "Review" : "View"}
                      </Link>
                    </Button>
                    {run.status === "previewed" && run.canManage !== false ? (
                      <DiscardRunButton run={run} />
                    ) : null}
                  </div>
                </li>
              ))}
            </ul>
          ) : recentRuns.length ? (
            <p className="p-5 text-sm text-slate-500">
              No scanner imports match the active filter.
            </p>
          ) : (
            <p className="p-5 text-sm text-slate-500">
              No scanner imports yet. Upload a scanner file above to preview
              findings before importing.
            </p>
          )}
        </section>
        {canExport && (
          <section className="rounded-xl border bg-paper p-5 lg:col-span-2">
            <h2 className="font-semibold">Organisation import</h2>
            <p className="mt-1 text-sm text-slate-500">
              Imports clients, engagements (with dates), assets, draft scope
              versions and items, draft findings, templates, runbooks, and risk
              matrices. Evidence files, rendered reports, user accounts, portal
              contacts, finding-to-asset links, comments, and workflow approvals
              are not carried over. By default the bundle organisation ID must
              match this organisation unless you opt in to a handover import.
            </p>
            <div className="mt-5">
              <OrganisationImportForm />
            </div>
          </section>
        )}
      </div>
    </>
  );
}
