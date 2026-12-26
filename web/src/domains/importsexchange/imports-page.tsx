// Port of src/app/(app)/imports/page.tsx.
import { useMutation, useQuery } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { Button } from "@/components/ui/button";
import { action, api, ApiError } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { isSafeInternalPath } from "@/lib/internal-path";
import { endpoints, importsKey, type ImportsPageData } from "./api";
import { OrganisationImportForm } from "./organisation-import-form";
import { PageHeader } from "./page-header";
import { newAttemptId } from "./uuid";

export default function ImportsPage() {
  usePageTitle(null);
  const navigate = useNavigate();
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
    onSettled: () => {
      inFlight.current = false;
    },
  });
  if (query.isPending)
    return (
      <div role="status" aria-live="polite" className="sr-only">
        Loading
      </div>
    );
  if (query.isError) throw query.error;
  const { engagements, adapters, canExport } = query.data;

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
      <div className="grid gap-6 px-4 py-6 lg:grid-cols-2 sm:px-6 lg:px-8">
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
            <Button type="submit" disabled={preview.isPending}>
              Validate and preview
            </Button>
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
          {canExport && (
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
          )}
        </section>
        {canExport && (
          <section className="rounded-xl border bg-paper p-5 lg:col-span-2">
            <h2 className="font-semibold">Organisation import</h2>
            <p className="mt-1 text-sm text-slate-500">
              Bundle organisation id must match the active organisation.
              Evidence binaries are skipped. Existing ids owned by this org are
              upserted.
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
