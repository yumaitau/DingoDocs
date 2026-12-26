// Port of src/app/(app)/imports/[id]/page.tsx.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, type FormEvent } from "react";
import { useParams } from "react-router";
import { NotFound } from "@/app/router";
import { Button } from "@/components/ui/button";
import { action, api, ApiError } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import {
  endpoints,
  importPreviewKey,
  selectedItemIds,
  type ImportPreviewData,
} from "./api";
import { PageHeader } from "./page-header";

export default function ImportPreviewPage() {
  usePageTitle(null);
  const { id = "" } = useParams();
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: importPreviewKey(id),
    queryFn: () => api<ImportPreviewData>(endpoints.importPreview(id)),
    retry: (count, error) =>
      !(error instanceof ApiError && error.status === 404) && count < 2,
  });
  const inFlight = useRef(false);
  const apply = useMutation({
    mutationFn: (itemIds: string[]) =>
      action(endpoints.applyScannerImport(id), { itemIds }),
    onSettled: () => {
      inFlight.current = false;
      return queryClient.invalidateQueries({ queryKey: importPreviewKey(id) });
    },
  });
  if (query.isPending)
    return (
      <div role="status" aria-live="polite" className="sr-only">
        Loading
      </div>
    );
  if (query.isError) {
    if (query.error instanceof ApiError && query.error.status === 404)
      return <NotFound />;
    throw query.error;
  }
  const preview = query.data;
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (inFlight.current || apply.isPending) return;
    inFlight.current = true;
    apply.mutate(selectedItemIds(event.currentTarget));
  };
  return (
    <>
      <PageHeader
        title={`Import preview · ${preview.run.adapter.toUpperCase()}`}
        description={`${preview.run.sourceFilename} · SHA-256 ${preview.run.sourceSha256}`}
        breadcrumbs={[
          { label: "Imports", href: "/imports" },
          { label: "Preview" },
        ]}
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        <form onSubmit={onSubmit} className="rounded-xl border bg-paper">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b p-5">
            <div>
              <h2 className="font-semibold">
                {preview.run.summary.total} records
              </h2>
              <p className="text-sm text-slate-500">
                {preview.run.summary.new} new · {preview.run.summary.duplicate}{" "}
                duplicates
              </p>
            </div>
            {preview.run.status === "previewed" && (
              <Button type="submit" disabled={apply.isPending}>
                Import selected
              </Button>
            )}
          </div>
          {apply.isError ? (
            <p
              role="alert"
              className="m-5 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800"
            >
              {apply.error instanceof ApiError
                ? apply.error.message
                : "Scanner import could not be applied"}
            </p>
          ) : null}
          <ul className="divide-y">
            {preview.items.map((item) => (
              <li
                key={`${item.id}-${preview.run.status}`}
                className="flex items-start gap-3 p-4"
              >
                <input
                  type="checkbox"
                  name="itemIds"
                  value={item.id}
                  defaultChecked={item.selected}
                  disabled={
                    item.action === "duplicate" ||
                    preview.run.status !== "previewed"
                  }
                  aria-label={`Import ${item.title}`}
                  className="mt-1"
                />
                <div className="min-w-0 flex-1">
                  <p className="font-medium">{item.title}</p>
                  <p className="mt-1 text-xs text-slate-500">
                    {item.assetIdentifier || "No asset"} · {item.severity} ·{" "}
                    {item.action}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        </form>
      </div>
    </>
  );
}
