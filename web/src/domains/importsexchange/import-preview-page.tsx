// Port of src/app/(app)/imports/[id]/page.tsx.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { NotFound } from "@/app/router";
import { Button } from "@/components/ui/button";
import { Loading } from "@/components/ui/loading";
import { StatusPill } from "@/components/ui/status-pill";
import { action, api, ApiError, redirectOnAuthError } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { countLabel } from "@/lib/utils";
import {
  endpoints,
  importPreviewKey,
  importsKey,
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
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set());
  const syncedKey = useRef("");
  const previewData = query.data;
  useEffect(() => {
    if (!previewData) return;
    const key = `${previewData.run.id}:${previewData.run.status}:${previewData.items.length}`;
    if (syncedKey.current === key) return;
    syncedKey.current = key;
    setCheckedIds(
      new Set(
        previewData.items
          .filter((item) => item.selected)
          .map((item) => item.id),
      ),
    );
  }, [previewData]);

  const inFlight = useRef(false);
  const apply = useMutation({
    mutationFn: (itemIds: string[]) =>
      action(endpoints.applyScannerImport(id), { itemIds }),
    onError: (caught) => {
      redirectOnAuthError(caught);
    },
    onSettled: () => {
      inFlight.current = false;
      return Promise.all([
        queryClient.invalidateQueries({ queryKey: importPreviewKey(id) }),
        queryClient.invalidateQueries({ queryKey: importsKey }),
      ]);
    },
  });
  if (query.isPending) return <Loading />;
  if (query.isError) {
    if (query.error instanceof ApiError && query.error.status === 404)
      return <NotFound />;
    throw query.error;
  }
  const preview = query.data;
  const isPreviewed = preview.run.status === "previewed";
  const selectableIds = preview.items
    .filter((item) => item.action !== "duplicate")
    .map((item) => item.id);
  const findingsHref = `/engagements/${encodeURIComponent(preview.run.engagementId)}?view=findings`;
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
          ...(preview.engagement
            ? [
                {
                  label: `${preview.engagement.reference} · ${preview.engagement.name}`,
                  href: findingsHref,
                },
              ]
            : []),
          { label: "Preview" },
        ]}
        actions={
          <StatusPill
            tone={preview.run.status === "applied" ? "success" : "warning"}
          >
            {preview.run.status}
          </StatusPill>
        }
      />
      <div className="space-y-4 px-4 py-6 sm:px-6 lg:px-8">
        {preview.run.status === "applied" ? (
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-900"
          >
            <p>
              Import applied:{" "}
              {countLabel(preview.run.summary.selected, "draft finding")}{" "}
              created
              {preview.engagement
                ? ` in ${preview.engagement.reference} · ${preview.engagement.name}`
                : ""}
              .
            </p>
            <Button asChild size="sm">
              <Link to={findingsHref}>Open engagement findings</Link>
            </Button>
          </div>
        ) : null}
        <form onSubmit={onSubmit} className="rounded-xl border bg-paper">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b p-5">
            <div>
              <h2 className="font-semibold">
                {preview.run.summary.total} records
              </h2>
              <p className="text-sm text-slate-500">
                {preview.run.summary.new} new · {preview.run.summary.duplicate}{" "}
                duplicates
                {isPreviewed && selectableIds.length
                  ? ` · ${checkedIds.size} selected`
                  : ""}
              </p>
            </div>
            {isPreviewed && (
              <div className="flex flex-wrap items-center gap-2">
                {selectableIds.length > 0 ? (
                  <>
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={
                        apply.isPending ||
                        checkedIds.size === selectableIds.length
                      }
                      onClick={() => setCheckedIds(new Set(selectableIds))}
                    >
                      Select all new
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={apply.isPending || checkedIds.size === 0}
                      onClick={() => setCheckedIds(new Set())}
                    >
                      Clear selection
                    </Button>
                  </>
                ) : null}
                <Button type="submit" disabled={apply.isPending}>
                  Import selected
                </Button>
              </div>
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
            {preview.items.map((item) => {
              const disabled = item.action === "duplicate" || !isPreviewed;
              const checked = isPreviewed
                ? checkedIds.has(item.id)
                : item.selected;
              return (
                <li
                  key={`${item.id}-${preview.run.status}`}
                  className="flex items-start gap-3 p-4"
                >
                  <input
                    type="checkbox"
                    name="itemIds"
                    value={item.id}
                    checked={checked}
                    disabled={disabled}
                    onChange={(event) => {
                      const next = new Set(checkedIds);
                      if (event.target.checked) next.add(item.id);
                      else next.delete(item.id);
                      setCheckedIds(next);
                    }}
                    aria-label={`Import ${item.title}`}
                    className="mt-0.5 size-5 shrink-0"
                  />
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">{item.title}</p>
                    <p className="mt-1 text-xs text-slate-500">
                      {item.assetIdentifier || "No asset"} · {item.severity} ·{" "}
                      {item.action}
                    </p>
                  </div>
                </li>
              );
            })}
          </ul>
        </form>
      </div>
    </>
  );
}
