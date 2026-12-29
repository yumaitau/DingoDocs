// Port of src/app/(app)/imports/[id]/page.tsx.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { NotFound } from "@/app/router";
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
  importPreviewKey,
  importsKey,
  type ImportPreviewData,
} from "./api";
import { PageHeader } from "./page-header";

const SEVERITY_OPTIONS = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
] as const;

/** Removes what an import of the wrong file created so the file can be re-imported cleanly. */
function UndoImport({
  runId,
  ids,
  onRemoved,
}: {
  runId: string;
  ids: string[];
  onRemoved: () => unknown;
}) {
  const remove = useMutation({
    mutationFn: () => action(endpoints.undoScannerImport(runId), {}),
    onError: (error) => {
      redirectOnAuthError(error);
    },
    onSettled: onRemoved,
  });
  const findings = countLabel(ids.length, "draft finding");
  if (!ids.length)
    return remove.isSuccess ? (
      <p role="status" className="rounded-xl border bg-paper p-4 text-sm">
        The findings this import created have been removed. Importing the same
        file again will bring these records back.
      </p>
    ) : null;
  return (
    <section className="rounded-xl border bg-paper p-4 text-sm">
      <p className="text-slate-600">
        Imported the wrong file? Remove what it created. Findings that another
        import has added to, published findings and ones in an issued report are
        kept, as are records this import added to findings you already had.
      </p>
      <div className="mt-3">
        <ConfirmButton
          title={`Remove ${findings}?`}
          description="This removes the draft findings this import created. Importing the same file again will bring these records back."
          confirmLabel="Remove"
          disabled={remove.isPending}
          onConfirm={() => remove.mutate()}
        >
          Remove {findings} from this import
        </ConfirmButton>
      </div>
      {remove.error &&
      !(remove.error instanceof ApiError && remove.error.status === 401) ? (
        <p role="alert" className="mt-2 text-sm text-red-700">
          {remove.error instanceof ApiError
            ? remove.error.message
            : "The findings could not be removed"}
        </p>
      ) : null}
    </section>
  );
}

export default function ImportPreviewPage() {
  usePageTitle(null);
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: importPreviewKey(id),
    queryFn: () => api<ImportPreviewData>(endpoints.importPreview(id)),
    retry: (count, error) =>
      !(error instanceof ApiError && error.status === 404) && count < 2,
  });
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set());
  const [searchText, setSearchText] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [recordFilter, setRecordFilter] = useState<"" | "new" | "duplicate">(
    "",
  );
  // Scanners report one weakness once per host; one finding should cover them.
  const [combine, setCombine] = useState(true);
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
    mutationFn: (body: { itemIds: string[]; combine?: true }) =>
      action(endpoints.applyScannerImport(id), body),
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
  const discardInFlight = useRef(false);
  const discard = useMutation({
    mutationFn: () => action(endpoints.discardScannerImport(id), {}),
    onSuccess: async (result) => {
      await queryClient.invalidateQueries({ queryKey: importsKey });
      const target =
        result.redirect && isSafeInternalPath(result.redirect)
          ? result.redirect
          : "/imports";
      navigate(target);
    },
    onError: (caught) => {
      redirectOnAuthError(caught);
    },
    onSettled: () => {
      discardInFlight.current = false;
    },
  });
  if (query.isPending) return <Loading />;
  if (query.isError) {
    if (query.error instanceof ApiError && query.error.status === 404)
      return <NotFound />;
    throw query.error;
  }
  const preview = query.data;
  const canManage = preview.canManage ?? true;
  const isPreviewed = preview.run.status === "previewed";
  const canMutate = isPreviewed && canManage;
  const selectableIds = preview.items
    .filter((item) => item.action !== "duplicate")
    .map((item) => item.id);
  const normalizedSearch = searchText.trim().toLowerCase();
  const hasFilter = Boolean(normalizedSearch || severityFilter || recordFilter);
  const visibleItems = hasFilter
    ? preview.items.filter((item) => {
        if (severityFilter && item.severity.toLowerCase() !== severityFilter) {
          return false;
        }
        if (recordFilter === "new" && item.action === "duplicate") {
          return false;
        }
        if (recordFilter === "duplicate" && item.action !== "duplicate") {
          return false;
        }
        if (normalizedSearch) {
          const haystack =
            `${item.title} ${item.assetIdentifier ?? ""}`.toLowerCase();
          if (!haystack.includes(normalizedSearch)) return false;
        }
        return true;
      })
    : preview.items;
  const visibleSelectableIds = visibleItems
    .filter((item) => item.action !== "duplicate")
    .map((item) => item.id);
  const visibleCheckedCount = visibleSelectableIds.filter((itemId) =>
    checkedIds.has(itemId),
  ).length;
  const hiddenCheckedCount = checkedIds.size - visibleCheckedCount;
  const checkedCount = checkedIds.size;
  const checkedItems = preview.items.filter((item) => checkedIds.has(item.id));
  const joinedFindings = Array.from(
    new Set(
      checkedItems.flatMap(
        (item) => preview.existing?.[item.id]?.identifier ?? [],
      ),
    ),
  );
  const combinedCount = new Set(
    checkedItems
      .filter((item) => !preview.existing?.[item.id])
      .map((item) => `${item.title.trim().toLowerCase()}\n${item.severity}`),
  ).size;
  const canCombine = combinedCount < checkedCount;
  const createdCount = preview.run.summary.findings;
  const { selected: importedCount, updated: updatedCount = 0 } =
    preview.run.summary;
  const appliedParts: string[] = [];
  if (createdCount !== 0 || !updatedCount)
    appliedParts.push(
      createdCount === undefined
        ? `${countLabel(importedCount, "draft finding")} created`
        : `${countLabel(createdCount, "draft finding")} created from ${countLabel(importedCount, "record")}`,
    );
  if (updatedCount)
    appliedParts.push(
      `${countLabel(updatedCount, "existing finding")} updated`,
    );
  const findingsHref = `/engagements/${encodeURIComponent(preview.run.engagementId)}?view=findings`;
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (inFlight.current || apply.isPending) return;
    const selected = selectableIds.filter((itemId) => checkedIds.has(itemId));
    if (selected.length === 0) return;
    inFlight.current = true;
    apply.mutate(
      combine && canCombine
        ? { itemIds: selected, combine }
        : { itemIds: selected },
    );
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
              Import applied: {appliedParts.join(", and ")}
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
        {preview.run.status === "applied" && preview.canManage ? (
          <UndoImport
            runId={preview.run.id}
            ids={preview.removable ?? []}
            onRemoved={() =>
              Promise.all([
                queryClient.invalidateQueries({
                  queryKey: importPreviewKey(id),
                }),
                queryClient.invalidateQueries({ queryKey: importsKey }),
                queryClient.invalidateQueries({ queryKey: ["findings"] }),
                queryClient.invalidateQueries({ queryKey: ["engagements"] }),
              ])
            }
          />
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
                {canMutate && selectableIds.length
                  ? ` · ${checkedIds.size} selected`
                  : ""}
              </p>
              {preview.run.summary.duplicate > 0 ? (
                <p className="mt-1 text-xs text-slate-500">
                  Duplicate records already exist on this engagement or were
                  previously removed as false positives.
                </p>
              ) : null}
            </div>
            {canMutate && (
              <div className="flex flex-wrap items-center gap-2">
                {selectableIds.length > 0 ? (
                  <>
                    {hasFilter && visibleSelectableIds.length > 0 ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={
                          apply.isPending ||
                          visibleCheckedCount === visibleSelectableIds.length
                        }
                        onClick={() =>
                          setCheckedIds(
                            (prev) =>
                              new Set([...prev, ...visibleSelectableIds]),
                          )
                        }
                      >
                        Select matching
                      </Button>
                    ) : null}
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
                <Button
                  type="submit"
                  disabled={
                    apply.isPending ||
                    discard.isPending ||
                    checkedIds.size === 0
                  }
                >
                  Import selected
                </Button>
                <ConfirmButton
                  title="Discard import preview?"
                  description={`Discarding ${preview.run.sourceFilename} removes its unapplied preview records. The uploaded source file remains preserved in internal evidence.`}
                  confirmLabel="Discard preview"
                  disabled={apply.isPending || discard.isPending}
                  onConfirm={() => {
                    if (
                      discardInFlight.current ||
                      discard.isPending ||
                      apply.isPending
                    )
                      return;
                    discardInFlight.current = true;
                    discard.mutate();
                  }}
                >
                  Discard preview
                </ConfirmButton>
              </div>
            )}
          </div>
          {canMutate && canCombine ? (
            <label className="flex items-start gap-3 border-b px-5 py-3 text-sm">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={combine}
                disabled={apply.isPending}
                onChange={(event) => setCombine(event.target.checked)}
              />
              <span>
                Combine records with the same title and severity
                <span className="block text-xs text-slate-600">
                  {!combine
                    ? `${countLabel(checkedCount, "record")} will become ${countLabel(checkedCount, "finding")}, one for each record.`
                    : joinedFindings.length === 0
                      ? `${countLabel(checkedCount, "record")} will become ${countLabel(combinedCount, "finding")}, each listing every affected asset.`
                      : `${countLabel(checkedCount, "record")} will ${combinedCount ? `create ${countLabel(combinedCount, "finding")} and ` : ""}add affected assets to ${
                          joinedFindings.length > 3
                            ? `${joinedFindings.length} findings`
                            : joinedFindings.join(", ")
                        } from an earlier import.`}
                </span>
              </span>
            </label>
          ) : null}
          {isPreviewed &&
          selectableIds.length === 0 &&
          preview.items.length > 0 ? (
            <p className="border-b bg-slate-50/70 px-5 py-3 text-xs text-slate-600">
              All parsed records already exist as findings in this engagement.
            </p>
          ) : null}
          {preview.items.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2 border-b bg-slate-50/60 px-5 py-3">
              <input
                type="search"
                value={searchText}
                onChange={(event) => setSearchText(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") event.preventDefault();
                }}
                aria-label="Filter findings"
                placeholder="Search title or asset"
                className="h-9 min-w-[200px] flex-1 rounded-md border bg-white px-3 text-sm"
              />
              <select
                value={severityFilter}
                onChange={(event) => setSeverityFilter(event.target.value)}
                aria-label="Filter severity"
                className="h-9 rounded-md border bg-white px-2.5 text-sm"
              >
                <option value="">All severities</option>
                {SEVERITY_OPTIONS.map((sev) => (
                  <option key={sev} value={sev}>
                    {sev.charAt(0).toUpperCase() + sev.slice(1)}
                  </option>
                ))}
              </select>
              <select
                value={recordFilter}
                onChange={(event) =>
                  setRecordFilter(
                    event.target.value as "" | "new" | "duplicate",
                  )
                }
                aria-label="Filter status"
                className="h-9 rounded-md border bg-white px-2.5 text-sm"
              >
                <option value="">All records</option>
                <option value="new">New only</option>
                <option value="duplicate">Duplicates only</option>
              </select>
              {hasFilter ? (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setSearchText("");
                    setSeverityFilter("");
                    setRecordFilter("");
                  }}
                >
                  Reset
                </Button>
              ) : null}
              {hasFilter ? (
                <p className="w-full text-xs text-slate-500">
                  Showing {visibleItems.length} of {preview.items.length}{" "}
                  records
                  {isPreviewed && hiddenCheckedCount > 0
                    ? ` (${hiddenCheckedCount} selected outside filter)`
                    : ""}
                </p>
              ) : null}
            </div>
          ) : null}
          {apply.isError || discard.isError ? (
            <p
              role="alert"
              className="m-5 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800"
            >
              {apply.isError
                ? apply.error instanceof ApiError
                  ? apply.error.message
                  : "Scanner import could not be applied"
                : discard.error instanceof ApiError
                  ? discard.error.message
                  : "Scanner import preview could not be discarded"}
            </p>
          ) : null}
          {visibleItems.length > 0 ? (
            <ul className="divide-y">
              {visibleItems.map((item) => {
                const disabled = item.action === "duplicate" || !canMutate;
                const checked = canMutate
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
          ) : (
            <p className="p-6 text-center text-sm text-slate-500">
              {hasFilter
                ? "No import records match the active filter."
                : "No records were parsed from this scanner file."}
            </p>
          )}
        </form>
      </div>
    </>
  );
}
