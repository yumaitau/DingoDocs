// Port of src/features/evidence/evidence-section.tsx and
// evidence-upload-zone.tsx.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Download,
  FileText,
  ImageIcon,
  ScanSearch,
  UploadCloud,
} from "lucide-react";
import { useRef, useState, useTransition, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { CheckboxList } from "@/components/ui/checkbox-list";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { StatusPill } from "@/components/ui/status-pill";
import { WorkspaceRefreshWarning } from "@/components/ui/workspace-refresh-warning";
import { api, ApiError, identityHeaders } from "@/lib/api";
import { canInlinePreviewEvidence } from "@/lib/evidence";
import { holdSession } from "@/lib/session-activity";
import {
  authRecoveryForError,
  type AuthRecovery,
  useUnsavedChangesWarning,
} from "@/lib/use-unsaved-changes";
import {
  isTransientRefreshError,
  type WorkspaceSectionProps,
} from "@/lib/workspace";
import {
  ActionError,
  field,
  formatBytes,
  refreshEngagementQueries,
  useFormAction,
} from "./ui";

type EvidenceRow = {
  id: string;
  originalFilename: string;
  mediaType: string;
  classification: string;
  malwareScanStatus: string;
  quarantinedAt?: string | null;
  version: number;
  sizeBytes: number;
  sha256: string;
  classificationChoices?: string[] | null;
  canAnnotate?: boolean;
};

type SectionData = {
  evidence: EvidenceRow[];
  assets: Array<{ id: string; name: string }>;
  canUploadEvidence?: boolean;
  storageWarning?: "near" | "full";
  uploadsPerMinute?: number;
  uploadClassifications?: string[];
};

const EVIDENCE_CLASSIFICATION_LABELS: Record<string, string> = {
  restricted: "Restricted",
  internal: "Internal",
  client_visible: "Client visible",
};

const EVIDENCE_CLASSIFICATIONS = [
  "internal",
  "client_visible",
  "restricted",
] as const;

export function EvidenceSection({ engagementId }: WorkspaceSectionProps) {
  const [query, setQuery] = useState("");
  const [classification, setClassification] = useState("");
  const { data, isError, isFetching, refetch } = useQuery({
    throwOnError: (error, query) =>
      query.state.data === undefined || !isTransientRefreshError(error),
    queryKey: ["findings", "engagement", engagementId, "evidence"],
    queryFn: () =>
      api<SectionData>(
        `/api/app/findings/engagements/${encodeURIComponent(engagementId)}/evidence`,
      ),
  });
  if (!data) return null;
  const rows = data.evidence;
  const canUpload = data.canUploadEvidence ?? true;
  const needle = query.trim().toLowerCase();
  const hasFilter = Boolean(needle || classification);
  const filteredRows = hasFilter
    ? rows.filter((row) => {
        if (classification && row.classification !== classification) {
          return false;
        }
        if (!needle) return true;
        return `${row.originalFilename} ${row.mediaType} ${row.sha256}`
          .toLowerCase()
          .includes(needle);
      })
    : rows;

  return (
    <div className="space-y-6">
      {isError ? (
        <WorkspaceRefreshWarning
          section="evidence"
          fetching={isFetching}
          retry={() => void refetch()}
        />
      ) : null}
      {canUpload ? (
        <EvidenceUploadZone
          key={engagementId}
          storageWarning={data.storageWarning}
          uploadsPerMinute={data.uploadsPerMinute}
          engagementId={engagementId}
          assets={data.assets}
          uploadClassifications={data.uploadClassifications}
        />
      ) : null}
      <section className="rounded-xl border bg-paper">
        <div className="border-b p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="font-semibold">Evidence register</h2>
              <p className="mt-1 text-sm text-slate-500">
                Authorised previews never expose storage credentials. Downloads
                are audited.
              </p>
            </div>
            {rows.length ? (
              <p role="status" className="text-xs text-slate-500">
                {hasFilter
                  ? `Showing ${filteredRows.length} of ${rows.length} evidence ${rows.length === 1 ? "item" : "items"}`
                  : `${rows.length} evidence ${rows.length === 1 ? "item" : "items"}`}
              </p>
            ) : null}
          </div>
          {rows.length ? (
            <div className="mt-4 flex flex-wrap items-end gap-3">
              <label className="block min-w-52 flex-1 text-xs font-medium text-slate-600">
                Filter evidence
                <input
                  type="search"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Filename, media type, or SHA-256"
                  className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                />
              </label>
              <label className="block w-full text-xs font-medium text-slate-600 sm:w-48">
                Filter classification
                <select
                  value={classification}
                  onChange={(event) => setClassification(event.target.value)}
                  className="mt-1 h-9 w-full rounded-md border bg-paper px-2.5 text-sm"
                >
                  <option value="">All classifications</option>
                  {EVIDENCE_CLASSIFICATIONS.map((value) => (
                    <option key={value} value={value}>
                      {value.replaceAll("_", " ")}
                    </option>
                  ))}
                </select>
              </label>
              {hasFilter ? (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setQuery("");
                    setClassification("");
                  }}
                >
                  Reset
                </Button>
              ) : null}
            </div>
          ) : null}
        </div>
        <div className="divide-y">
          {filteredRows.map((row) => {
            const isQuarantined =
              Boolean(row.quarantinedAt) ||
              row.malwareScanStatus === "infected";
            const isPendingScan = row.malwareScanStatus === "pending";
            const isBlocked = isQuarantined || isPendingScan;
            const blockedMessage = isQuarantined
              ? "This file is quarantined. Preview, download, and annotation are disabled."
              : "This file is awaiting a malware scan. Preview, download, and annotation unlock once the scan passes.";
            return (
              <article
                key={row.id}
                className={
                  canUpload
                    ? "grid grid-cols-1 gap-5 p-5 xl:grid-cols-[minmax(0,1fr)_minmax(320px,0.65fr)]"
                    : "grid grid-cols-1 gap-5 p-5"
                }
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {row.mediaType.startsWith("image/") ? (
                      <ImageIcon className="size-4" />
                    ) : (
                      <FileText className="size-4" />
                    )}
                    <h3 className="truncate font-medium">
                      {row.originalFilename}
                    </h3>
                    <StatusPill
                      tone={
                        row.classification === "restricted" ? "warning" : "info"
                      }
                    >
                      {row.classification.replaceAll("_", " ")}
                    </StatusPill>
                    <StatusPill
                      tone={
                        row.malwareScanStatus === "clean"
                          ? "success"
                          : row.malwareScanStatus === "infected"
                            ? "danger"
                            : "neutral"
                      }
                    >
                      scan: {row.malwareScanStatus}
                    </StatusPill>
                    {row.quarantinedAt ? (
                      <StatusPill tone="danger">quarantined</StatusPill>
                    ) : null}
                  </div>
                  <dl className="mt-3 grid gap-2 text-xs text-slate-500 sm:grid-cols-2">
                    <div>
                      <dt className="inline font-medium">Version: </dt>
                      <dd className="inline">{row.version}</dd>
                    </div>
                    <div>
                      <dt className="inline font-medium">Size: </dt>
                      <dd className="inline">{formatBytes(row.sizeBytes)}</dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="inline font-medium">SHA-256: </dt>
                      <dd className="break-all font-mono">{row.sha256}</dd>
                    </div>
                  </dl>
                  {row.classificationChoices?.length ? (
                    <ClassificationForm
                      key={row.classification}
                      engagementId={engagementId}
                      row={row}
                      choices={row.classificationChoices}
                    />
                  ) : null}
                  {isBlocked ? (
                    <p
                      className={
                        isQuarantined
                          ? "mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
                          : "mt-4 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800"
                      }
                    >
                      {blockedMessage}
                    </p>
                  ) : (
                    <>
                      <div className="mt-4 flex flex-wrap gap-2">
                        {canInlinePreviewEvidence(row.mediaType) ? (
                          <Button asChild variant="secondary">
                            <a
                              href={`/api/v1/evidence/${encodeURIComponent(row.id)}/preview`}
                              target="_blank"
                              rel="noreferrer"
                            >
                              <ScanSearch className="size-4" />
                              Preview
                            </a>
                          </Button>
                        ) : null}
                        {/* A native POST form keeps the browser download flow; the
                            route is cookie-authenticated like the Next route. */}
                        <form
                          action={`/api/v1/evidence/${encodeURIComponent(row.id)}/download`}
                          method="post"
                        >
                          <Button type="submit" variant="secondary">
                            <Download className="size-4" />
                            Download
                          </Button>
                        </form>
                      </div>
                      {row.mediaType.startsWith("image/") ? (
                        <img
                          src={`/api/v1/evidence/${encodeURIComponent(row.id)}/preview`}
                          alt={`Preview of ${row.originalFilename}`}
                          loading="lazy"
                          decoding="async"
                          className="mt-4 max-h-80 rounded-lg border object-contain"
                        />
                      ) : null}
                    </>
                  )}
                </div>
                {!canUpload ? null : isBlocked ? (
                  <div className="rounded-lg bg-muted p-4 text-sm text-slate-600">
                    {isQuarantined
                      ? "Quarantined evidence cannot be annotated."
                      : "Annotations are available once malware scanning completes."}
                  </div>
                ) : row.mediaType.startsWith("image/") ? (
                  row.canAnnotate === false ? (
                    <div className="rounded-lg bg-muted p-4 text-sm text-slate-600">
                      Annotating client-visible evidence requires
                      restricted-evidence permission.
                    </div>
                  ) : (
                    <AnnotationForm
                      engagementId={engagementId}
                      evidenceId={row.id}
                    />
                  )
                ) : (
                  <div className="rounded-lg bg-muted p-4 text-sm text-slate-600">
                    Screenshot annotations are available for PNG, JPEG, and WebP
                    evidence.
                  </div>
                )}
              </article>
            );
          })}
          {!rows.length ? (
            <p className="p-10 text-center text-sm text-slate-500">
              No evidence has been uploaded.
            </p>
          ) : !filteredRows.length ? (
            <p className="p-10 text-center text-sm text-slate-500">
              No evidence matches the active filter.
            </p>
          ) : null}
        </div>
      </section>
    </div>
  );
}

function ClassificationForm({
  engagementId,
  row,
  choices,
}: {
  engagementId: string;
  row: EvidenceRow;
  choices: string[];
}) {
  const [value, setValue] = useState(row.classification);
  const save = useFormAction(
    `/api/app/findings/evidence/${encodeURIComponent(row.id)}/classification`,
    { engagementId },
    { reset: false },
  );
  let effect =
    "Only people with restricted-evidence access will be able to open this file.";
  if (value === "client_visible")
    effect =
      "Everyone with portal access to this engagement will be able to open this file.";
  else if (row.classification === "client_visible")
    effect =
      "The client will no longer see this file, here or in a report's evidence list. Screenshots placed in a report stay there.";
  else if (value === "internal")
    effect =
      "Everyone on this engagement's team will be able to open this file.";
  return (
    <form onSubmit={save.onSubmit} className="mt-3">
      <div className="flex flex-wrap items-end gap-2">
        <label className="text-xs font-medium text-slate-600">
          Who can see this file
          <select
            name="classification"
            aria-label={`Classification of ${row.originalFilename}`}
            value={value}
            onChange={(event) => setValue(event.target.value)}
            className="mt-1 block h-9 rounded-md border bg-paper px-2.5 text-sm"
          >
            {EVIDENCE_CLASSIFICATIONS.filter(
              (option) =>
                option === row.classification || choices.includes(option),
            ).map((option) => (
              <option key={option} value={option}>
                {option.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </label>
        {value !== row.classification ? (
          <Button
            type="submit"
            size="sm"
            className="h-9"
            disabled={save.pending}
          >
            Change classification
          </Button>
        ) : null}
      </div>
      {value !== row.classification ? (
        <p className="mt-2 text-xs text-slate-600">{effect}</p>
      ) : null}
      <ActionError error={save.error} />
    </form>
  );
}

function AnnotationForm({
  engagementId,
  evidenceId,
}: {
  engagementId: string;
  evidenceId: string;
}) {
  const annotate = useFormAction(
    `/api/app/findings/evidence/${encodeURIComponent(evidenceId)}/annotations`,
    { engagementId },
    { preserveOnAuthError: true },
  );
  return (
    <details className="rounded-lg border p-4">
      <summary className="cursor-pointer font-medium">
        Create annotated version
      </summary>
      <p className="mt-2 text-xs text-slate-500">
        Coordinates are pixels from the top-left. The source remains immutable.
      </p>
      <form
        onSubmit={annotate.onSubmit}
        className="mt-4 grid gap-3 sm:grid-cols-2"
      >
        <label className="text-sm font-medium sm:col-span-2">
          Operation
          <select name="type" className={field} defaultValue="redaction">
            <option value="crop">Crop</option>
            <option value="blur">Blur</option>
            <option value="redaction">Redaction</option>
            <option value="highlight">Highlight</option>
            <option value="rectangle">Rectangle</option>
            <option value="ellipse">Ellipse</option>
            <option value="drawing">Freehand drawing</option>
            <option value="text">Text</option>
            <option value="callout">Numbered callout</option>
          </select>
        </label>
        <NumberField name="left" label="Left / X" />
        <NumberField name="top" label="Top / Y" />
        <NumberField name="width" label="Width" />
        <NumberField name="height" label="Height" />
        <NumberField name="x" label="Text/callout X" />
        <NumberField name="y" label="Text/callout Y" />
        <NumberField name="sigma" label="Blur strength" step="0.1" />
        <NumberField name="number" label="Callout number" />
        <label className="text-sm font-medium">
          Colour
          <input
            className={field}
            name="colour"
            type="color"
            defaultValue="#dc2626"
          />
        </label>
        <label className="text-sm font-medium sm:col-span-2">
          Text
          <input className={field} name="text" maxLength={500} />
        </label>
        <label className="text-sm font-medium sm:col-span-2">
          Drawing points
          <span className="block text-xs font-normal text-slate-500">
            Space-separated x,y pairs, for example 10,10 30,25
          </span>
          <input className={field} name="points" maxLength={100_000} />
        </label>
        <div className="sm:col-span-2">
          <ActionError
            error={annotate.error}
            authRecovery={annotate.authRecovery}
          />
        </div>
        <Button
          type="submit"
          className="sm:col-span-2"
          disabled={annotate.pending}
        >
          Save as new evidence version
        </Button>
      </form>
    </details>
  );
}

function NumberField({
  name,
  label,
  step = "1",
}: {
  name: string;
  label: string;
  step?: string;
}) {
  return (
    <label className="text-sm font-medium">
      {label}
      <input className={field} name={name} type="number" min="0" step={step} />
    </label>
  );
}

type UploadResult = {
  ok: boolean;
  filename: string;
  error?: string;
  duplicateId?: string;
};

type UploadResponse = {
  results?: UploadResult[];
  error?: string | { code?: string; message?: string };
  code?: string;
  message?: string;
};

async function readUploadResponse(response: Response): Promise<UploadResponse> {
  try {
    return (await response.json()) as UploadResponse;
  } catch {
    return {
      error: response.ok
        ? "Unexpected response from the server"
        : `Upload failed (HTTP ${response.status})`,
    };
  }
}

// API errors arrive as { code, message }; older paths send a plain string.
function errorMessage(error: UploadResponse["error"]) {
  return typeof error === "string" ? error : error?.message;
}

const batchSize = 25;

export function EvidenceUploadZone({
  storageWarning,
  uploadsPerMinute,
  engagementId,
  assets,
  uploadClassifications,
}: Pick<SectionData, "storageWarning" | "uploadsPerMinute"> & {
  engagementId: string;
  assets: Array<{ id: string; name: string }>;
  uploadClassifications?: string[];
}) {
  const allowedClassifications = uploadClassifications?.length
    ? uploadClassifications
    : ["restricted", "internal", "client_visible"];
  const queryClient = useQueryClient();
  const inputRef = useRef<HTMLInputElement>(null);
  const inFlight = useRef(false);
  const [files, setFiles] = useState<File[]>([]);
  const [dragging, setDragging] = useState(false);
  const [results, setResults] = useState<UploadResult[]>([]);
  const [authRecovery, setAuthRecovery] = useState<AuthRecovery | null>(null);
  const [pending, startTransition] = useTransition();

  const batchFiles = files.slice(0, batchSize);
  useUnsavedChangesWarning(files.length > 0);

  function addFiles(items: FileList | null) {
    if (!items?.length || inFlight.current) return;
    const selected = Array.from(items);
    setFiles((current) => current.concat(selected));
    if (inputRef.current) inputRef.current.value = "";
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || pending || !files.length) return;
    inFlight.current = true;
    setAuthRecovery(null);
    const formData = new FormData(event.currentTarget);
    // The whole queue counts as activity, not only the current request.
    const release = holdSession();
    // One request per file keeps each request within the server's upload cap.
    startTransition(async () => {
      try {
        const collected: UploadResult[] = [];
        const succeeded = new Set<File>();
        const removeSucceeded = () => {
          if (!succeeded.size) return;
          setFiles((current) => {
            const next = current.filter((item) => !succeeded.has(item));
            if (!next.length && inputRef.current) inputRef.current.value = "";
            return next;
          });
        };
        for (const file of batchFiles) {
          const body = new FormData();
          for (const [key, value] of formData) body.append(key, value);
          body.append("files", file);
          let payload: UploadResponse;
          try {
            const response = await fetch(
              `/api/v1/engagements/${encodeURIComponent(engagementId)}/evidence`,
              {
                method: "POST",
                body,
                credentials: "same-origin",
                headers: identityHeaders(),
              },
            );
            payload = await readUploadResponse(response);
            if (!response.ok) {
              const bodyForError =
                typeof payload.error === "string"
                  ? { message: payload.error, code: payload.code }
                  : {
                      error: payload.error,
                      code: payload.code,
                      message: payload.message,
                    };
              const error = new ApiError(response.status, bodyForError);
              if (response.status === 429) {
                const seconds = Number(response.headers.get("Retry-After"));
                const retry =
                  Number.isFinite(seconds) && seconds > 0
                    ? ` Retry after ${seconds} ${seconds === 1 ? "second" : "seconds"}.`
                    : "";
                collected.push({
                  ok: false,
                  filename: file.name,
                  error: `${error.message}${retry} Upload paused. Remaining files are queued.`,
                });
                break;
              }
              // A per-file 413 result is a quota refusal. A request-size
              // error has an error envelope and need not stop smaller files.
              if (response.status === 413 && payload.results?.length) {
                const result = payload.results[0];
                collected.push({
                  ...result,
                  error: `${result.error ?? "Storage quota exceeded."} Upload paused. Remaining files are queued.`,
                });
                break;
              }
              const recovery = authRecoveryForError(error);
              if (recovery) {
                setAuthRecovery(recovery);
                removeSucceeded();
                setResults(collected);
                return;
              }
            }
          } catch {
            payload = {
              error:
                "Network error. Check your connection and try the upload again.",
            };
          }
          const batch = payload.results ?? [
            {
              ok: false,
              filename: file.name,
              error: errorMessage(payload.error) ?? "Upload failed",
            },
          ];
          collected.push(...batch);
          if (batch.every((result) => result.ok)) succeeded.add(file);
        }
        setResults(collected);
        if (succeeded.size > 0) {
          removeSucceeded();
          await refreshEngagementQueries(queryClient);
        }
      } finally {
        release();
        inFlight.current = false;
      }
    });
  }

  return (
    <form
      onSubmit={submit}
      className="space-y-4 rounded-xl border bg-paper p-5"
    >
      <div>
        <h2 className="font-semibold">Upload evidence</h2>
        <p className="mt-1 text-sm text-slate-500">
          Upload up to 25 files at a time. Keep this tab open and stay on
          Evidence until the queue is empty. The server verifies file
          signatures, hashes content, detects duplicates, and queues malware
          scanning.
        </p>
        {uploadsPerMinute ? (
          <p className="mt-1 text-sm text-slate-600">
            Limit per account across this organisation: {uploadsPerMinute}{" "}
            upload {uploadsPerMinute === 1 ? "attempt" : "attempts"} per minute.
          </p>
        ) : null}
        {storageWarning ? (
          <p role="alert" className="mt-2 text-sm text-amber-800">
            {storageWarning === "full"
              ? "Evidence storage is full. Existing files are unaffected. Ask an administrator to make space before uploading."
              : "Evidence storage is almost full. Contact an administrator before a large upload."}
          </p>
        ) : null}
      </div>
      <button
        type="button"
        disabled={pending}
        onClick={() => inputRef.current?.click()}
        onDragEnter={(event) => {
          event.preventDefault();
          setDragging(true);
        }}
        onDragOver={(event) => event.preventDefault()}
        onDragLeave={() => setDragging(false)}
        onDrop={(event) => {
          event.preventDefault();
          setDragging(false);
          addFiles(event.dataTransfer.files);
        }}
        className={`flex min-h-36 w-full flex-col items-center justify-center rounded-lg border-2 border-dashed p-6 text-center transition ${
          dragging
            ? "border-[var(--harbour-500)] bg-[var(--harbour-50)]"
            : "border-slate-300 hover:border-slate-400"
        }`}
      >
        <UploadCloud className="size-7 text-slate-400" />
        <span className="mt-2 text-sm font-medium">
          Drop files here or choose files
        </span>
        <span className="mt-1 text-xs text-slate-500">
          100 MB per file by default
        </span>
      </button>
      <input
        ref={inputRef}
        className="sr-only"
        type="file"
        multiple
        onChange={(event) => addFiles(event.target.files)}
        accept="image/png,image/jpeg,image/webp,video/mp4,text/plain,text/csv,application/json,application/xml,application/pdf,application/zip,application/vnd.openxmlformats-officedocument.wordprocessingml.document,application/vnd.tcpdump.pcap,application/yaml"
      />
      {files.length ? (
        <>
          <div className="flex items-center justify-between gap-3 text-sm">
            <p role="status">
              {files.length} {files.length === 1 ? "file" : "files"} queued.{" "}
              {files.length > batchSize
                ? "Only the first 25 shown below will be sent."
                : ""}
            </p>
            <Button
              type="button"
              variant="secondary"
              disabled={pending}
              onClick={() => setFiles([])}
            >
              Clear queue
            </Button>
          </div>
          <ul className="grid gap-1 text-sm" aria-label="Files ready to upload">
            {batchFiles.map((file, index) => (
              <li
                key={`${file.name}-${index}`}
                className="flex justify-between gap-4"
              >
                <span className="min-w-0 flex-1 wrap-anywhere">
                  {file.name}
                </span>
                <span className="shrink-0 text-xs text-slate-500">
                  {formatBytes(file.size)}
                </span>
                <button
                  type="button"
                  className="text-xs underline"
                  aria-label={`Remove ${file.name}`}
                  disabled={pending}
                  onClick={() =>
                    setFiles((current) => current.filter((_, i) => i !== index))
                  }
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      <div className="grid gap-3 md:grid-cols-3">
        <label className="text-sm font-medium">
          Classification
          <select
            key={allowedClassifications.join(",")}
            name="classification"
            className={field}
            defaultValue={allowedClassifications[0]}
          >
            {allowedClassifications.map((value) => (
              <option key={value} value={value}>
                {EVIDENCE_CLASSIFICATION_LABELS[value] ??
                  value.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm font-medium">
          Restriction reason
          <input name="restrictionReason" className={field} maxLength={500} />
        </label>
        <label className="text-sm font-medium">
          Retain until
          <input name="retentionUntil" className={field} type="date" />
        </label>
      </div>
      {assets.length ? (
        <fieldset>
          <legend className="text-sm font-medium">Link to assets</legend>
          <CheckboxList
            label="Assets"
            name="assetIds"
            options={assets.map((asset) => ({
              value: asset.id,
              label: asset.name,
            }))}
            listClassName="flex flex-wrap gap-3"
          />
        </fieldset>
      ) : null}
      {authRecovery ? <SessionRecoveryAlert recovery={authRecovery} /> : null}
      <Button type="submit" disabled={!files.length || pending}>
        {pending
          ? "Uploading…"
          : `Upload ${batchFiles.length || ""} file${batchFiles.length === 1 ? "" : "s"}`}
      </Button>
      <div aria-live="polite" className="space-y-1 text-sm">
        {results.map((result, index) => (
          <p
            key={`${result.filename}-${index}`}
            className={result.ok ? "text-emerald-700" : "text-red-700"}
          >
            {result.ok
              ? `${result.filename} uploaded`
              : `${result.filename}: ${result.error}`}
            {result.duplicateId ? ` (existing ${result.duplicateId})` : ""}
          </p>
        ))}
      </div>
    </form>
  );
}
