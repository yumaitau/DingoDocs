// Port of src/app/(app)/findings-library/page.tsx.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Plus, Search, SlidersHorizontal } from "lucide-react";
import { useEffect, useRef, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";
import { FilterRow } from "@/components/ui/filter-row";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { api } from "@/lib/api";
import type { AuthRecovery } from "@/lib/use-unsaved-changes";
import { usePageTitle } from "@/lib/head";
import { cn, countLabel } from "@/lib/utils";
import {
  ActionError,
  area,
  Area,
  field,
  Field,
  formatDateTime,
  mappingText,
  PageHeader,
  severities,
  severityTone,
  useFormAction,
  type Mapping,
} from "./ui";

export type Template = {
  id: string;
  stableKey: string;
  version: number;
  title: string;
  summary: string;
  executiveDescription: string | null;
  technicalDescription: string;
  businessImpact: string | null;
  technicalImpact: string | null;
  likelihood: string | null;
  severity: (typeof severities)[number];
  riskRationale: string | null;
  remediation: string;
  verificationSteps: string | null;
  references: string[];
  tags: string[];
  assessmentTypes: string[];
  mappings: Mapping[];
  reviewStatus: string;
  supersededAt: string | null;
};

type LibraryData = {
  templates: Template[];
  clients: Array<{ id: string; name: string }>;
  matrices: Array<{
    id: string;
    name: string;
    version: number;
    clientId: string | null;
    isDefault: boolean;
  }>;
  timeZone: string;
  canManageTemplates?: boolean;
  pagination: { page: number; pageSize: number; total: number };
};

const reviewStatuses = [
  "draft",
  "in_review",
  "changes_requested",
  "approved",
] as const;

export default function FindingsLibraryPage() {
  // The Next page exported no metadata, so the title was the root default
  // "DingoDocs" (usePageTitle() with no title).
  usePageTitle();
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const severity = params.get("severity") ?? "";
  const reviewStatus = params.get("reviewStatus") ?? "";
  const tag = params.get("tag") ?? "";
  const framework = params.get("framework") ?? "";
  const assessmentType = params.get("assessmentType") ?? "";
  const page = params.get("page") ?? "";
  const hasFilters = Boolean(
    q || severity || reviewStatus || tag || framework || assessmentType,
  );
  const { data, isPending, isPlaceholderData, isError, error } = useQuery({
    queryKey: [
      "findings",
      "library",
      q,
      severity,
      reviewStatus,
      tag,
      framework,
      assessmentType,
      page,
    ],
    queryFn: () =>
      api<LibraryData>("/api/app/findings/library", {
        query: {
          q,
          severity,
          reviewStatus,
          tag,
          framework,
          assessmentType,
          page,
        },
      }),
    placeholderData: keepPreviousData,
  });
  const clientNames = new Map(
    (data?.clients ?? []).map((client) => [client.id, client.name]),
  );
  const canManageTemplates = data?.canManageTemplates ?? true;
  const listRef = useRef<HTMLElement>(null);
  const shownPage = useRef(page);
  useEffect(() => {
    if (shownPage.current === page) return;
    shownPage.current = page;
    listRef.current?.scrollIntoView?.({ block: "start" });
  }, [page]);
  const matrixAction = useFormAction("/api/app/findings/risk-matrices");
  const createAction = useFormAction("/api/app/findings/templates", undefined, {
    preserveOnAuthError: true,
  });
  if (isError) throw error;

  function onSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = new URLSearchParams();
    for (const [key, value] of new FormData(event.currentTarget).entries()) {
      const trimmed = String(value).trim();
      if (trimmed) next.set(key, trimmed);
    }
    setParams(next);
  }

  return (
    <>
      <PageHeader
        title="Findings Library"
        description="Versioned, reviewed language and accessible risk models for consistent assessment findings."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        {data && canManageTemplates ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <details className="self-start rounded-lg border bg-paper px-4 py-3">
              <summary className="cursor-pointer">
                <Plus className="mr-2 inline size-4" aria-hidden="true" />
                <h2 className="inline text-sm font-medium">
                  New finding template
                </h2>
              </summary>
              <TemplateForm
                onSubmit={createAction.onSubmit}
                error={createAction.error}
                authRecovery={createAction.authRecovery}
                pending={createAction.pending}
                submit="Create draft template"
                includeStableKey
              />
            </details>
            <details className="self-start rounded-lg border bg-paper px-4 py-3">
              <summary className="cursor-pointer">
                <SlidersHorizontal
                  className="mr-2 inline size-4"
                  aria-hidden="true"
                />
                <h2 className="inline text-sm font-medium">
                  Risk matrix configuration
                </h2>
              </summary>
              <p className="mt-1 text-sm text-slate-500">
                Store organisation-wide or client-specific likelihood/impact
                ratings. Every colour must have a text label.
              </p>
              <form onSubmit={matrixAction.onSubmit} className="mt-4 space-y-3">
                <Field label="Matrix name">
                  <input
                    className={field}
                    name="name"
                    minLength={2}
                    maxLength={120}
                    required
                  />
                </Field>
                <Field label="Client scope">
                  <select className={field} name="clientId" defaultValue="">
                    <option value="">All clients</option>
                    {data.clients.map((client) => (
                      <option key={client.id} value={client.id}>
                        {client.name}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Definition (JSON)">
                  <textarea
                    className={`${area} min-h-56 font-mono text-xs`}
                    name="definition"
                    required
                    defaultValue={defaultMatrix}
                  />
                </Field>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" name="isDefault" />
                  Default matrix for this scope
                </label>
                <ActionError error={matrixAction.error} />
                <Button type="submit" disabled={matrixAction.pending}>
                  Save risk matrix version
                </Button>
              </form>
              {data.matrices.length ? (
                <ul className="mt-5 divide-y border-t text-sm">
                  {data.matrices.map((matrix) => (
                    <li
                      key={matrix.id}
                      className="flex justify-between gap-3 py-2"
                    >
                      <span>
                        {matrix.name} · v{matrix.version}
                      </span>
                      <span className="text-xs text-slate-500">
                        {matrix.clientId
                          ? clientNames.get(matrix.clientId)
                            ? `Client: ${clientNames.get(matrix.clientId)}`
                            : "Client"
                          : "Organisation"}
                        {matrix.isDefault ? " · default" : ""}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : null}
            </details>
          </div>
        ) : data && data.matrices.length ? (
          <details className="self-start rounded-lg border bg-paper px-4 py-3">
            <summary className="cursor-pointer">
              <SlidersHorizontal
                className="mr-2 inline size-4"
                aria-hidden="true"
              />
              <h2 className="inline text-sm font-medium">Risk matrices</h2>
            </summary>
            <ul className="mt-4 divide-y border-t text-sm">
              {data.matrices.map((matrix) => (
                <li key={matrix.id} className="flex justify-between gap-3 py-2">
                  <span>
                    {matrix.name} · v{matrix.version}
                  </span>
                  <span className="text-xs text-slate-500">
                    {matrix.clientId
                      ? clientNames.get(matrix.clientId)
                        ? `Client: ${clientNames.get(matrix.clientId)}`
                        : "Client"
                      : "Organisation"}
                    {matrix.isDefault ? " · default" : ""}
                  </span>
                </li>
              ))}
            </ul>
          </details>
        ) : null}

        <section ref={listRef} className="scroll-mt-4">
          <form
            className="mb-4"
            method="get"
            key={params.toString()}
            onSubmit={onSearch}
          >
            <FilterRow
              criteria={[
                { name: "tag", label: "Tag", value: tag },
                { name: "framework", label: "Framework", value: framework },
                {
                  name: "assessmentType",
                  label: "Assessment type",
                  value: assessmentType,
                },
              ]}
              extra={
                <>
                  {" "}
                  <label className="text-xs font-medium text-slate-700">
                    Tag
                    <input
                      name="tag"
                      maxLength={200}
                      defaultValue={tag}
                      placeholder="e.g. api, locale:en"
                      className={field}
                    />
                  </label>
                  <label className="text-xs font-medium text-slate-700">
                    Framework
                    <input
                      name="framework"
                      maxLength={200}
                      defaultValue={framework}
                      placeholder="e.g. OWASP, CWE-89"
                      className={field}
                    />
                  </label>
                  <label className="text-xs font-medium text-slate-700">
                    Assessment type
                    <input
                      name="assessmentType"
                      maxLength={200}
                      defaultValue={assessmentType}
                      placeholder="e.g. API Assessment"
                      className={field}
                    />
                  </label>
                </>
              }
              actions={
                <>
                  <Button type="submit" variant="secondary">
                    Search
                  </Button>
                  {hasFilters ? (
                    <Button asChild variant="ghost">
                      <Link to="/findings-library">Reset</Link>
                    </Button>
                  ) : null}
                </>
              }
            >
              {" "}
              <label className="relative block">
                <Search className="pointer-events-none absolute bottom-3 left-3 size-4 text-slate-500" />
                <span className="font-medium">Search templates</span>
                <input
                  name="q"
                  maxLength={200}
                  defaultValue={q}
                  placeholder="Title, stable key, CWE, OWASP, tag, or mapping"
                  className={`${field} pl-9`}
                />
              </label>
              <label className="text-sm font-medium">
                Severity
                <select
                  name="severity"
                  defaultValue={severity}
                  className={field}
                >
                  <option value="">Any</option>
                  {severities.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-sm font-medium">
                Review status
                <select
                  name="reviewStatus"
                  defaultValue={reviewStatus}
                  className={field}
                >
                  <option value="">Any</option>
                  {reviewStatuses.map((status) => (
                    <option key={status} value={status}>
                      {status.replaceAll("_", " ")}
                    </option>
                  ))}
                </select>
              </label>
            </FilterRow>
          </form>
          {data?.templates.length ? (
            <p className="mb-3 text-sm text-slate-600" role="status">
              {pageRange(data.pagination)}
            </p>
          ) : null}
          <div
            aria-busy={isPlaceholderData}
            className={cn(
              "divide-y border-y",
              isPlaceholderData && "opacity-60",
            )}
          >
            {isPending ? (
              <div
                role="status"
                aria-live="polite"
                className="rounded-xl border bg-paper p-12 text-center text-sm text-slate-500"
              >
                Loading templates…
              </div>
            ) : null}
            {data?.templates.map((row) => (
              <TemplateRecord
                key={row.id}
                row={row}
                timeZone={data.timeZone}
                canManageTemplates={canManageTemplates}
              />
            ))}
            {data && !data.templates.length ? (
              <div className="rounded-xl border bg-paper p-12 text-center text-sm text-slate-500">
                No templates match this search.
              </div>
            ) : null}
          </div>
          {data ? (
            <LibraryPages pagination={data.pagination} params={params} />
          ) : null}
        </section>
      </div>
    </>
  );
}

function pageRange({ page, pageSize, total }: LibraryData["pagination"]) {
  if (total <= pageSize) return countLabel(total, "template");
  const first = (page - 1) * pageSize + 1;
  return `${first} to ${Math.min(first + pageSize - 1, total)} of ${total} templates`;
}

function LibraryPages({
  pagination: { page, pageSize, total },
  params,
}: {
  pagination: LibraryData["pagination"];
  params: URLSearchParams;
}) {
  const last = Math.ceil(total / pageSize);
  if (last <= 1) return null;
  const to = (target: number) => {
    const next = new URLSearchParams(params);
    if (target > 1) next.set("page", String(target));
    else next.delete("page");
    const query = next.toString();
    return query ? `/findings-library?${query}` : "/findings-library";
  };
  return (
    <nav
      aria-label="Template pages"
      className="mt-4 flex items-center justify-between gap-3 text-sm"
    >
      {page > 1 ? (
        <Button asChild variant="secondary">
          <Link to={to(page - 1)} preventScrollReset>
            Previous
          </Link>
        </Button>
      ) : (
        <Button variant="secondary" disabled>
          Previous
        </Button>
      )}
      <span className="text-slate-600">
        Page {page} of {last}
      </span>
      {page < last ? (
        <Button asChild variant="secondary">
          <Link to={to(page + 1)} preventScrollReset>
            Next
          </Link>
        </Button>
      ) : (
        <Button variant="secondary" disabled>
          Next
        </Button>
      )}
    </nav>
  );
}

function TemplateRecord({
  row,
  timeZone,
  canManageTemplates,
}: {
  row: Template;
  timeZone: string;
  canManageTemplates: boolean;
}) {
  const revise = useFormAction(
    `/api/app/findings/templates/${encodeURIComponent(row.id)}/revise`,
    undefined,
    { reset: false, preserveOnAuthError: true },
  );
  return (
    <article className="py-4">
      <header className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[0.9375rem] font-semibold">{row.title}</h2>
            <span className="font-mono text-xs text-slate-500">
              {row.stableKey} · v{row.version}
            </span>
          </div>
          <p className="mt-1 max-w-3xl text-sm text-slate-600">{row.summary}</p>
        </div>
        <div className="flex shrink-0 gap-2">
          <StatusPill tone={severityTone(row.severity)}>
            {row.severity}
          </StatusPill>
          <StatusPill
            tone={
              row.reviewStatus === "approved"
                ? "success"
                : row.reviewStatus === "changes_requested"
                  ? "warning"
                  : "neutral"
            }
          >
            {row.reviewStatus.replaceAll("_", " ")}
          </StatusPill>
        </div>
      </header>
      <details className="mt-1.5">
        <summary className="w-fit cursor-pointer py-1 text-xs font-medium text-slate-600 hover:text-primary">
          Details and review
        </summary>
        <div
          className={cn(
            "grid grid-cols-1 gap-6 pt-4",
            canManageTemplates &&
              "xl:grid-cols-[minmax(0,1fr)_minmax(320px,0.5fr)]",
          )}
        >
          <div>
            <dl className="grid gap-3 text-sm sm:grid-cols-2">
              <Item
                label="Technical description"
                value={row.technicalDescription}
              />
              <Item label="Remediation" value={row.remediation} />
              <Item label="Tags" value={row.tags.join(", ") || "None"} />
              <Item
                label="Assessment types"
                value={row.assessmentTypes.join(", ") || "Any"}
              />
              <Item
                label="Mappings"
                value={
                  row.mappings
                    .map(
                      (mapping) => `${mapping.framework}: ${mapping.reference}`,
                    )
                    .join(", ") || "None"
                }
              />
              <Item
                label="Review history"
                value={
                  row.supersededAt
                    ? `Superseded ${formatDateTime(row.supersededAt, timeZone)}`
                    : "Latest version"
                }
              />
            </dl>
            {canManageTemplates && !row.supersededAt ? (
              <details className="mt-4 rounded-lg border p-4">
                <summary className="cursor-pointer font-medium">
                  Create revised version
                </summary>
                <TemplateForm
                  onSubmit={revise.onSubmit}
                  error={revise.error}
                  authRecovery={revise.authRecovery}
                  pending={revise.pending}
                  submit={`Create v${row.version + 1}`}
                  template={row}
                />
              </details>
            ) : null}
          </div>
          {canManageTemplates ? (
            <ReviewControls
              id={row.id}
              status={row.reviewStatus}
              superseded={Boolean(row.supersededAt)}
            />
          ) : null}
        </div>
      </details>
    </article>
  );
}

function TemplateForm({
  onSubmit,
  error,
  authRecovery,
  pending,
  submit,
  includeStableKey = false,
  template,
}: {
  onSubmit: (event: React.FormEvent<HTMLFormElement>) => void;
  error: string | null;
  authRecovery?: AuthRecovery | null;
  pending: boolean;
  submit: string;
  includeStableKey?: boolean;
  template?: Template;
}) {
  return (
    <form onSubmit={onSubmit} className="mt-4 grid gap-3 sm:grid-cols-2">
      {includeStableKey ? (
        <Field label="Stable key">
          <input
            className={field}
            name="stableKey"
            maxLength={120}
            placeholder="auto-generated when blank"
          />
        </Field>
      ) : null}
      <Field label="Title">
        <input
          className={field}
          name="title"
          minLength={2}
          maxLength={240}
          required
          defaultValue={template?.title}
        />
      </Field>
      <Field label="Severity">
        <select
          className={field}
          name="severity"
          defaultValue={template?.severity ?? "medium"}
        >
          {severities.map((item) => (
            <option key={item}>{item}</option>
          ))}
        </select>
      </Field>
      <Field label="Likelihood">
        <input
          className={field}
          name="likelihood"
          maxLength={120}
          defaultValue={template?.likelihood ?? ""}
        />
      </Field>
      <Area label="Summary" name="summary" required value={template?.summary} />
      <Area
        label="Executive description"
        name="executiveDescription"
        value={template?.executiveDescription}
      />
      <Area
        label="Technical description"
        name="technicalDescription"
        required
        value={template?.technicalDescription}
      />
      <Area
        label="Business impact"
        name="businessImpact"
        value={template?.businessImpact}
      />
      <Area
        label="Technical impact"
        name="technicalImpact"
        value={template?.technicalImpact}
      />
      <Area
        label="Risk rationale"
        name="riskRationale"
        value={template?.riskRationale}
      />
      <Area
        label="Remediation"
        name="remediation"
        required
        value={template?.remediation}
      />
      <Area
        label="Verification steps"
        name="verificationSteps"
        value={template?.verificationSteps}
      />
      <Area
        label="References"
        name="references"
        hint="One per line"
        value={template?.references.join("\n")}
      />
      <Area
        label="Tags"
        name="tags"
        hint="Comma or line separated"
        value={template?.tags.join(", ")}
      />
      <Area
        label="Assessment types"
        name="assessmentTypes"
        hint="Comma or line separated"
        value={template?.assessmentTypes.join(", ")}
      />
      <Area
        label="Framework mappings"
        name="mappings"
        hint="Framework | Reference | Optional title"
        value={template ? mappingText(template.mappings) : undefined}
      />
      <div className="sm:col-span-2">
        <ActionError error={error} authRecovery={authRecovery} />
      </div>
      <Button
        type="submit"
        disabled={pending}
        className="sm:col-span-2 sm:w-fit"
      >
        {submit}
      </Button>
    </form>
  );
}

function ReviewControls({
  id,
  status,
  superseded,
}: {
  id: string;
  status: string;
  superseded: boolean;
}) {
  const options = superseded
    ? []
    : status === "draft"
      ? ["in_review"]
      : status === "in_review"
        ? ["changes_requested", "approved"]
        : status === "changes_requested"
          ? ["in_review"]
          : [];
  return (
    <section className="rounded-lg bg-muted p-4">
      <h3 className="font-medium">Independent review</h3>
      <p className="mt-1 text-xs text-slate-600">
        Review transitions and requested-change reasons are audited.
      </p>
      {options.length ? (
        <div className="mt-3 space-y-3">
          {options.map((option) => (
            <ReviewForm key={option} id={id} option={option} />
          ))}
        </div>
      ) : (
        <p className="mt-3 text-sm text-slate-600">
          No further review transition is available for this version.
        </p>
      )}
    </section>
  );
}

function ReviewForm({ id, option }: { id: string; option: string }) {
  const review = useFormAction(
    `/api/app/findings/templates/${encodeURIComponent(id)}/review`,
  );
  return (
    <form onSubmit={review.onSubmit} className="space-y-2">
      <input type="hidden" name="toStatus" value={option} />
      {option === "changes_requested" ? (
        <textarea
          className={area}
          name="reason"
          maxLength={2000}
          required
          placeholder="Required changes"
        />
      ) : null}
      <ActionError error={review.error} />
      <Button
        type="submit"
        size="sm"
        disabled={review.pending}
        variant={option === "approved" ? "primary" : "secondary"}
      >
        {option.replaceAll("_", " ")}
      </Button>
    </form>
  );
}

function Item({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd className="mt-1 whitespace-pre-wrap text-slate-700">{value}</dd>
    </div>
  );
}

const defaultMatrix = JSON.stringify(
  {
    likelihood: [
      { key: "unlikely", label: "Unlikely", order: 1 },
      { key: "likely", label: "Likely", order: 2 },
    ],
    impact: [
      { key: "minor", label: "Minor", order: 1 },
      { key: "major", label: "Major", order: 2 },
    ],
    ratings: [
      {
        likelihood: "unlikely",
        impact: "minor",
        severity: "low",
        label: "Low",
        colour: "#2563eb",
      },
      {
        likelihood: "unlikely",
        impact: "major",
        severity: "medium",
        label: "Medium",
        colour: "#ca8a04",
      },
      {
        likelihood: "likely",
        impact: "minor",
        severity: "medium",
        label: "Medium",
        colour: "#ca8a04",
      },
      {
        likelihood: "likely",
        impact: "major",
        severity: "high",
        label: "High",
        colour: "#dc2626",
      },
    ],
  },
  null,
  2,
);
