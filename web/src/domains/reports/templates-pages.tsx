// OWNED BY reports. Ports of src/app/(app)/templates/{page,new/page,[id]/page}.tsx.
import { useQuery } from "@tanstack/react-query";
import { BookOpen, Plus } from "lucide-react";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { action, api } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { ReportLayoutEditor } from "./layout-editor";
import {
  PageHeader,
  PageLoading,
  throwIfNotFound,
  type ReportTemplateDefinition,
} from "./lib";

type TemplateCard = {
  id: string;
  name: string;
  version: number;
  clientId: string | null;
  clientName?: string | null;
  supersededAt: string | null;
  sections: Array<{ id: string; type: string }>;
};

const filterControlClass =
  "mt-1 min-h-11 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";

export function TemplatesPage() {
  usePageTitle("Templates");
  const [query, setQuery] = useState("");
  const [versionFilter, setVersionFilter] = useState<
    "all" | "latest" | "superseded"
  >("all");
  const { data, error } = useQuery({
    queryKey: ["reports", "templates"],
    queryFn: () =>
      api<{ templates: TemplateCard[]; canManageTemplates?: boolean }>(
        "/api/app/reports/templates",
      ),
  });
  throwIfNotFound(error);

  const templates = data?.templates ?? [];
  const canManageTemplates = data?.canManageTemplates ?? true;
  const normalisedQuery = query.trim().toLowerCase();
  const filteredTemplates = templates.filter((template) => {
    if (versionFilter === "latest" && template.supersededAt) return false;
    if (versionFilter === "superseded" && !template.supersededAt) return false;
    if (!normalisedQuery) return true;
    const scopeText = template.clientId
      ? `${template.clientName ?? ""} client-specific`
      : "organisation";
    const sectionText = template.sections
      .map((s) => s.type.replaceAll("_", " "))
      .join(" ");
    return `${template.name} ${scopeText} ${sectionText}`
      .toLowerCase()
      .includes(normalisedQuery);
  });
  const hasFilter = normalisedQuery !== "" || versionFilter !== "all";
  const latestCount = templates.filter((t) => !t.supersededAt).length;

  return (
    <>
      <PageHeader
        title="Templates"
        description="Versioned organisation and client report structures, branding, approvals, signatures, and page furniture."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        {data && canManageTemplates ? (
          <section className="rounded-xl border bg-paper p-5">
            <div className="flex items-center gap-2">
              <Plus className="size-4" />
              <h2 className="font-semibold">New report template</h2>
            </div>
            <p className="mt-2 text-sm text-slate-600">
              Create reusable report layouts with drag-and-drop text, commands,
              screenshots and engagement data. Start with the OSAI exam
              structure, a professional pentest report, or a blank page.
            </p>
            <Button asChild className="mt-4">
              <Link to="/templates/new">Open template builder</Link>
            </Button>
          </section>
        ) : null}
        {!data ? (
          <PageLoading />
        ) : (
          <>
            {templates.length ? (
              <section
                aria-label="Filter report templates"
                className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
              >
                <label className="block min-w-52 flex-1 text-sm font-medium">
                  Search templates
                  <input
                    type="search"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    placeholder="Name, client, or section"
                    className={filterControlClass}
                  />
                </label>
                <label className="block w-full text-sm font-medium sm:w-48">
                  Template version
                  <select
                    value={versionFilter}
                    onChange={(event) =>
                      setVersionFilter(
                        event.target.value as "all" | "latest" | "superseded",
                      )
                    }
                    className={filterControlClass}
                  >
                    <option value="all">All versions</option>
                    <option value="latest">Latest only</option>
                    <option value="superseded">Superseded</option>
                  </select>
                </label>
                {hasFilter ? (
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => {
                      setQuery("");
                      setVersionFilter("all");
                    }}
                  >
                    Reset
                  </Button>
                ) : null}
                <p
                  role="status"
                  className="ml-auto self-center text-xs text-slate-500"
                >
                  {hasFilter
                    ? `Showing ${filteredTemplates.length} of ${templates.length} templates`
                    : `${templates.length} ${templates.length === 1 ? "template" : "templates"}${latestCount < templates.length ? ` · ${latestCount} latest` : ""}`}
                </p>
              </section>
            ) : null}
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              {filteredTemplates.map((template) => (
                <article
                  key={template.id}
                  className="rounded-xl border bg-paper p-5"
                >
                  <BookOpen className="size-5 text-[var(--harbour-600)]" />
                  <div className="mt-4 flex items-center justify-between gap-3">
                    <h2 className="font-semibold">{template.name}</h2>
                    <span className="font-mono text-xs text-slate-500">
                      v{template.version}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    {template.clientId
                      ? template.clientName
                        ? `Client: ${template.clientName}`
                        : "Client-specific"
                      : "Organisation"}{" "}
                    · {template.sections.length} sections ·{" "}
                    {template.supersededAt ? "Superseded" : "Latest"}
                  </p>
                  <div className="mt-4 flex flex-wrap gap-2 text-xs">
                    {template.sections.map((section, index) => (
                      <span
                        key={`${section.id}-${index}`}
                        className="rounded-full bg-muted px-2 py-1"
                      >
                        {section.type.replaceAll("_", " ")}
                      </span>
                    ))}
                  </div>
                  {canManageTemplates ? (
                    <div className="mt-5 flex gap-3">
                      {!template.supersededAt && (
                        <Button asChild variant="secondary">
                          <Link
                            to={`/templates/${encodeURIComponent(template.id)}`}
                          >
                            Edit layout
                          </Link>
                        </Button>
                      )}
                      <Button asChild variant="secondary">
                        <Link
                          to={`/templates/new?copy=${encodeURIComponent(template.id)}`}
                        >
                          Use as starting point
                        </Link>
                      </Button>
                    </div>
                  ) : null}
                </article>
              ))}
              {!templates.length ? (
                <div className="col-span-full rounded-xl border bg-paper p-14 text-center text-sm text-slate-500">
                  No report templates yet.
                </div>
              ) : !filteredTemplates.length ? (
                <div className="col-span-full rounded-xl border bg-paper p-14 text-center text-sm text-slate-500">
                  No report templates match the active filter.
                </div>
              ) : null}
            </div>
          </>
        )}
      </div>
    </>
  );
}

type TemplateRow = {
  id: string;
  name: string;
  version: number;
  clientId: string | null;
  definition: ReportTemplateDefinition;
  customCss: string | null;
  supersededAt: string | null;
};

type NewTemplateData = {
  clients: Array<{ id: string; name: string }>;
  source: TemplateRow | null;
  definition: ReportTemplateDefinition;
  starters: Record<string, ReportTemplateDefinition>;
};

export function NewTemplatePage() {
  usePageTitle("Create report template");
  const [params] = useSearchParams();
  const copy = params.get("copy") ?? "";
  const { data, error } = useQuery({
    queryKey: ["reports", "templates", "new", copy],
    queryFn: () =>
      api<NewTemplateData>("/api/app/reports/templates/new", {
        query: { copy },
      }),
    staleTime: Infinity,
  });
  throwIfNotFound(error);
  const source = data?.source;
  return (
    <>
      <PageHeader
        title="Create report template"
        description="Build once, reuse across reports. Drag blocks onto the page and edit their content."
        breadcrumbs={[
          { label: "Templates", href: "/templates" },
          { label: "New template" },
        ]}
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        {!data ? (
          <PageLoading />
        ) : (
          <ReportLayoutEditor
            key={copy}
            initialDefinition={data.definition}
            onSave={(body) =>
              action("/api/app/reports/create-report-template", body)
            }
            submitLabel="Save template"
            starters={data.starters}
            customCss={source?.customCss ?? ""}
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="text-sm font-medium">
                Template name
                <input
                  name="name"
                  required
                  minLength={2}
                  maxLength={200}
                  defaultValue={source ? `${source.name} copy` : ""}
                  className="mt-1 block w-full rounded border bg-paper p-3"
                />
              </label>
              <label className="text-sm font-medium">
                Client scope
                <select
                  name="clientId"
                  defaultValue={source?.clientId ?? ""}
                  className="mt-1 block w-full rounded border bg-paper p-3"
                >
                  <option value="">Organisation-wide</option>
                  {data.clients.map((client) => (
                    <option value={client.id} key={client.id}>
                      {client.name}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </ReportLayoutEditor>
        )}
      </div>
    </>
  );
}

export function TemplatePage() {
  const { id = "" } = useParams();
  const { data, error } = useQuery({
    queryKey: ["reports", "templates", id],
    queryFn: () =>
      api<{ template: TemplateRow }>(
        `/api/app/reports/templates/${encodeURIComponent(id)}`,
      ),
    staleTime: Infinity,
  });
  usePageTitle(data?.template.name ?? "Template");
  throwIfNotFound(error);
  if (!data) return <PageLoading />;
  const { template } = data;
  return (
    <>
      <PageHeader
        title={template.name}
        description={`Version ${template.version}. Saving creates a new version; existing reports keep their original layout.`}
        breadcrumbs={[
          { label: "Templates", href: "/templates" },
          { label: template.name },
        ]}
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        {template.supersededAt ? (
          <p>
            This template has a newer version. Open the latest version from
            Templates.
          </p>
        ) : (
          <ReportLayoutEditor
            key={template.id}
            initialDefinition={template.definition}
            customCss={template.customCss ?? ""}
            onSave={(body) =>
              action(
                `/api/app/reports/templates/${encodeURIComponent(template.id)}/revise`,
                body,
              )
            }
            submitLabel={`Save version ${template.version + 1}`}
          />
        )}
      </div>
    </>
  );
}
