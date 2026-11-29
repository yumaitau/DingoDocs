import { Building2, Plus, Search } from "lucide-react";
import Link from "next/link";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { requireInternalOrganisationContext } from "@/lib/permissions/require";
import { listClients } from "@/server/repositories/tenant";

export default async function ClientsPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string | string[] }>;
}) {
  const context = await requireInternalOrganisationContext();
  const raw = await searchParams;
  const query = (Array.isArray(raw.q) ? raw.q[0] : raw.q)?.trim() ?? "";
  const allRows = await listClients(context);
  const needle = query.toLowerCase();
  const rows = needle
    ? allRows.filter((client) =>
        [client.name, client.legalName, client.industry]
          .filter(Boolean)
          .some((field) => field!.toLowerCase().includes(needle)),
      )
    : allRows;
  return (
    <>
      <PageHeader
        title="Clients"
        description="Organisations whose assessment work and reporting you manage."
        actions={
          <Button asChild>
            <Link href="/clients/new">
              <Plus className="size-4" />
              New client
            </Link>
          </Button>
        }
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <form
            action="/clients"
            method="get"
            className="flex w-full max-w-md items-center gap-2"
          >
            <label className="relative block flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-400" />
              <span className="sr-only">Search clients</span>
              <input
                name="q"
                type="search"
                defaultValue={query}
                placeholder="Search clients"
                className="h-9 w-full rounded-md border bg-paper pl-9 pr-3 text-sm"
              />
            </label>
            <Button type="submit" size="sm" variant="secondary">
              Search
            </Button>
            {query ? (
              <Link
                href="/clients"
                className="text-xs font-medium text-[var(--harbour-700)] hover:underline"
              >
                Clear
              </Link>
            ) : null}
          </form>
          <span className="text-xs text-slate-500">
            {query
              ? `${rows.length} of ${allRows.length} clients`
              : `${rows.length} clients`}
          </span>
        </div>
        <div className="overflow-hidden rounded-xl border bg-paper">
          {rows.length ? (
            <div className="divide-y">
              {rows.map((client) => (
                <Link
                  href={`/clients/${client.id}`}
                  key={client.id}
                  className="grid gap-3 p-4 hover:bg-[var(--harbour-50)] sm:grid-cols-[minmax(0,1fr)_180px_170px] sm:items-center"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="grid size-9 shrink-0 place-items-center rounded-md bg-muted text-slate-500">
                      <Building2 className="size-4" />
                    </span>
                    <div className="min-w-0">
                      <div className="truncate text-sm font-medium">
                        {client.name}
                      </div>
                      <div className="mt-0.5 truncate text-xs text-slate-500">
                        {client.legalName ?? "Legal name not set"}
                      </div>
                    </div>
                  </div>
                  <span className="text-sm text-slate-600">
                    {client.industry ?? "Industry not set"}
                  </span>
                  <span className="text-xs text-slate-500">
                    {client.securityClassification}
                  </span>
                </Link>
              ))}
            </div>
          ) : (
            <Empty
              title={query ? "No matching clients" : "No clients yet"}
              body={
                query
                  ? "Try a different search term or clear the filter."
                  : "Create a client before planning its first engagement."
              }
            />
          )}
        </div>
      </div>
    </>
  );
}

function Empty({ title, body }: { title: string; body: string }) {
  return (
    <div className="px-5 py-16 text-center">
      <Building2 className="mx-auto size-7 text-slate-400" />
      <h2 className="mt-3 text-sm font-semibold">{title}</h2>
      <p className="mx-auto mt-1 max-w-md text-sm text-slate-500">{body}</p>
    </div>
  );
}
