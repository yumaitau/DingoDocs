// Ports of src/app/(app)/clients/{page,new/page,[id]/page}.tsx.
import { Building2, Plus, Search } from "lucide-react";
import type { FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { countLabel } from "@/lib/utils";
import type { Client } from "./types";
import { ActionForm, Loading, LoadError, PageHeader, usePageData } from "./ui";

const P = "/api/app/engagements";

export function ClientsPage() {
  usePageTitle(null);
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const query = (params.get("q") ?? "").trim();
  const data = usePageData<{ rows: Client[]; total: number }>(`${P}/clients`, {
    q: query,
  });
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const { rows, total } = data.data;

  function onSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextQuery = String(
      new FormData(event.currentTarget).get("q") ?? "",
    ).trim();
    navigate(
      nextQuery ? `/clients?q=${encodeURIComponent(nextQuery)}` : "/clients",
    );
  }
  return (
    <>
      <PageHeader
        title="Clients"
        description="Organisations whose assessment work and reporting you manage."
        actions={
          <Button asChild>
            <Link to="/clients/new">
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
            onSubmit={onSearch}
            className="flex w-full max-w-md items-center gap-2"
          >
            <label className="relative block flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-400" />
              <span className="sr-only">Search clients</span>
              <input
                name="q"
                type="search"
                maxLength={200}
                defaultValue={query}
                key={query}
                placeholder="Search clients"
                className="h-9 w-full rounded-md border bg-paper pl-9 pr-3 text-sm"
              />
            </label>
            <Button type="submit" size="sm" variant="secondary">
              Search
            </Button>
            {query ? (
              <Link
                to="/clients"
                className="text-xs font-medium text-[var(--harbour-700)] hover:underline"
              >
                Clear
              </Link>
            ) : null}
          </form>
          <span className="text-xs text-slate-600">
            {query
              ? `${rows.length} of ${total} clients`
              : countLabel(rows.length, "client")}
          </span>
        </div>
        <div className="overflow-hidden rounded-xl border bg-paper">
          {rows.length ? (
            <div className="divide-y">
              {rows.map((client) => (
                <Link
                  to={`/clients/${encodeURIComponent(client.id)}`}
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
            <div className="px-5 py-16 text-center">
              <Building2 className="mx-auto size-7 text-slate-400" />
              <h2 className="mt-3 text-sm font-semibold">
                {query ? "No matching clients" : "No clients yet"}
              </h2>
              <p className="mx-auto mt-1 max-w-md text-sm text-slate-500">
                {query
                  ? "Try a different search term or clear the filter."
                  : "Create a client before planning its first engagement."}
              </p>
            </div>
          )}
        </div>
      </div>
    </>
  );
}

function TextField({
  label,
  name,
  required = true,
}: {
  label: string;
  name: string;
  required?: boolean;
}) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium">{label}</span>
      <input
        required={required}
        name={name}
        className="h-11 w-full rounded-md border bg-paper px-3 text-sm"
      />
    </label>
  );
}

export function NewClientPage() {
  usePageTitle(null);
  const guard = usePageData<unknown>(`${P}/new-client`);
  if (guard.isPending) return <Loading />;
  if (guard.isError) return <LoadError error={guard.error} />;
  return (
    <>
      <PageHeader
        title="New client"
        description="Create the client boundary for contacts, engagements, evidence, and reporting preferences."
        breadcrumbs={[
          { label: "Clients", href: "/clients" },
          { label: "New client" },
        ]}
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        <ActionForm
          path={`${P}/create-client`}
          className="max-w-2xl space-y-5 rounded-xl border bg-paper p-5 sm:p-7"
        >
          <TextField label="Client name" name="name" />
          <TextField label="Legal name" name="legalName" required={false} />
          <TextField label="Industry" name="industry" required={false} />
          <div className="flex justify-end border-t pt-5">
            <Button>Create client</Button>
          </div>
        </ActionForm>
      </div>
    </>
  );
}

type ClientPageData = {
  client: Client;
  contacts: Array<{
    id: string;
    name: string;
    email: string;
    contactType: string;
  }>;
  engagementCount: number;
};

export function ClientPage() {
  const { id = "" } = useParams();
  const data = usePageData<ClientPageData>(
    `${P}/clients/${encodeURIComponent(id)}`,
  );
  usePageTitle(null);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const { client, contacts, engagementCount } = data.data;
  const preferences = client.reportPreferences ?? {};
  const retention = client.retentionPolicy ?? {};
  return (
    <>
      <PageHeader
        title={client.name}
        description={client.legalName ?? "Client workspace"}
        breadcrumbs={[
          { label: "Clients", href: "/clients" },
          { label: client.name },
        ]}
        actions={<StatusPill tone="success">Active client</StatusPill>}
      />
      <div className="grid grid-cols-1 gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[minmax(0,1fr)_320px] lg:px-8">
        <section className="rounded-xl border bg-paper">
          <div className="border-b p-5">
            <h2 className="text-base font-semibold">Client profile</h2>
          </div>
          <dl className="grid gap-x-8 gap-y-5 p-5 sm:grid-cols-2">
            <ProfileItem
              label="Industry"
              value={client.industry ?? "Not set"}
            />
            <ProfileItem
              label="Classification"
              value={client.securityClassification}
            />
            <ProfileItem label="Address" value={client.address ?? "Not set"} />
            <ProfileItem
              label="Active and historical engagements"
              value={String(engagementCount)}
            />
          </dl>
        </section>
        <section className="rounded-xl border bg-paper">
          <div className="border-b p-5">
            <h2 className="text-base font-semibold">Contacts</h2>
            <p className="mt-1 text-xs text-slate-500">
              Portal access is granted per engagement.
            </p>
          </div>
          {contacts.length ? (
            <ul className="divide-y">
              {contacts.map((contact) => (
                <li key={contact.id} className="px-5 py-4">
                  <p className="text-sm font-medium">{contact.name}</p>
                  <p className="mt-1 text-xs text-slate-500">
                    {contact.email} · {contact.contactType}
                  </p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="p-5 text-sm text-slate-500">
              No contacts have been added.
            </p>
          )}
        </section>
        <section className="rounded-xl border bg-paper lg:col-span-2">
          <div className="border-b p-5">
            <h2 className="text-base font-semibold">
              Report and retention defaults
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Page size and redaction fill empty report templates. Day counts
              set retain-until on new evidence, findings, reports, and
              engagements. Finding due dates come from SLA policies.
            </p>
          </div>
          <ActionForm
            key={client.updatedAt}
            path={`${P}/save-client-defaults`}
            reset={false}
            className="grid gap-4 p-5 sm:grid-cols-2"
          >
            <input name="clientId" type="hidden" value={client.id} />
            <label className="text-xs font-medium text-slate-500">
              Default page size
              <select
                className="mt-1 h-10 w-full rounded-md border bg-paper px-3 text-sm"
                defaultValue={
                  preferences.pageSize === "A4" ||
                  preferences.pageSize === "LETTER"
                    ? preferences.pageSize
                    : ""
                }
                name="pageSize"
              >
                <option value="">Template default</option>
                <option value="A4">A4</option>
                <option value="LETTER">Letter</option>
              </select>
            </label>
            <label className="text-xs font-medium text-slate-500 sm:col-span-2">
              Redaction terms
              <textarea
                className="mt-1 min-h-20 w-full rounded-md border bg-paper px-3 py-2 text-sm"
                defaultValue={
                  typeof preferences.redactionTerms === "string"
                    ? preferences.redactionTerms
                    : ""
                }
                name="redactionTerms"
                placeholder="One phrase per line"
              />
            </label>
            {(
              [
                ["Evidence days", "evidenceDays"],
                ["Finding days", "findingDays"],
                ["Report days", "reportDays"],
                ["Engagement days", "engagementDays"],
              ] as const
            ).map(([label, name]) => (
              <label key={name} className="text-xs font-medium text-slate-500">
                {label}
                <input
                  className="mt-1 h-10 w-full rounded-md border bg-paper px-3 text-sm"
                  defaultValue={
                    typeof retention[name] === "number"
                      ? (retention[name] as number)
                      : ""
                  }
                  min={1}
                  max={36500}
                  name={name}
                  type="number"
                />
              </label>
            ))}
            <div className="sm:col-span-2">
              <button
                className="h-10 rounded-md bg-[var(--harbour-700)] px-4 text-sm font-medium text-white"
                type="submit"
              >
                Save defaults
              </button>
            </div>
          </ActionForm>
        </section>
      </div>
    </>
  );
}

function ProfileItem({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd className="mt-1 text-sm">{value}</dd>
    </div>
  );
}
