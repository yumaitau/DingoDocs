// Ports of src/app/(app)/clients/{page,new/page,[id]/page}.tsx.
import { Building2, CalendarDays, Plus, Search } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { cn, countLabel, formatDate } from "@/lib/utils";
import type { Client, Pagination } from "./types";
import {
  ActionForm,
  ListPagination,
  Loading,
  LoadError,
  PageHeader,
  pageRange,
  usePageData,
} from "./ui";

const P = "/api/app/engagements";

function clientsHref(query: string, page?: number) {
  const parts: string[] = [];
  if (query) parts.push(`q=${encodeURIComponent(query)}`);
  if (page && page > 1) parts.push(`page=${page}`);
  return parts.length ? `/clients?${parts.join("&")}` : "/clients";
}

export function ClientsPage() {
  usePageTitle(null);
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const query = (params.get("q") ?? "").trim();
  const page = (params.get("page") ?? "").trim();
  const data = usePageData<{
    rows: Client[];
    total: number;
    pagination?: Pagination;
    canCreateClient?: boolean;
  }>(`${P}/clients`, page ? { q: query, page } : { q: query }, {
    keepPreviousData: true,
  });
  const listRef = useRef<HTMLDivElement>(null);
  const shownPage = useRef(page);
  useEffect(() => {
    if (shownPage.current === page) return;
    shownPage.current = page;
    listRef.current?.scrollIntoView?.({ block: "start" });
  }, [page]);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const { rows, total } = data.data;
  const canCreateClient = data.data.canCreateClient ?? true;
  const pagination = data.data.pagination ?? {
    page: 1,
    pageSize: Math.max(rows.length, 25),
    total: rows.length,
  };

  function onSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextQuery = String(
      new FormData(event.currentTarget).get("q") ?? "",
    ).trim();
    navigate(clientsHref(nextQuery));
  }
  const summaryLabel = query
    ? pagination.total > pagination.pageSize
      ? `${pageRange(pagination, "client")} (of ${total} total)`
      : `${pagination.total} of ${total} clients`
    : pagination.total > pagination.pageSize
      ? pageRange(pagination, "client")
      : countLabel(pagination.total, "client");
  return (
    <>
      <PageHeader
        title="Clients"
        description="Organisations whose assessment work and reporting you manage."
        actions={
          canCreateClient ? (
            <Button asChild>
              <Link to="/clients/new">
                <Plus className="size-4" />
                New client
              </Link>
            </Button>
          ) : undefined
        }
      />
      <div ref={listRef} className="px-4 py-6 sm:px-6">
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
            <Button type="submit" variant="secondary">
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
          <span className="text-xs text-slate-600" role="status">
            {summaryLabel}
          </span>
        </div>
        <div
          aria-busy={data.isPlaceholderData}
          className={cn(
            "overflow-hidden rounded-xl border bg-paper",
            data.isPlaceholderData && "opacity-60",
          )}
        >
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
        <ListPagination
          pagination={pagination}
          label="Client pages"
          pageHref={(target) => clientsHref(query, target)}
        />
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
      <div className="px-4 py-6 sm:px-6">
        <ActionForm path={`${P}/create-client`} className="max-w-2xl space-y-4">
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

type ClientEngagementSummary = {
  id: string;
  name: string;
  reference: string;
  type: string;
  status: string;
  startDate: string | null;
  endDate: string | null;
  progress: number;
};

type ClientPageData = {
  erasure?: {
    templates: number;
    programmes: number;
    opportunities: number;
    riskMatrices: number;
    slaPolicies: number;
    contacts: number;
    engagements: number;
    findings: number;
    reports: number;
    versions: number;
    evidence: number;
    cleanupItems: number;
    holds: number;
    retainUntil: string | null;
    blocked: boolean;
  };
  client: Client;
  contacts: Array<{
    id: string;
    name: string;
    email: string;
    contactType: string;
    role?: string | null;
    phone?: string | null;
    userId?: string | null;
    portalUserEmail?: string;
    portalUserLinked?: boolean;
  }>;
  contactCount?: number;
  engagements?: ClientEngagementSummary[];
  engagementCount: number;
  portalUsers?: Array<{
    id: string;
    name: string;
    email: string;
    role: string;
  }>;
  canManageContacts?: boolean;
  canCreateEngagement?: boolean;
};

const CONTACT_TYPES = [
  "security",
  "primary",
  "technical",
  "executive",
  "billing",
  "emergency",
] as const;

export function ClientPage() {
  const { id = "" } = useParams();
  const [editingProfile, setEditingProfile] = useState(false);
  const data = usePageData<ClientPageData>(
    `${P}/clients/${encodeURIComponent(id)}`,
  );
  useEffect(() => {
    setEditingProfile(false);
  }, [id]);
  usePageTitle(null);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const {
    client,
    contacts,
    contactCount,
    engagements = [],
    engagementCount,
    portalUsers = [],
    canManageContacts = true,
    canCreateEngagement = false,
  } = data.data;
  const scope = data.data.erasure;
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
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill tone="success">Active client</StatusPill>
            {canCreateEngagement ? (
              <Button asChild size="sm">
                <Link
                  to={`/engagements/new?clientId=${encodeURIComponent(client.id)}`}
                >
                  <Plus className="size-4" />
                  New engagement
                </Link>
              </Button>
            ) : null}
          </div>
        }
      />
      <div className="grid grid-cols-1 gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[minmax(0,1fr)_360px] lg:px-8">
        <div className="space-y-6">
          <section className="rounded-xl border bg-paper">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b p-5">
              <h2 className="text-base font-semibold">Client profile</h2>
              {canManageContacts && !editingProfile ? (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => setEditingProfile(true)}
                >
                  Edit profile
                </Button>
              ) : null}
            </div>
            {editingProfile && canManageContacts ? (
              <ActionForm
                key={client.updatedAt}
                path={`${P}/update-client`}
                reset={false}
                onDone={() => setEditingProfile(false)}
                className="grid gap-4 p-5 sm:grid-cols-2"
              >
                <input type="hidden" name="clientId" value={client.id} />
                <label className="text-xs font-medium text-slate-600">
                  Client name
                  <input
                    name="name"
                    required
                    minLength={2}
                    maxLength={160}
                    defaultValue={client.name}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600">
                  Legal name
                  <input
                    name="legalName"
                    maxLength={200}
                    defaultValue={client.legalName ?? ""}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600">
                  Trading name
                  <input
                    name="tradingName"
                    maxLength={200}
                    defaultValue={client.tradingName ?? ""}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600">
                  Industry
                  <input
                    name="industry"
                    maxLength={100}
                    defaultValue={client.industry ?? ""}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600">
                  Security classification
                  <input
                    name="securityClassification"
                    required
                    minLength={2}
                    maxLength={80}
                    defaultValue={client.securityClassification}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600">
                  Address
                  <input
                    name="address"
                    maxLength={400}
                    defaultValue={client.address ?? ""}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="text-xs font-medium text-slate-600 sm:col-span-2">
                  Notes
                  <textarea
                    name="notes"
                    maxLength={4000}
                    defaultValue={client.notes ?? ""}
                    placeholder="Optional account notes, testing windows, or escalation context"
                    className="mt-1 min-h-20 w-full rounded-md border bg-paper px-3 py-2 text-sm"
                  />
                </label>
                <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
                  <Button type="submit" size="sm">
                    Save profile
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() => setEditingProfile(false)}
                  >
                    Cancel
                  </Button>
                </div>
              </ActionForm>
            ) : (
              <dl className="grid gap-x-8 gap-y-5 p-5 sm:grid-cols-2">
                <ProfileItem
                  label="Industry"
                  value={client.industry ?? "Not set"}
                />
                <ProfileItem
                  label="Classification"
                  value={client.securityClassification}
                />
                {client.tradingName ? (
                  <ProfileItem
                    label="Trading name"
                    value={client.tradingName}
                  />
                ) : null}
                <ProfileItem
                  label="Address"
                  value={client.address ?? "Not set"}
                />
                <div>
                  <dt className="text-xs font-medium text-slate-500">
                    Active and historical engagements
                  </dt>
                  <dd className="mt-1 flex flex-wrap items-center gap-3 text-sm">
                    <span>{engagementCount}</span>
                    {engagementCount > 0 ? (
                      <Link
                        to={`/engagements?q=${encodeURIComponent(client.name)}`}
                        className="text-xs font-medium text-[var(--harbour-700)] hover:underline"
                      >
                        View engagements
                      </Link>
                    ) : null}
                  </dd>
                </div>
                {client.notes ? (
                  <div className="sm:col-span-2">
                    <dt className="text-xs font-medium text-slate-500">
                      Notes
                    </dt>
                    <dd className="mt-1 whitespace-pre-wrap wrap-anywhere text-sm text-slate-700">
                      {client.notes}
                    </dd>
                  </div>
                ) : null}
              </dl>
            )}
          </section>
          <section className="rounded-xl border bg-paper">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b p-5">
              <div>
                <h2 className="text-base font-semibold">Engagements</h2>
                <p className="mt-1 text-xs text-slate-500">
                  {engagementCount > engagements.length
                    ? `Showing latest ${engagements.length} of ${engagementCount} visible engagements.`
                    : countLabel(engagementCount, "engagement")}
                </p>
              </div>
              {engagementCount > engagements.length ? (
                <Link
                  to={`/engagements?q=${encodeURIComponent(client.name)}`}
                  className="text-xs font-medium text-[var(--harbour-700)] hover:underline"
                >
                  View all
                </Link>
              ) : null}
            </div>
            {engagements.length ? (
              <ul className="divide-y">
                {engagements.map((engagement) => (
                  <li
                    key={engagement.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
                  >
                    <div className="min-w-0">
                      <Link
                        to={`/engagements/${encodeURIComponent(engagement.id)}`}
                        className="text-sm font-medium text-[var(--harbour-700)] hover:underline"
                      >
                        {engagement.name}
                      </Link>
                      <p className="mt-1 text-xs text-slate-500">
                        <span className="font-mono">
                          {engagement.reference}
                        </span>{" "}
                        · {engagement.type}
                        {engagement.startDate || engagement.endDate ? (
                          <>
                            {" · "}
                            <CalendarDays className="mr-1 inline size-3" />
                            {formatDate(engagement.startDate)} –{" "}
                            {formatDate(engagement.endDate)}
                          </>
                        ) : null}
                      </p>
                    </div>
                    <div className="flex items-center gap-3">
                      <StatusPill tone="info">
                        {engagement.status.replaceAll("_", " ")}
                      </StatusPill>
                      <span className="text-xs tabular-nums text-slate-500">
                        {Math.max(
                          0,
                          Math.min(100, Number(engagement.progress) || 0),
                        )}
                        %
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="p-5 text-sm text-slate-500">
                No engagements yet for this client.
              </p>
            )}
          </section>
        </div>
        <section className="rounded-xl border bg-paper">
          <div className="border-b p-5">
            <h2 className="text-base font-semibold">Contacts</h2>
            <p className="mt-1 text-xs text-slate-500">
              Portal access is granted per engagement.
              {contactCount && contactCount > contacts.length
                ? ` Showing ${contacts.length} of ${contactCount} contacts.`
                : ""}
            </p>
          </div>
          {contacts.length ? (
            <ul className="divide-y">
              {contacts.map((contact) => (
                <li key={contact.id} className="space-y-2.5 px-5 py-4">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="text-sm font-medium">{contact.name}</p>
                        {contact.portalUserLinked ? (
                          <StatusPill tone="info">portal account</StatusPill>
                        ) : null}
                      </div>
                      <p className="mt-1 text-xs text-slate-500">
                        {contact.email} · {contact.contactType}
                        {contact.role ? ` · ${contact.role}` : ""}
                      </p>
                      {contact.phone ? (
                        <p className="mt-0.5 text-xs text-slate-500">
                          {contact.phone}
                        </p>
                      ) : null}
                    </div>
                    {canManageContacts ? (
                      <ActionForm
                        path={`${P}/delete-client-contact`}
                        reset={false}
                      >
                        <input
                          type="hidden"
                          name="clientId"
                          value={client.id}
                        />
                        <input
                          type="hidden"
                          name="contactId"
                          value={contact.id}
                        />
                        <ConfirmButton
                          title="Remove client contact?"
                          description={`Removing ${contact.name} (${contact.email}) also revokes any portal access granted to this contact on engagements.`}
                          confirmLabel="Remove contact"
                          aria-label={`Remove ${contact.name}`}
                        >
                          Remove
                        </ConfirmButton>
                      </ActionForm>
                    ) : null}
                  </div>
                  {canManageContacts &&
                  (portalUsers.length > 0 || contact.portalUserLinked) ? (
                    <ActionForm
                      key={`${contact.id}:${contact.userId ?? ""}`}
                      path={`${P}/update-client-contact`}
                      reset={false}
                      className="flex flex-wrap items-center gap-2"
                    >
                      <input type="hidden" name="clientId" value={client.id} />
                      <input
                        type="hidden"
                        name="contactId"
                        value={contact.id}
                      />
                      <select
                        name="userId"
                        aria-label={`Portal account for ${contact.name}`}
                        defaultValue={contact.userId ?? ""}
                        className="h-8 min-w-0 flex-1 rounded-md border bg-paper px-2 text-xs"
                      >
                        <option value="">No portal account</option>
                        {contact.userId &&
                        !portalUsers.some(
                          (user) => user.id === contact.userId,
                        ) ? (
                          <option value={contact.userId}>
                            Current account (
                            {contact.portalUserEmail ?? contact.userId})
                          </option>
                        ) : null}
                        {portalUsers.map((user) => (
                          <option key={user.id} value={user.id}>
                            {user.name} ({user.email})
                          </option>
                        ))}
                      </select>
                      <Button type="submit" size="sm" variant="secondary">
                        Save
                      </Button>
                      {contact.portalUserLinked ? (
                        <p className="basis-full text-xs text-slate-600">
                          Changing or unlinking this account revokes access to
                          all engagements for this contact. Grant access again
                          on each engagement you want to share.
                        </p>
                      ) : null}
                    </ActionForm>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="p-5 text-sm text-slate-500">
              No contacts have been added.
            </p>
          )}
          {canManageContacts ? (
            <details className="border-t p-5" open={!contacts.length}>
              <summary className="flex cursor-pointer list-none items-center gap-2 text-sm font-semibold">
                <Plus className="size-4" /> Add contact
              </summary>
              <ActionForm
                path={`${P}/create-client-contact`}
                reset
                className="mt-4 space-y-3"
              >
                <input type="hidden" name="clientId" value={client.id} />
                <label className="block text-xs font-medium text-slate-600">
                  Contact name
                  <input
                    name="name"
                    required
                    minLength={2}
                    maxLength={160}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="block text-xs font-medium text-slate-600">
                  Contact email
                  <input
                    name="email"
                    type="email"
                    required
                    maxLength={254}
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="block text-xs font-medium text-slate-600">
                  Contact type
                  <select
                    name="contactType"
                    defaultValue="security"
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-2.5 text-sm capitalize"
                  >
                    {CONTACT_TYPES.map((type) => (
                      <option key={type} value={type}>
                        {type}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs font-medium text-slate-600">
                  Job title
                  <input
                    name="role"
                    maxLength={120}
                    placeholder="Optional, e.g. CISO"
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="block text-xs font-medium text-slate-600">
                  Phone
                  <input
                    name="phone"
                    maxLength={50}
                    placeholder="Optional"
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-3 text-sm"
                  />
                </label>
                <label className="block text-xs font-medium text-slate-600">
                  Portal account
                  <select
                    name="userId"
                    defaultValue=""
                    className="mt-1 h-9 w-full rounded-md border bg-paper px-2.5 text-sm"
                  >
                    <option value="">None (directory only)</option>
                    {portalUsers.map((user) => (
                      <option key={user.id} value={user.id}>
                        {user.name} ({user.email})
                      </option>
                    ))}
                  </select>
                </label>
                <p className="text-[11px] text-slate-500">
                  {portalUsers.length
                    ? "Link an active client account so this contact can be granted portal access on engagements."
                    : "Invite a client user from Settings to link a portal account."}
                </p>
                <Button type="submit" size="sm">
                  Add contact
                </Button>
              </ActionForm>
            </details>
          ) : null}
        </section>
        <section className="rounded-xl border bg-paper lg:col-span-2">
          <div className="border-b p-5">
            <h2 className="text-base font-semibold">
              Report and retention defaults
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Page size and redaction fill report templates that leave them
              unset (new reports default to A4). Day counts set retain-until on
              new evidence, findings, reports, and engagements. Finding due
              dates come from SLA policies.
            </p>
          </div>
          {canManageContacts ? (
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
                <label
                  key={name}
                  className="text-xs font-medium text-slate-500"
                >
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
          ) : (
            <dl className="grid gap-4 p-5 sm:grid-cols-2">
              <ProfileItem
                label="Default page size"
                value={
                  preferences.pageSize === "A4"
                    ? "A4"
                    : preferences.pageSize === "LETTER"
                      ? "Letter"
                      : "Template default"
                }
              />
              <ProfileItem
                label="Redaction terms"
                value={
                  typeof preferences.redactionTerms === "string" &&
                  preferences.redactionTerms.trim() !== ""
                    ? preferences.redactionTerms
                    : "None"
                }
              />
              {(
                [
                  ["Evidence days", "evidenceDays"],
                  ["Finding days", "findingDays"],
                  ["Report days", "reportDays"],
                  ["Engagement days", "engagementDays"],
                ] as const
              ).map(([label, name]) => (
                <ProfileItem
                  key={name}
                  label={label}
                  value={
                    typeof retention[name] === "number"
                      ? `${retention[name]} days`
                      : "Organisation default"
                  }
                />
              ))}
            </dl>
          )}
        </section>
        {scope ? (
          <section className="space-y-3 rounded-xl border bg-paper p-5 text-sm">
            <h2 className="text-base font-semibold">Client erasure review</h2>
            <p>
              Offline removal covers this profile, contacts and portal grants,
              engagements and their work, local evidence and report exports.
              Linked comments, saved views, AI drafts and delivery jobs are also
              removed. Counts include archived records.
            </p>
            <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              {Object.entries({
                Contacts: scope.contacts,
                Engagements: scope.engagements,
                Findings: scope.findings,
                Reports: scope.reports,
                "Report versions": scope.versions,
                "Evidence files": scope.evidence,
                "Cleanup items": scope.cleanupItems,
                "Report templates": scope.templates,
                Programs: scope.programmes,
                Opportunities: scope.opportunities,
                "Risk matrices": scope.riskMatrices,
                "SLA policies": scope.slaPolicies,
              }).map(([label, n]) => (
                <ProfileItem key={label} label={label} value={String(n)} />
              ))}
            </dl>
            <p className="font-medium">
              {scope.blocked
                ? "Removal blocked."
                : "No active hold or future retention date recorded."}{" "}
              Active holds: {scope.holds}. Latest retention date:{" "}
              {scope.retainUntil
                ? new Date(scope.retainUntil)
                    .toISOString()
                    .replace("T", " ")
                    .replace("Z", " UTC")
                : "None set"}
              .
            </p>
            <p>
              Holds apply until released. Confirm legal and contractual
              obligations separately. Audit history and shared accounts remain.
              Check backup expiry, downloaded files and external copies with the
              operator.
            </p>
            <p>
              Ask the operator to preview local storage and jobs, then obtain
              approval before removal. Keep the completion receipt.
            </p>
            <code className="block break-all rounded bg-muted p-3 text-xs">
              dingodocs erase-client --org {client.organisationId} --client{" "}
              {client.id}
            </code>
          </section>
        ) : null}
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
