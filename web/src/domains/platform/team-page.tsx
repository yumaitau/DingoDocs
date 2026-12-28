// Port of src/app/(app)/team/page.tsx.
import { Plus, Users } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { countLabel } from "@/lib/utils";
import { PageHeader } from "./page-header";
import { field, PageLoading, titleCase, usePageData } from "./ui";

type TeamData = {
  members: Array<{ id: string; name: string; email: string; role: string }>;
  canManageUsers?: boolean;
};

export default function TeamPage() {
  usePageTitle(null);
  const [query, setQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState("");
  const { data } = usePageData<TeamData>(
    ["platform", "team"],
    "/api/app/platform/team",
  );
  if (!data) return <PageLoading />;
  const rows = data.members;
  const canManageUsers = data.canManageUsers ?? true;
  const roles = Array.from(new Set(rows.map((member) => member.role))).sort();
  const needle = query.trim().toLowerCase();
  const hasFilter = needle !== "" || roleFilter !== "";
  const filteredRows = hasFilter
    ? rows.filter((member) => {
        if (roleFilter && member.role !== roleFilter) return false;
        if (!needle) return true;
        return `${member.name} ${member.email}`.toLowerCase().includes(needle);
      })
    : rows;

  return (
    <>
      <PageHeader
        title="Team"
        description="Organisation membership, delivery roles, and secure invitations."
        actions={
          canManageUsers ? (
            <Button asChild>
              <Link to="/settings#invite">
                <Plus className="size-4" />
                Invite member
              </Link>
            </Button>
          ) : undefined
        }
      />
      <div className="space-y-4 px-4 py-6 sm:px-6 lg:px-8">
        {rows.length ? (
          <section
            aria-label="Filter team members"
            className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
          >
            <label className="block min-w-52 flex-1">
              <span className="mb-1 block text-xs font-medium text-slate-600">
                Search team
              </span>
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Name or email"
                className={field}
              />
            </label>
            <label className="block w-full sm:w-52">
              <span className="mb-1 block text-xs font-medium text-slate-600">
                Filter role
              </span>
              <select
                value={roleFilter}
                onChange={(event) => setRoleFilter(event.target.value)}
                className={field}
              >
                <option value="">All roles</option>
                {roles.map((role) => (
                  <option key={role} value={role}>
                    {titleCase(role)}
                  </option>
                ))}
              </select>
            </label>
            {hasFilter ? (
              <Button
                type="button"
                variant="secondary"
                size="sm"
                className="h-9"
                onClick={() => {
                  setQuery("");
                  setRoleFilter("");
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
                ? `Showing ${filteredRows.length} of ${rows.length} ${rows.length === 1 ? "member" : "members"}`
                : countLabel(rows.length, "member")}
            </p>
          </section>
        ) : null}

        <div className="overflow-hidden rounded-xl border bg-paper">
          {filteredRows.map((member) => (
            <div
              key={member.id}
              className="grid gap-3 border-b p-4 last:border-0 sm:grid-cols-[minmax(0,1fr)_220px] sm:items-center"
            >
              <div className="flex items-center gap-3">
                <span
                  aria-hidden="true"
                  className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--harbour-100)] text-xs font-semibold text-[var(--harbour-700)]"
                >
                  {Array.from(member.name.trim())
                    .slice(0, 2)
                    .join("")
                    .toUpperCase() || "?"}
                </span>
                <div className="min-w-0">
                  <p className="text-sm font-medium">{member.name}</p>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {member.email}
                  </p>
                </div>
              </div>
              <StatusPill tone="info">
                {member.role.replaceAll("_", " ")}
              </StatusPill>
            </div>
          ))}
          {!rows.length ? (
            <div className="p-14 text-center text-sm text-slate-500">
              <Users className="mx-auto mb-3 size-6" />
              No team members.
            </div>
          ) : !filteredRows.length ? (
            <div className="p-12 text-center text-sm text-slate-500">
              No team members match the active filter.
            </div>
          ) : null}
        </div>
      </div>
    </>
  );
}
