// Port of src/app/(app)/team/page.tsx.
import { Plus, Users } from "lucide-react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { PageHeader } from "./page-header";
import { PageLoading, usePageData } from "./ui";

type TeamData = {
  members: Array<{ id: string; name: string; email: string; role: string }>;
};

export default function TeamPage() {
  usePageTitle(null);
  const { data } = usePageData<TeamData>(
    ["platform", "team"],
    "/api/app/platform/team",
  );
  if (!data) return <PageLoading />;
  const rows = data.members;
  return (
    <>
      <PageHeader
        title="Team"
        description="Organisation membership, delivery roles, and secure invitations."
        actions={
          <Button asChild>
            <Link to="/settings#invite">
              <Plus className="size-4" />
              Invite member
            </Link>
          </Button>
        }
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        <div className="overflow-hidden rounded-xl border bg-paper">
          {rows.map((member) => (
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
          ) : null}
        </div>
      </div>
    </>
  );
}
