// OWNED BY platform. Engagement workspace sections exported to the engagements
// page (ARCHITECTURE.md §9.2). Ports EngagementAuditSection from
// src/features/engagements/engagement-panels.tsx ("Audit History" tab).
import { useQuery } from "@tanstack/react-query";
import { CircleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { StatusPill } from "@/components/ui/status-pill";
import { api } from "@/lib/api";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import { countLabel } from "@/lib/utils";

type AuditEvent = {
  id: string;
  action: string;
  targetType: string;
  actorName: string | null;
  portalAccess?: string;
  createdAtLabel: string;
};

export function EngagementAuditSection({
  engagementId,
}: WorkspaceSectionProps) {
  const query = useQuery({
    queryKey: ["platform", "engagement-audit", engagementId],
    queryFn: () =>
      api<{ events: AuditEvent[] }>(
        `/api/app/platform/engagements/${encodeURIComponent(engagementId)}/audit`,
      ),
  });
  if (query.isError) throw query.error;
  const rows = query.data?.events ?? [];
  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3 rounded-xl border bg-paper p-5">
        <div>
          <h2 className="text-base font-semibold">Audit History</h2>
          <p className="mt-1 text-sm text-slate-500">
            Recent audit events for this engagement and its findings, reports,
            evidence, tasks, and assets.
          </p>
        </div>
        <StatusPill tone="info">
          {query.isPending ? "Loading…" : countLabel(rows.length, "event")}
        </StatusPill>
      </header>
      {query.isPending ? (
        <section className="overflow-hidden rounded-xl border bg-paper">
          <p className="p-6 text-sm text-slate-500">Loading audit history…</p>
        </section>
      ) : (
        <RecordList empty="No audit history for this engagement.">
          {rows.map((event) => (
            <article key={event.id} className="border-b p-4 last:border-b-0">
              <div className="flex flex-wrap justify-between gap-2">
                <h3 className="font-medium">{event.action}</h3>
                <time className="text-xs text-slate-500">
                  {event.createdAtLabel}
                </time>
              </div>
              <p className="mt-1 text-xs text-slate-500">
                {event.targetType}
                {event.actorName ? ` · ${event.actorName}` : ""}
              </p>
              {event.portalAccess ? (
                <p className="mt-1 wrap-anywhere text-sm">
                  {event.portalAccess}
                </p>
              ) : null}
            </article>
          ))}
        </RecordList>
      )}
    </div>
  );
}

function RecordList({
  children,
  empty,
}: {
  children: ReactNode;
  empty: string;
}) {
  const hasChildren = Array.isArray(children)
    ? children.length > 0
    : Boolean(children);
  return (
    <section className="overflow-hidden rounded-xl border bg-paper">
      {hasChildren ? (
        children
      ) : (
        <div className="p-10 text-center">
          <CircleAlert className="mx-auto size-5 text-slate-400" />
          <p className="mt-2 text-sm text-slate-500">{empty}</p>
        </div>
      )}
    </section>
  );
}
