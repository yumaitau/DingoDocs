// OWNED BY findings. Engagement workspace sections exported to the
// engagements page (ARCHITECTURE.md §9.2). Export names are fixed.
import { useQuery } from "@tanstack/react-query";
import { CircleAlert } from "lucide-react";
import { Link } from "react-router";
import { StatusPill } from "@/components/ui/status-pill";
import { api } from "@/lib/api";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import { countLabel } from "@/lib/utils";
import { sectionQueryOptions, severityTone } from "./ui";

export { EvidenceSection } from "./evidence-section";
export { FindingsSection } from "./findings-section";

type QaFinding = {
  id: string;
  identifier: string;
  title: string;
  severity: string;
  status: string;
};

/** Port of EngagementQaSection (src/features/engagements/engagement-panels.tsx). */
export function EngagementQaSection({ engagementId }: WorkspaceSectionProps) {
  const encodedEngagementId = encodeURIComponent(engagementId);
  const { data } = useQuery({
    ...sectionQueryOptions,
    queryKey: ["findings", "engagement", engagementId, "qa"],
    queryFn: () =>
      api<{ findings: QaFinding[] }>(
        `/api/app/findings/engagements/${encodedEngagementId}/qa`,
      ),
  });
  if (!data) return null;
  const rows = data.findings;
  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3 rounded-xl border bg-paper p-5">
        <div>
          <h2 className="text-base font-semibold">QA</h2>
          <p className="mt-1 text-sm text-slate-500">
            Findings in review, changes requested, peer review, or QA approval.
          </p>
        </div>
        <StatusPill tone="info">
          {countLabel(rows.length, "finding")}
        </StatusPill>
      </header>
      <section className="overflow-hidden rounded-xl border bg-paper">
        {rows.length ? (
          rows.map((finding) => (
            <article
              key={finding.id}
              className="flex flex-wrap items-start justify-between gap-3 border-b p-4 last:border-b-0"
            >
              <div>
                <h3 className="font-medium">
                  <Link
                    to={`/engagements/${encodedEngagementId}?view=findings&finding=${encodeURIComponent(finding.id)}`}
                    className="hover:underline"
                  >
                    {finding.identifier}
                  </Link>
                </h3>
                <p className="mt-1 text-sm text-slate-600">{finding.title}</p>
              </div>
              <div className="flex gap-2">
                <StatusPill tone={severityTone(finding.severity)}>
                  {finding.severity}
                </StatusPill>
                <StatusPill tone="info">
                  {finding.status.replaceAll("_", " ")}
                </StatusPill>
              </div>
            </article>
          ))
        ) : (
          <div className="p-10 text-center">
            <CircleAlert className="mx-auto size-5 text-slate-400" />
            <p className="mt-2 text-sm text-slate-500">
              No findings are in QA review.
            </p>
          </div>
        )}
      </section>
    </div>
  );
}
