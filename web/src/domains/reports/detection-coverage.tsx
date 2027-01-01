import { Link } from "react-router";
import { countLabel } from "@/lib/utils";

/** How a report's detection section differs from the log. Staff only. */
export type DetectionCoverage = {
  included: number;
  staffOnly: number;
  staffOnlyMissed: number;
  withdrawn: number;
  outdated: boolean;
};

export function DetectionCoverageNotice({
  coverage,
  engagementId,
  canRefresh,
}: {
  coverage: DetectionCoverage;
  /** Left out where the page does not know it. */
  engagementId?: string;
  canRefresh: boolean;
}) {
  const { included, staffOnly, staffOnlyMissed, withdrawn, outdated } =
    coverage;
  return (
    <section
      aria-labelledby="report-detection-heading"
      className="rounded-xl border bg-paper p-5"
    >
      <h2 id="report-detection-heading" className="font-semibold">
        Detection in this report
      </h2>
      <p className="mt-1 text-sm text-slate-600">
        The detection section counts{" "}
        {included
          ? countLabel(included, "log entry", "log entries")
          : "no log entries"}
        . Only entries marked client visible reach the client.
      </p>
      {staffOnly ? (
        <p
          role="status"
          className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900"
        >
          {countLabel(staffOnly, "log entry", "log entries")} on this engagement{" "}
          {staffOnly === 1 ? "is" : "are"} staff only
          {staffOnlyMissed ? `, ${staffOnlyMissed} recorded as missed` : ""}.
          The client&apos;s copy leaves {staffOnly === 1 ? "it" : "them"} out
          and does not say so.
        </p>
      ) : null}
      {withdrawn ? (
        <p className="mt-3 text-sm text-slate-700">
          {countLabel(withdrawn, "counted entry", "counted entries")}{" "}
          {withdrawn === 1 ? "is" : "are"} no longer client visible, so the
          client&apos;s copy leaves {withdrawn === 1 ? "it" : "them"} out.
        </p>
      ) : null}
      {outdated ? (
        <p className="mt-3 text-sm text-slate-700">
          The log changed after this version was written.{" "}
          {canRefresh
            ? "Use Refresh findings on the report page to update the section."
            : "A new revision will include the changes."}
        </p>
      ) : null}
      {engagementId ? (
        <p className="mt-3 text-sm">
          <Link
            to={`/engagements/${encodeURIComponent(engagementId)}?view=timeline`}
            className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline"
          >
            Open the operation log
          </Link>
        </p>
      ) : null}
    </section>
  );
}
