import { Link } from "react-router";
import { countLabel } from "@/lib/utils";

/** How a report's cleanup section differs from the engagement. Staff only. */
export type CleanupCoverage = {
  included: number;
  staffOnly: number;
  staffOnlyInPlace: number;
  withdrawn: number;
  outdated: boolean;
};

export function CleanupCoverageNotice({
  coverage,
  engagementId,
  canRefresh,
}: {
  coverage: CleanupCoverage;
  /** Left out where the page does not know it. */
  engagementId?: string;
  canRefresh: boolean;
}) {
  const { included, staffOnly, staffOnlyInPlace, withdrawn, outdated } =
    coverage;
  return (
    <section
      aria-labelledby="report-cleanup-heading"
      className="rounded-xl border bg-paper p-5"
    >
      <h2 id="report-cleanup-heading" className="font-semibold">
        Cleanup in this report
      </h2>
      <p className="mt-1 text-sm text-slate-600">
        The cleanup section lists{" "}
        {included ? countLabel(included, "item") : "no items"}. Only items
        marked client visible reach the client.
      </p>
      {staffOnly ? (
        <p
          role="status"
          className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900"
        >
          {countLabel(staffOnly, "cleanup item")} on this engagement{" "}
          {staffOnly === 1 ? "is" : "are"} staff only
          {staffOnlyInPlace ? `, ${staffOnlyInPlace} still in place` : ""}. The
          client&apos;s copy leaves {staffOnly === 1 ? "it" : "them"} out and
          does not say so.
        </p>
      ) : null}
      {withdrawn ? (
        <p className="mt-3 text-sm text-slate-700">
          {countLabel(withdrawn, "listed item")}{" "}
          {withdrawn === 1 ? "is" : "are"} no longer client visible, so the
          client&apos;s copy leaves {withdrawn === 1 ? "it" : "them"} out.
        </p>
      ) : null}
      {outdated ? (
        <p className="mt-3 text-sm text-slate-700">
          The record changed after this version was written.{" "}
          {canRefresh
            ? "Use Refresh findings on the report page to update the section."
            : "A new revision will include the changes."}
        </p>
      ) : null}
      {engagementId ? (
        <p className="mt-3 text-sm">
          <Link
            to={`/engagements/${encodeURIComponent(engagementId)}?view=cleanup`}
            className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline"
          >
            Open the cleanup record
          </Link>
        </p>
      ) : null}
    </section>
  );
}
