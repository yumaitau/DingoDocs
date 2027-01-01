import { StatusPill } from "@/components/ui/status-pill";
import { countLabel } from "@/lib/utils";
import type { DetectionCounts, DetectionSummary } from "./types";

const outcomes = [
  ["missed", "Missed", "danger"],
  ["detected", "Detected", "warning"],
  ["alerted", "Alerted", "warning"],
  ["blocked", "Blocked", "success"],
  ["notTested", "Not tested", "neutral"],
  ["notRecorded", "Not recorded", "neutral"],
] as const;

/**
 * What the client's defenders noticed, in total and by ATT&CK technique. The
 * server counts, with the same rules as the detection block of a report.
 */
export function Detection({ summary }: { summary?: DetectionSummary }) {
  if (!summary) {
    return (
      <p role="status" className="rounded-xl border bg-paper p-5 text-sm">
        The detection figures did not load. Reload the page.
      </p>
    );
  }
  const { entries, techniques, withoutTechnique, unusedTimes } = summary;
  if (!entries) {
    return (
      <section
        aria-label="Detection outcomes"
        className="rounded-xl border border-dashed bg-[var(--mist)] px-4 py-8 text-center"
      >
        <h3 className="text-sm font-semibold">No log entries to count yet</h3>
        <p className="mx-auto mt-1 max-w-prose text-sm text-slate-600">
          Add entries under Log. Set the detection outcome and the ATT&amp;CK
          IDs of each one to see here what the client&apos;s defenders noticed.
        </p>
      </section>
    );
  }
  const noticed =
    summary.outcomes.detected +
    summary.outcomes.alerted +
    summary.outcomes.blocked;
  return (
    <>
      <section
        aria-label="Detection outcomes"
        className="rounded-xl border bg-paper p-5"
      >
        <h3 className="text-sm font-semibold">
          What the client&apos;s defenders noticed
        </h3>
        <p className="mt-1 text-sm text-slate-600">
          Outcomes of all {countLabel(entries, "entry", "entries")} in the log,
          internal ones included.
        </p>
        <dl className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
          {outcomes.map(([key, label]) => (
            <div
              key={key}
              className="flex flex-col-reverse justify-end rounded-lg border bg-[var(--mist)] px-3 py-2"
            >
              <dt className="text-xs font-medium text-slate-600">{label}</dt>
              <dd className="text-xl font-semibold tabular-nums">
                {summary.outcomes[key]}
              </dd>
            </div>
          ))}
        </dl>
        <p className="mt-4 text-sm">
          <span className="font-medium">Median time to detect:</span>{" "}
          {summary.medianSeconds != null
            ? `${summary.medianTime}, based on ${summary.timedEntries} of ${countLabel(noticed, "entry", "entries")} recorded as detected, alerted or blocked.`
            : noticed
              ? "not available. No entry recorded as detected, alerted or blocked has a time."
              : "not available. No entry is recorded as detected, alerted or blocked."}
        </p>
        {unusedTimes ? (
          <p className="mt-1 text-sm text-slate-600">
            {countLabel(unusedTimes, "entry", "entries")} with another outcome{" "}
            {unusedTimes === 1 ? "has" : "have"} a time to detect. The median
            leaves {unusedTimes === 1 ? "it" : "them"} out.
          </p>
        ) : null}
        <p className="mt-3 text-xs text-slate-500">
          Not tested means nobody checked whether the activity was noticed. Not
          recorded means no result was written down. Neither counts as missed.
        </p>
      </section>
      <section
        aria-labelledby="detection-coverage-heading"
        className="overflow-hidden rounded-xl border bg-paper"
      >
        <div className="p-5 pb-3">
          <h3 id="detection-coverage-heading" className="text-sm font-semibold">
            Coverage by ATT&amp;CK technique
          </h3>
          <p className="mt-1 text-sm text-slate-600">
            Techniques with the most missed entries come first. An entry with
            several techniques counts under each of them.
          </p>
        </div>
        <table
          aria-labelledby="detection-coverage-heading"
          className="w-full text-left text-sm"
        >
          <thead className="border-y bg-[var(--mist)] text-xs text-slate-600">
            <tr>
              <th scope="col" className="py-2 pr-2 pl-5 font-medium sm:w-56">
                Technique
              </th>
              <th
                scope="col"
                className="px-2 py-2 text-right font-medium sm:w-20"
              >
                Entries
              </th>
              <th scope="col" className="py-2 pr-5 pl-4 font-medium sm:pl-8">
                Outcomes
              </th>
            </tr>
          </thead>
          <tbody>
            {techniques.map((technique) => (
              <CoverageRow
                key={technique.id}
                {...technique}
                name={technique.id}
              />
            ))}
            {withoutTechnique.entries ? (
              <CoverageRow {...withoutTechnique} name="No technique recorded" />
            ) : null}
          </tbody>
        </table>
      </section>
    </>
  );
}

function CoverageRow({
  name,
  entries,
  outcomes: counts,
}: {
  name: string;
  entries: number;
  outcomes: DetectionCounts;
}) {
  return (
    <tr className="border-b align-top last:border-b-0">
      <th scope="row" className="py-3 pr-2 pl-5 font-medium break-words">
        {name}
      </th>
      <td className="px-2 py-3 text-right tabular-nums">{entries}</td>
      <td className="py-2.5 pr-5 pl-4 sm:pl-8">
        <ul className="flex flex-wrap gap-1.5">
          {outcomes.map(([key, label, tone]) =>
            counts[key] ? (
              <li key={key}>
                <StatusPill tone={tone}>
                  {counts[key]} {label.toLowerCase()}
                </StatusPill>
              </li>
            ) : null,
          )}
        </ul>
      </td>
    </tr>
  );
}
