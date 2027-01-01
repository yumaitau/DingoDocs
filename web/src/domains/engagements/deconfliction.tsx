import { Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { countLabel } from "@/lib/utils";
import type { TimelineEvent } from "./types";
import { formatDateTime, RecordList } from "./ui";

const order = { outside: 0, not_checked: 1, within: 2 } as const;

/**
 * Entries that do not match the approved rules of engagement, and entries
 * that could not be compared. The server does the comparison, so the log, this
 * list and the CSV always agree.
 */
export function Deconfliction({
  timeline,
  engagementId,
  timeZone,
  operatorOf,
}: {
  timeline: TimelineEvent[];
  engagementId: string;
  timeZone: string;
  operatorOf: (entry: TimelineEvent) => string;
}) {
  const resultOf = (entry: TimelineEvent) =>
    entry.rulesCheck?.result ?? "not_checked";
  const count = (result: keyof typeof order) =>
    timeline.filter((entry) => resultOf(entry) === result).length;
  const listed = timeline
    .filter((entry) => resultOf(entry) !== "within")
    .sort((a, b) => order[resultOf(a)] - order[resultOf(b)]);
  return (
    <>
      <section
        aria-label="Comparison with the rules of engagement"
        className="rounded-xl border bg-paper p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1 basis-64">
            <h3 className="text-sm font-semibold">
              Compared with the rules of engagement
            </h3>
            <p className="mt-1 text-sm text-slate-600">
              Each entry is compared with the source addresses and permitted
              times of the rules approved at the time. An entry that could not
              be compared is listed as not checked.
            </p>
          </div>
          {timeline.length ? (
            <Button asChild size="sm" variant="secondary">
              <a
                href={`/api/app/engagements/engagements/${encodeURIComponent(engagementId)}/deconfliction.csv`}
              >
                <Download className="size-4" />
                Download deconfliction CSV
              </a>
            </Button>
          ) : null}
        </div>
        {timeline.length ? (
          <div className="mt-3 flex flex-wrap gap-2">
            <StatusPill tone={count("outside") ? "danger" : "neutral"}>
              {count("outside")} outside the rules
            </StatusPill>
            <StatusPill tone={count("not_checked") ? "warning" : "neutral"}>
              {count("not_checked")} not checked
            </StatusPill>
            <StatusPill>{count("within")} within the rules</StatusPill>
          </div>
        ) : null}
        <p className="mt-3 text-xs text-slate-500">
          The CSV holds every entry with its result, for the client&apos;s
          defenders. It leaves out descriptions, commands, output, notes and
          file names.
        </p>
      </section>
      <RecordList
        empty={
          timeline.length
            ? `All ${countLabel(timeline.length, "event")} were compared and are within the rules.`
            : "No timeline events to compare."
        }
      >
        {listed.map((entry) => (
          <article key={entry.id} className="border-b p-4 last:border-b-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-medium">{entry.phase}</h3>
                {resultOf(entry) === "outside" ? (
                  <StatusPill tone="danger">outside the rules</StatusPill>
                ) : (
                  <StatusPill tone="warning">not checked</StatusPill>
                )}
              </div>
              <time className="text-xs text-slate-500">
                {formatDateTime(entry.occurredAt, timeZone)}
                {entry.endedAt
                  ? ` to ${formatDateTime(entry.endedAt, timeZone)}`
                  : ""}
              </time>
            </div>
            <p className="mt-1 font-mono text-xs text-slate-500 wrap-anywhere">
              {[
                operatorOf(entry),
                entry.tool ? `tool: ${entry.tool}` : "",
                `${entry.sourceHost || "no source recorded"} -> ${entry.destinationHost || "no destination recorded"}`,
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
            <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
              <Check
                label="Source"
                state={
                  { listed: "Listed", unlisted: "Not listed", not_checked: "" }[
                    entry.rulesCheck?.source ?? "not_checked"
                  ]
                }
                reason={entry.rulesCheck?.sourceReason}
              />
              <Check
                label="Time"
                state={
                  {
                    within: "Within permitted times",
                    outside: "Outside permitted times",
                    not_checked: "",
                  }[entry.rulesCheck?.time ?? "not_checked"]
                }
                reason={entry.rulesCheck?.timeReason}
              />
            </dl>
            {entry.rulesCheck?.rulesVersion ? (
              <p className="mt-2 text-xs text-slate-500">
                Rules of engagement version {entry.rulesCheck.rulesVersion}
                {entry.rulesCheck.approvedLater
                  ? ", approved after this activity"
                  : ""}
              </p>
            ) : null}
          </article>
        ))}
      </RecordList>
    </>
  );
}

function Check({
  label,
  state,
  reason,
}: {
  label: string;
  state: string;
  reason?: string;
}) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd className="text-slate-700 wrap-anywhere">
        <span className="font-medium">{state || "Not checked"}.</span> {reason}
      </dd>
    </div>
  );
}
