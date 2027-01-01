import { formatDateTime } from "./format";

export type PortalCleanupItem = {
  id: string;
  kind: string;
  host: string;
  description: string;
  placedAt: string;
  status: string;
  removedBy: string | null;
  removedAt: string | null;
  verifiedBy: string | null;
  verifiedAt: string | null;
};

const words = (value: string) => {
  const text = value.replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
};

/** Read-only list of what the assessment team shared about its cleanup. */
export function PortalCleanup({
  items,
  timeZone,
}: {
  items: PortalCleanupItem[];
  timeZone: string;
}) {
  const inPlace = items.filter((item) => item.status === "left_in_place");
  const done = (action: string, at: string | null, by: string | null) =>
    at || by
      ? `${action}${at ? ` ${formatDateTime(at, timeZone)}` : ""}${by ? ` by ${by}` : ""}`
      : `${action}, who and when not recorded`;
  return (
    <section
      aria-labelledby="portal-cleanup-heading"
      className="rounded-xl border bg-paper"
    >
      <div className="p-5">
        <h2 id="portal-cleanup-heading" className="font-semibold">
          Cleanup after testing
        </h2>
        <p className="mt-1 text-sm text-slate-600">
          What the assessment team has shared about files, accounts and changes
          the test put in your systems. {inPlace.length} of {items.length}{" "}
          listed {items.length === 1 ? "item" : "items"} marked as still in
          place.
        </p>
      </div>
      <ul className="divide-y border-t">
        {items.map((item) => (
          <li key={item.id} className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <p className="wrap-anywhere min-w-0 font-medium">
                {words(item.kind)} on {item.host}
              </p>
              <span
                className={`rounded-md px-2 py-1 text-xs font-medium ${
                  item.status === "left_in_place"
                    ? "bg-amber-50 text-amber-900"
                    : item.status === "verified_removed"
                      ? "bg-emerald-50 text-emerald-800"
                      : "bg-slate-100 text-slate-700"
                }`}
              >
                {words(item.status)}
              </span>
            </div>
            <p className="wrap-anywhere mt-2 whitespace-pre-wrap text-sm text-slate-700">
              {item.description}
            </p>
            <p className="wrap-anywhere mt-2 text-xs text-slate-600">
              Put in place {formatDateTime(item.placedAt, timeZone)}
              {item.status !== "left_in_place"
                ? ` · ${done("Removed", item.removedAt, item.removedBy)}`
                : ""}
              {item.status === "verified_removed"
                ? ` · ${done("Verified", item.verifiedAt, item.verifiedBy)}`
                : ""}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}
