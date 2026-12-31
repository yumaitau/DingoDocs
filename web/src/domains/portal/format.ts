// Port of formatDateTime (src/lib/time-zone.ts) and helpers the portal
// pages used. Same Intl options, so rendered text is identical.

export function formatDateTime(
  value: Date | string | null | undefined,
  timeZone: string,
) {
  if (!value) return "Not set";
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return "Not set";
  try {
    return new Intl.DateTimeFormat("en-AU", {
      day: "numeric",
      month: "short",
      year: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZone,
      timeZoneName: "short",
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

/** `status.replaceAll("_", " ")` used throughout the portal UI. */
export function humanise(value: string) {
  return value.replaceAll("_", " ");
}

/** Latest remediation per finding (createdAt ascending, last wins). */
export function latestRemediation(
  updates: Array<{ findingId: string; status: string; createdAt: string }>,
) {
  const latest = new Map<string, string>();
  const timestamp = (value: string) => {
    const ms = new Date(value).getTime();
    return Number.isNaN(ms) ? 0 : ms;
  };
  for (const update of [...updates].sort(
    (a, b) => timestamp(a.createdAt) - timestamp(b.createdAt),
  ))
    latest.set(update.findingId, update.status);
  return latest;
}
