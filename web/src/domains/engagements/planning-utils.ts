// Pure helpers from src/app/(app)/schedule/page.tsx and tasks/page.tsx.

export function parseMonth(value?: string) {
  if (!value || !/^\d{4}-\d{2}$/.test(value)) return null;
  const [year, month] = value.split("-").map(Number);
  if (month! < 1 || month! > 12) return null;
  return new Date(Date.UTC(year!, month! - 1, 1));
}

export function startOfMonth(date: Date) {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1));
}

export function endOfMonth(date: Date) {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0));
}

export function startOfWeek(date: Date) {
  const day = date.getUTCDay();
  const offset = day === 0 ? -6 : 1 - day;
  const next = new Date(date);
  next.setUTCDate(date.getUTCDate() + offset);
  return next;
}

export function endOfWeek(date: Date) {
  const start = startOfWeek(date);
  const next = new Date(start);
  next.setUTCDate(start.getUTCDate() + 6);
  return next;
}

export function eachDay(start: Date, end: Date) {
  const days: Date[] = [];
  const cursor = new Date(start);
  while (cursor <= end) {
    days.push(new Date(cursor));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return days;
}

export function chunk<T>(items: T[], size: number) {
  if (size <= 0) return [];
  const groups: T[][] = [];
  for (let index = 0; index < items.length; index += size)
    groups.push(items.slice(index, index + size));
  return groups;
}

export function shiftMonth(date: Date, delta: number) {
  return new Date(
    Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + delta, 1),
  );
}

export function isoMonth(date: Date) {
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}`;
}

export function isoDate(date: Date) {
  return date.toISOString().slice(0, 10);
}

export function formatDay(date: Date) {
  return date.toLocaleString("en-AU", {
    day: "numeric",
    month: "short",
    timeZone: "UTC",
  });
}

export function monthHeading(date: Date) {
  return date.toLocaleString("en-AU", {
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });
}

export function coversDay(
  startDate: string | null,
  endDate: string | null,
  day: string,
) {
  if (!startDate && !endDate) return false;
  const start = startDate ?? endDate!;
  const end = endDate ?? startDate!;
  return start <= day && day <= end;
}

export function overlapsWeek(
  startDate: string | null,
  endDate: string | null,
  weekStart: Date,
  weekEnd: Date,
) {
  if (!startDate && !endDate) return false;
  const start = startDate ?? endDate!;
  const end = endDate ?? startDate!;
  return start <= isoDate(weekEnd) && end >= isoDate(weekStart);
}

export function capacityWeeks(
  days: Date[],
  rows: Array<{ startDate: string | null; endDate: string | null }>,
) {
  return chunk(days, 7).map((week) => {
    const start = week[0]!;
    const end = week[week.length - 1]!;
    return {
      label: `${formatDay(start)} - ${formatDay(end)}`,
      count: rows.filter((row) =>
        overlapsWeek(row.startDate, row.endDate, start, end),
      ).length,
    };
  });
}

export function toQuery(filters: Record<string, unknown>) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value === undefined || value === null || value === "") continue;
    params.set(key, String(value));
  }
  return params.toString();
}
