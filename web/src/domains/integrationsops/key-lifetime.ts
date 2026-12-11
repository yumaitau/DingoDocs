// Port of src/lib/api/key-lifetime.ts (client-side date bounds for the
// expiry input). The server enforces the same rules in Go.

/** Longest lifetime an API credential may be issued with. */
export const maxApiKeyLifetimeDays = 365;
/** Lifetime used when the caller does not choose an expiry. */
export const defaultApiKeyLifetimeDays = 90;

const dayMs = 86_400_000;

/** UTC date bounds and default for an expiry date input. */
export function apiKeyDateBounds(now = new Date()) {
  const day = (offset: number) =>
    new Date(now.getTime() + offset * dayMs).toISOString().slice(0, 10);
  return {
    min: day(0),
    max: day(maxApiKeyLifetimeDays),
    defaultValue: day(defaultApiKeyLifetimeDays),
  };
}
