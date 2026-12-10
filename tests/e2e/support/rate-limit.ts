// Copy of src/test/e2e-rate-limit.ts (owned by auth-core; its unit tests
// live in src/test/e2e-rate-limit.test.ts and are ported by auth-core). The
// e2e harness keeps its own copy so it no longer imports src/, which the Go
// rewrite removes. Keep the two in sync until src/ is deleted.
const MAX_IP_RATE_LIMIT_COOLDOWN_SECONDS = 60;

function headerValue(
  headers: Record<string, string | undefined>,
  name: string,
): string | undefined {
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) return value;
  }
  return undefined;
}

/**
 * Returns the cooldown in seconds to wait when an authentication endpoint hits
 * Better Auth's short IP rate-limit window (<= 60s), or `null` for non-429
 * responses and per-account lockouts (e.g. `Retry-After: 900`).
 */
export function ipRateLimitCooldownSeconds(
  status: number,
  headers: Record<string, string | undefined>,
): number | null {
  if (status !== 429) return null;
  const raw =
    headerValue(headers, "retry-after") ??
    headerValue(headers, "x-retry-after");
  if (raw === undefined) return MAX_IP_RATE_LIMIT_COOLDOWN_SECONDS;
  const trimmed = raw.trim();
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) return null;
  const seconds = Number(trimmed);
  if (
    !Number.isFinite(seconds) ||
    seconds < 0 ||
    seconds > MAX_IP_RATE_LIMIT_COOLDOWN_SECONDS
  ) {
    return null;
  }
  return Math.max(1, Math.ceil(seconds));
}
