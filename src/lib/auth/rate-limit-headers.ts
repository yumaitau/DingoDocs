/**
 * Better Auth's built-in IP rate limiter responds with HTTP 429 and a
 * non-standard `X-Retry-After` header (omitting RFC 9110 `Retry-After`).
 * Promote `X-Retry-After` to standard `Retry-After` when absent so clients
 * can distinguish short IP rate-limit cooldowns from the 900s account lockout.
 */
export function withStandardRetryAfter(response: Response): Response {
  if (response.status !== 429 || response.headers.has("retry-after")) {
    return response;
  }
  const raw = response.headers.get("x-retry-after")?.trim();
  if (!raw || !/^\d+$/.test(raw)) {
    return response;
  }
  const seconds = Math.max(1, Number.parseInt(raw, 10));
  const headers = new Headers(response.headers);
  headers.set("retry-after", String(seconds));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
