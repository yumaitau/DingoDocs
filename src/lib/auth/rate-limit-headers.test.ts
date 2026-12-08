import { describe, expect, it } from "vitest";
import { withStandardRetryAfter } from "./rate-limit-headers";

describe("withStandardRetryAfter", () => {
  it("copies X-Retry-After into standard Retry-After on 429 responses", async () => {
    const original = new Response(
      JSON.stringify({ message: "Too many requests. Please try again later." }),
      {
        status: 429,
        statusText: "Too Many Requests",
        headers: {
          "content-type": "application/json",
          "x-retry-after": "42",
        },
      },
    );

    const normalized = withStandardRetryAfter(original);
    expect(normalized.status).toBe(429);
    expect(normalized.headers.get("retry-after")).toBe("42");
    expect(normalized.headers.get("x-retry-after")).toBe("42");
    expect(await normalized.json()).toEqual({
      message: "Too many requests. Please try again later.",
    });
  });

  it("clamps a zero X-Retry-After value to 1 second", () => {
    const original = new Response(null, {
      status: 429,
      headers: { "x-retry-after": "0" },
    });

    const normalized = withStandardRetryAfter(original);
    expect(normalized.headers.get("retry-after")).toBe("1");
  });

  it("preserves an existing Retry-After header such as the 900s account lockout", () => {
    const original = new Response(null, {
      status: 429,
      headers: {
        "retry-after": "900",
        "x-retry-after": "60",
      },
    });

    const normalized = withStandardRetryAfter(original);
    expect(normalized).toBe(original);
    expect(normalized.headers.get("retry-after")).toBe("900");
  });

  it("leaves non-429 responses and malformed headers untouched", () => {
    const ok = new Response("ok", {
      status: 200,
      headers: { "x-retry-after": "30" },
    });
    expect(withStandardRetryAfter(ok)).toBe(ok);

    const missing = new Response(null, { status: 429 });
    expect(withStandardRetryAfter(missing)).toBe(missing);

    const malformed = new Response(null, {
      status: 429,
      headers: { "x-retry-after": "invalid" },
    });
    expect(withStandardRetryAfter(malformed)).toBe(malformed);
  });
});
