import { describe, expect, it } from "vitest";
import { ipRateLimitCooldownSeconds } from "./e2e-rate-limit";

describe("ipRateLimitCooldownSeconds", () => {
  it("returns null for non-429 responses", () => {
    expect(ipRateLimitCooldownSeconds(200, {})).toBeNull();
    expect(ipRateLimitCooldownSeconds(401, { "retry-after": "30" })).toBeNull();
    expect(ipRateLimitCooldownSeconds(403, {})).toBeNull();
  });

  it("never treats the 900s account lockout as an IP rate-limit cooldown", () => {
    expect(
      ipRateLimitCooldownSeconds(429, { "retry-after": "900" }),
    ).toBeNull();
    expect(
      ipRateLimitCooldownSeconds(429, {
        "retry-after": "900",
        "x-retry-after": "30",
      }),
    ).toBeNull();
  });

  it("reads standard Retry-After and falls back to Better Auth X-Retry-After", () => {
    expect(ipRateLimitCooldownSeconds(429, { "retry-after": "42" })).toBe(42);
    expect(ipRateLimitCooldownSeconds(429, { "x-retry-after": "37" })).toBe(37);
    expect(ipRateLimitCooldownSeconds(429, { "X-Retry-After": "15" })).toBe(15);
    expect(ipRateLimitCooldownSeconds(429, { "x-retry-after": "0" })).toBe(1);
  });

  it("defaults to 60s when both retry headers are omitted on a 429", () => {
    expect(ipRateLimitCooldownSeconds(429, {})).toBe(60);
  });

  it("rejects malformed or out-of-range header values", () => {
    expect(ipRateLimitCooldownSeconds(429, { "retry-after": "" })).toBeNull();
    expect(
      ipRateLimitCooldownSeconds(429, { "retry-after": "invalid" }),
    ).toBeNull();
    expect(ipRateLimitCooldownSeconds(429, { "retry-after": "-5" })).toBeNull();
    expect(ipRateLimitCooldownSeconds(429, { "retry-after": "61" })).toBeNull();
  });
});
