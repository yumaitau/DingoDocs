// Port of src/test/e2e-origin.test.ts (named *.vitest.ts so Playwright, which
// matches *.test.ts under tests/e2e, never loads it). Run with
//   pnpm exec vitest run --config tests/e2e/support/vitest.config.ts
import { describe, expect, it } from "vitest";
import { approvedE2EBaseURL } from "./e2e-origin";
import { ipRateLimitCooldownSeconds } from "./rate-limit";

describe("approvedE2EBaseURL", () => {
  it("accepts secure deployed origins", () => {
    expect(approvedE2EBaseURL("https://dingodocs.example.com/")).toBe(
      "https://dingodocs.example.com",
    );
  });

  it.each([
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://127.42.0.9:3000",
    "http://[::1]:3000",
  ])("accepts loopback HTTP origin %s", (origin) => {
    expect(approvedE2EBaseURL(origin)).toBe(origin);
  });

  it.each(["http://192.168.1.19:3000", "ftp://dingodocs.example.com"])(
    "rejects unsafe origin %s",
    (origin) => {
      expect(() => approvedE2EBaseURL(origin)).toThrow(
        "must use HTTPS unless it targets a loopback host",
      );
    },
  );
});

// Smoke check that the harness copy behaves like src/test/e2e-rate-limit.ts.
describe("ipRateLimitCooldownSeconds (harness copy)", () => {
  it("waits on short IP windows and never on lockouts", () => {
    expect(ipRateLimitCooldownSeconds(200, {})).toBeNull();
    expect(ipRateLimitCooldownSeconds(429, {})).toBe(60);
    expect(ipRateLimitCooldownSeconds(429, { "Retry-After": "12.2" })).toBe(13);
    expect(ipRateLimitCooldownSeconds(429, { "x-retry-after": "0" })).toBe(1);
    expect(
      ipRateLimitCooldownSeconds(429, { "retry-after": "900" }),
    ).toBeNull();
    expect(
      ipRateLimitCooldownSeconds(429, { "retry-after": "soon" }),
    ).toBeNull();
  });
});
