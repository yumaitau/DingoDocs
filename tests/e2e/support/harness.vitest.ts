// Port of src/test/e2e-origin.test.ts (named *.vitest.ts so Playwright, which
// matches *.test.ts under tests/e2e, never loads it). Run with
//   pnpm exec vitest run --config tests/e2e/support/vitest.config.ts
import { describe, expect, it } from "vitest";
import { approvedE2EBaseURL } from "./e2e-origin";
import { dotenvForGoServer, goWebServer } from "./go-server";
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

// `pnpm dev` (Next) loaded .env files itself; the Go server does not, so the
// Playwright webServer passes them through (go-server.ts).
describe("dotenvForGoServer", () => {
  const files: Record<string, string> = {
    "/repo/.env.local": "DATABASE_URL=postgres://local/x_e2e\nONLY_LOCAL=1\n",
    "/repo/.env": [
      "DATABASE_URL=postgres://base/x_e2e",
      "BETTER_AUTH_SECRET='from env file'",
      "EXPORTED=file",
      'export QUOTED="a\\nb"',
      "",
    ].join("\n"),
  };
  const read = (path: string) => {
    if (!(path in files)) throw new Error("ENOENT");
    return files[path];
  };

  it("loads Next's development files, first file wins, shell wins", () => {
    expect(dotenvForGoServer("/repo", { EXPORTED: "shell" }, read)).toEqual({
      DATABASE_URL: "postgres://local/x_e2e",
      ONLY_LOCAL: "1",
      BETTER_AUTH_SECRET: "from env file",
      QUOTED: "a\nb",
    });
  });

  it("returns nothing without .env files", () => {
    expect(dotenvForGoServer("/empty", {}, read)).toEqual({});
  });

  it("keeps HOSTNAME and PORT from the harness", () => {
    files["/repo/.env"] += "PORT=9999\nHOSTNAME=0.0.0.0\n";
    const server = goWebServer("3123", "http://127.0.0.1:3123");
    expect(server.env.PORT).toBe("3123");
    expect(server.env.HOSTNAME).toBe("127.0.0.1");
  });
});
