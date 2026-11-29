import { afterEach, describe, expect, it } from "vitest";
import { DingoDocsApiClient, internalLoopbackOrigin } from "./client";

const originalEnv = { ...process.env };

afterEach(() => {
  process.env = { ...originalEnv };
});

describe("internalLoopbackOrigin", () => {
  it("never forwards to an external or spoofed Host origin", () => {
    expect(internalLoopbackOrigin("https://attacker.example/api/mcp")).toBe(
      "http://127.0.0.1:3000",
    );
    expect(
      internalLoopbackOrigin("http://169.254.169.254/api/mcp", "4000"),
    ).toBe("http://127.0.0.1:4000");
  });

  it("preserves explicit loopback ports", () => {
    expect(internalLoopbackOrigin("http://127.0.0.1:3107/api/mcp")).toBe(
      "http://127.0.0.1:3107",
    );
    expect(internalLoopbackOrigin("http://localhost:3005/api/mcp")).toBe(
      "http://127.0.0.1:3005",
    );
  });

  it("ignores non-numeric PORT values", () => {
    expect(internalLoopbackOrigin("https://app.example/api/mcp", "bad")).toBe(
      "http://127.0.0.1:3000",
    );
  });
});

describe("DingoDocsApiClient.fromEnvironment", () => {
  it("accepts either DINGODOCS_URL or DINGODOCS_API_URL", () => {
    delete process.env.DINGODOCS_URL;
    process.env.DINGODOCS_API_URL = "https://dingodocs.example/";
    process.env.DINGODOCS_API_KEY = "dd_pat_test";
    expect(() => DingoDocsApiClient.fromEnvironment()).not.toThrow();
  });
});
