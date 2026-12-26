import { describe, expect, it } from "vitest";
import { isSafeInternalPath, safeInternalPath } from "./internal-path";

describe("internal-path open-redirect guard", () => {
  it("accepts normal internal paths with query strings and fragments", () => {
    expect(isSafeInternalPath("/dashboard")).toBe(true);
    expect(isSafeInternalPath("/engagements/123?tab=findings#top")).toBe(true);
    expect(safeInternalPath("/engagements/123?tab=findings#top")).toBe(
      "/engagements/123?tab=findings#top",
    );
  });

  it("rejects open-redirect and control-character payloads", () => {
    const unsafe = [
      "",
      "https://evil.example.test/phish",
      "//evil.example.test/phish",
      "/\\evil.example.test/phish",
      "/dashboard\r\nSet-Cookie: a=1",
      "/dashboard\0evil",
      "/dashboard\tevil",
      "javascript:alert(1)",
      "dashboard",
      "/foo://bar",
      `/${"a".repeat(2_050)}`,
    ];
    for (const candidate of unsafe) {
      expect(isSafeInternalPath(candidate)).toBe(false);
      expect(safeInternalPath(candidate)).toBe("/dashboard");
    }
  });

  it("respects custom fallback when input is missing or unsafe", () => {
    expect(safeInternalPath(null, "/portal")).toBe("/portal");
    expect(safeInternalPath(undefined, "/portal")).toBe("/portal");
    expect(safeInternalPath("//evil.example.test", "/portal")).toBe("/portal");
  });
});
