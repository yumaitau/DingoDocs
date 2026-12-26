import { describe, expect, it } from "vitest";
import { label } from "./layout-editor";
import { osaiFileStem, osaiReadiness, safeReportImage } from "./lib";

// Client-side ports of src/lib/reports/layout.test.ts (the editor runs
// osaiReadiness/safeReportImage in the browser; Go tests cover the server).
describe("report layout client helpers", () => {
  it("uses the required filename without allowing path or header injection", () => {
    expect(osaiFileStem(" os-123456 ")).toBe("OSAI-OS-123456-Exam-Report");
    for (const value of ["../123", "OS-12345\r\nattachment", "OS-XXXXX"])
      expect(() => osaiFileStem(value)).toThrow();
  });

  it("rejects remote images, executable markup and oversized images", () => {
    for (const uri of [
      "https://internal/image.png",
      "data:image/svg+xml;base64,PHN2Zz4=",
      "javascript:alert(1)",
      "data:image/png;base64,/9j/AAAA",
      "data:image/jpeg;base64,iVBORw0KGgoAAAA",
      "data:image/png;base64,iVBORw0KGgo" + "A".repeat(9_000_000),
    ])
      expect(safeReportImage(uri)).toBeUndefined();
    expect(safeReportImage("data:image/png;base64,iVBORw0KGgoAAAA")).toBe(
      "data:image/png;base64,iVBORw0KGgoAAAA",
    );
    expect(safeReportImage("data:image/jpeg;base64,/9j/4AAQ")).toBe(
      "data:image/jpeg;base64,/9j/4AAQ",
    );
  });

  it("reports OSAI readiness issues with the exact texts the e2e expects", () => {
    const sections = Array.from({ length: 8 }, (_, i) => ({
      id: `s${i}`,
      type: "image",
    }));
    expect(osaiReadiness(sections, "OS-123456")).toEqual([
      "8 screenshot blocks need evidence images.",
      "Add commands, queries, prompts, scripts and console output as selectable text.",
    ]);
    expect(osaiReadiness([], "")[0]).toBe(
      "Enter a valid OSID before downloading the exam PDF.",
    );
  });

  it("labels palette blocks as the acceptance tests select them", () => {
    expect(
      ["prose", "code", "image", "page_break", "table_of_contents"].map(label),
    ).toEqual([
      "Text",
      "Commands / code",
      "Screenshot",
      "page break",
      "table of contents",
    ]);
  });
});
