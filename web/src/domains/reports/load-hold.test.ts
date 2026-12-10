import { afterEach, describe, expect, it, vi } from "vitest";
import {
  isReportPagePath,
  releaseReportLoadHold,
  startReportLoadHold,
} from "./load-hold";

function setReadyState(value: DocumentReadyState) {
  Object.defineProperty(document, "readyState", {
    configurable: true,
    get: () => value,
  });
}

describe("report page load hold", () => {
  afterEach(() => {
    releaseReportLoadHold();
    vi.useRealTimers();
    window.history.replaceState(null, "", "/");
    setReadyState("complete");
  });

  it("matches only the report workspace route", () => {
    expect(isReportPagePath("/reports/abc")).toBe(true);
    expect(isReportPagePath("/reports/abc/")).toBe(true);
    for (const path of ["/reports", "/reports/abc/edit", "/templates/abc"])
      expect(isReportPagePath(path)).toBe(false);
  });

  it("holds load with a hidden open iframe until released", () => {
    window.history.replaceState(null, "", "/reports/abc");
    setReadyState("loading");
    startReportLoadHold();
    const frame = document.querySelector("iframe");
    expect(frame).not.toBeNull();
    expect(frame!.hidden).toBe(true);
    expect(frame!.getAttribute("aria-hidden")).toBe("true");
    startReportLoadHold();
    expect(document.querySelectorAll("iframe")).toHaveLength(1);
    releaseReportLoadHold();
    expect(document.querySelector("iframe")).toBeNull();
  });

  it("never holds after load, off the report route, and always times out", () => {
    window.history.replaceState(null, "", "/reports/abc");
    setReadyState("complete");
    startReportLoadHold();
    expect(document.querySelector("iframe")).toBeNull();

    setReadyState("loading");
    window.history.replaceState(null, "", "/dashboard");
    startReportLoadHold();
    expect(document.querySelector("iframe")).toBeNull();

    vi.useFakeTimers();
    window.history.replaceState(null, "", "/reports/abc");
    startReportLoadHold(1_000);
    expect(document.querySelector("iframe")).not.toBeNull();
    vi.advanceTimersByTime(1_000);
    expect(document.querySelector("iframe")).toBeNull();

    startReportLoadHold(10_000);
    window.history.replaceState(null, "", "/sign-in");
    vi.advanceTimersByTime(100);
    expect(document.querySelector("iframe")).toBeNull();
  });
});
