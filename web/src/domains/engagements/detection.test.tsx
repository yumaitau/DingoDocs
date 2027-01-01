import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { Detection } from "./detection";
import type { DetectionCounts, DetectionSummary } from "./types";

afterEach(cleanup);

const counts = (extra: Partial<DetectionCounts> = {}): DetectionCounts => ({
  missed: 0,
  detected: 0,
  alerted: 0,
  blocked: 0,
  notTested: 0,
  notRecorded: 0,
  ...extra,
});
const summary: DetectionSummary = {
  entries: 6,
  outcomes: counts({ missed: 2, alerted: 1, blocked: 1, notRecorded: 2 }),
  medianSeconds: 570,
  medianTime: "9 min 30 s",
  timedEntries: 1,
  unusedTimes: 1,
  techniques: [
    { id: "T1558.003", entries: 2, outcomes: counts({ missed: 2 }) },
    { id: "T1059", entries: 2, outcomes: counts({ alerted: 1, blocked: 1 }) },
  ],
  withoutTechnique: { entries: 2, outcomes: counts({ notRecorded: 2 }) },
};

describe("Detection", () => {
  it("shows every outcome as its own figure and the base of the median", () => {
    render(<Detection summary={summary} />);
    const figures = screen.getByRole("region", { name: "Detection outcomes" });
    for (const [label, value] of [
      ["Missed", "2"],
      ["Detected", "0"],
      ["Alerted", "1"],
      ["Blocked", "1"],
      ["Not tested", "0"],
      ["Not recorded", "2"],
    ]) {
      const term = within(figures)
        .getAllByRole("term")
        .find((item) => item.textContent === label);
      expect(term?.parentElement?.querySelector("dd")).toHaveTextContent(
        value!,
      );
    }
    expect(figures).toHaveTextContent(
      "9 min 30 s, based on 1 of 2 entries recorded as detected, alerted or blocked.",
    );
    expect(figures).toHaveTextContent(
      "1 entry with another outcome has a time to detect. The median leaves it out.",
    );
    expect(figures).toHaveTextContent("Neither counts as missed.");
    expect(document.body.textContent).not.toContain("%");
  });

  it("lists techniques in the server's order, in words, with the unnamed last", () => {
    render(<Detection summary={summary} />);
    const table = screen.getByRole("table", {
      name: "Coverage by ATT&CK technique",
    });
    expect(
      within(table)
        .getAllByRole("row")
        .slice(1)
        .map((row) => [
          within(row).getByRole("rowheader").textContent,
          within(row).getAllByRole("cell")[0]!.textContent,
          within(row)
            .getAllByRole("listitem")
            .map((item) => item.textContent),
        ]),
    ).toEqual([
      ["T1558.003", "2", ["2 missed"]],
      ["T1059", "2", ["1 alerted", "1 blocked"]],
      ["No technique recorded", "2", ["2 not recorded"]],
    ]);
  });

  it("gives no median without a time", () => {
    const { rerender } = render(
      <Detection
        summary={{ ...summary, medianSeconds: null, medianTime: "" }}
      />,
    );
    expect(
      screen.getByText(/No entry recorded as detected, alerted or blocked has/),
    ).toBeVisible();
    rerender(
      <Detection
        summary={{
          ...summary,
          medianSeconds: null,
          outcomes: counts({ missed: 6 }),
        }}
      />,
    );
    expect(
      screen.getByText(/No entry is recorded as detected, alerted or blocked/),
    ).toBeVisible();
    // Zero seconds is a time.
    rerender(
      <Detection
        summary={{ ...summary, medianSeconds: 0, medianTime: "0 s" }}
      />,
    );
    expect(screen.getByText(/0 s, based on 1 of 2 entries/)).toBeVisible();
  });

  it("explains an empty log and a missing answer without figures", () => {
    const { rerender } = render(
      <Detection
        summary={{
          ...summary,
          entries: 0,
          outcomes: counts(),
          techniques: [],
          withoutTechnique: { entries: 0, outcomes: counts() },
        }}
      />,
    );
    expect(
      screen.getByRole("heading", { name: "No log entries to count yet" }),
    ).toBeVisible();
    expect(screen.queryByRole("table")).toBeNull();
    rerender(<Detection />);
    expect(screen.getByRole("status")).toHaveTextContent("did not load");
  });
});
