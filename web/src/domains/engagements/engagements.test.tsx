import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { AttackChain, groupByTechnique } from "./attack-chain";
import {
  capacityWeeks,
  chunk,
  coversDay,
  eachDay,
  endOfMonth,
  endOfWeek,
  isoMonth,
  monthHeading,
  parseMonth,
  shiftMonth,
  startOfMonth,
  startOfWeek,
  toQuery,
} from "./planning-utils";
import { slug, tabs } from "./engagement-page";
import { titleCase } from "./task-board";
import { formatDateTime } from "./ui";

describe("schedule month navigation", () => {
  it("parses months and shifts across year boundaries", () => {
    const jan = parseMonth("2026-01")!;
    expect(monthHeading(jan)).toBe("January 2026");
    expect(isoMonth(shiftMonth(jan, -1))).toBe("2025-12");
    expect(isoMonth(shiftMonth(jan, 1))).toBe("2026-02");
    expect(parseMonth("2026-1")).toBeNull();
    expect(parseMonth("2026-00")).toBeNull();
    expect(parseMonth("2026-13")).toBeNull();
    expect(parseMonth(undefined)).toBeNull();
    expect(chunk([1, 2, 3], 0)).toEqual([]);
  });

  it("builds Monday-first week grids and weekly capacity", () => {
    const month = parseMonth("2026-01")!;
    const days = eachDay(
      startOfWeek(startOfMonth(month)),
      endOfWeek(endOfMonth(month)),
    );
    expect(days[0]!.toISOString().slice(0, 10)).toBe("2025-12-29");
    expect(days.length % 7).toBe(0);
    const capacity = capacityWeeks(days, [
      { startDate: "2026-01-05", endDate: "2026-01-14" },
      { startDate: null, endDate: null },
    ]);
    expect(capacity.map((week) => week.count)).toEqual([0, 1, 1, 0, 0]);
    expect(coversDay("2026-01-05", null, "2026-01-05")).toBe(true);
    expect(coversDay(null, null, "2026-01-05")).toBe(false);

    // Partial weeks (< 7 days) must not crash on missing index 6.
    const partial = eachDay(
      new Date(Date.UTC(2026, 0, 5)),
      new Date(Date.UTC(2026, 0, 7)),
    );
    const partialCap = capacityWeeks(partial, [
      { startDate: "2026-01-06", endDate: "2026-01-06" },
    ]);
    expect(partialCap).toHaveLength(1);
    expect(partialCap[0]!.count).toBe(1);
    expect(partialCap[0]!.label).toContain("5 Jan");
    expect(partialCap[0]!.label).toContain("7 Jan");
  });

  it("serialises saved view filters to a query string", () => {
    expect(toQuery({ view: "board", empty: "", none: null })).toBe(
      "view=board",
    );
  });
});

describe("engagement workspace", () => {
  it("keeps the 17 tab slugs used by ?view=", () => {
    expect(tabs).toHaveLength(17);
    expect(tabs.map(slug)).toContain("rules-of-engagement");
    expect(tabs.map(slug)).toContain("time-tracking");
    expect(tabs.map(slug)).toContain("audit-history");
  });

  it("orders ATT&CK techniques by first occurrence", () => {
    const groups = groupByTechnique([
      {
        id: "b",
        phase: "b",
        description: "",
        occurredAt: "2026-01-02T00:00:00Z",
        attackMappings: ["T1190", "T1059"],
      },
      {
        id: "a",
        phase: "a",
        description: "",
        occurredAt: "2026-01-01T00:00:00Z",
        attackMappings: ["T1059"],
      },
    ]);
    expect(groups.map((g) => g.techniqueId)).toEqual(["T1059", "T1190"]);
    expect(groups[0]!.entries.map((e) => e.id)).toEqual(["a", "b"]);
  });

  it("renders the empty attack chain message and the chain image", () => {
    const { rerender } = render(<AttackChain timeline={[]} />);
    expect(
      screen.getByText(/No ATT&CK mappings on timeline events yet/),
    ).toBeInTheDocument();
    rerender(
      <AttackChain
        timeline={[
          {
            id: "a",
            phase: "Recon",
            description: "d",
            occurredAt: "2026-01-01T00:00:00Z",
            attackMappings: ["T1190"],
          },
        ]}
      />,
    );
    expect(
      screen.getByRole("img", { name: "Attack chain by ATT&CK technique" }),
    ).toBeInTheDocument();
  });

  it("title-cases board column headings", () => {
    expect(titleCase("in_progress")).toBe("In Progress");
    expect(titleCase("done")).toBe("Done");
  });

  it("formats invalid dates safely without throwing", () => {
    expect(formatDateTime("not-a-date", "Australia/Sydney")).toBe("Not set");
    expect(formatDateTime(null, "Australia/Sydney")).toBe("Not set");
    expect(formatDateTime("2026-07-01T00:00:00Z", "Invalid/Zone")).toBe(
      "2026-07-01T00:00:00.000Z",
    );
  });

  it("sorts timeline entries deterministically when an occurredAt timestamp is invalid", () => {
    const groups = groupByTechnique([
      {
        id: "valid",
        phase: "Exec",
        description: "",
        occurredAt: "2026-01-02T00:00:00Z",
        attackMappings: ["T1059"],
      },
      {
        id: "invalid",
        phase: "Init",
        description: "",
        occurredAt: "not-a-date",
        attackMappings: ["T1190"],
      },
    ]);
    expect(groups.map((g) => g.techniqueId)).toEqual(["T1190", "T1059"]);
  });
});
