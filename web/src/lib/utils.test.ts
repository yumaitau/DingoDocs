import { describe, expect, it } from "vitest";
import { countLabel } from "./utils";

describe("countLabel", () => {
  it("uses the singular for exactly one", () => {
    expect(countLabel(0, "task")).toBe("0 tasks");
    expect(countLabel(1, "task")).toBe("1 task");
    expect(countLabel(2, "task")).toBe("2 tasks");
    expect(countLabel(1, "entry", "entries")).toBe("1 entry");
    expect(countLabel(3, "entry", "entries")).toBe("3 entries");
  });
});
