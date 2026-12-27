// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { revealInScroller } from "./scroll";

function box(left: number, top: number, width: number, height: number) {
  const element = document.createElement("div");
  element.getBoundingClientRect = () => new DOMRect(left, top, width, height);
  return element;
}

// jsdom has no layout, so DOMRect only needs the fields the helper reads.
globalThis.DOMRect ??= class {
  constructor(
    public x: number,
    public y: number,
    public width: number,
    public height: number,
  ) {}
  get left() {
    return this.x;
  }
  get top() {
    return this.y;
  }
  get right() {
    return this.x + this.width;
  }
  get bottom() {
    return this.y + this.height;
  }
} as unknown as typeof DOMRect;

describe("revealInScroller", () => {
  it("centres a child that is outside the container", () => {
    const row = box(0, 0, 390, 40);
    revealInScroller(row, box(900, 0, 90, 40));
    expect(row.scrollLeft).toBe(750);
    expect(row.scrollTop).toBe(0);

    const list = box(0, 100, 200, 400);
    revealInScroller(list, box(0, 700, 200, 40));
    expect(list.scrollTop).toBe(420);
  });

  it("does not move when the child is already visible", () => {
    const row = box(0, 0, 390, 40);
    revealInScroller(row, box(100, 0, 90, 40));
    expect([row.scrollLeft, row.scrollTop]).toEqual([0, 0]);
  });
});
