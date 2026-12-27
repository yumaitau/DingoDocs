import { describe, expect, it } from "vitest";
import { qrCode } from "./qr-code";

const drawn = (text: string) =>
  qrCode(text)!.map((row) => row.map((dark) => (dark ? "#" : ".")).join(""));

/** A short fingerprint, so the larger patterns do not fill this file. */
function fnv1a(text: string) {
  let hash = 0x811c9dc5;
  for (const char of text)
    hash = Math.imul(hash ^ char.charCodeAt(0), 0x01000193) >>> 0;
  return hash;
}

// These patterns were read back with an independent decoder (Apple's Vision
// framework). Any change to them has to be checked with a decoder again.
describe("qrCode", () => {
  it("draws the smallest code", () => {
    expect(drawn("A")).toEqual([
      "#######..###..#######",
      "#.....#.#.###.#.....#",
      "#.###.#...#...#.###.#",
      "#.###.#..#....#.###.#",
      "#.###.#.##..#.#.###.#",
      "#.....#...#.#.#.....#",
      "#######.#.#.#.#######",
      "...........##........",
      "#.#.#.#...##....#..#.",
      "#..###...#....#...##.",
      ".#....#.###.#...#...#",
      "#.#.#....##...#...#..",
      "#.#..##.#.#.#.#.#.#.#",
      "........####.#.#.#.#.",
      "#######....#.###.####",
      "#.....#..#.###.###...",
      "#.###.#.##.#.###.##.#",
      "#.###.#.......#...##.",
      "#.###.#.##..#...#...#",
      "#.....#..##...#...##.",
      "#######.#...#.#.#.###",
    ]);
  });

  it.each([
    [100, 41, 558063927],
    [213, 57, 1833241654],
    [330, 69, 4067495934],
    [660, 97, 4073887305],
  ])("encodes %i bytes in %i modules", (length, size, hash) => {
    const rows = drawn("z9".repeat(length).slice(0, length));
    expect(rows).toHaveLength(size);
    expect(fnv1a(rows.join("\n"))).toBe(hash);
  });

  it("returns null for text that does not fit", () => {
    expect(qrCode("x".repeat(700))).toBeNull();
  });
});
