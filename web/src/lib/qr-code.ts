// A small QR Code encoder (ISO/IEC 18004): byte mode, error correction level
// M, versions 1 to 20. It exists so that an authenticator secret is drawn in
// the page and never handed to an image service or a third-party package.

const maxVersion = 20;
// Per version, from 1: error correction codewords in each block, and blocks.
const eccLength = [
  10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26,
  26,
];
const blockCount = [
  1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
];

const masks: Array<(x: number, y: number) => boolean> = [
  (x, y) => (x + y) % 2 === 0,
  (_x, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

/** Codewords of any kind that fit in a version. */
function rawCodewords(version: number) {
  let modules = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const align = Math.floor(version / 7) + 2;
    modules -= (25 * align - 10) * align - 55;
    if (version >= 7) modules -= 36;
  }
  return Math.floor(modules / 8);
}

const dataCodewords = (version: number) =>
  rawCodewords(version) - eccLength[version - 1] * blockCount[version - 1];

/** Multiplication in GF(2^8) modulo 0x11D. */
function multiply(x: number, y: number) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

/** Reed-Solomon error correction codewords for one block. */
function errorCorrection(data: number[], length: number) {
  const divisor = Array<number>(length).fill(0);
  divisor[length - 1] = 1;
  let root = 1;
  for (let i = 0; i < length; i++) {
    for (let j = 0; j < length; j++)
      divisor[j] = multiply(divisor[j], root) ^ (divisor[j + 1] ?? 0);
    root = multiply(root, 2);
  }
  const result = Array<number>(length).fill(0);
  for (const value of data) {
    const factor = value ^ result.shift()!;
    result.push(0);
    divisor.forEach((d, i) => (result[i] ^= multiply(d, factor)));
  }
  return result;
}

/** The data with its header and padding, split into interleaved blocks. */
function codewords(bytes: Uint8Array, version: number) {
  const capacity = dataCodewords(version);
  const bits: number[] = [];
  const push = (value: number, length: number) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(4, 4); // byte mode
  push(bytes.length, version < 10 ? 8 : 16);
  bytes.forEach((byte) => push(byte, 8));
  push(0, Math.min(4, capacity * 8 - bits.length));
  push(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < capacity * 8; pad ^= 0xec ^ 0x11)
    push(pad, 8);
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8)
    data.push(bits.slice(i, i + 8).reduce((value, bit) => value * 2 + bit, 0));

  const blocks = blockCount[version - 1];
  const ecc = eccLength[version - 1];
  const raw = rawCodewords(version);
  const shortData = Math.floor(raw / blocks) - ecc;
  const shortBlocks = blocks - (raw % blocks);
  const parts: Array<{ data: number[]; ecc: number[] }> = [];
  for (let i = 0, at = 0; i < blocks; i++) {
    const part = data.slice(at, at + shortData + (i < shortBlocks ? 0 : 1));
    at += part.length;
    parts.push({ data: part, ecc: errorCorrection(part, ecc) });
  }
  const out: number[] = [];
  for (let i = 0; i <= shortData; i++)
    for (const part of parts) if (i < part.data.length) out.push(part.data[i]);
  for (let i = 0; i < ecc; i++) for (const part of parts) out.push(part.ecc[i]);
  return out;
}

function alignmentPositions(version: number) {
  if (version === 1) return [];
  const count = Math.floor(version / 7) + 2;
  const step = Math.ceil((version * 4 + 4) / (count * 2 - 2)) * 2;
  const positions = [6];
  for (let at = version * 4 + 10; positions.length < count; at -= step)
    positions.splice(1, 0, at);
  return positions;
}

/** Penalises runs and solid 2x2 areas, which scanners read less reliably. */
function penalty(grid: boolean[][]) {
  const size = grid.length;
  let score = 0;
  for (const at of [
    (a: number, b: number) => grid[a][b],
    (a: number, b: number) => grid[b][a],
  ])
    for (let a = 0; a < size; a++)
      for (let b = 1, run = 1; b <= size; b++) {
        if (b < size && at(a, b) === at(a, b - 1)) run++;
        else {
          if (run >= 5) score += run - 2;
          run = 1;
        }
      }
  let dark = 0;
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++) {
      if (grid[y][x]) dark++;
      const same = (value: boolean | undefined) => value === grid[y][x];
      if (
        same(grid[y][x + 1]) &&
        same(grid[y + 1]?.[x]) &&
        same(grid[y + 1]?.[x + 1])
      )
        score += 3;
    }
  return score + Math.floor(Math.abs(dark / size ** 2 - 0.5) * 20) * 10;
}

/**
 * Encodes text as rows of modules, true for dark. The caller adds the quiet
 * zone of four light modules. Returns null when the text does not fit.
 */
export function qrCode(text: string): boolean[][] | null {
  const bytes = new TextEncoder().encode(text);
  let version = 1;
  while (
    version <= maxVersion &&
    dataCodewords(version) * 8 < 4 + (version < 10 ? 8 : 16) + bytes.length * 8
  )
    version++;
  if (version > maxVersion) return null;

  const size = version * 4 + 17;
  const grid = Array.from({ length: size }, () =>
    Array<boolean>(size).fill(false),
  );
  const reserved = grid.map((row) => [...row]);
  const set = (x: number, y: number, dark: boolean) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    grid[y][x] = dark;
    reserved[y][x] = true;
  };

  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  for (const [cx, cy] of [
    [3, 3],
    [size - 4, 3],
    [3, size - 4],
  ])
    for (let dy = -4; dy <= 4; dy++)
      for (let dx = -4; dx <= 4; dx++) {
        const ring = Math.max(Math.abs(dx), Math.abs(dy));
        set(cx + dx, cy + dy, ring !== 2 && ring !== 4);
      }
  const align = alignmentPositions(version);
  const last = align.length - 1;
  align.forEach((cx, i) =>
    align.forEach((cy, j) => {
      // The three finder patterns already fill these corners.
      if ((i === 0 && (j === 0 || j === last)) || (i === last && j === 0))
        return;
      for (let dy = -2; dy <= 2; dy++)
        for (let dx = -2; dx <= 2; dx++)
          set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }),
  );

  const drawFormat = (mask: number) => {
    let rest = mask; // level M is 00
    for (let i = 0; i < 10; i++) rest = (rest << 1) ^ ((rest >>> 9) * 0x537);
    const format = ((mask << 10) | rest) ^ 0x5412;
    const bit = (i: number) => ((format >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6));
    set(8, 8, bit(7));
    set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  drawFormat(0); // reserves the area before the data is placed
  if (version >= 7) {
    let rest = version;
    for (let i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >>> 11) * 0x1f25);
    const bits = (version << 12) | rest;
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      set(a, b, ((bits >>> i) & 1) === 1);
      set(b, a, ((bits >>> i) & 1) === 1);
    }
  }

  const data = codewords(bytes, version);
  let next = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // the vertical timing pattern
    for (let step = 0; step < size; step++)
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const y = ((right + 1) & 2) === 0 ? size - 1 - step : step;
        if (reserved[y][x] || next >= data.length * 8) continue;
        grid[y][x] = ((data[next >>> 3] >>> (7 - (next & 7))) & 1) === 1;
        next++;
      }
  }

  const toggle = (mask: number) =>
    grid.forEach((row, y) =>
      row.forEach((_, x) => {
        if (!reserved[y][x] && masks[mask](x, y)) row[x] = !row[x];
      }),
    );
  let best = 0;
  let lowest = Infinity;
  masks.forEach((_, mask) => {
    toggle(mask);
    drawFormat(mask);
    const score = penalty(grid);
    if (score < lowest) [best, lowest] = [mask, score];
    toggle(mask);
  });
  toggle(best);
  drawFormat(best);
  return grid;
}
