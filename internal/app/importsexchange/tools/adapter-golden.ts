// Regenerates internal/app/importsexchange/scanner/testdata/golden.json from
// the TypeScript reference adapters. Run from the repo root:
//   node_modules/.bin/tsx internal/app/importsexchange/tools/adapter-golden.ts
import { readFileSync, writeFileSync } from "node:fs";
import {
  parseScannerImport,
  type ImportAdapterName,
} from "../../../../src/lib/imports/adapters";

const path = "internal/app/importsexchange/scanner/testdata/golden.json";
const cases = JSON.parse(readFileSync(path, "utf8")) as Array<{
  adapter: string;
  source: string;
}>;
const out = cases.map(({ adapter, source }) => {
  try {
    return {
      adapter,
      source,
      items: parseScannerImport(
        adapter as ImportAdapterName,
        new TextEncoder().encode(source),
      ),
    };
  } catch (error) {
    return { adapter, source, error: (error as Error).message };
  }
});
writeFileSync(path, `${JSON.stringify(out, null, 1)}\n`);
console.log(`wrote ${out.length} cases`);
