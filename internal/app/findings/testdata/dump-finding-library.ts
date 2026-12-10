// Regenerates internal/app/findings/finding_library.json from
// src/db/seeds/finding-library.ts (FINDING_LIBRARY) while src/ exists:
//   node_modules/.bin/tsx internal/app/findings/testdata/dump-finding-library.ts
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { FINDING_LIBRARY } from "../../../../src/db/seeds/finding-library";

const here = dirname(fileURLToPath(import.meta.url));
writeFileSync(
  join(here, "..", "finding_library.json"),
  `${JSON.stringify(FINDING_LIBRARY, null, 2)}\n`,
);
