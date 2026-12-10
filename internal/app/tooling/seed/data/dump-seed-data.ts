// Regenerates the embedded seed data from the TypeScript sources while src/
// still exists. Run from the repo root:
//
//   node_modules/.bin/tsx internal/app/tooling/seed/data/dump-seed-data.ts
//
// finding-library.json  <- src/db/seeds/finding-library.ts (FINDING_LIBRARY)
// runbook-library.json  <- src/db/seeds/runbook-library.ts (RUNBOOK_LIBRARY)
// report-template.json  <- professionalPentestTemplate({branding: ...}) as
//                          called by src/db/seeds/index.ts
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { FINDING_LIBRARY } from "../../../../../src/db/seeds/finding-library";
import { RUNBOOK_LIBRARY } from "../../../../../src/db/seeds/runbook-library";
import { professionalPentestTemplate } from "../../../../../src/lib/reports/professional-template";

const here = dirname(fileURLToPath(import.meta.url));
const write = (name: string, value: unknown) =>
  writeFileSync(join(here, name), `${JSON.stringify(value, null, 2)}\n`);

write("finding-library.json", FINDING_LIBRARY);
write("runbook-library.json", RUNBOOK_LIBRARY);
write(
  "report-template.json",
  professionalPentestTemplate({
    branding: {
      organisationName: "Dingo Security",
      whiteLabel: true,
      tagline: "Confidential security assessment",
    },
  }),
);
