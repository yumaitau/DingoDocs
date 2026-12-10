// Generates client-policy.json by running the real src/lib/clients/policy.ts
// and src/server/services/client-defaults.ts#retentionUntilFromPolicy
// (pure functions) under Node's TypeScript type stripping. Run from the
// repo root: node internal/app/engagements/testdata/gen-client-policy.mjs
import { readFileSync, writeFileSync } from "node:fs";
const policy = await import(process.cwd() + "/src/lib/clients/policy.ts");
// client-defaults.ts imports server-only/db; evaluate only the pure function.
const src = readFileSync("src/server/services/client-defaults.ts", "utf8");
const body = src.slice(src.indexOf("export function retentionUntilFromPolicy"));
const retentionUntilFromPolicy = new Function(
  body.replace("export function", "return function").replace(/policy:[^\n]+\n/, "policy,\n"),
)();
const definitions = [
  { typography: {}, variables: {} },
  { typography: { pageSize: "A4", font: "x" }, variables: { redactionTerms: "keep" } },
  { typography: { pageSize: "LETTER" } },
  { typography: { font: "y" }, variables: { other: 1, redactionTerms: "" } },
  { typography: {}, blocks: [1, 2] },
];
const preferences = [
  null,
  {},
  { pageSize: "LETTER" },
  { pageSize: "A3", redactionTerms: "  Secret  " },
  { pageSize: "A4", redactionTerms: "Acme" },
  { redactionTerms: 5 },
  { redactionTerms: "   " },
];
const apply = [];
for (const definition of definitions)
  for (const prefs of preferences) {
    const template = { definition };
    const out = policy.applyClientReportPreferences(template, prefs);
    apply.push({ definition, preferences: prefs, changed: out !== template, result: JSON.parse(JSON.stringify(out.definition)) });
  }
const from = new Date("2026-01-01T00:00:00.000Z");
const retention = [
  null, {}, { evidenceDays: 30 }, { evidenceDays: 0.5 }, { evidenceDays: 0 }, { evidenceDays: -3 },
  { evidenceDays: "30" }, { evidenceDays: 36500 }, { findingDays: 10 },
].map((p) => ({ policy: p, until: retentionUntilFromPolicy(p, from)?.toISOString() ?? null }));
const positive = [1, 1.9, "7", " 8 ", 0, -1, "", "abc", null, 36500, 36501, true, "1e3", Infinity]
  .map((value) => ({ value, days: policy.positiveDays(value) ?? null }));
writeFileSync(
  "internal/app/engagements/testdata/client-policy.json",
  JSON.stringify({ apply, retention, positive }, (k, v) => (v === Infinity ? "Infinity" : v), 1) + "\n",
);
