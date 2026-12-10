#!/usr/bin/env node
// Compares the rows two seeded databases hold (e.g. TS `pnpm db:seed` vs Go
// `dingodocs seed`), ignoring values that are random or time-based by
// design: generated uuids are replaced by a stable key, timestamps by
// "<ts>", and password hashes are checked to verify the demo password.
//
//   node scripts/rewrite/compare-seed.mjs <databaseUrlA> <databaseUrlB>
//
// Both URLs must be loopback databases whose names end in _e2e.
import { scryptSync, timingSafeEqual } from "node:crypto";
import postgres from "postgres";

const [a, b] = process.argv.slice(2);
for (const url of [a, b]) {
  const parsed = new URL(url ?? "postgres://invalid/invalid");
  if (
    !parsed.pathname.endsWith("_e2e") ||
    !["127.0.0.1", "localhost"].includes(parsed.hostname)
  )
    throw new Error("compare-seed needs two loopback _e2e database URLs");
}

const tables = {
  users: "email",
  accounts: "provider_id, account_id",
  organisations: "slug",
  organisation_members: "user_id",
  clients: "name",
  engagements: "reference",
  engagement_members: "user_id",
  scope_versions: "version",
  scope_items: "name",
  assets: "identifier",
  finding_templates: "stable_key, version",
  runbook_templates: "name",
  runbook_template_steps: "title, position",
  findings: "identifier",
  report_templates: "name",
  reports: "title",
  report_versions: "version",
  tasks: "title",
  audit_events: "action",
  notifications: "title",
  client_contacts: "email",
  engagement_contacts: "access_level",
};
const volatile = new Set([
  "created_at",
  "updated_at",
  "joined_at",
  "approved_at",
  "published_at",
  "last_used_at",
  "read_at",
  "assigned_at",
]);
const fixedId = /^0197f30f-122c-7000-8000-0000000001?\d\d$/;
const password = "DingoDocs-Demo-2026!";

function verify(hash) {
  const [salt, key] = String(hash).split(":");
  const derived = scryptSync(password.normalize("NFKC"), salt, 64, {
    N: 16384,
    r: 16,
    p: 1,
    maxmem: 128 * 16384 * 16 * 2,
  });
  return timingSafeEqual(derived, Buffer.from(key, "hex"));
}

async function snapshot(url) {
  const sql = postgres(url, {
    max: 1,
    prepare: false,
    onnotice: () => undefined,
  });
  try {
    const idNames = new Map();
    // Name generated ids after their natural key so both sides agree.
    for (const [table, order] of Object.entries(tables)) {
      const rows = await sql.unsafe(`select * from ${table} order by ${order}`);
      rows.forEach((row, i) => {
        if (row.id && !fixedId.test(row.id))
          idNames.set(row.id, `<${table}#${i}>`);
      });
    }
    const out = {};
    for (const [table, order] of Object.entries(tables)) {
      const rows = await sql.unsafe(`select * from ${table} order by ${order}`);
      out[table] = rows.map((row) => {
        const clean = {};
        for (const [k, v] of Object.entries(row)) {
          if (volatile.has(k)) clean[k] = v === null ? null : "<ts>";
          else if (k === "password" && v)
            clean[k] = verify(v)
              ? "<demo-password>"
              : `<other:${String(v).length}>`;
          else if (typeof v === "string" && idNames.has(v))
            clean[k] = idNames.get(v);
          else if (
            k === "content" &&
            v &&
            typeof v === "object" &&
            "generatedAt" in v
          )
            clean[k] = { ...v, generatedAt: "<ts>" };
          else clean[k] = v;
        }
        return clean;
      });
    }
    return out;
  } finally {
    await sql.end({ timeout: 1 });
  }
}

const [left, right] = await Promise.all([snapshot(a), snapshot(b)]);
let differences = 0;
for (const table of Object.keys(tables)) {
  const l = JSON.stringify(left[table], null, 1);
  const r = JSON.stringify(right[table], null, 1);
  if (l !== r) {
    differences += 1;
    console.log(
      `DIFF ${table}: ${left[table].length} vs ${right[table].length} rows`,
    );
    const ll = l.split("\n");
    const rl = r.split("\n");
    for (let i = 0; i < Math.max(ll.length, rl.length); i += 1)
      if (ll[i] !== rl[i]) {
        console.log(`  A: ${ll[i]}\n  B: ${rl[i]}`);
        break;
      }
  } else console.log(`same ${table}: ${left[table].length} rows`);
}
process.exitCode = differences ? 1 : 0;
