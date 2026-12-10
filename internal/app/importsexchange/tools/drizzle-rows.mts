// Prints JSON.stringify(drizzle select rows) for one organisation, for
// comparing with rowJSON() in Go. Usage (repo root):
//   DATABASE_URL=... node_modules/.bin/tsx internal/app/importsexchange/tools/drizzle-rows.mts <orgId>
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import schemaModule from "../../../../src/db/schema/index.ts";

const schema = schemaModule as unknown as typeof import("../../../../src/db/schema/index.ts");

const sql = postgres(process.env.DATABASE_URL!, { prepare: false, max: 1 });
const db = drizzle(sql, { schema });
const org = process.argv[2]!;
const out = {
  organisations: await db
    .select()
    .from(schema.organisations)
    .where(eq(schema.organisations.id, org)),
  clients: await db
    .select()
    .from(schema.clients)
    .where(eq(schema.clients.organisationId, org)),
  engagements: await db
    .select()
    .from(schema.engagements)
    .where(eq(schema.engagements.organisationId, org)),
  findings: await db
    .select()
    .from(schema.findings)
    .where(eq(schema.findings.organisationId, org)),
  import_runs: await db
    .select()
    .from(schema.importRuns)
    .where(eq(schema.importRuns.organisationId, org)),
  import_items: await db
    .select()
    .from(schema.importItems)
    .where(eq(schema.importItems.organisationId, org)),
  audit_events: await db
    .select()
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.organisationId, org)),
};
console.log(JSON.stringify(out));
await sql.end();
