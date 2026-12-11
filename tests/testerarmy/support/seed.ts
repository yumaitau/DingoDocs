// Tester Army fixtures (identities, notifications, a published portal
// finding) for a disposable _e2e database. The Go binary carries the same
// seed (`dingodocs seed-testerarmy`, internal/app/tooling/seed/testerarmy.go),
// which scripts/run-testerarmy-tests.mjs uses. This script is the raw-SQL
// equivalent for running without the Go toolchain; it no longer imports
// src/ or better-auth (the Go rewrite removes both).
import { randomBytes, scryptSync } from "node:crypto";
import postgres from "postgres";

const database = new URL(process.env.DATABASE_URL!);
if (
  !database.pathname.endsWith("_e2e") ||
  !["127.0.0.1", "localhost", "[::1]"].includes(database.hostname)
)
  throw new Error("Disposable local database required");
const password = process.env.TESTERARMY_PASSWORD;
if (!password)
  throw new Error("Use pnpm test:e2e:army to seed test identities");
const organisationId = "0197f30f-122c-7000-8000-000000000002";
const clientId = "0197f30f-122c-7000-8000-000000000003";
const engagementId = "0197f30f-122c-7000-8000-000000000004";

/**
 * Better Auth 1.7 credential hash: hex(salt16):hex(scrypt(NFKC(password),
 * saltHexString, N=16384, r=16, p=1, dkLen=64)). The salt is the hex STRING.
 */
function hashPassword(value: string) {
  const salt = randomBytes(16).toString("hex");
  const key = scryptSync(value.normalize("NFKC"), salt, 64, {
    N: 16384,
    r: 16,
    p: 1,
    maxmem: 128 * 16384 * 16 * 2,
  });
  return `${salt}:${key.toString("hex")}`;
}

async function main() {
  if (!password) throw new Error("Test password required");
  const sql = postgres(process.env.DATABASE_URL!, {
    max: 1,
    prepare: false,
    onnotice: () => undefined,
  });
  try {
    for (const [id, title, actionUrl] of [
      [
        "0197f30f-122c-7000-8000-000000000106",
        "Army navigation notification",
        "/clients",
      ],
      ["0197f30f-122c-7000-8000-000000000107", "Army bulk notification", null],
    ] as const) {
      // Keep fixtures on the inbox's first page while other workflows emit events.
      const createdAt = new Date(Date.now() + 3_600_000);
      await sql`
        insert into notifications (id, organisation_id, user_id, event_type, title, action_url, created_at)
        values (${id}, ${organisationId}, '0197f30f-122c-7000-8000-000000000001',
                'testerarmy.shell', ${title}, ${actionUrl}, ${createdAt})
        on conflict (id) do update set read_at = null, created_at = ${createdAt}`;
    }
    for (const [name, id] of [
      ["portal", "0197f30f-122c-7000-8000-000000000101"],
      ["newcomer", "0197f30f-122c-7000-8000-000000000102"],
      ["reviewer", "0197f30f-122c-7000-8000-000000000105"],
      ["qa", "0197f30f-122c-7000-8000-000000000108"],
    ]) {
      await sql`
        insert into users (id, name, email, email_verified)
        values (${id}, ${`Tester Army ${name}`}, ${`${name}@testerarmy.invalid`}, true)
        on conflict do nothing`;
      await sql`
        insert into accounts (user_id, provider_id, account_id, password)
        values (${id}, 'credential', ${id}, ${hashPassword(password)})
        on conflict (provider_id, account_id)
        do update set password = ${hashPassword(password)}`;
    }
    const portalId = "0197f30f-122c-7000-8000-000000000101";
    // Reviewer and QA are distinct from the admin author: findings need
    // separate peer review, QA approval and publication identities.
    const joinedAt = new Date();
    await sql`
      insert into organisation_members (organisation_id, user_id, role, joined_at)
      values (${organisationId}, '0197f30f-122c-7000-8000-000000000105', 'organisation_administrator', ${joinedAt}),
             (${organisationId}, '0197f30f-122c-7000-8000-000000000108', 'organisation_administrator', ${joinedAt})
      on conflict do nothing`;
    await sql`
      insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status,
                            client_visible, approved_version, published_at, executive_summary, remediation)
      values ('0197f30f-122c-7000-8000-000000000104', ${organisationId}, ${engagementId},
              'ARMY-PORTAL-001', 'Synthetic published portal finding', 'medium', 'published',
              true, 1, ${new Date()}, 'Synthetic finding for client portal tests.',
              'Apply synthetic fix and request verification.')
      on conflict do nothing`;
    await sql`
      insert into organisation_members (organisation_id, user_id, role, joined_at)
      values (${organisationId}, ${portalId}, 'client_user', ${new Date()})
      on conflict do nothing`;
    const contactId = "0197f30f-122c-7000-8000-000000000103";
    await sql`
      insert into client_contacts (id, organisation_id, client_id, user_id, name, email)
      values (${contactId}, ${organisationId}, ${clientId}, ${portalId},
              'Tester Army portal', 'portal@testerarmy.invalid')
      on conflict do nothing`;
    await sql`
      insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
      values (${organisationId}, ${engagementId}, ${contactId}, 'standard')
      on conflict do nothing`;
  } finally {
    await sql.end({ timeout: 1 });
  }
}
void main();
