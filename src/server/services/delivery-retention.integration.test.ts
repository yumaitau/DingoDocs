import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { deleteAuditEventsForOrganisations } from "@/server/testing/delete-audit-events";

// The services fetch through the DNS-pinned undici agent; keep the URL checks
// but route the request to the per-test fetch stub.
vi.mock("@/lib/security/outbound-url", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/security/outbound-url")>();
  return {
    ...actual,
    outboundFetch: async (
      url: string,
      init: RequestInit,
      options?: Parameters<typeof actual.assertPublicHttpUrl>[1],
    ) => {
      await actual.assertPublicHttpUrl(url, options);
      return fetch(url, { ...init, redirect: "error" });
    },
  };
});

const testUrl = process.env.TEST_DATABASE_URL;
const run = testUrl ? describe : describe.skip;

run("webhook network failures and retention purge ordering", () => {
  const ids = {
    organisation: randomUUID(),
    actor: randomUUID(),
    client: randomUUID(),
    engagement: randomUUID(),
    evidence: randomUUID(),
  };
  const actor = { organisationId: ids.organisation, userId: ids.actor };
  let modules: Awaited<ReturnType<typeof load>>;

  beforeAll(async () => {
    process.env.DATABASE_URL = testUrl;
    process.env.INTEGRATION_ENCRYPTION_KEY = "integration-test-key";
    modules = await load();
    await modules.db.insert(modules.users).values({
      id: ids.actor,
      name: "Delivery Admin",
      email: `${ids.actor}@test.invalid`,
      emailVerified: true,
    });
    await modules.db.insert(modules.organisations).values({
      id: ids.organisation,
      slug: `delivery-${ids.organisation}`,
      name: "Delivery Tenant",
    });
    await modules.db.insert(modules.clients).values({
      id: ids.client,
      organisationId: ids.organisation,
      name: "Retention Client",
    });
    await modules.db.insert(modules.engagements).values({
      id: ids.engagement,
      organisationId: ids.organisation,
      clientId: ids.client,
      name: "Retention Ordering",
      reference: `ORD-${ids.engagement.slice(0, 8)}`,
      type: "Web",
    });
    await modules.db.insert(modules.evidence).values({
      id: ids.evidence,
      organisationId: ids.organisation,
      clientId: ids.client,
      engagementId: ids.engagement,
      originalFilename: "expired.txt",
      storageProvider: "test",
      storageKey: `retention/${ids.evidence}`,
      mediaType: "text/plain",
      sizeBytes: 7,
      sha256: "b".repeat(64),
      retentionUntil: new Date(Date.now() - 60_000),
      uploadedBy: ids.actor,
    });
  });

  afterAll(async () => {
    vi.unstubAllGlobals();
    delete process.env.INTEGRATION_ENCRYPTION_KEY;
    if (!modules) return;
    await deleteAuditEventsForOrganisations(modules.sqlClient, [
      ids.organisation,
    ]);
    await modules.db
      .delete(modules.organisations)
      .where(modules.eq(modules.organisations.id, ids.organisation));
    await modules.db
      .delete(modules.users)
      .where(modules.eq(modules.users.id, ids.actor));
    await modules.sqlClient.end();
  });

  it("records a webhook attempt when fetch throws", async () => {
    await modules.createWebhook(actor, {
      name: "Unreachable hook",
      url: "https://8.8.8.8/dingodocs",
      events: ["finding.published"],
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("fetch failed");
      }),
    );
    const queued = await modules.enqueueWebhookEvent(
      ids.organisation,
      "finding.published",
      { findingId: randomUUID() },
    );
    const [delivery] = await modules.db
      .select()
      .from(modules.webhookDeliveries)
      .where(modules.eq(modules.webhookDeliveries.eventId, queued.eventId));
    await expect(modules.deliverWebhookJob(delivery!.id)).rejects.toThrow(
      "fetch failed",
    );
    const [after] = await modules.db
      .select()
      .from(modules.webhookDeliveries)
      .where(modules.eq(modules.webhookDeliveries.id, delivery!.id));
    expect(after).toMatchObject({
      attempts: 1,
      status: "retrying",
      responseStatus: null,
    });
    // Only a generic category is stored, never the raw error.
    expect(after?.lastError).toBe("Connection failed");
    expect(after?.nextAttemptAt).toBeInstanceOf(Date);
  });

  it("rechecks the hold after waiting for a concurrent hold transaction", async () => {
    const blocker = await modules.sqlClient.reserve();
    const { promise: release, resolve } = Promise.withResolvers<void>();
    const {
      promise: locked,
      resolve: ready,
      reject,
    } = Promise.withResolvers<number>();
    const hold = (async () => {
      await blocker`begin`;
      try {
        const [row] =
          await blocker`select pg_backend_pid() as pid from evidence where id = ${ids.evidence} for update`;
        await blocker`insert into evidence_legal_holds (organisation_id, evidence_id, reason, placed_by) values (${ids.organisation}, ${ids.evidence}, 'Concurrent hold', ${ids.actor})`;
        ready(row!.pid);
        await release;
        await blocker`commit`;
      } catch (error) {
        reject(error);
        await blocker`rollback`;
        throw error;
      } finally {
        blocker.release();
      }
    })();
    const pid = await locked;
    const deletion = vi.fn();
    const provider = {
      name: "test",
      delete: deletion,
      get: vi.fn(),
      put: vi.fn(),
      exists: vi.fn(),
      healthCheck: vi.fn(),
    };
    const purge = modules.purgeExpiredEvidence(ids.organisation, {
      scheduled: true,
      provider,
    });
    try {
      await vi.waitFor(
        async () => {
          const waits =
            await modules.sqlClient`select 1 from pg_stat_activity where ${pid}::int = any(pg_blocking_pids(pid))`;
          expect(waits.length).toBeGreaterThan(0);
        },
        { timeout: 4000, interval: 20 },
      );
    } finally {
      resolve();
      await hold;
    }
    expect(await purge).toEqual({ eligible: 1, destroyed: 0 });
    expect(deletion).not.toHaveBeenCalled();
    const [row] = await modules.db
      .select()
      .from(modules.evidenceLegalHolds)
      .where(modules.eq(modules.evidenceLegalHolds.evidenceId, ids.evidence));
    await modules.releaseLegalHold(actor, row!.id);
  });

  it("retries a failed storage deletion before recording destruction", async () => {
    const statusAtDelete: string[] = [];
    const provider = {
      name: "test",
      put: async () => {
        throw new Error("not used");
      },
      get: async () => new ReadableStream<Uint8Array>(),
      delete: async () => {
        // Read on a separate connection: only committed state is visible.
        const [row] = await modules.sqlClient<{ status: string }[]>`
          select retention_status as status from evidence where id = ${ids.evidence}
        `;
        statusAtDelete.push(row!.status);
        throw new Error("storage unavailable");
      },
      exists: async () => true,
      healthCheck: async () => undefined,
    };
    await expect(
      modules.purgeExpiredEvidence(ids.organisation, {
        provider,
        scheduled: true,
      }),
    ).resolves.toEqual({ eligible: 1, destroyed: 0 });
    expect(statusAtDelete).toEqual(["deletion_pending"]);
    await expect(
      modules.placeLegalHold(actor, {
        evidenceId: ids.evidence,
        reason: "Too late",
      }),
    ).rejects.toThrow();
    const retryProvider = { ...provider, delete: vi.fn(async () => {}) };
    expect(
      await modules.finishEvidenceDeletion(
        ids.organisation,
        ids.evidence,
        {},
        retryProvider,
      ),
    ).toBe(true);
    expect(
      await modules.finishEvidenceDeletion(
        ids.organisation,
        ids.evidence,
        {},
        retryProvider,
      ),
    ).toBe(false);
    expect(retryProvider.delete).toHaveBeenCalledTimes(1);
  });
});

async function load() {
  const [{ db, sqlClient }, schema, webhooks, retention, drizzle] =
    await Promise.all([
      import("@/db"),
      import("@/db/schema"),
      import("./webhooks"),
      import("./retention"),
      import("drizzle-orm"),
    ]);
  return { db, sqlClient, ...schema, ...webhooks, ...retention, ...drizzle };
}
