import { and, eq, exists, isNull, lte, not, notExists, sql } from "drizzle-orm";
import type { AnyPgColumn } from "drizzle-orm/pg-core";
import { db } from "@/db";
import {
  auditEvents,
  backgroundJobs,
  engagements,
  evidence,
  evidenceFindings,
  evidenceLegalHolds,
  findings,
  organisations,
  reports,
  users,
} from "@/db/schema";
import { structuredLog } from "@/lib/observability/logger";
import { storage, type StorageProvider } from "@/lib/storage";

export type RetentionActor = { organisationId: string; userId: string };

export async function previewRetention(
  organisationId: string,
  asOf = new Date(),
) {
  return db
    .select({
      id: evidence.id,
      filename: evidence.originalFilename,
      retentionUntil: evidence.retentionUntil,
      sizeBytes: evidence.sizeBytes,
    })
    .from(evidence)
    .where(
      and(
        eq(evidence.organisationId, organisationId),
        isNull(evidence.deletedAt),
        eq(evidence.retentionStatus, "active"),
        lte(evidence.retentionUntil, asOf),
        notExists(
          db
            .select({ id: evidenceLegalHolds.id })
            .from(evidenceLegalHolds)
            .where(
              and(
                eq(evidenceLegalHolds.evidenceId, evidence.id),
                isNull(evidenceLegalHolds.releasedAt),
              ),
            ),
        ),
      ),
    );
}

export async function placeLegalHold(
  actor: RetentionActor,
  input: { evidenceId: string; reason: string },
) {
  return db.transaction(async (tx) => {
    const [target] = await tx
      .select({ id: evidence.id })
      .from(evidence)
      .where(
        and(
          eq(evidence.id, input.evidenceId),
          eq(evidence.organisationId, actor.organisationId),
          isNull(evidence.deletedAt),
          eq(evidence.retentionStatus, "active"),
        ),
      )
      .limit(1)
      .for("update");
    if (!target) throw new Error("Evidence was not found in this organisation");
    const [hold] = await tx
      .insert(evidenceLegalHolds)
      .values({
        organisationId: actor.organisationId,
        evidenceId: input.evidenceId,
        reason: input.reason.trim(),
        placedBy: actor.userId,
      })
      .returning();
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "retention.legal_hold.placed",
      targetType: "evidence",
      targetId: input.evidenceId,
      metadata: { holdId: hold.id, reason: input.reason.trim() },
    });
    return hold;
  });
}

export async function releaseLegalHold(actor: RetentionActor, holdId: string) {
  return db.transaction(async (tx) => {
    const [hold] = await tx
      .update(evidenceLegalHolds)
      .set({ releasedAt: new Date(), releasedBy: actor.userId })
      .where(
        and(
          eq(evidenceLegalHolds.id, holdId),
          eq(evidenceLegalHolds.organisationId, actor.organisationId),
          isNull(evidenceLegalHolds.releasedAt),
        ),
      )
      .returning();
    if (!hold) throw new Error("Active legal hold was not found");
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "retention.legal_hold.released",
      targetType: "evidence",
      targetId: hold.evidenceId,
      metadata: { holdId: hold.id },
    });
    return hold;
  });
}

export async function purgeExpiredEvidence(
  organisationId: string,
  options: {
    actorId?: string;
    confirmation?: string;
    provider?: StorageProvider;
    asOf?: Date;
    scheduled?: boolean;
  } = {},
) {
  const candidates = await previewRetention(
    organisationId,
    options.asOf ?? new Date(),
  );
  const expected = `PURGE ${candidates.length}`;
  if (!options.scheduled && options.confirmation !== expected)
    throw new Error(`Type ${expected} to confirm irreversible destruction`);
  const selectedProvider = options.provider ?? storage();
  let destroyed = 0;
  for (const candidate of candidates) {
    const claimed = await db.transaction(async (tx) => {
      const [row] = await tx
        .select({ id: evidence.id })
        .from(evidence)
        .where(
          and(
            eq(evidence.id, candidate.id),
            eq(evidence.organisationId, organisationId),
            isNull(evidence.deletedAt),
            eq(evidence.retentionStatus, "active"),
            lte(evidence.retentionUntil, options.asOf ?? new Date()),
          ),
        )
        .for("update");
      if (!row) return false;
      // Separate statement after acquiring the same row lock as hold placement.
      const [hold] = await tx
        .select({ id: evidenceLegalHolds.id })
        .from(evidenceLegalHolds)
        .where(
          and(
            eq(evidenceLegalHolds.evidenceId, row.id),
            isNull(evidenceLegalHolds.releasedAt),
          ),
        )
        .limit(1);
      if (hold) return false;
      await tx
        .update(evidence)
        .set({ retentionStatus: "deletion_pending", deletedAt: new Date() })
        .where(eq(evidence.id, row.id));
      await tx.insert(backgroundJobs).values({
        organisationId,
        type: "retention.delete",
        idempotencyKey: `retention.delete:${row.id}`,
        payload: {
          organisationId,
          evidenceId: row.id,
          actorId: options.actorId,
          scheduled: Boolean(options.scheduled),
        },
      });
      return true;
    });
    if (!claimed) continue;
    try {
      if (
        await finishEvidenceDeletion(
          organisationId,
          candidate.id,
          options,
          selectedProvider,
        )
      )
        destroyed++;
    } catch (error) {
      structuredLog("error", "retention.storage_delete_failed", {
        organisationId,
        evidenceId: candidate.id,
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
    }
  }
  return { eligible: candidates.length, destroyed };
}

export async function finishEvidenceDeletion(
  organisationId: string,
  evidenceId: string,
  options: { actorId?: string; scheduled?: boolean },
  provider: StorageProvider = storage(),
) {
  const pending = and(
    eq(evidence.id, evidenceId),
    eq(evidence.organisationId, organisationId),
    eq(evidence.retentionStatus, "deletion_pending"),
  );
  const [row] = await db.select().from(evidence).where(pending);
  if (!row) return false;
  if (row.storageProvider !== provider.name)
    throw new Error("Pending evidence belongs to a different storage provider");
  // Keys are unique and deletion of an already absent object is idempotent.
  if (provider.destroy) await provider.destroy(row.storageKey);
  else await provider.delete(row.storageKey);
  return db.transaction(async (tx) => {
    const [updated] = await tx
      .update(evidence)
      .set({ retentionStatus: "destroyed" })
      .where(pending)
      .returning({ id: evidence.id });
    if (!updated) return false;
    await tx.insert(auditEvents).values({
      organisationId,
      actorId: options.actorId
        ? sql`(select ${users.id} from ${users} where ${users.id} = ${options.actorId})`
        : null,
      action: "retention.evidence.destroyed",
      targetType: "evidence",
      targetId: evidenceId,
      metadata: {
        requestedBy: options.actorId,
        scheduled: Boolean(options.scheduled),
        filename: row.originalFilename,
        sizeBytes: row.sizeBytes,
        retainedMetadata: true,
      },
    });
    return true;
  });
}

export async function applyRetention(
  organisationId: string,
  asOf = new Date(),
) {
  const cutoff = asOf;
  const softDeleted = { findings: 0, reports: 0, engagements: 0 };

  // A legal hold preserves the evidence and the records it substantiates:
  // findings linked to held evidence, and any engagement holding it.
  const heldEvidence = (evidenceId: AnyPgColumn) =>
    db
      .select({ id: evidenceLegalHolds.id })
      .from(evidenceLegalHolds)
      .where(
        and(
          eq(evidenceLegalHolds.organisationId, organisationId),
          eq(evidenceLegalHolds.evidenceId, evidenceId),
          isNull(evidenceLegalHolds.releasedAt),
        ),
      );
  const engagementHasHold = (engagementId: AnyPgColumn) =>
    exists(
      db
        .select({ id: evidence.id })
        .from(evidence)
        .where(
          and(
            eq(evidence.organisationId, organisationId),
            eq(evidence.engagementId, engagementId),
            exists(heldEvidence(evidence.id)),
          ),
        ),
    );

  const expiredFindings = await db
    .update(findings)
    .set({ deletedAt: cutoff, updatedAt: cutoff })
    .where(
      and(
        eq(findings.organisationId, organisationId),
        isNull(findings.deletedAt),
        lte(findings.retainUntil, cutoff),
        notExists(
          db
            .select({ id: evidenceFindings.evidenceId })
            .from(evidenceFindings)
            .where(
              and(
                eq(evidenceFindings.organisationId, organisationId),
                eq(evidenceFindings.findingId, findings.id),
                exists(heldEvidence(evidenceFindings.evidenceId)),
              ),
            ),
        ),
        not(engagementHasHold(findings.engagementId)),
      ),
    )
    .returning({ id: findings.id });
  softDeleted.findings = expiredFindings.length;

  // reports has no deletedAt; archive is the soft-delete stand-in.
  const expiredReports = await db
    .update(reports)
    .set({ status: "archived", updatedAt: cutoff })
    .where(
      and(
        eq(reports.organisationId, organisationId),
        lte(reports.retainUntil, cutoff),
        sql`${reports.status} <> 'archived'`,
      ),
    )
    .returning({ id: reports.id });
  softDeleted.reports = expiredReports.length;

  const expiredEngagements = await db
    .update(engagements)
    .set({ deletedAt: cutoff, updatedAt: cutoff })
    .where(
      and(
        eq(engagements.organisationId, organisationId),
        isNull(engagements.deletedAt),
        lte(engagements.retainUntil, cutoff),
        not(engagementHasHold(engagements.id)),
      ),
    )
    .returning({ id: engagements.id });
  softDeleted.engagements = expiredEngagements.length;

  if (softDeleted.findings || softDeleted.reports || softDeleted.engagements) {
    await db.insert(auditEvents).values({
      organisationId,
      action: "retention.apply",
      targetType: "organisation",
      targetId: organisationId,
      metadata: { asOf: cutoff.toISOString(), softDeleted },
    });
  }

  // Evidence purge already skips active legal holds via purgeExpiredEvidence.
  return softDeleted;
}

export async function enqueueScheduledRetention(asOf = new Date()) {
  const date = asOf.toISOString().slice(0, 10);
  const orgs = await db.select({ id: organisations.id }).from(organisations);
  for (const organisation of orgs) {
    await db
      .insert(backgroundJobs)
      .values({
        organisationId: organisation.id,
        type: "retention.process",
        payload: { organisationId: organisation.id, asOf: asOf.toISOString() },
        idempotencyKey: `retention:${organisation.id}:${date}`,
      })
      .onConflictDoNothing();
  }
  return orgs.length;
}

export async function retentionJobMetrics() {
  const rows = await db.execute<{
    status: string;
    count: number;
  }>(sql`
    select status, count(*)::int as count
    from background_jobs
    group by status
  `);
  return Object.fromEntries(rows.map((row) => [row.status, row.count]));
}
