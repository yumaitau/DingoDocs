import "server-only";

import { createHash, randomUUID } from "node:crypto";
import {
  and,
  asc,
  eq,
  inArray,
  isNull,
  notInArray,
  or,
  sql,
} from "drizzle-orm";
import { db } from "@/db";
import { withTenant } from "@/db/tenant";
import {
  assets,
  auditEvents,
  clientContacts,
  clients,
  comments,
  engagementContacts,
  engagementMembers,
  engagements,
  evidence,
  evidenceFindings,
  findingAssets,
  findings,
  findingTemplates,
  findingTransitions,
  findingVersions,
  importItems,
  importRuns,
  notes,
  organisationMembers,
  organisations,
  reports,
  reportReviews,
  reportTransitions,
  reportVersions,
  remediationUpdates,
  retestAttempts,
  retestEvidence,
  retestNotes,
  riskMatrices,
  runbookTemplates,
  scopeItems,
  scopeVersions,
  tasks,
  timeEntries,
  timelineEvents,
  users,
} from "@/db/schema";
import {
  parseScannerImport,
  type ImportAdapterName,
  type NormalizedImportItem,
} from "@/lib/imports/adapters";
import { summariseScannerIngest } from "@/lib/imports/ingest-summary";
import { assertActorEngagementAccess } from "@/lib/permissions/require";
import { v5 as uuidv5 } from "uuid";
import { safeUploadFilename } from "@/lib/security/upload";
import { uploadEvidenceWith } from "./evidence";
import { emitDomainEvent } from "./domain-events";
import { assertEngagementWritable } from "./engagement-guards";
import { findingScheduleDefaults } from "./finding-schedule";
import {
  createTimelineEntry,
  createWorkspaceNote,
} from "./engagement-workspace";

export type ExchangeActor = {
  organisationId: string;
  userId: string;
  serviceAccountId?: string;
};
export class ExchangeScopeError extends Error {
  constructor() {
    super("The requested exchange resource was not found");
    this.name = "ExchangeScopeError";
  }
}

/** Rows per bulk statement; 1,000 × ~20 columns stays under Postgres' 65,535 parameters. */
const IMPORT_CHUNK = 1_000;

function chunks<T>(values: T[], size: number) {
  const out: T[][] = [];
  for (let index = 0; index < values.length; index += size)
    out.push(values.slice(index, index + size));
  return out;
}

function importIdentifier(fingerprint: string) {
  return `IMP-${fingerprint.slice(0, 10).toUpperCase()}`;
}

class ImportAlreadyStaged extends Error {}

async function requireWritableImportEngagement(
  actor: ExchangeActor,
  engagementId: string,
) {
  const [engagement] = await db
    .select({
      id: engagements.id,
      status: engagements.status,
      archivedAt: engagements.archivedAt,
    })
    .from(engagements)
    .where(
      and(
        eq(engagements.id, engagementId),
        eq(engagements.organisationId, actor.organisationId),
        isNull(engagements.deletedAt),
      ),
    )
    .for("share");
  if (!engagement) throw new ExchangeScopeError();
  await assertActorEngagementAccess(actor, engagementId);
  assertEngagementWritable(engagement);
}

export async function previewScannerImport(
  actor: ExchangeActor,
  input: {
    engagementId: string;
    adapter: ImportAdapterName;
    filename: string;
    mediaType: string;
    bytes: Uint8Array;
    attemptId?: string;
  },
  mode: "preview" | "ingest" | "ingest_without_apply" = "preview",
) {
  const runId = input.attemptId
    ? uuidv5(
        JSON.stringify([
          actor.organisationId,
          actor.userId,
          actor.serviceAccountId,
          input.engagementId,
          mode,
        ]),
        input.attemptId,
      )
    : randomUUID();
  const previousAttempt = async () => {
    const [run] = await db
      .select()
      .from(importRuns)
      .where(
        and(
          eq(importRuns.id, runId),
          eq(importRuns.organisationId, actor.organisationId),
          eq(importRuns.engagementId, input.engagementId),
          eq(importRuns.createdBy, actor.userId),
        ),
      );
    if (!run) return null;
    if (
      run.adapter !== input.adapter ||
      run.sourceFilename !== safeUploadFilename(input.filename) ||
      run.sourceSha256 !==
        createHash("sha256").update(input.bytes).digest("hex")
    )
      throw new Error("Import attempt already used for a different source");
    const [sourceEvidence] = await db
      .select()
      .from(evidence)
      .where(
        and(eq(evidence.id, run.sourceEvidenceId), isNull(evidence.deletedAt)),
      );
    if (!sourceEvidence) throw new ExchangeScopeError();
    const items = await db
      .select()
      .from(importItems)
      .where(eq(importItems.importRunId, run.id));
    return { run, items, sourceEvidence };
  };
  const previous = await withTenant(actor.organisationId, async () => {
    await requireWritableImportEngagement(actor, input.engagementId);
    return input.attemptId ? previousAttempt() : null;
  });
  if (previous) return previous;
  const normalized = parseScannerImport(input.adapter, input.bytes);
  try {
    return await uploadEvidenceWith(
      { ...actor, canViewRestricted: true },
      {
        engagementId: input.engagementId,
        filename: input.filename,
        mediaType: input.mediaType,
        bytes: input.bytes,
        classification: "internal",
        allowDuplicate: true,
      },
      async (source) => {
        await requireWritableImportEngagement(actor, input.engagementId);
        await db
          .update(evidence)
          .set({ immutable: true })
          .where(eq(evidence.id, source.id));
        // Live findings with the same fingerprint are duplicates. The generated
        // identifier is unique per engagement even for soft-deleted rows, so any
        // existing row holding it (deleted or not) is a conflict too.
        const existing = await db
          .select({
            fingerprint: findings.sourceFingerprint,
            identifier: findings.identifier,
          })
          .from(findings)
          .where(
            and(
              eq(findings.organisationId, actor.organisationId),
              eq(findings.engagementId, input.engagementId),
              or(
                and(
                  inArray(
                    findings.sourceFingerprint,
                    normalized.map((item) => item.fingerprint),
                  ),
                  isNull(findings.deletedAt),
                ),
                inArray(
                  findings.identifier,
                  normalized.map((item) => importIdentifier(item.fingerprint)),
                ),
              ),
            ),
          );
        const duplicate = new Set(
          existing.flatMap((row) => [
            row.identifier,
            ...(row.fingerprint ? [importIdentifier(row.fingerprint)] : []),
          ]),
        );
        const actions = normalized.map((item) => {
          const identifier = importIdentifier(item.fingerprint);
          const action = duplicate.has(identifier) ? "duplicate" : "create";
          duplicate.add(identifier);
          return action;
        });
        const duplicateCount = actions.filter(
          (action) => action === "duplicate",
        ).length;

        const [run] = await db
          .insert(importRuns)
          .values({
            id: runId,
            organisationId: actor.organisationId,
            engagementId: input.engagementId,
            sourceEvidenceId: source.id,
            adapter: input.adapter,
            sourceFilename: source.originalFilename,
            sourceSha256: source.sha256,
            createdBy: actor.userId,
            summary: {
              total: normalized.length,
              new: normalized.length - duplicateCount,
              duplicate: duplicateCount,
              selected: normalized.length - duplicateCount,
            },
          })
          .onConflictDoNothing({ target: importRuns.id })
          .returning();
        if (!run) throw new ImportAlreadyStaged();
        const items: (typeof importItems.$inferSelect)[] = [];
        for (let offset = 0; offset < normalized.length; offset += 500) {
          const batch = normalized
            .slice(offset, offset + 500)
            .map((item, index) => ({
              organisationId: actor.organisationId,
              importRunId: run.id,
              fingerprint: item.fingerprint,
              externalId: item.externalId,
              title: item.title,
              severity: item.severity,
              assetIdentifier: item.assetIdentifier,
              action: actions[offset + index],
              selected: actions[offset + index] === "create",
              normalized: item,
            }));
          items.push(
            ...(await db.insert(importItems).values(batch).returning()),
          );
        }
        await db.insert(auditEvents).values({
          organisationId: actor.organisationId,
          actorId: actor.userId,
          action: "import.previewed",
          targetType: "import_run",
          targetId: run!.id,
          metadata: {
            adapter: input.adapter,
            engagementId: input.engagementId,
            sourceEvidenceId: source.id,
            total: normalized.length,
            duplicates: duplicateCount,
          },
        });
        return {
          run: run!,
          items,
          sourceEvidence: { ...source, immutable: true },
        };
      },
    );
  } catch (error) {
    if (!(error instanceof ImportAlreadyStaged)) throw error;
    const winner = await withTenant(actor.organisationId, previousAttempt);
    if (!winner) throw new ExchangeScopeError();
    return winner;
  }
}

export async function applyScannerImport(
  actor: ExchangeActor,
  input: { importRunId: string; selectedItemIds: string[] },
) {
  const applied = await db.transaction(async (tx) => {
    // Lock the run so concurrent applies serialise; re-check status under lock.
    const [run] = await tx
      .select()
      .from(importRuns)
      .where(
        and(
          eq(importRuns.id, input.importRunId),
          eq(importRuns.organisationId, actor.organisationId),
        ),
      )
      .limit(1)
      .for("update");
    if (!run || run.status !== "previewed") throw new ExchangeScopeError();
    const [engagement] = await tx
      .select({
        clientId: engagements.clientId,
        status: engagements.status,
        archivedAt: engagements.archivedAt,
      })
      .from(engagements)
      .where(
        and(
          eq(engagements.id, run.engagementId),
          eq(engagements.organisationId, actor.organisationId),
          isNull(engagements.deletedAt),
        ),
      )
      .limit(1);
    if (!engagement) throw new ExchangeScopeError();
    // The engagement may have been archived between preview and apply.
    assertEngagementWritable(engagement);
    const scheduleBySeverity = new Map<
      string,
      { dueAt?: Date; retainUntil?: Date }
    >();
    const selectedIds = [...new Set(input.selectedItemIds)];
    const rows = selectedIds.length
      ? await tx
          .select()
          .from(importItems)
          .where(
            and(
              eq(importItems.organisationId, actor.organisationId),
              eq(importItems.importRunId, run.id),
              inArray(importItems.id, selectedIds),
              eq(importItems.action, "create"),
            ),
          )
      : [];
    if (rows.length !== selectedIds.length) throw new ExchangeScopeError();
    // Set-based apply: a handful of statements per chunk instead of several
    // round trips per item, so a 10,000-item import stays one short
    // transaction. Behaviour matches the former per-item loop.
    const applied: Array<{
      itemId: string;
      findingId: string;
      assetId?: string;
    }> = [];
    const skippedIds: string[] = [];
    const pending = rows.map((row) => ({
      row,
      item: row.normalized as unknown as NormalizedImportItem,
      identifier: importIdentifier(row.fingerprint),
    }));
    // A finding (possibly soft-deleted, or from another preview) already
    // holding an identifier is skipped rather than aborting the transaction.
    const taken = new Set<string>();
    for (const part of chunks(pending, IMPORT_CHUNK)) {
      const existing = await tx
        .select({ identifier: findings.identifier })
        .from(findings)
        .where(
          and(
            eq(findings.engagementId, run.engagementId),
            inArray(
              findings.identifier,
              part.map((entry) => entry.identifier),
            ),
          ),
        );
      for (const row of existing) taken.add(row.identifier);
    }
    const creatable = pending.filter((entry) => {
      if (taken.has(entry.identifier)) {
        skippedIds.push(entry.row.id);
        return false;
      }
      taken.add(entry.identifier);
      return true;
    });

    // Reuse live scanner assets by identifier; create the rest in bulk.
    const assetIds = new Map<string, string>();
    const assetIdentifiers = [
      ...new Set(
        creatable.flatMap((entry) =>
          entry.item.assetIdentifier ? [entry.item.assetIdentifier] : [],
        ),
      ),
    ];
    for (const part of chunks(assetIdentifiers, IMPORT_CHUNK)) {
      const existing = await tx
        .select({ id: assets.id, identifier: assets.identifier })
        .from(assets)
        .where(
          and(
            eq(assets.organisationId, actor.organisationId),
            eq(assets.engagementId, run.engagementId),
            inArray(assets.identifier, part),
            isNull(assets.deletedAt),
          ),
        );
      for (const row of existing) assetIds.set(row.identifier, row.id);
    }
    const newAssets = assetIdentifiers.filter((value) => !assetIds.has(value));
    for (const part of chunks(newAssets, IMPORT_CHUNK)) {
      const inserted = await tx
        .insert(assets)
        .values(
          part.map((identifier) => ({
            organisationId: actor.organisationId,
            engagementId: run.engagementId,
            name: identifier,
            type: "scanner_target",
            identifier,
            sourceProvenance: {
              importRunId: run.id,
              adapter: run.adapter,
              sourceEvidenceId: run.sourceEvidenceId,
            },
          })),
        )
        .returning({ id: assets.id, identifier: assets.identifier });
      for (const row of inserted) assetIds.set(row.identifier, row.id);
    }

    if (engagement) {
      for (const severity of new Set(
        creatable.map((entry) => entry.item.severity),
      ))
        scheduleBySeverity.set(
          severity,
          await findingScheduleDefaults(tx, {
            organisationId: actor.organisationId,
            clientId: engagement.clientId,
            severity,
          }),
        );
    }

    for (const part of chunks(creatable, IMPORT_CHUNK)) {
      const inserted = await tx
        .insert(findings)
        .values(
          part.map(({ row, item, identifier }) => {
            const schedule = scheduleBySeverity.get(item.severity);
            return {
              organisationId: actor.organisationId,
              engagementId: run.engagementId,
              identifier,
              title: item.title,
              status: "draft" as const,
              severity: item.severity,
              dueAt: schedule?.dueAt,
              retainUntil: schedule?.retainUntil,
              cvssScore: item.cvssScore?.toFixed(1),
              technicalDetail: item.description,
              remediation: item.remediation,
              references: item.references ?? [],
              authorId: actor.userId,
              sourceFingerprint: row.fingerprint,
              sourceProvenance: {
                importRunId: run.id,
                adapter: run.adapter,
                externalId: item.externalId,
                sourceEvidenceId: run.sourceEvidenceId,
                sourceSha256: run.sourceSha256,
              },
            };
          }),
        )
        // A concurrent writer may have taken an identifier since the check.
        .onConflictDoNothing({
          target: [findings.engagementId, findings.identifier],
        })
        .returning({ id: findings.id, identifier: findings.identifier });
      const findingIds = new Map(
        inserted.map((row) => [row.identifier, row.id]),
      );
      const done: typeof applied = [];
      for (const { row, item, identifier } of part) {
        const findingId = findingIds.get(identifier);
        if (!findingId) {
          skippedIds.push(row.id);
          continue;
        }
        const assetId = item.assetIdentifier
          ? assetIds.get(item.assetIdentifier)
          : undefined;
        done.push({ itemId: row.id, findingId, assetId });
      }
      const linked = done.filter((entry) => entry.assetId);
      if (linked.length)
        await tx.insert(findingAssets).values(
          linked.map((entry) => ({
            organisationId: actor.organisationId,
            findingId: entry.findingId,
            assetId: entry.assetId!,
          })),
        );
      if (done.length)
        await tx.execute(sql`
          update import_items as item set
            selected = true, finding_id = applied.finding_id,
            asset_id = applied.asset_id, applied_at = now()
          from (values ${sql.join(
            done.map(
              (entry) =>
                sql`(${entry.itemId}::uuid, ${entry.findingId}::uuid, ${entry.assetId ?? null}::uuid)`,
            ),
            sql`, `,
          )}) as applied(id, finding_id, asset_id)
          where item.id = applied.id
            and item.organisation_id = ${actor.organisationId}
        `);
      applied.push(...done);
    }
    for (const part of chunks(skippedIds, IMPORT_CHUNK))
      await tx
        .update(importItems)
        .set({ action: "duplicate", selected: false })
        .where(inArray(importItems.id, part));
    const skipped = skippedIds.length;
    await tx
      .update(importItems)
      .set({ selected: false })
      .where(
        and(
          eq(importItems.importRunId, run.id),
          eq(importItems.action, "create"),
          selectedIds.length
            ? notInArray(importItems.id, selectedIds)
            : undefined,
        ),
      );
    await tx
      .update(importRuns)
      .set({
        status: "applied",
        appliedAt: new Date(),
        summary: {
          ...(run.summary as {
            total: number;
            new: number;
            duplicate: number;
            selected: number;
          }),
          selected: applied.length,
        },
      })
      .where(eq(importRuns.id, run.id));
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "import.applied",
      targetType: "import_run",
      targetId: run.id,
      metadata: {
        engagementId: run.engagementId,
        selected: applied.length,
        skipped,
      },
    });
    return { applied, engagementId: run.engagementId };
  });
  await emitDomainEvent({
    organisationId: actor.organisationId,
    actorUserId: actor.userId,
    eventType: "import.applied",
    title: `Scanner import applied (${applied.applied.length} findings)`,
    actionUrl: `/engagements/${applied.engagementId}?view=findings`,
    engagementId: applied.engagementId,
    payload: {
      importRunId: input.importRunId,
      engagementId: applied.engagementId,
      created: applied.applied.length,
    },
  });
  return applied.applied;
}

export async function getImportPreview(
  actor: {
    organisationId: string;
    userId?: string;
    role?: string | null;
    serviceAccountId?: string | null;
  },
  importRunId: string,
) {
  const [run] = await db
    .select()
    .from(importRuns)
    .where(
      and(
        eq(importRuns.id, importRunId),
        eq(importRuns.organisationId, actor.organisationId),
      ),
    )
    .limit(1);
  if (!run) throw new ExchangeScopeError();
  await assertActorEngagementAccess(actor, run.engagementId);
  const items = await db
    .select()
    .from(importItems)
    .where(
      and(
        eq(importItems.organisationId, actor.organisationId),
        eq(importItems.importRunId, run.id),
      ),
    )
    .orderBy(asc(importItems.title), asc(importItems.id));
  return { run, items };
}

export async function ingestScannerImport(
  actor: ExchangeActor,
  input: {
    engagementId: string;
    adapter: ImportAdapterName;
    filename: string;
    mediaType?: string;
    bytes: Uint8Array;
    applyCreates?: boolean;
    attemptId?: string;
  },
) {
  const preview = await previewScannerImport(
    actor,
    {
      engagementId: input.engagementId,
      adapter: input.adapter,
      filename: input.filename,
      mediaType:
        input.mediaType ?? mediaTypeForImport(input.filename, input.bytes),
      bytes: input.bytes,
      attemptId: input.attemptId,
    },
    input.applyCreates === false ? "ingest_without_apply" : "ingest",
  );
  // The receipt and the ingest side effects commit together. An overlapping
  // retry waits here before looking up the receipt or applying any findings.
  return withTenant(actor.organisationId, async () => {
    const [lockedRun] = await db
      .select()
      .from(importRuns)
      .where(
        and(
          eq(importRuns.organisationId, actor.organisationId),
          eq(importRuns.id, preview.run.id),
        ),
      )
      .for("update");
    if (!lockedRun) throw new ExchangeScopeError();
    const [receipt] = input.attemptId
      ? await db
          .select({ metadata: auditEvents.metadata })
          .from(auditEvents)
          .where(
            and(
              eq(auditEvents.organisationId, actor.organisationId),
              eq(auditEvents.targetType, "import_run"),
              eq(auditEvents.targetId, lockedRun.id),
              eq(auditEvents.action, "import.ingested"),
            ),
          )
          .limit(1)
      : [];
    if (!receipt && input.applyCreates !== false) {
      await applyScannerImport(actor, {
        importRunId: lockedRun.id,
        selectedItemIds: preview.items
          .filter((item) => item.action === "create")
          .map((item) => item.id),
      });
    }
    const { run, items } = await getImportPreview(actor, lockedRun.id);
    const applied =
      input.applyCreates === false
        ? []
        : items.flatMap((item) =>
            item.findingId
              ? [
                  {
                    itemId: item.id,
                    findingId: item.findingId,
                    assetId: item.assetId ?? undefined,
                  },
                ]
              : [],
          );
    const summary = summariseScannerIngest({
      adapter: input.adapter,
      filename: run.sourceFilename,
      appliedCount: applied.length,
      items,
    });
    const result = {
      run,
      items,
      applied,
      publication: "draft" as const,
      summary,
    };
    if (receipt) {
      const { noteId, timelineId } = receipt.metadata;
      if (typeof noteId !== "string" || typeof timelineId !== "string")
        throw new ExchangeScopeError();
      const [note] = await db
        .select()
        .from(notes)
        .where(
          and(
            eq(notes.id, noteId),
            eq(notes.organisationId, actor.organisationId),
            eq(notes.engagementId, run.engagementId),
            isNull(notes.deletedAt),
          ),
        );
      const [timeline] = await db
        .select()
        .from(timelineEvents)
        .where(
          and(
            eq(timelineEvents.id, timelineId),
            eq(timelineEvents.organisationId, actor.organisationId),
            eq(timelineEvents.engagementId, run.engagementId),
          ),
        );
      if (!note || !timeline) throw new ExchangeScopeError();
      return { ...result, note, timeline };
    }
    const note = await createWorkspaceNote(actor, {
      engagementId: input.engagementId,
      title: `Scanner ingest (${input.adapter})`,
      body: summary.note,
      kind: "testing_journal",
      visibility: "team",
    });
    const timeline = await createTimelineEntry(actor, {
      engagementId: input.engagementId,
      occurredAt: new Date(),
      phase: "testing",
      description: summary.timeline,
      clientVisible: false,
    });
    await db.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "import.ingested",
      targetType: "import_run",
      targetId: preview.run.id,
      metadata: {
        engagementId: input.engagementId,
        adapter: input.adapter,
        applied: applied.length,
        publication: "draft",
        noteId: note.id,
        timelineId: timeline?.id,
      },
    });
    return { ...result, note, timeline };
  });
}

export function mediaTypeForImport(filename: string, bytes: Uint8Array) {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".csv")) return "text/csv";
  const source = new TextDecoder("utf-8").decode(bytes).trimStart();
  if (source.startsWith("<")) return "application/xml";
  try {
    JSON.parse(new TextDecoder("utf-8").decode(bytes));
    return "application/json";
  } catch {
    return "text/plain";
  }
}

export async function exportOrganisation(
  actor: ExchangeActor,
  mode: "data" | "migration" = "data",
) {
  const organisationId = actor.organisationId;
  const [
    organisation,
    clientRows,
    engagementRows,
    findingRows,
    evidenceRows,
    assetRows,
    scopeVersionRows,
    scopeItemRows,
    reportRows,
    reportVersionRows,
    taskRows,
    auditRows,
    timeRows,
    noteRows,
    templateRows,
    memberRows,
  ] = await Promise.all([
    db.select().from(organisations).where(eq(organisations.id, organisationId)),
    db.select().from(clients).where(eq(clients.organisationId, organisationId)),
    db
      .select()
      .from(engagements)
      .where(eq(engagements.organisationId, organisationId)),
    db
      .select()
      .from(findings)
      .where(eq(findings.organisationId, organisationId)),
    db
      .select({
        id: evidence.id,
        clientId: evidence.clientId,
        engagementId: evidence.engagementId,
        originalFilename: evidence.originalFilename,
        mediaType: evidence.mediaType,
        sizeBytes: evidence.sizeBytes,
        sha256: evidence.sha256,
        classification: evidence.classification,
        restrictions: evidence.restrictions,
        retentionStatus: evidence.retentionStatus,
        retentionUntil: evidence.retentionUntil,
        version: evidence.version,
        immutable: evidence.immutable,
        malwareScanStatus: evidence.malwareScanStatus,
        createdAt: evidence.createdAt,
      })
      .from(evidence)
      .where(
        and(
          eq(evidence.organisationId, organisationId),
          isNull(evidence.deletedAt),
        ),
      ),
    db.select().from(assets).where(eq(assets.organisationId, organisationId)),
    db
      .select()
      .from(scopeVersions)
      .where(eq(scopeVersions.organisationId, organisationId)),
    db
      .select()
      .from(scopeItems)
      .where(eq(scopeItems.organisationId, organisationId)),
    db.select().from(reports).where(eq(reports.organisationId, organisationId)),
    db
      .select({
        id: reportVersions.id,
        reportId: reportVersions.reportId,
        version: reportVersions.version,
        status: reportVersions.status,
        content: reportVersions.content,
        immutable: reportVersions.immutable,
        renderStatus: reportVersions.renderStatus,
        checksum: reportVersions.checksum,
        createdBy: reportVersions.createdBy,
        approvedBy: reportVersions.approvedBy,
        approvedAt: reportVersions.approvedAt,
        clientVisible: reportVersions.clientVisible,
        clientApprovedBy: reportVersions.clientApprovedBy,
        clientApprovedAt: reportVersions.clientApprovedAt,
        publishedAt: reportVersions.publishedAt,
        createdAt: reportVersions.createdAt,
      })
      .from(reportVersions)
      .where(eq(reportVersions.organisationId, organisationId)),
    db.select().from(tasks).where(eq(tasks.organisationId, organisationId)),
    db
      .select()
      .from(auditEvents)
      .where(eq(auditEvents.organisationId, organisationId)),
    db
      .select()
      .from(timeEntries)
      .where(eq(timeEntries.organisationId, organisationId)),
    db.select().from(notes).where(eq(notes.organisationId, organisationId)),
    db
      .select()
      .from(findingTemplates)
      .where(eq(findingTemplates.organisationId, organisationId)),
    db
      .select({
        userId: organisationMembers.userId,
        role: organisationMembers.role,
        name: users.name,
        email: users.email,
        joinedAt: organisationMembers.joinedAt,
      })
      .from(organisationMembers)
      .innerJoin(users, eq(users.id, organisationMembers.userId))
      .where(
        and(
          eq(organisationMembers.organisationId, organisationId),
          isNull(organisationMembers.deletedAt),
        ),
      ),
  ]);
  if (!organisation[0]) throw new ExchangeScopeError();
  const migrationData =
    mode === "migration"
      ? await Promise.all([
          db
            .select()
            .from(clientContacts)
            .where(eq(clientContacts.organisationId, organisationId)),
          db
            .select()
            .from(engagementContacts)
            .where(eq(engagementContacts.organisationId, organisationId)),
          db
            .select()
            .from(engagementMembers)
            .where(eq(engagementMembers.organisationId, organisationId)),
          db
            .select()
            .from(comments)
            .where(eq(comments.organisationId, organisationId)),
          db
            .select()
            .from(findingVersions)
            .where(eq(findingVersions.organisationId, organisationId)),
          db
            .select()
            .from(findingTransitions)
            .where(eq(findingTransitions.organisationId, organisationId)),
          db
            .select()
            .from(evidenceFindings)
            .where(eq(evidenceFindings.organisationId, organisationId)),
          db
            .select()
            .from(reportTransitions)
            .where(eq(reportTransitions.organisationId, organisationId)),
          db
            .select()
            .from(reportReviews)
            .where(eq(reportReviews.organisationId, organisationId)),
          db
            .select()
            .from(remediationUpdates)
            .where(eq(remediationUpdates.organisationId, organisationId)),
          db
            .select()
            .from(retestAttempts)
            .where(eq(retestAttempts.organisationId, organisationId)),
          db
            .select()
            .from(retestNotes)
            .where(eq(retestNotes.organisationId, organisationId)),
          db
            .select()
            .from(retestEvidence)
            .where(eq(retestEvidence.organisationId, organisationId)),
        ])
      : null;
  // Soft-deleted rows (and children of deleted parents) are not exported, so
  // export → import cannot resurrect deleted data. Filter parents first.
  const liveIds: Partial<Record<ExportRefKey, Set<string>>> = {};
  const keep = <T extends ExportRefs>(rows: T[]) =>
    rows.filter(
      (row) =>
        !row.deletedAt &&
        exportRefKeys.every((key) => {
          const value = row[key];
          const live = liveIds[key];
          return !value || !live || live.has(value);
        }),
    );
  const idsOf = (rows: Array<{ id: string }>) =>
    new Set(rows.map((row) => row.id));
  const liveClients = keep(clientRows);
  liveIds.clientId = idsOf(liveClients);
  const liveEngagements = keep(engagementRows);
  liveIds.engagementId = idsOf(liveEngagements);
  const liveFindings = keep(findingRows);
  liveIds.findingId = idsOf(liveFindings);
  const liveEvidence = keep(evidenceRows);
  liveIds.evidenceId = idsOf(liveEvidence);
  const liveReports = keep(reportRows);
  liveIds.reportId = idsOf(liveReports);
  const liveReportVersions = keep(reportVersionRows);
  liveIds.reportVersionId = idsOf(liveReportVersions);
  const liveRetestAttempts = keep(migrationData?.[10] ?? []);
  liveIds.retestAttemptId = idsOf(liveRetestAttempts);
  const commentTargets: Record<string, Set<string> | undefined> = {
    finding: liveIds.findingId,
    report: liveIds.reportId,
  };
  const payload = {
    format: "dingodocs-organisation",
    version: 1,
    mode,
    exportedAt: new Date().toISOString(),
    organisation: withoutSecrets(organisation[0]),
    clients: liveClients,
    engagements: liveEngagements,
    findings: liveFindings,
    evidence: liveEvidence,
    assets: keep(assetRows),
    scopeVersions: keep(scopeVersionRows),
    scopeItems: keep(scopeItemRows),
    reports: liveReports,
    reportVersions: liveReportVersions,
    tasks: keep(taskRows),
    auditEvents: auditRows,
    timeEntries: keep(timeRows),
    ...(migrationData
      ? {
          notes: keep(noteRows).filter((row) => row.visibility !== "private"),
          findingTemplates: templateRows,
          members: memberRows,
          clientContacts: keep(migrationData[0]),
          engagementContacts: keep(migrationData[1]),
          engagementMembers: keep(migrationData[2]),
          comments: keep(migrationData[3]).filter(
            (row) =>
              row.visibility !== "private" &&
              (commentTargets[row.targetType]?.has(row.targetId) ?? true),
          ),
          findingVersions: keep(migrationData[4]),
          findingTransitions: keep(migrationData[5]),
          evidenceFindings: keep(migrationData[6]),
          reportTransitions: keep(migrationData[7]),
          reportReviews: keep(migrationData[8]),
          remediationUpdates: keep(migrationData[9]),
          retestAttempts: liveRetestAttempts,
          retestNotes: keep(migrationData[11]),
          retestEvidence: keep(migrationData[12]),
        }
      : {}),
  };
  const json = JSON.stringify(payload, null, 2);
  const checksum = createHash("sha256").update(json).digest("hex");
  await db.insert(auditEvents).values({
    organisationId,
    actorId: actor.userId,
    action: `organisation.${mode}_exported`,
    targetType: "organisation",
    targetId: organisationId,
    metadata: {
      checksum,
      counts: {
        engagements: liveEngagements.length,
        findings: liveFindings.length,
        evidence: liveEvidence.length,
      },
    },
  });
  return { payload, json, checksum };
}

const exportRefKeys = [
  "clientId",
  "engagementId",
  "findingId",
  "evidenceId",
  "reportId",
  "reportVersionId",
  "retestAttemptId",
] as const;
type ExportRefKey = (typeof exportRefKeys)[number];
type ExportRefs = { deletedAt?: Date | null } & Partial<
  Record<ExportRefKey, string | null>
>;

/** Organisation row without credentials (SSO client secret). */
function withoutSecrets(row: typeof organisations.$inferSelect) {
  const sso = row.securityPolicy?.sso;
  if (!sso) return row;
  const publicSso = { ...sso };
  delete publicSso.clientSecretEncrypted;
  return { ...row, securityPolicy: { ...row.securityPolicy, sso: publicSso } };
}

type OrganisationBundle = {
  format?: string;
  version?: number;
  mode?: string;
  checksum?: string;
  organisation?: { id?: string };
  clients?: Array<Record<string, unknown>>;
  engagements?: Array<Record<string, unknown>>;
  findings?: Array<Record<string, unknown>>;
  findingTemplates?: Array<Record<string, unknown>>;
  templates?: Array<Record<string, unknown>>;
  runbooks?: Array<Record<string, unknown>>;
  runbookTemplates?: Array<Record<string, unknown>>;
  riskMatrices?: Array<Record<string, unknown>>;
  evidence?: unknown[];
};

/** Matches the authoring statuses in which findings.ts allows content edits. */
const bundleEditableFindingStatuses: ReadonlyArray<
  (typeof findings.$inferSelect)["status"]
> = ["draft", "in_progress", "changes_requested"];

function asUuid(value: unknown) {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      value,
    )
    ? value
    : null;
}

async function resolveImportId(
  organisationId: string,
  table:
    | "clients"
    | "engagements"
    | "findings"
    | "finding_templates"
    | "runbook_templates"
    | "risk_matrices",
  candidate: unknown,
) {
  const id = asUuid(candidate);
  if (!id) return randomUUID();
  if (table === "clients") {
    const [row] = await db
      .select({ id: clients.id })
      .from(clients)
      .where(
        and(eq(clients.id, id), eq(clients.organisationId, organisationId)),
      )
      .limit(1);
    return row ? id : randomUUID();
  }
  if (table === "engagements") {
    const [row] = await db
      .select({ id: engagements.id })
      .from(engagements)
      .where(
        and(
          eq(engagements.id, id),
          eq(engagements.organisationId, organisationId),
        ),
      )
      .limit(1);
    return row ? id : randomUUID();
  }
  if (table === "findings") {
    const [row] = await db
      .select({ id: findings.id })
      .from(findings)
      .where(
        and(eq(findings.id, id), eq(findings.organisationId, organisationId)),
      )
      .limit(1);
    return row ? id : randomUUID();
  }
  if (table === "finding_templates") {
    const [row] = await db
      .select({ id: findingTemplates.id })
      .from(findingTemplates)
      .where(
        and(
          eq(findingTemplates.id, id),
          eq(findingTemplates.organisationId, organisationId),
        ),
      )
      .limit(1);
    return row ? id : randomUUID();
  }
  if (table === "runbook_templates") {
    const [row] = await db
      .select({ id: runbookTemplates.id })
      .from(runbookTemplates)
      .where(
        and(
          eq(runbookTemplates.id, id),
          eq(runbookTemplates.organisationId, organisationId),
        ),
      )
      .limit(1);
    return row ? id : randomUUID();
  }
  const [row] = await db
    .select({ id: riskMatrices.id })
    .from(riskMatrices)
    .where(
      and(
        eq(riskMatrices.id, id),
        eq(riskMatrices.organisationId, organisationId),
      ),
    )
    .limit(1);
  return row ? id : randomUUID();
}

/**
 * Import an organisation export bundle. Evidence binaries are skipped.
 * Ids that already belong to the actor org are reused (idempotent upsert);
 * foreign ids get remapped.
 */
export async function importOrganisationBundle(
  actor: ExchangeActor,
  json: string | OrganisationBundle,
) {
  const bundle: OrganisationBundle =
    typeof json === "string" ? (JSON.parse(json) as OrganisationBundle) : json;

  if (bundle.checksum) {
    const { checksum, ...rest } = bundle;
    const recomputed = createHash("sha256")
      .update(JSON.stringify(rest))
      .digest("hex");
    if (recomputed !== checksum)
      throw new Error("Organisation bundle checksum mismatch");
  }

  const bundleOrgId = bundle.organisation?.id;
  if (!bundleOrgId || bundleOrgId !== actor.organisationId) {
    throw new Error(
      "Organisation bundle organisation id does not match the active organisation",
    );
  }

  const clientIdMap = new Map<string, string>();
  const engagementIdMap = new Map<string, string>();
  const counts = {
    clients: 0,
    engagements: 0,
    findings: 0,
    /** Existing findings left untouched because they are past authoring. */
    findingsSkipped: 0,
    templates: 0,
    runbooks: 0,
    riskMatrices: 0,
    evidenceSkipped: Array.isArray(bundle.evidence)
      ? bundle.evidence.length
      : 0,
  };

  await db.transaction(async (tx) => {
    for (const row of bundle.clients ?? []) {
      const sourceId = asUuid(row.id) ?? randomUUID();
      const targetId = await resolveImportId(
        actor.organisationId,
        "clients",
        sourceId,
      );
      clientIdMap.set(sourceId, targetId);
      const values = {
        id: targetId,
        organisationId: actor.organisationId,
        name: String(row.name ?? "Imported client"),
        legalName: (row.legalName as string | null | undefined) ?? null,
        tradingName: (row.tradingName as string | null | undefined) ?? null,
        industry: (row.industry as string | null | undefined) ?? null,
        address: (row.address as string | null | undefined) ?? null,
        notes: (row.notes as string | null | undefined) ?? null,
        securityClassification: String(
          row.securityClassification ?? "Confidential",
        ),
        branding: (row.branding as Record<string, unknown> | undefined) ?? {},
        reportPreferences:
          (row.reportPreferences as Record<string, unknown> | undefined) ?? {},
        retentionPolicy:
          (row.retentionPolicy as Record<string, unknown> | undefined) ?? {},
        updatedAt: new Date(),
        deletedAt: null,
      };
      await tx
        .insert(clients)
        .values(values)
        .onConflictDoUpdate({
          target: clients.id,
          set: {
            name: values.name,
            legalName: values.legalName,
            tradingName: values.tradingName,
            industry: values.industry,
            address: values.address,
            notes: values.notes,
            securityClassification: values.securityClassification,
            branding: values.branding,
            reportPreferences: values.reportPreferences,
            retentionPolicy: values.retentionPolicy,
            updatedAt: values.updatedAt,
            deletedAt: null,
          },
        });
      counts.clients += 1;
    }

    for (const row of bundle.engagements ?? []) {
      const sourceId = asUuid(row.id) ?? randomUUID();
      const sourceClientId = asUuid(row.clientId);
      const clientId = sourceClientId
        ? clientIdMap.get(sourceClientId)
        : undefined;
      if (!clientId) continue;
      const targetId = await resolveImportId(
        actor.organisationId,
        "engagements",
        sourceId,
      );
      engagementIdMap.set(sourceId, targetId);
      const values = {
        id: targetId,
        organisationId: actor.organisationId,
        clientId,
        name: String(row.name ?? "Imported engagement"),
        reference: String(row.reference ?? `IMP-${targetId.slice(0, 8)}`),
        type: String(row.type ?? "assessment"),
        status:
          (row.status as typeof engagements.$inferInsert.status) ?? "proposed",
        objectives: (row.objectives as string | null | undefined) ?? null,
        assumptions: (row.assumptions as string | null | undefined) ?? null,
        constraints: (row.constraints as string | null | undefined) ?? null,
        dependencies: (row.dependencies as string | null | undefined) ?? null,
        securityClassification: String(
          row.securityClassification ?? "Confidential",
        ),
        health: String(row.health ?? "on_track"),
        progress: Number(row.progress ?? 0),
        tags: Array.isArray(row.tags) ? (row.tags as string[]) : [],
        retainUntil: row.retainUntil ? new Date(String(row.retainUntil)) : null,
        updatedAt: new Date(),
        deletedAt: null,
      };
      await tx
        .insert(engagements)
        .values(values)
        .onConflictDoUpdate({
          target: engagements.id,
          set: {
            clientId: values.clientId,
            name: values.name,
            reference: values.reference,
            type: values.type,
            status: values.status,
            objectives: values.objectives,
            assumptions: values.assumptions,
            constraints: values.constraints,
            dependencies: values.dependencies,
            securityClassification: values.securityClassification,
            health: values.health,
            progress: values.progress,
            tags: values.tags,
            retainUntil: values.retainUntil,
            updatedAt: values.updatedAt,
            deletedAt: null,
          },
        });
      counts.engagements += 1;
    }

    const templateRows = [
      ...(bundle.findingTemplates ?? []),
      ...(bundle.templates ?? []),
    ];
    for (const row of templateRows) {
      const sourceId = asUuid(row.id) ?? randomUUID();
      const targetId = await resolveImportId(
        actor.organisationId,
        "finding_templates",
        sourceId,
      );
      const values = {
        id: targetId,
        organisationId: actor.organisationId,
        stableKey: String(row.stableKey ?? `import-${targetId}`),
        version: Number(row.version ?? 1),
        title: String(row.title ?? "Imported template"),
        summary: String(row.summary ?? ""),
        executiveDescription:
          (row.executiveDescription as string | null | undefined) ?? null,
        technicalDescription: String(row.technicalDescription ?? ""),
        businessImpact:
          (row.businessImpact as string | null | undefined) ?? null,
        technicalImpact:
          (row.technicalImpact as string | null | undefined) ?? null,
        likelihood: (row.likelihood as string | null | undefined) ?? null,
        severity:
          (row.severity as typeof findingTemplates.$inferInsert.severity) ??
          "informational",
        riskRationale: (row.riskRationale as string | null | undefined) ?? null,
        remediation: String(row.remediation ?? ""),
        verificationSteps:
          (row.verificationSteps as string | null | undefined) ?? null,
        references: Array.isArray(row.references)
          ? (row.references as string[])
          : [],
        tags: Array.isArray(row.tags) ? (row.tags as string[]) : [],
        assessmentTypes: Array.isArray(row.assessmentTypes)
          ? (row.assessmentTypes as string[])
          : [],
        mappings: Array.isArray(row.mappings) ? row.mappings : [],
      };
      await tx
        .insert(findingTemplates)
        .values(values as typeof findingTemplates.$inferInsert)
        .onConflictDoUpdate({
          target: findingTemplates.id,
          set: {
            title: values.title,
            summary: values.summary,
            technicalDescription: values.technicalDescription,
            remediation: values.remediation,
            severity: values.severity,
          },
        });
      counts.templates += 1;
    }

    for (const row of bundle.findings ?? []) {
      const sourceId = asUuid(row.id) ?? randomUUID();
      const sourceEngagementId = asUuid(row.engagementId);
      const engagementId = sourceEngagementId
        ? engagementIdMap.get(sourceEngagementId)
        : undefined;
      if (!engagementId) continue;
      const targetId = await resolveImportId(
        actor.organisationId,
        "findings",
        sourceId,
      );
      const [existing] = await tx
        .select()
        .from(findings)
        .where(
          and(
            eq(findings.id, targetId),
            eq(findings.organisationId, actor.organisationId),
          ),
        )
        .for("update");
      // A bundle must never rewrite reviewed, approved or published work.
      if (
        existing &&
        !bundleEditableFindingStatuses.includes(existing.status)
      ) {
        counts.findingsSkipped += 1;
        continue;
      }
      const values = {
        id: targetId,
        organisationId: actor.organisationId,
        engagementId,
        identifier: String(row.identifier ?? `F-${targetId.slice(0, 8)}`),
        title: String(row.title ?? "Imported finding"),
        // Imports never carry workflow state: new findings start as
        // unpublished drafts and existing ones keep their own status.
        status: existing?.status ?? "draft",
        clientVisible: false,
        publishedAt: null,
        approvedVersion: null,
        severity:
          (row.severity as typeof findings.$inferInsert.severity) ??
          "informational",
        executiveSummary:
          (row.executiveSummary as string | null | undefined) ?? null,
        technicalDetail:
          (row.technicalDetail as string | null | undefined) ?? null,
        remediation: (row.remediation as string | null | undefined) ?? null,
        references: Array.isArray(row.references)
          ? (row.references as string[])
          : [],
        mappings: Array.isArray(row.mappings) ? row.mappings : [],
        sourceProvenance:
          (row.sourceProvenance as Record<string, unknown> | undefined) ?? {},
        retainUntil: row.retainUntil ? new Date(String(row.retainUntil)) : null,
        updatedAt: new Date(),
        deletedAt: null,
      };
      if (!existing) {
        await tx
          .insert(findings)
          .values(values as typeof findings.$inferInsert);
      } else {
        // Keep the pre-import content recoverable, as other edits do.
        await tx
          .insert(findingVersions)
          .values({
            organisationId: actor.organisationId,
            findingId: existing.id,
            version: existing.version,
            snapshot: { ...existing },
            changedBy: actor.userId,
            changeSummary: "Before organisation bundle import",
          })
          .onConflictDoNothing();
        const [updated] = await tx
          .update(findings)
          .set({
            engagementId: values.engagementId,
            identifier: values.identifier,
            title: values.title,
            severity: values.severity,
            executiveSummary: values.executiveSummary,
            technicalDetail: values.technicalDetail,
            remediation: values.remediation,
            sourceProvenance: values.sourceProvenance,
            retainUntil: values.retainUntil,
            version: existing.version + 1,
            updatedAt: values.updatedAt,
            deletedAt: null,
          })
          .where(
            and(
              eq(findings.id, existing.id),
              eq(findings.organisationId, actor.organisationId),
              eq(findings.status, existing.status),
              eq(findings.version, existing.version),
            ),
          )
          .returning({ id: findings.id });
        if (!updated) {
          counts.findingsSkipped += 1;
          continue;
        }
      }
      await tx.insert(auditEvents).values({
        organisationId: actor.organisationId,
        actorId: actor.userId,
        action: existing ? "finding.import_updated" : "finding.imported",
        targetType: "finding",
        targetId,
        previousValues: existing
          ? {
              title: existing.title,
              severity: existing.severity,
              version: existing.version,
            }
          : undefined,
        metadata: {
          source: "organisation_bundle",
          engagementId,
          status: values.status,
        },
      });
      counts.findings += 1;
    }

    const runbookRows = [
      ...(bundle.runbookTemplates ?? []),
      ...(bundle.runbooks ?? []),
    ];
    for (const row of runbookRows) {
      const sourceId = asUuid(row.id) ?? randomUUID();
      const targetId = await resolveImportId(
        actor.organisationId,
        "runbook_templates",
        sourceId,
      );
      const values = {
        id: targetId,
        organisationId: actor.organisationId,
        name: String(row.name ?? "Imported runbook"),
        description: (row.description as string | null | undefined) ?? null,
        assessmentTypes: Array.isArray(row.assessmentTypes)
          ? (row.assessmentTypes as string[])
          : [],
        tags: Array.isArray(row.tags) ? (row.tags as string[]) : [],
        version: Number(row.version ?? 1),
        status: String(row.status ?? "draft"),
        createdBy: actor.userId,
        updatedAt: new Date(),
      };
      await tx
        .insert(runbookTemplates)
        .values(values)
        .onConflictDoUpdate({
          target: runbookTemplates.id,
          set: {
            name: values.name,
            description: values.description,
            assessmentTypes: values.assessmentTypes,
            tags: values.tags,
            status: values.status,
            updatedAt: values.updatedAt,
          },
        });
      counts.runbooks += 1;
    }

    for (const row of bundle.riskMatrices ?? []) {
      const sourceId = asUuid(row.id) ?? randomUUID();
      const targetId = await resolveImportId(
        actor.organisationId,
        "risk_matrices",
        sourceId,
      );
      const values = {
        id: targetId,
        organisationId: actor.organisationId,
        clientId: (() => {
          const sourceClientId = asUuid(row.clientId);
          if (!sourceClientId) return null;
          return clientIdMap.get(sourceClientId) ?? null;
        })(),
        name: String(row.name ?? "Imported matrix"),
        definition: (row.definition as {
          likelihood: Array<{ key: string; label: string; order: number }>;
          impact: Array<{ key: string; label: string; order: number }>;
          ratings: Array<{
            likelihood: string;
            impact: string;
            severity: "informational" | "low" | "medium" | "high" | "critical";
            label: string;
            colour: string;
          }>;
        }) ?? { likelihood: [], impact: [], ratings: [] },
        isDefault: Boolean(row.isDefault),
        version: Number(row.version ?? 1),
        createdBy: actor.userId,
      };
      await tx
        .insert(riskMatrices)
        .values(values as typeof riskMatrices.$inferInsert)
        .onConflictDoUpdate({
          target: riskMatrices.id,
          set: {
            name: values.name,
            definition: values.definition,
            isDefault: values.isDefault,
            version: values.version,
          },
        });
      counts.riskMatrices += 1;
    }
  });

  await db.insert(auditEvents).values({
    organisationId: actor.organisationId,
    actorId: actor.userId,
    action: "organisation.imported",
    targetType: "organisation",
    targetId: actor.organisationId,
    metadata: counts,
  });
  await emitDomainEvent({
    organisationId: actor.organisationId,
    actorUserId: actor.userId,
    eventType: "import.applied",
    title: `Organisation bundle imported (${counts.findings} findings)`,
    actionUrl: "/imports",
    payload: counts,
  });
  return counts;
}
