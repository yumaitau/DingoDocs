import "server-only";

import { randomUUID } from "node:crypto";
import { and, asc, desc, eq, inArray, isNull } from "drizzle-orm";
import { db } from "@/db";
import {
  assets,
  auditEvents,
  backgroundJobs,
  clients,
  engagements,
  evidence,
  evidenceFindings,
  findingAssets,
  findings,
  organisations,
  reportReviews,
  reportTemplates,
  reportTransitions,
  reportVersions,
  reports,
  riskMatrices,
  scopeItems,
  scopeVersions,
  type ReportFormat,
  type ReportSectionDefinition,
  type ReportTemplateDefinition,
  type RiskMatrixDefinition,
} from "@/db/schema";
import { storage } from "@/lib/storage";
import { assertEngagementWritable } from "./engagement-guards";
import type { StorageProvider } from "@/lib/storage/types";
import {
  parseReportSections,
  examSchema,
  MAX_LAYOUT_LENGTH,
} from "@/lib/reports/layout";
import { safeLogoDataUri } from "@/lib/reports/branding";
import { parseRedactionTerms, redactReportText } from "@/lib/reports/redact";
import {
  applyClientReportPreferences,
  positiveDays,
  retainUntilFromDays,
} from "@/lib/clients/policy";
import { readClientReportDefaults } from "./client-defaults";
import { emitDomainEvent } from "./domain-events";
import {
  DEFAULT_CONFIDENTIALITY_NOTICE,
  DEFAULT_METHODOLOGY,
  DEFAULT_PENTEST_GLOSSARY,
  DEFAULT_SEVERITY_RATINGS,
  professionalPentestTemplate,
} from "@/lib/reports/professional-template";
import {
  renderReport,
  reportMediaTypes,
  type ReportDocumentModel,
  type ReportFindingModel,
} from "./report-renderers";
import { diffReportVersions } from "./report-diff";
import {
  defaultExecutiveSummary,
  reportableFindingStatuses,
} from "./report-client-view";

export { diffReportVersions };

export type ReportKind =
  | "assessment"
  | "attestation"
  | "remediation_letter"
  | "retest"
  | "zero_finding";

export type ReportActor = { organisationId: string; userId: string };
export type ReportStatus = typeof reports.$inferSelect.status;

const reportWorkflow: Record<ReportStatus, readonly ReportStatus[]> = {
  draft: ["internal_review"],
  internal_review: ["changes_requested", "qa_approved"],
  changes_requested: ["draft", "internal_review"],
  qa_approved: ["client_review", "approved", "changes_requested"],
  client_review: ["changes_requested", "approved"],
  approved: ["published", "changes_requested"],
  published: ["superseded", "archived"],
  superseded: ["archived"],
  archived: [],
};

/** Transitions out of publication that change status but never content. */
const lifecycleOnlyStatuses: readonly ReportStatus[] = [
  "superseded",
  "archived",
];

export class ReportScopeError extends Error {
  constructor(message = "Report is unavailable in the active organisation") {
    super(message);
    this.name = "ReportScopeError";
  }
}

export function validateReportTemplate(definition: ReportTemplateDefinition) {
  if (JSON.stringify(definition).length > MAX_LAYOUT_LENGTH)
    throw new Error("Report layout exceeds the 40 MB limit");
  definition.sections = parseReportSections(definition.sections);
  if (definition.exam) definition.exam = examSchema.parse(definition.exam);
  if (!definition.sections.length)
    throw new Error("A report template requires sections");
  const ids = new Set<string>();
  for (const section of definition.sections) {
    if (!section.id?.trim() || ids.has(section.id))
      throw new Error("Report section identifiers must be unique");
    ids.add(section.id);
    if (section.type === "reusable_content" && !section.reusableKey)
      throw new Error("Reusable sections require a reusable content key");
  }
  if (
    !/^#[0-9a-f]{6}$/i.test(definition.branding.primaryColour) ||
    !/^#[0-9a-f]{6}$/i.test(definition.branding.accentColour)
  )
    throw new Error("Brand colours must use six-digit hexadecimal values");
  if (definition.typography.bodySize < 8 || definition.typography.bodySize > 16)
    throw new Error("Report body text must be between 8 and 16 points");
  return definition;
}

export async function createReportTemplate(
  actor: ReportActor,
  input: {
    name: string;
    clientId?: string;
    definition: ReportTemplateDefinition;
    customCss?: string;
  },
) {
  validateReportTemplate(input.definition);
  await assertClient(actor.organisationId, input.clientId);
  const [latest] = await db
    .select({ version: reportTemplates.version })
    .from(reportTemplates)
    .where(
      and(
        eq(reportTemplates.organisationId, actor.organisationId),
        eq(reportTemplates.name, input.name),
      ),
    )
    .orderBy(desc(reportTemplates.version))
    .limit(1);
  const [row] = await db
    .insert(reportTemplates)
    .values({
      organisationId: actor.organisationId,
      clientId: input.clientId,
      name: input.name.trim(),
      version: (latest?.version ?? 0) + 1,
      definition: input.definition,
      customCss: input.customCss,
      createdBy: actor.userId,
    })
    .returning();
  await db.insert(auditEvents).values({
    organisationId: actor.organisationId,
    actorId: actor.userId,
    action: "report_template.created",
    targetType: "report_template",
    targetId: row?.id,
    metadata: {
      name: input.name,
      version: row?.version,
      clientId: input.clientId ?? null,
    },
  });
  return row;
}

export async function reviseReportTemplate(
  actor: ReportActor,
  templateId: string,
  input: { definition: ReportTemplateDefinition; customCss?: string },
) {
  validateReportTemplate(input.definition);
  return db.transaction(async (tx) => {
    const template = await requireTemplate(
      tx,
      actor.organisationId,
      templateId,
    );
    const [latest] = await tx
      .select()
      .from(reportTemplates)
      .where(
        and(
          eq(reportTemplates.organisationId, actor.organisationId),
          eq(reportTemplates.name, template.name),
        ),
      )
      .orderBy(desc(reportTemplates.version))
      .limit(1);
    if (!latest || latest.id !== template.id)
      throw new Error("Only the latest report template can be revised");
    const [revision] = await tx
      .insert(reportTemplates)
      .values({
        organisationId: actor.organisationId,
        clientId: template.clientId,
        name: template.name,
        version: template.version + 1,
        definition: input.definition,
        customCss: input.customCss,
        createdBy: actor.userId,
      })
      .returning();
    await tx
      .update(reportTemplates)
      .set({ supersededAt: new Date() })
      .where(eq(reportTemplates.id, template.id));
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "report_template.revised",
      targetType: "report_template",
      targetId: revision?.id,
      metadata: {
        previousTemplateId: template.id,
        version: revision?.version,
      },
    });
    return revision;
  });
}

export async function createReport(
  actor: ReportActor,
  input: {
    engagementId: string;
    templateId: string;
    title: string;
    kind?: ReportKind;
  },
) {
  const template = await requireTemplate(
    db,
    actor.organisationId,
    input.templateId,
  );
  const engagement = await requireEngagement(
    actor.organisationId,
    input.engagementId,
  );
  assertEngagementWritable(engagement);
  if (template.clientId && template.clientId !== engagement.clientId)
    throw new ReportScopeError("Template belongs to another client");
  const defaults = await readClientReportDefaults(engagement.clientId);
  const kind = input.kind ?? "assessment";
  const reportId = randomUUID();
  const versionId = randomUUID();
  const { model, redactionTerms } = await buildReportModel({
    organisationId: actor.organisationId,
    reportId,
    reportVersionId: versionId,
    version: 1,
    title: input.title,
    engagement,
    template,
    preferences: defaults.reportPreferences,
    kind,
  });
  const retainUntil = retainUntilFromDays(
    positiveDays(defaults?.retentionPolicy.reportDays),
  );
  return db.transaction(async (tx) => {
    // Re-check under lock: the engagement may have been archived while the
    // model was being built.
    await lockWritableEngagement(tx, actor.organisationId, engagement.id);
    const [report] = await tx
      .insert(reports)
      .values({
        id: reportId,
        organisationId: actor.organisationId,
        clientId: engagement.clientId,
        engagementId: engagement.id,
        templateId: template.id,
        templateVersion: template.version,
        title: input.title.trim(),
        kind,
        retainUntil,
        createdBy: actor.userId,
      })
      .returning();
    const [version] = await tx
      .insert(reportVersions)
      .values({
        id: versionId,
        organisationId: actor.organisationId,
        reportId,
        version: 1,
        status: "draft",
        content: model,
        redactionTerms,
        createdBy: actor.userId,
      })
      .returning();
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "report.created",
      targetType: "report",
      targetId: reportId,
      metadata: {
        engagementId: engagement.id,
        templateId: template.id,
        templateVersion: template.version,
      },
    });
    return {
      report,
      version: { ...version, redactionTerms: undefined },
      model,
    };
  });
}

export async function saveReportDraft(
  actor: ReportActor,
  reportId: string,
  input: {
    versionId: string;
    expectedRevision: string;
    definition: ReportTemplateDefinition;
    customCss?: string;
  },
) {
  validateReportTemplate(input.definition);
  return db.transaction(async (tx) => {
    const report = await requireReport(tx, actor.organisationId, reportId);
    await lockWritableEngagement(tx, actor.organisationId, report.engagementId);
    const [version] = await tx
      .select()
      .from(reportVersions)
      .where(
        and(
          eq(reportVersions.id, input.versionId),
          eq(reportVersions.reportId, report.id),
          eq(reportVersions.organisationId, actor.organisationId),
        ),
      )
      .for("update");
    if (!version || version.version !== report.currentVersion)
      throw new ReportScopeError(
        "This is no longer the current report version",
      );
    if (
      version.immutable ||
      !["draft", "changes_requested"].includes(version.status)
    )
      throw new Error("Only draft reports or requested changes can be edited");
    if (["queued", "running"].includes(version.renderStatus))
      throw new Error("Wait for report generation to finish before editing");
    const current = version.content as ReportDocumentModel;
    if ((current.editRevision ?? "initial") !== input.expectedRevision)
      throw new Error(
        "This draft changed in another window. Reload before saving.",
      );
    const definition = input.definition;
    const previousSections = new Map(
      current.sections.map((section) => [section.definition.id, section]),
    );
    const content: ReportDocumentModel = {
      ...current,
      editRevision: randomUUID(),
      exam: definition.exam,
      classification: definition.classification,
      organisationName:
        definition.branding.organisationName || current.organisationName,
      sections: definition.sections.map((section) => {
        const previous = previousSections.get(section.id);
        const autoSummary =
          section.type === "executive_summary" &&
          (!section.content?.trim() ||
            (previous &&
              previous.content === section.content &&
              isAutomaticSummary(previous, current)));
        return {
          definition: { ...section, content: undefined },
          ...(section.type === "executive_summary" && {
            autoSummary: Boolean(autoSummary),
          }),
          content: autoSummary
            ? defaultExecutiveSummary(current.severityCounts, current.findings)
            : section.content,
        };
      }),
      theme: {
        ...current.theme,
        primaryColour: definition.branding.primaryColour,
        accentColour: definition.branding.accentColour,
        headerLeft: definition.header.left,
        headerRight: definition.header.right,
        footerLeft: definition.footer.left,
        customCss: input.customCss,
      },
    };
    await tx
      .update(reportVersions)
      .set({
        content,
        renderStatus: "not_requested",
        renderError: null,
        renderedAt: null,
        exportKeys: {},
        exportChecksums: {},
        storageKeyPdf: null,
        storageKeyDocx: null,
        checksum: null,
      })
      .where(eq(reportVersions.id, version.id));
    await tx
      .update(reports)
      .set({ updatedAt: new Date() })
      .where(eq(reports.id, report.id));
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "report.draft_saved",
      targetType: "report",
      targetId: report.id,
      metadata: { version: version.version, blocks: content.sections.length },
    });
    return content;
  });
}

export async function createReportRevision(
  actor: ReportActor,
  reportId: string,
) {
  return db.transaction(async (tx) => {
    const report = await requireReport(tx, actor.organisationId, reportId);
    await lockWritableEngagement(tx, actor.organisationId, report.engagementId);
    const current = await requireCurrentVersion(
      tx,
      actor.organisationId,
      report,
    );
    if (!current.immutable && report.status !== "published")
      throw new Error(
        "Create a revision only after a report has been published",
      );
    const version = report.currentVersion + 1;
    const id = randomUUID();
    if (!report.templateId)
      throw new Error("A report template is required to create a revision");
    const template = await requireTemplate(
      tx,
      actor.organisationId,
      report.templateId,
    );
    const engagement = await requireEngagement(
      actor.organisationId,
      report.engagementId,
    );
    const { model: content, redactionTerms } = await buildReportModel({
      previousTerms: current.redactionTerms,
      organisationId: actor.organisationId,
      reportId: report.id,
      reportVersionId: id,
      version,
      title: report.title,
      engagement,
      template,
      kind: report.kind as ReportKind,
    });
    const previousContent = current.content as ReportDocumentModel;
    if (previousContent.editRevision) {
      content.sections = refreshSummarySections(previousContent, content);
      content.exam = previousContent.exam;
      content.theme = previousContent.theme;
      content.classification = previousContent.classification;
      content.organisationName = previousContent.organisationName;
      content.editRevision = randomUUID();
    }
    await tx
      .update(reportVersions)
      .set({ status: "superseded" })
      .where(eq(reportVersions.id, current.id));
    const [revision] = await tx
      .insert(reportVersions)
      .values({
        id,
        organisationId: actor.organisationId,
        reportId: report.id,
        version,
        status: "draft",
        content,
        redactionTerms,
        createdBy: actor.userId,
      })
      .returning();
    await tx
      .update(reports)
      .set({ currentVersion: version, status: "draft", updatedAt: new Date() })
      .where(eq(reports.id, report.id));
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "report.revision_created",
      targetType: "report",
      targetId: report.id,
      metadata: { previousVersion: current.version, version },
    });
    return revision;
  });
}

export async function transitionReport(
  actor: ReportActor,
  input: { reportId: string; toStatus: ReportStatus; comment?: string },
) {
  const updated = await db.transaction(async (tx) => {
    const report = await requireReport(
      tx,
      actor.organisationId,
      input.reportId,
    );
    await lockWritableEngagement(tx, actor.organisationId, report.engagementId);
    const version = await requireCurrentVersion(
      tx,
      actor.organisationId,
      report,
    );
    if (!reportWorkflow[report.status].includes(input.toStatus))
      throw new Error(
        `Report cannot transition from ${report.status} to ${input.toStatus}`,
      );
    // Immutable (published) versions may only move along the status-only
    // lifecycle; their content, exports and approvals never change.
    if (version.immutable && !lifecycleOnlyStatuses.includes(input.toStatus))
      throw new Error("Published report versions are immutable");
    if (input.toStatus === "changes_requested" && !input.comment?.trim())
      throw new Error("Changes requested requires a comment");
    if (input.toStatus === "qa_approved" && version.createdBy === actor.userId)
      throw new Error("Report authors cannot complete QA approval");
    if (input.toStatus === "approved" && version.approvedBy === actor.userId)
      throw new Error("Final approval requires a different approver from QA");
    if (input.toStatus === "published" && version.renderStatus !== "completed")
      throw new Error("Generate final exports before publication");
    const now = new Date();
    const [updated] = await tx
      .update(reports)
      .set({ status: input.toStatus, updatedAt: now })
      .where(and(eq(reports.id, report.id), eq(reports.status, report.status)))
      .returning();
    if (!updated) throw new Error("Report state changed; reload and retry");
    await tx
      .update(reportVersions)
      .set({
        status: input.toStatus,
        immutable: version.immutable || input.toStatus === "published",
        approvedBy: ["qa_approved", "approved", "published"].includes(
          input.toStatus,
        )
          ? actor.userId
          : version.approvedBy,
        approvedAt: input.toStatus === "approved" ? now : version.approvedAt,
        publishedAt: input.toStatus === "published" ? now : version.publishedAt,
      })
      .where(eq(reportVersions.id, version.id));
    await tx.insert(reportTransitions).values({
      organisationId: actor.organisationId,
      reportId: report.id,
      reportVersionId: version.id,
      fromStatus: report.status,
      toStatus: input.toStatus,
      actorId: actor.userId,
      comment: input.comment,
    });
    await tx.insert(reportReviews).values({
      organisationId: actor.organisationId,
      reportVersionId: version.id,
      reviewerId: actor.userId,
      decision: input.toStatus,
      comment: input.comment,
    });
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action:
        input.toStatus === "published"
          ? "report.published"
          : "report.transitioned",
      targetType: "report",
      targetId: report.id,
      previousValues: { status: report.status },
      newValues: { status: input.toStatus },
      metadata: { version: version.version, comment: input.comment ?? null },
    });
    return updated;
  });
  const published = updated.status === "published";
  await emitDomainEvent({
    organisationId: actor.organisationId,
    actorUserId: actor.userId,
    eventType: published ? "report.published" : "report.transitioned",
    title: published
      ? `Report published: ${updated.title}`
      : `Report transitioned to ${updated.status}: ${updated.title}`,
    actionUrl: `/reports/${updated.id}`,
    engagementId: updated.engagementId,
    payload: {
      reportId: updated.id,
      status: updated.status,
      engagementId: updated.engagementId,
    },
  });
  return updated;
}

export async function queueReportGeneration(
  actor: ReportActor,
  reportId: string,
  formats: ReportFormat[] = [
    "pdf",
    "docx",
    "html",
    "markdown",
    "json",
    "xlsx",
    "pptx",
  ],
) {
  const selected = [...new Set(formats)];
  return db.transaction(async (tx) => {
    const report = await requireReport(tx, actor.organisationId, reportId);
    await lockWritableEngagement(tx, actor.organisationId, report.engagementId);
    const [version] = await tx
      .select()
      .from(reportVersions)
      .where(
        and(
          eq(reportVersions.reportId, report.id),
          eq(reportVersions.version, report.currentVersion),
          eq(reportVersions.organisationId, actor.organisationId),
        ),
      )
      .for("update");
    if (!version || version.immutable)
      throw new Error("Published report versions are immutable");
    if (["queued", "running"].includes(version.renderStatus))
      throw new Error("Report generation is already in progress");
    await tx
      .update(reportVersions)
      .set({ renderStatus: "queued", renderError: null })
      .where(eq(reportVersions.id, version.id));
    await tx
      .insert(backgroundJobs)
      .values({
        organisationId: actor.organisationId,
        type: "report.generate",
        payload: { reportVersionId: version.id, formats: selected },
        // The locked render status rejects concurrent requests; a new attempt
        // needs its own key after a completed or failed generation.
        idempotencyKey: `report.generate:${version.id}:${randomUUID()}`,
      })
      .onConflictDoNothing();
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "report.generation_queued",
      targetType: "report",
      targetId: report.id,
      metadata: { version: version.version, formats: selected },
    });
    return version;
  });
}

export async function generateReportJob(
  reportVersionId: string,
  formats: ReportFormat[],
  provider: StorageProvider = storage(),
) {
  const [version] = await db
    .select()
    .from(reportVersions)
    .where(eq(reportVersions.id, reportVersionId))
    .limit(1);
  if (!version) return;
  const [report] = await db
    .select()
    .from(reports)
    .where(eq(reports.id, version.reportId))
    .limit(1);
  if (!report) return;
  await db
    .update(reportVersions)
    .set({ renderStatus: "running", renderError: null })
    .where(eq(reportVersions.id, version.id));
  const keys = { ...version.exportKeys };
  const checksums = { ...version.exportChecksums };
  const storedKeys: string[] = [];
  try {
    for (const format of formats) {
      const output = await renderReport(
        version.content as ReportDocumentModel,
        format,
      );
      const key = `${version.organisationId}/${report.clientId}/${report.id}/v${version.version}/${randomUUID()}.${format === "markdown" ? "md" : format}`;
      const stored = await provider.put({
        key,
        body: output,
        mediaType: reportMediaTypes[format],
        expectedSize: output.byteLength,
      });
      storedKeys.push(stored.key);
      keys[format] = stored.key;
      checksums[format] = stored.sha256;
    }
    await db
      .update(reportVersions)
      .set({
        exportKeys: keys,
        exportChecksums: checksums,
        storageKeyPdf: keys.pdf,
        storageKeyDocx: keys.docx,
        checksum: checksums.pdf ?? checksums.docx,
        renderStatus: "completed",
        renderedAt: new Date(),
        renderError: null,
      })
      .where(eq(reportVersions.id, version.id));
  } catch (error) {
    // Best-effort cleanup: a failed delete must not stop the version being
    // marked failed, or it would stay "running" forever.
    await Promise.allSettled(storedKeys.map((key) => provider.delete(key)));
    await db
      .update(reportVersions)
      .set({
        renderStatus: "failed",
        renderError:
          error instanceof Error
            ? error.message.slice(0, 2_000)
            : "Unknown render failure",
      })
      .where(eq(reportVersions.id, version.id));
    throw error;
  }
}

export async function getReportWorkspace(
  organisationId: string,
  reportId: string,
) {
  const report = await requireReport(db, organisationId, reportId);
  const versions = await db
    .select()
    .from(reportVersions)
    .where(
      and(
        eq(reportVersions.organisationId, organisationId),
        eq(reportVersions.reportId, reportId),
      ),
    )
    .orderBy(desc(reportVersions.version));
  const transitions = await db
    .select()
    .from(reportTransitions)
    .where(
      and(
        eq(reportTransitions.organisationId, organisationId),
        eq(reportTransitions.reportId, reportId),
      ),
    )
    .orderBy(asc(reportTransitions.createdAt));
  return {
    report,
    current: versions.find(
      (version) => version.version === report.currentVersion,
    )!,
    versions,
    transitions,
  };
}

export async function getReportExport(
  actor: ReportActor,
  input: { reportVersionId: string; format: ReportFormat },
) {
  const [version] = await db
    .select()
    .from(reportVersions)
    .where(
      and(
        eq(reportVersions.id, input.reportVersionId),
        eq(reportVersions.organisationId, actor.organisationId),
      ),
    )
    .limit(1);
  const key = version?.exportKeys[input.format];
  if (!version || !key)
    throw new ReportScopeError("Report export is unavailable");
  await db.insert(auditEvents).values({
    organisationId: actor.organisationId,
    actorId: actor.userId,
    action: "report.export_downloaded",
    targetType: "report",
    targetId: version.reportId,
    metadata: {
      reportVersionId: version.id,
      version: version.version,
      format: input.format,
    },
  });
  return { version, key, mediaType: reportMediaTypes[input.format] };
}

export async function refreshReportFindings(
  actor: ReportActor,
  reportId: string,
) {
  return db.transaction(async (tx) => {
    const report = await requireReport(tx, actor.organisationId, reportId);
    await lockWritableEngagement(tx, actor.organisationId, report.engagementId);
    const [version] = await tx
      .select()
      .from(reportVersions)
      .where(
        and(
          eq(reportVersions.reportId, report.id),
          eq(reportVersions.version, report.currentVersion),
          eq(reportVersions.organisationId, actor.organisationId),
        ),
      )
      .for("update");
    if (!version)
      throw new ReportScopeError("Current report version is unavailable");
    if (
      version.immutable ||
      !["draft", "changes_requested"].includes(version.status)
    )
      throw new Error("Only draft reports or requested changes can be edited");
    if (["queued", "running"].includes(version.renderStatus))
      throw new Error("Wait for report generation to finish before editing");
    if (!report.templateId)
      throw new Error("A report template is required to refresh findings");
    const template = await requireTemplate(
      tx,
      actor.organisationId,
      report.templateId,
    );
    const engagement = await requireEngagement(
      actor.organisationId,
      report.engagementId,
    );
    const { model: fresh, redactionTerms } = await buildReportModel({
      previousTerms: version.redactionTerms,
      organisationId: actor.organisationId,
      reportId: report.id,
      reportVersionId: version.id,
      version: version.version,
      title: report.title,
      engagement,
      template,
      kind: report.kind as ReportKind,
    });
    const current = version.content as ReportDocumentModel;
    const content: ReportDocumentModel = {
      ...current,
      editRevision: randomUUID(),
      findings: fresh.findings,
      severityCounts: fresh.severityCounts,
      recommendations: fresh.recommendations,
      riskMatrix: fresh.riskMatrix,
      assets: fresh.assets,
      evidence: fresh.evidence,
      scope: fresh.scope,
      sections: refreshSummarySections(current, fresh),
    };
    await tx
      .update(reportVersions)
      .set({
        content,
        redactionTerms,
        renderStatus: "not_requested",
        renderError: null,
        renderedAt: null,
        exportKeys: {},
        exportChecksums: {},
        storageKeyPdf: null,
        storageKeyDocx: null,
        checksum: null,
      })
      .where(eq(reportVersions.id, version.id));
    await tx
      .update(reports)
      .set({ updatedAt: new Date() })
      .where(eq(reports.id, report.id));
    await tx.insert(auditEvents).values({
      organisationId: actor.organisationId,
      actorId: actor.userId,
      action: "report.findings_refreshed",
      targetType: "report",
      targetId: report.id,
      metadata: {
        version: version.version,
        findings: content.findings.length,
      },
    });
    return content;
  });
}

function isAutomaticSummary(
  section: ReportDocumentModel["sections"][number],
  model: ReportDocumentModel,
) {
  if (section.definition.type !== "executive_summary") return false;
  return (
    section.autoSummary ??
    (!section.content?.trim() ||
      section.content ===
        defaultExecutiveSummary(model.severityCounts, model.findings))
  );
}

function refreshSummarySections(
  current: ReportDocumentModel,
  fresh: ReportDocumentModel,
) {
  return current.sections.map((section) =>
    isAutomaticSummary(section, current)
      ? {
          ...section,
          autoSummary: true,
          content: defaultExecutiveSummary(
            fresh.severityCounts,
            fresh.findings,
          ),
        }
      : section,
  );
}

type EngagementRow = typeof engagements.$inferSelect;
type TemplateRow = typeof reportTemplates.$inferSelect;

function withKindSections(
  template: TemplateRow,
  kind: ReportKind,
): TemplateRow {
  const sections = sectionsForKind(kind);
  if (!sections) return template;
  return {
    ...template,
    definition: {
      ...template.definition,
      sections,
    },
  };
}

function sectionsForKind(kind: ReportKind): ReportSectionDefinition[] | null {
  const base = professionalPentestTemplate();
  if (kind === "assessment") return null;
  if (kind === "attestation")
    return [
      { id: "cover", type: "cover" },
      {
        id: "confidentiality",
        type: "confidentiality",
        title: "Confidentiality and distribution",
        content: DEFAULT_CONFIDENTIALITY_NOTICE,
      },
      {
        id: "executive-summary",
        type: "executive_summary",
        title: "Letter of attestation",
        content:
          "This letter attests that {{organisation.name}} performed {{engagement.name}} ({{engagement.reference}}) for {{client.name}} between {{engagement.startDate}} and {{engagement.endDate}}.",
      },
      {
        id: "methodology",
        type: "methodology",
        title: "Assessment methodology",
        reusableKey: "methodology",
      },
      {
        id: "scope",
        type: "scope",
        title: "Project scope",
      },
      {
        id: "contacts",
        type: "contacts",
        title: "Contacts",
      },
    ];
  if (kind === "remediation_letter")
    return [
      { id: "cover", type: "cover" },
      {
        id: "executive-summary",
        type: "executive_summary",
        title: "Remediation summary",
        content:
          "This letter summarises remediation priorities from {{engagement.name}} for {{client.name}}.",
      },
      {
        id: "chart",
        type: "chart",
        title: "Finding severity overview",
        condition: { field: "hasFindings", operator: "truthy" },
      },
      {
        id: "recommendations",
        type: "recommendations",
        title: "Prioritised recommendations",
      },
      {
        id: "findings",
        type: "findings",
        title: "Open findings",
      },
    ];
  if (kind === "retest")
    return [
      { id: "cover", type: "cover" },
      {
        id: "executive-summary",
        type: "executive_summary",
        title: "Retest summary",
        content:
          "This retest report covers verification of previously reported findings for {{engagement.name}}.",
      },
      {
        id: "chart",
        type: "chart",
        title: "Finding severity overview",
        condition: { field: "hasFindings", operator: "truthy" },
      },
      {
        id: "findings",
        type: "findings",
        title: "Retested findings",
      },
      {
        id: "recommendations",
        type: "recommendations",
        title: "Remaining recommendations",
      },
    ];
  if (kind === "zero_finding")
    return [
      { id: "cover", type: "cover" },
      {
        id: "confidentiality",
        type: "confidentiality",
        title: "Confidentiality and distribution",
        content: DEFAULT_CONFIDENTIALITY_NOTICE,
      },
      {
        id: "executive-summary",
        type: "executive_summary",
        title: "Executive summary",
        content:
          "No confirmed findings were identified during {{engagement.name}} for {{client.name}} within the approved scope and testing window.",
      },
      {
        id: "scope",
        type: "scope",
        title: "Project scope",
      },
      {
        id: "methodology",
        type: "methodology",
        title: "Assessment methodology",
        reusableKey: "methodology",
      },
      {
        id: "findings",
        type: "findings",
        title: "Technical findings",
      },
      {
        id: "appendix",
        type: "appendix",
        title: "Report controls",
        content:
          "A zero-finding outcome does not guarantee the absence of vulnerabilities outside the tested scope, methods, or window.",
      },
    ];
  return base.sections;
}

function redactFinding(
  finding: ReportFindingModel,
  terms: string[],
): ReportFindingModel {
  if (!terms.length) return finding;
  const redact = (value?: string | null) =>
    value == null ? value : redactReportText(value, terms);
  return {
    ...finding,
    executiveSummary: redact(finding.executiveSummary),
    technicalDetail: redact(finding.technicalDetail),
    reproductionSteps: redact(finding.reproductionSteps),
    proofOfConcept: redact(finding.proofOfConcept),
    businessImpact: redact(finding.businessImpact),
    technicalImpact: redact(finding.technicalImpact),
    remediation: redact(finding.remediation),
  };
}

async function buildReportModel(input: {
  organisationId: string;
  reportId: string;
  reportVersionId: string;
  version: number;
  title: string;
  engagement: EngagementRow;
  template: TemplateRow;
  kind?: ReportKind;
  preferences?: Record<string, unknown>;
  previousTerms?: string[] | null;
}): Promise<{ model: ReportDocumentModel; redactionTerms: string[] }> {
  const preferences =
    input.preferences ??
    (await readClientReportDefaults(input.engagement.clientId))
      .reportPreferences;
  const effectiveTemplate = applyClientReportPreferences(
    withKindSections(input.template, input.kind ?? "assessment"),
    preferences,
  );
  const [
    organisationRows,
    clientRows,
    scopeVersionRows,
    assetRows,
    findingRows,
    evidenceRows,
    clientMatrixRows,
    orgMatrixRows,
  ] = await Promise.all([
    db
      .select({
        name: organisations.name,
        branding: organisations.branding,
      })
      .from(organisations)
      .where(eq(organisations.id, input.organisationId))
      .limit(1),
    db
      .select({
        name: clients.name,
        branding: clients.branding,
        address: clients.address,
        industry: clients.industry,
      })
      .from(clients)
      .where(
        and(
          eq(clients.id, input.engagement.clientId),
          eq(clients.organisationId, input.organisationId),
        ),
      )
      .limit(1),
    db
      .select({ id: scopeVersions.id })
      .from(scopeVersions)
      .where(
        and(
          eq(scopeVersions.organisationId, input.organisationId),
          eq(scopeVersions.engagementId, input.engagement.id),
          eq(scopeVersions.status, "approved"),
        ),
      )
      .orderBy(desc(scopeVersions.version))
      .limit(1),
    db
      .select()
      .from(assets)
      .where(
        and(
          eq(assets.organisationId, input.organisationId),
          eq(assets.engagementId, input.engagement.id),
          isNull(assets.deletedAt),
        ),
      )
      .orderBy(asc(assets.name)),
    db
      .select()
      .from(findings)
      .where(
        and(
          eq(findings.organisationId, input.organisationId),
          eq(findings.engagementId, input.engagement.id),
          // Only QA-approved or later findings may reach a report; drafts and
          // in-review findings must not leak into any derived content.
          inArray(findings.status, [...reportableFindingStatuses]),
          isNull(findings.deletedAt),
        ),
      )
      .orderBy(desc(findings.severity), asc(findings.identifier)),
    db
      .select()
      .from(evidence)
      .where(
        and(
          eq(evidence.organisationId, input.organisationId),
          eq(evidence.engagementId, input.engagement.id),
          isNull(evidence.deletedAt),
        ),
      )
      .orderBy(asc(evidence.originalFilename)),
    db
      .select()
      .from(riskMatrices)
      .where(
        and(
          eq(riskMatrices.organisationId, input.organisationId),
          eq(riskMatrices.clientId, input.engagement.clientId),
          eq(riskMatrices.isDefault, true),
          isNull(riskMatrices.supersededAt),
        ),
      )
      .orderBy(desc(riskMatrices.version))
      .limit(1),
    db
      .select()
      .from(riskMatrices)
      .where(
        and(
          eq(riskMatrices.organisationId, input.organisationId),
          isNull(riskMatrices.clientId),
          eq(riskMatrices.isDefault, true),
          isNull(riskMatrices.supersededAt),
        ),
      )
      .orderBy(desc(riskMatrices.version))
      .limit(1),
  ]);
  const scopeRows = scopeVersionRows[0]
    ? await db
        .select()
        .from(scopeItems)
        .where(
          and(
            eq(scopeItems.organisationId, input.organisationId),
            eq(scopeItems.scopeVersionId, scopeVersionRows[0].id),
          ),
        )
        .orderBy(asc(scopeItems.name))
    : [];
  const findingIds = findingRows.map((finding) => finding.id);
  const evidenceLinks =
    findingIds.length === 0
      ? []
      : await db
          .select({ evidenceId: evidenceFindings.evidenceId })
          .from(evidenceFindings)
          .where(
            and(
              eq(evidenceFindings.organisationId, input.organisationId),
              inArray(evidenceFindings.findingId, findingIds),
            ),
          );
  const linkedEvidenceIds = new Set(
    evidenceLinks.map((link) => link.evidenceId),
  );
  // The register lists evidence supporting included findings plus anything
  // already released to the client; evidence for excluded findings stays out.
  const registerEvidence = evidenceRows.filter(
    (item) =>
      item.classification === "client_visible" ||
      linkedEvidenceIds.has(item.id),
  );
  const assetLinks =
    findingIds.length === 0
      ? []
      : await db
          .select({
            findingId: findingAssets.findingId,
            name: assets.name,
          })
          .from(findingAssets)
          .innerJoin(assets, eq(assets.id, findingAssets.assetId))
          .where(
            and(
              eq(findingAssets.organisationId, input.organisationId),
              inArray(findingAssets.findingId, findingIds),
            ),
          );
  const assetsByFinding = new Map<string, string[]>();
  for (const link of assetLinks) {
    const list = assetsByFinding.get(link.findingId) ?? [];
    list.push(link.name);
    assetsByFinding.set(link.findingId, list);
  }
  const riskMatrix: RiskMatrixDefinition | undefined =
    clientMatrixRows[0]?.definition ?? orgMatrixRows[0]?.definition;
  const definition = effectiveTemplate.definition;
  const organisationBranding = organisationRows[0]?.branding ?? {};
  const branding = {
    ...organisationBranding,
    ...definition.branding,
  };
  const organisationName =
    branding.organisationName ?? organisationRows[0]?.name ?? "Organisation";
  const clientName = clientRows[0]?.name ?? "Client";
  const whiteLabel = branding.whiteLabel === true;
  const startDate = input.engagement.startDate ?? "";
  const endDate = input.engagement.endDate ?? "";
  const severityCounts = Object.fromEntries(
    ["critical", "high", "medium", "low", "informational"].map((severity) => [
      severity,
      findingRows.filter((finding) => finding.severity === severity).length,
    ]),
  );
  const redactionTerms = [
    ...new Set([
      ...(input.previousTerms ?? []),
      ...parseRedactionTerms(definition.variables?.redactionTerms),
    ]),
  ];
  const mappedFindings = findingRows.map((finding) =>
    redactFinding(
      {
        identifier: finding.identifier,
        title: finding.title,
        severity: finding.severity,
        status: finding.status,
        executiveSummary: finding.executiveSummary,
        technicalDetail: finding.technicalDetail,
        reproductionSteps: finding.reproductionSteps,
        proofOfConcept: finding.proofOfConcept,
        businessImpact: finding.businessImpact,
        technicalImpact: finding.technicalImpact,
        remediation: finding.remediation,
        references: finding.references ?? [],
        mappings: finding.mappings ?? [],
        affectedAssets: assetsByFinding.get(finding.id) ?? [],
        cwe: finding.cwe,
        owasp: finding.owasp,
        attackTechniques: finding.attackTechniques ?? [],
        cve: finding.cve,
        epssScore: finding.epssScore,
        kev: finding.kev,
        complianceTags: finding.complianceTags ?? [],
        cvssVector: finding.cvssVector,
        cvssScore: finding.cvssScore,
      },
      redactionTerms,
    ),
  );
  const variables: Record<string, string> = {
    "organisation.name": organisationName,
    "organisation.tagline": branding.tagline ?? "",
    "client.name": clientName,
    "client.industry": clientRows[0]?.industry ?? "",
    "engagement.name": input.engagement.name,
    "engagement.reference": input.engagement.reference,
    "engagement.type": input.engagement.type ?? "",
    "engagement.status": input.engagement.status ?? "",
    "engagement.startDate": startDate,
    "engagement.endDate": endDate,
    "engagement.objectives": input.engagement.objectives ?? "",
    "engagement.constraints": input.engagement.constraints ?? "",
    "finding.critical": String(severityCounts.critical ?? 0),
    "finding.high": String(severityCounts.high ?? 0),
    "finding.medium": String(severityCounts.medium ?? 0),
    "finding.low": String(severityCounts.low ?? 0),
    "finding.informational": String(severityCounts.informational ?? 0),
    "report.title": input.title,
    "report.version": String(input.version),
    "report.classification": definition.classification,
    "generated.date": new Date().toISOString().slice(0, 10),
    ...definition.variables,
  };
  // The policy itself is private, including when a template interpolates variables.
  delete variables.redactionTerms;
  const interpolate = (value?: string) =>
    value?.replace(
      /\{\{\s*([\w.]+)\s*\}\}/g,
      (_match, key: string) => variables[key] ?? "",
    ) ?? "";
  const context = {
    hasFindings: findingRows.length > 0,
    hasEvidence: registerEvidence.length > 0,
    hasScope: scopeRows.length > 0,
    status: input.engagement.status,
    hasCritical: (severityCounts.critical ?? 0) > 0,
    hasHigh: (severityCounts.high ?? 0) > 0,
  };
  const sections = definition.sections
    .filter((section) => conditionMatches(section.condition, context))
    .map((section) => {
      let content =
        section.type === "code"
          ? resolveSectionContent(section, definition)
          : interpolate(resolveSectionContent(section, definition));
      const autoSummary =
        section.type === "executive_summary" && !content?.trim();
      if (autoSummary)
        content = defaultExecutiveSummary(severityCounts, mappedFindings);
      return {
        ...(section.type === "executive_summary" && { autoSummary }),
        definition: {
          ...section,
          title: interpolate(section.title),
          content: undefined,
        },
        content,
      };
    });
  const recommendations = mappedFindings
    .filter((finding) => finding.remediation)
    .map((finding) => ({
      identifier: finding.identifier,
      title: finding.title,
      severity: finding.severity,
      remediation: finding.remediation ?? "",
    }));
  const model: ReportDocumentModel = {
    editRevision: undefined as string | undefined,
    exam: definition.exam,
    reportId: input.reportId,
    reportVersionId: input.reportVersionId,
    version: input.version,
    title: input.title,
    organisationName,
    clientName,
    engagementName: input.engagement.name,
    engagementReference: input.engagement.reference,
    classification: definition.classification,
    generatedAt: new Date().toISOString(),
    whiteLabel,
    tagline: branding.tagline,
    logoDataUri: safeLogoDataUri(branding.logoUrl),
    clientLogoDataUri: safeLogoDataUri(
      definition.branding.clientLogoUrl ?? clientRows[0]?.branding?.logoUrl,
    ),
    startDate: input.engagement.startDate,
    endDate: input.engagement.endDate,
    preparedBy: branding.preparedBy,
    address: branding.address ?? clientRows[0]?.address ?? undefined,
    website: branding.website,
    contactEmail: branding.contactEmail,
    contactPhone: branding.contactPhone,
    documentControl: [
      { field: "Document title", value: input.title },
      { field: "Version", value: String(input.version) },
      { field: "Client", value: clientName },
      {
        field: "Engagement",
        value: `${input.engagement.name} (${input.engagement.reference})`,
      },
      { field: "Classification", value: definition.classification },
      { field: "Date of issue", value: variables["generated.date"] ?? "" },
      {
        field: "Testing window",
        value:
          startDate || endDate
            ? `${startDate || "not recorded"} – ${endDate || "not recorded"}`
            : "Not recorded",
      },
      { field: "Prepared by", value: branding.preparedBy ?? organisationName },
    ],
    severityRatings: DEFAULT_SEVERITY_RATINGS,
    glossary: DEFAULT_PENTEST_GLOSSARY,
    contacts: [
      {
        role: "Assessing organisation",
        name: organisationName,
        email: branding.contactEmail,
        phone: branding.contactPhone,
      },
      ...(branding.preparedBy
        ? [
            {
              role: "Prepared by",
              name: branding.preparedBy,
              email: branding.contactEmail,
            },
          ]
        : []),
    ],
    recommendations,
    riskMatrix,
    theme: {
      primaryColour:
        branding.primaryColour ?? definition.branding.primaryColour,
      accentColour: branding.accentColour ?? definition.branding.accentColour,
      bodyFont: definition.typography.bodyFont,
      headingFont: definition.typography.headingFont,
      bodySize: definition.typography.bodySize,
      pageSize: definition.typography.pageSize === "A4" ? "A4" : "LETTER",
      customCss: input.template.customCss,
      headerLeft: interpolate(definition.header.left),
      headerRight: interpolate(definition.header.right),
      footerLeft: interpolate(definition.footer.left),
      showPageNumbers: definition.footer.showPageNumbers ?? true,
      watermark: interpolate(definition.watermark),
    },
    sections,
    findings: mappedFindings,
    scope: scopeRows.map((item) => ({
      name: item.name,
      value: item.value,
      status: item.scopeStatus,
    })),
    assets: assetRows.map((asset) => ({
      name: asset.name,
      type: asset.type,
      identifier: asset.identifier,
      criticality: asset.criticality,
    })),
    evidence: registerEvidence.map((item) => ({
      filename: item.originalFilename,
      mediaType: item.mediaType,
      classification: item.classification,
      sha256: item.sha256,
    })),
    severityCounts,
    signatures: definition.signatures ?? [],
  };
  return { model, redactionTerms };
}

function resolveSectionContent(
  section: ReportSectionDefinition,
  definition: ReportTemplateDefinition,
) {
  if (section.type === "reusable_content" || section.reusableKey)
    return (
      definition.reusableContent?.[section.reusableKey ?? ""] ?? section.content
    );
  if (section.type === "methodology")
    return (
      definition.reusableContent?.[section.reusableKey ?? "methodology"] ??
      section.content ??
      DEFAULT_METHODOLOGY
    );
  if (section.type === "confidentiality")
    return section.content ?? DEFAULT_CONFIDENTIALITY_NOTICE;
  return section.content;
}

function conditionMatches(
  condition: ReportSectionDefinition["condition"],
  context: Record<string, string | boolean>,
) {
  if (!condition) return true;
  const value = context[condition.field];
  if (condition.operator === "truthy") return Boolean(value);
  if (condition.operator === "not_equals") return value !== condition.value;
  return value === condition.value;
}

type Transaction = Parameters<Parameters<typeof db.transaction>[0]>[0];
type Queryable = typeof db | Transaction;
async function requireTemplate(
  query: Queryable,
  organisationId: string,
  id: string,
) {
  const [row] = await query
    .select()
    .from(reportTemplates)
    .where(
      and(
        eq(reportTemplates.id, id),
        eq(reportTemplates.organisationId, organisationId),
      ),
    )
    .limit(1);
  if (!row) throw new ReportScopeError();
  return row;
}
async function requireReport(
  query: Queryable,
  organisationId: string,
  id: string,
) {
  const [row] = await query
    .select()
    .from(reports)
    .where(and(eq(reports.id, id), eq(reports.organisationId, organisationId)))
    .limit(1);
  if (!row) throw new ReportScopeError();
  return row;
}
async function requireCurrentVersion(
  query: Queryable,
  organisationId: string,
  report: typeof reports.$inferSelect,
) {
  const [row] = await query
    .select()
    .from(reportVersions)
    .where(
      and(
        eq(reportVersions.organisationId, organisationId),
        eq(reportVersions.reportId, report.id),
        eq(reportVersions.version, report.currentVersion),
      ),
    )
    .limit(1);
  if (!row) throw new ReportScopeError("Current report version is unavailable");
  return row;
}
/**
 * Report mutations on archived or cancelled engagements are refused, for
 * every status including archived/superseded (consistent with findings).
 * Lock order is always engagement, then report version: the engagement row
 * is share-locked first so a concurrent archive transition (which updates
 * that row) and a report mutation serialise instead of deadlocking.
 */
async function lockWritableEngagement(
  tx: Transaction,
  organisationId: string,
  engagementId: string,
) {
  const [row] = await tx
    .select({
      id: engagements.id,
      status: engagements.status,
      archivedAt: engagements.archivedAt,
    })
    .from(engagements)
    .where(
      and(
        eq(engagements.id, engagementId),
        eq(engagements.organisationId, organisationId),
        isNull(engagements.deletedAt),
      ),
    )
    .for("share");
  if (!row) throw new ReportScopeError();
  assertEngagementWritable(row);
  return row;
}
async function requireEngagement(organisationId: string, id: string) {
  const [row] = await db
    .select()
    .from(engagements)
    .where(
      and(
        eq(engagements.id, id),
        eq(engagements.organisationId, organisationId),
        isNull(engagements.deletedAt),
      ),
    )
    .limit(1);
  if (!row) throw new ReportScopeError();
  return row;
}
async function assertClient(organisationId: string, id?: string) {
  if (!id) return;
  const [row] = await db
    .select({ id: clients.id })
    .from(clients)
    .where(
      and(
        eq(clients.id, id),
        eq(clients.organisationId, organisationId),
        isNull(clients.deletedAt),
      ),
    )
    .limit(1);
  if (!row) throw new ReportScopeError("Client is unavailable");
}

export const reportFormats: readonly ReportFormat[] = [
  "pdf",
  "docx",
  "html",
  "markdown",
  "json",
  "xlsx",
  "pptx",
];
export const reportStatuses = Object.keys(reportWorkflow) as ReportStatus[];
