import { randomUUID } from "node:crypto";
import { deleteAuditEventsForOrganisations } from "@/server/testing/delete-audit-events";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { ReportTemplateDefinition } from "@/db/schema";

const testUrl = process.env.TEST_DATABASE_URL;
const run = testUrl ? describe : describe.skip;

run("restricted client portal and retest lifecycle with PostgreSQL", () => {
  const ids = {
    orgA: randomUUID(),
    orgB: randomUUID(),
    clientUser: randomUUID(),
    tester: randomUUID(),
    outsider: randomUUID(),
    clientA: randomUUID(),
    clientB: randomUUID(),
    clientOtherOrg: randomUUID(),
    engagementA: randomUUID(),
    engagementB: randomUUID(),
    engagementOtherOrg: randomUUID(),
    contactA: randomUUID(),
    contactB: randomUUID(),
    scopeApproved: randomUUID(),
    scopeDraft: randomUUID(),
    findingVisible: randomUUID(),
    findingHidden: randomUUID(),
    findingDraft: randomUUID(),
    evidenceVisible: randomUUID(),
    evidenceInternal: randomUUID(),
    evidenceRestricted: randomUUID(),
    reportTemplate: randomUUID(),
    reportReview: randomUUID(),
    reportReviewVersion: randomUUID(),
    reportPublished: randomUUID(),
    reportPublishedVersion: randomUUID(),
    reportInternal: randomUUID(),
    reportInternalVersion: randomUUID(),
  };
  const clientActor = {
    organisationId: ids.orgA,
    userId: ids.clientUser,
  };
  const testerActor = { organisationId: ids.orgA, userId: ids.tester };
  let modules: Awaited<ReturnType<typeof load>>;
  let attemptId: string;

  beforeAll(async () => {
    process.env.DATABASE_URL = testUrl;
    modules = await load();
    await modules.db.insert(modules.users).values([
      {
        id: ids.clientUser,
        name: "Portal Client",
        email: `${ids.clientUser}@test.invalid`,
        emailVerified: true,
      },
      {
        id: ids.tester,
        name: "Retest Consultant",
        email: `${ids.tester}@test.invalid`,
        emailVerified: true,
      },
      {
        id: ids.outsider,
        name: "Other Tenant User",
        email: `${ids.outsider}@test.invalid`,
        emailVerified: true,
      },
    ]);
    await modules.db.insert(modules.organisations).values([
      { id: ids.orgA, slug: `portal-${ids.orgA}`, name: "Portal Tenant" },
      { id: ids.orgB, slug: `portal-${ids.orgB}`, name: "Other Tenant" },
    ]);
    await modules.db.insert(modules.organisationMembers).values([
      {
        organisationId: ids.orgA,
        userId: ids.clientUser,
        role: "client_user",
      },
      {
        organisationId: ids.orgA,
        userId: ids.tester,
        role: "engagement_manager",
      },
      {
        organisationId: ids.orgB,
        userId: ids.outsider,
        role: "client_user",
      },
    ]);
    await modules.db.insert(modules.clients).values([
      { id: ids.clientA, organisationId: ids.orgA, name: "Authorised Client" },
      { id: ids.clientB, organisationId: ids.orgA, name: "Sibling Client" },
      {
        id: ids.clientOtherOrg,
        organisationId: ids.orgB,
        name: "Other Organisation Client",
      },
    ]);
    await modules.db.insert(modules.engagements).values([
      {
        id: ids.engagementA,
        organisationId: ids.orgA,
        clientId: ids.clientA,
        name: "Authorised assessment",
        reference: `CPA-${ids.engagementA.slice(0, 8)}`,
        type: "Web application",
      },
      {
        id: ids.engagementB,
        organisationId: ids.orgA,
        clientId: ids.clientB,
        name: "Sibling client assessment",
        reference: `CPB-${ids.engagementB.slice(0, 8)}`,
        type: "Cloud",
      },
      {
        id: ids.engagementOtherOrg,
        organisationId: ids.orgB,
        clientId: ids.clientOtherOrg,
        name: "Other organisation assessment",
        reference: `CPO-${ids.engagementOtherOrg.slice(0, 8)}`,
        type: "API",
      },
    ]);
    await modules.db.insert(modules.engagementMembers).values({
      organisationId: ids.orgA,
      engagementId: ids.engagementA,
      userId: ids.tester,
      role: "engagement_manager",
    });
    await modules.db.insert(modules.clientContacts).values([
      {
        id: ids.contactA,
        organisationId: ids.orgA,
        clientId: ids.clientA,
        userId: ids.clientUser,
        name: "Portal Client",
        email: `${ids.clientUser}@test.invalid`,
      },
      {
        id: ids.contactB,
        organisationId: ids.orgA,
        clientId: ids.clientB,
        userId: ids.outsider,
        name: "Sibling Client User",
        email: `${ids.outsider}@test.invalid`,
      },
    ]);
    await modules.db.insert(modules.engagementContacts).values({
      organisationId: ids.orgA,
      engagementId: ids.engagementA,
      contactId: ids.contactA,
    });
    await modules.db.insert(modules.scopeVersions).values([
      {
        id: ids.scopeApproved,
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        version: 1,
        status: "approved",
        approvedBy: ids.tester,
        approvedAt: new Date(),
        createdBy: ids.tester,
      },
      {
        id: ids.scopeDraft,
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        version: 2,
        status: "draft",
        createdBy: ids.tester,
      },
    ]);
    await modules.db.insert(modules.scopeItems).values([
      {
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        scopeVersionId: ids.scopeApproved,
        name: "Published target",
        type: "application",
        value: "portal.example.test",
      },
      {
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        scopeVersionId: ids.scopeDraft,
        name: "Draft secret target",
        type: "host",
        value: "internal-only.example.test",
      },
    ]);
    await modules.db.insert(modules.findings).values([
      {
        id: ids.findingVisible,
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        identifier: "F-001",
        title: "Published portal finding",
        status: "published",
        severity: "high",
        executiveSummary: "A client-safe summary.",
        technicalDetail: "Internal exploit detail must not be selected.",
        remediation: "Apply object-level authorisation.",
        authorId: ids.tester,
        clientVisible: true,
        publishedAt: new Date(),
      },
      {
        id: ids.findingHidden,
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        identifier: "F-002",
        title: "Published but withheld finding",
        status: "published",
        severity: "critical",
        clientVisible: false,
        publishedAt: new Date(),
      },
      {
        id: ids.findingDraft,
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        identifier: "F-003",
        title: "Draft accidentally flagged visible",
        status: "draft",
        severity: "medium",
        clientVisible: true,
      },
    ]);
    await modules.db
      .insert(modules.evidence)
      .values([
        evidenceRow(ids.evidenceVisible, "shared.txt", "client_visible"),
        evidenceRow(ids.evidenceInternal, "internal.txt", "internal"),
        evidenceRow(ids.evidenceRestricted, "restricted.txt", "restricted"),
      ]);
    await modules.db.insert(modules.comments).values([
      {
        organisationId: ids.orgA,
        targetType: "finding",
        targetId: ids.findingVisible,
        body: "Safe client comment",
        visibility: "client",
        authorId: ids.clientUser,
      },
      {
        organisationId: ids.orgA,
        targetType: "finding",
        targetId: ids.findingVisible,
        body: "Internal QA comment",
        visibility: "team",
        authorId: ids.tester,
      },
    ]);
    await modules.db.insert(modules.reportTemplates).values({
      id: ids.reportTemplate,
      organisationId: ids.orgA,
      clientId: ids.clientA,
      name: "Portal report template",
      definition: reportDefinition(),
      createdBy: ids.tester,
    });
    await modules.db.insert(modules.reports).values([
      {
        id: ids.reportReview,
        organisationId: ids.orgA,
        clientId: ids.clientA,
        engagementId: ids.engagementA,
        templateId: ids.reportTemplate,
        templateVersion: 1,
        title: "Client review draft",
        status: "client_review",
        currentVersion: 1,
        createdBy: ids.tester,
      },
      {
        id: ids.reportPublished,
        organisationId: ids.orgA,
        clientId: ids.clientA,
        engagementId: ids.engagementA,
        templateId: ids.reportTemplate,
        templateVersion: 1,
        title: "Published report",
        status: "published",
        currentVersion: 1,
        createdBy: ids.tester,
      },
      {
        id: ids.reportInternal,
        organisationId: ids.orgA,
        clientId: ids.clientA,
        engagementId: ids.engagementA,
        templateId: ids.reportTemplate,
        templateVersion: 1,
        title: "Internal report",
        status: "internal_review",
        currentVersion: 1,
        createdBy: ids.tester,
      },
    ]);
    await modules.db.insert(modules.reportVersions).values([
      {
        id: ids.reportReviewVersion,
        organisationId: ids.orgA,
        reportId: ids.reportReview,
        version: 1,
        status: "client_review",
        content: { classification: "client review" },
        clientVisible: true,
        createdBy: ids.tester,
      },
      {
        id: ids.reportPublishedVersion,
        organisationId: ids.orgA,
        reportId: ids.reportPublished,
        version: 1,
        status: "published",
        content: { classification: "published" },
        immutable: true,
        clientVisible: true,
        publishedAt: new Date(),
        createdBy: ids.tester,
      },
      {
        id: ids.reportInternalVersion,
        organisationId: ids.orgA,
        reportId: ids.reportInternal,
        version: 1,
        status: "internal_review",
        content: { secret: "internal QA" },
        clientVisible: false,
        createdBy: ids.tester,
      },
    ]);
  });

  afterAll(async () => {
    if (!modules) return;
    await deleteAuditEventsForOrganisations(modules.sqlClient, [
      ids.orgA,
      ids.orgB,
    ]);
    await modules.db
      .delete(modules.organisations)
      .where(modules.inArray(modules.organisations.id, [ids.orgA, ids.orgB]));
    await modules.db
      .delete(modules.users)
      .where(
        modules.inArray(modules.users.id, [
          ids.clientUser,
          ids.tester,
          ids.outsider,
        ]),
      );
    await modules.sqlClient.end();
  });

  it("returns only explicitly authorised and published client-safe records", async () => {
    const list = await modules.listPortalEngagements(clientActor);
    expect(list.map((item) => item.id)).toEqual([ids.engagementA]);
    const portal = await modules.getPortalEngagement(
      clientActor,
      ids.engagementA,
    );
    expect(portal.scope.map((item) => item.value)).toEqual([
      "portal.example.test",
    ]);
    expect(portal.findings.map((item) => item.id)).toEqual([
      ids.findingVisible,
    ]);
    expect(portal.findings[0]).not.toHaveProperty("technicalDetail");
    expect(portal.evidence.map((item) => item.id)).toEqual([
      ids.evidenceVisible,
    ]);
    expect(portal.comments.map((item) => item.body)).toEqual([
      "Safe client comment",
    ]);
    expect(portal.reports.map((item) => item.id)).toEqual(
      expect.arrayContaining([ids.reportReview, ids.reportPublished]),
    );
    expect(portal.reports.map((item) => item.id)).not.toContain(
      ids.reportInternal,
    );
  });

  it("withdraws all portal reads when retention archives the parent report", async () => {
    const { applyRetention } = await import("./retention");
    const { globalSearch } = await import("./global-search");
    await modules.db
      .update(modules.reports)
      .set({ retainUntil: new Date(0) })
      .where(modules.eq(modules.reports.id, ids.reportPublished));
    try {
      await applyRetention(ids.orgA);
      const portal = await modules.getPortalEngagement(
        clientActor,
        ids.engagementA,
      );
      expect(portal.reports.map((report) => report.id)).not.toContain(
        ids.reportPublished,
      );
      await expect(
        modules.getPortalReportVersion(clientActor, ids.reportPublishedVersion),
      ).rejects.toBeInstanceOf(modules.PortalNotFoundError);
      const results = await globalSearch(
        { ...clientActor, role: "client_user" },
        "Published report",
      );
      expect(results.map((result) => result.id)).not.toContain(
        ids.reportPublishedVersion,
      );
    } finally {
      await modules.db
        .update(modules.reports)
        .set({ status: "published", retainUntil: null })
        .where(modules.eq(modules.reports.id, ids.reportPublished));
    }
  });

  it("uses the same not-found response for random, cross-client, and cross-organisation identifiers", async () => {
    for (const engagementId of [
      randomUUID(),
      ids.engagementB,
      ids.engagementOtherOrg,
    ]) {
      const error = await modules
        .getPortalEngagement(clientActor, engagementId)
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(modules.PortalNotFoundError);
      expect(error).toMatchObject({
        name: "PortalNotFoundError",
        message: "The requested portal resource was not found",
      });
    }
    await expect(
      modules.submitRemediationUpdate(clientActor, {
        findingId: ids.findingHidden,
        status: "in_progress",
      }),
    ).rejects.toBeInstanceOf(modules.PortalNotFoundError);
    await expect(
      modules.getPortalReportVersion(clientActor, ids.reportInternalVersion),
    ).rejects.toBeInstanceOf(modules.PortalNotFoundError);
  });

  it("rejects client-owned API keys at the shared REST authentication boundary", async () => {
    const credential = await modules.createApiCredential(clientActor, {
      name: "Client key must not bypass portal policy",
      kind: "personal",
      scopes: ["findings:read"],
      expiresAt: new Date(Date.now() + 86_400_000),
    });
    const error = await modules
      .authenticateApiRequest(
        new Request("https://dingodocs.test/api/v1/findings", {
          headers: { authorization: `Bearer ${credential.plaintext}` },
        }),
        "findings:read",
      )
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(modules.ApiAuthenticationError);
    expect(error).toMatchObject({
      status: 403,
      code: "client_portal_required",
    });
  });

  it("enforces read-only grants across every portal mutation", async () => {
    await modules.db
      .update(modules.engagementContacts)
      .set({ accessLevel: "read_only" })
      .where(modules.eq(modules.engagementContacts.contactId, ids.contactA));
    try {
      expect(
        (await modules.getPortalEngagement(clientActor, ids.engagementA))
          .findings,
      ).not.toHaveLength(0);
      const operations = [
        () =>
          modules.addPortalComment(clientActor, {
            targetType: "finding",
            targetId: ids.findingVisible,
            body: "forbidden",
          }),
        () =>
          modules.addPortalComment(clientActor, {
            targetType: "report",
            targetId: ids.reportReview,
            body: "forbidden",
          }),
        () =>
          modules.submitRemediationUpdate(clientActor, {
            findingId: ids.findingVisible,
            status: "risk_accepted",
          }),
        () => modules.requestRetest(clientActor, ids.findingVisible),
        () =>
          modules.approvePortalReport(clientActor, ids.reportReview, {
            engagementId: ids.engagementA,
            versionId: ids.reportReviewVersion,
            revision: "initial",
          }),
      ];
      for (const operation of operations)
        await expect(operation()).rejects.toBeInstanceOf(
          modules.PortalNotFoundError,
        );
      const evidenceService = await import("./evidence");
      const actor = await evidenceService.scopedEvidenceActor({
        ...clientActor,
        roles: ["client_user"],
      });
      await expect(
        evidenceService.uploadEvidence(actor, {
          engagementId: ids.engagementA,
          filename: "blocked.txt",
          mediaType: "text/plain",
          bytes: new TextEncoder().encode("blocked"),
          classification: "client_visible",
        }),
      ).rejects.toBeInstanceOf(modules.PortalNotFoundError);
      await expect(
        evidenceService.createEvidenceAnnotation(actor, {
          evidenceId: ids.evidenceVisible,
          operations: [{ type: "callout", x: 1, y: 1, number: 1 }],
        }),
      ).rejects.toBeInstanceOf(modules.PortalNotFoundError);
    } finally {
      await modules.db
        .update(modules.engagementContacts)
        .set({ accessLevel: "standard" })
        .where(modules.eq(modules.engagementContacts.contactId, ids.contactA));
    }
  });

  it("revokes evidence access for both client roles with the engagement grant", async () => {
    const evidenceService = await import("./evidence");
    for (const role of ["client_user", "client_administrator"] as const) {
      const granted = await evidenceService.scopedEvidenceActor({
        ...clientActor,
        roles: [role],
      });
      await expect(
        evidenceService.getEvidenceForAccess(granted, ids.evidenceVisible),
      ).resolves.toMatchObject({ id: ids.evidenceVisible });
    }
    const [grant] = await modules.db
      .select()
      .from(modules.engagementContacts)
      .where(modules.eq(modules.engagementContacts.contactId, ids.contactA));
    await modules.revokePortalAccess(testerActor, {
      engagementId: ids.engagementA,
      grantId: grant.id,
    });
    try {
      for (const role of ["client_user", "client_administrator"] as const) {
        const revoked = await evidenceService.scopedEvidenceActor({
          ...clientActor,
          roles: [role],
        });
        await expect(
          evidenceService.getEvidenceForAccess(revoked, ids.evidenceVisible),
        ).rejects.toThrow();
      }
    } finally {
      await modules.grantPortalAccess(testerActor, {
        engagementId: ids.engagementA,
        contactId: ids.contactA,
        accessLevel: "standard",
      });
    }
  });

  it("records client comments, explicit remediation states, report approval, and immutable retest requests", async () => {
    await modules.addPortalComment(clientActor, {
      targetType: "finding",
      targetId: ids.findingVisible,
      body: "Deployment is complete.",
    });
    await modules.submitRemediationUpdate(clientActor, {
      findingId: ids.findingVisible,
      status: "partially_remediated",
      owner: "Security Engineering",
      note: "Primary endpoint fixed; legacy endpoint remains.",
    });
    await modules.submitRemediationUpdate(clientActor, {
      findingId: ids.findingVisible,
      status: "remediated",
      owner: "Security Engineering",
      note: "Legacy endpoint removed.",
    });
    const attempt = await modules.requestRetest(
      clientActor,
      ids.findingVisible,
      "Please verify both endpoints.",
    );
    attemptId = attempt!.id;
    expect(attempt).toMatchObject({
      originalFindingVersion: 1,
      remediationSnapshot: { status: "remediated" },
    });
    expect(attempt?.originalSnapshot).toMatchObject({
      id: ids.findingVisible,
      title: "Published portal finding",
      version: 1,
    });
    for (const stale of [
      { versionId: randomUUID(), revision: "initial" },
      { versionId: ids.reportReviewVersion, revision: randomUUID() },
    ]) {
      await expect(
        modules.approvePortalReport(clientActor, ids.reportReview, {
          engagementId: ids.engagementA,
          ...stale,
        }),
      ).rejects.toThrow("Report changed");
    }
    const approved = await modules.approvePortalReport(
      clientActor,
      ids.reportReview,
      {
        engagementId: ids.engagementA,
        versionId: ids.reportReviewVersion,
        revision: "initial",
      },
    );
    expect(approved).toMatchObject({
      status: "approved",
      clientApprovedBy: ids.clientUser,
    });
    const [review] = await modules.db
      .select()
      .from(modules.reportReviews)
      .where(
        modules.eq(
          modules.reportReviews.reportVersionId,
          ids.reportReviewVersion,
        ),
      );
    expect(review?.decision).toBe("client_approved");
  });

  it("schedules, assigns, evidences, compares, completes, and revises the published report without rewriting history", async () => {
    await modules.scheduleRetest(testerActor, {
      attemptId,
      assignedTo: ids.tester,
      scheduledFor: new Date("2026-08-01T01:00:00.000Z"),
    });
    await modules.addRetestNote(testerActor, {
      attemptId,
      visibility: "internal",
      body: "Use the regression account.",
    });
    await modules.addRetestNote(testerActor, {
      attemptId,
      visibility: "client",
      body: "Retest is scheduled.",
    });
    await modules.attachRetestEvidence(testerActor, {
      attemptId,
      evidenceId: ids.evidenceInternal,
    });
    const completed = await modules.completeRetest(testerActor, {
      attemptId,
      outcome: "partially_remediated",
      notes: "The legacy path is fixed; one alternate path remains.",
      comparison: {
        original: "Both paths vulnerable",
        current: "One alternate path remains",
      },
    });
    expect(completed.attempt).toMatchObject({
      status: "completed",
      outcome: "partially_remediated",
      originalFindingVersion: 1,
    });
    expect(completed.attempt.updatedReportVersionId).toBeTruthy();
    expect(completed.finding).toMatchObject({ status: "retested", version: 2 });
    const [originalVersion] = await modules.db
      .select()
      .from(modules.reportVersions)
      .where(modules.eq(modules.reportVersions.id, ids.reportPublishedVersion));
    expect(originalVersion).toMatchObject({
      version: 1,
      status: "superseded",
      immutable: true,
      clientVisible: true,
    });
    const [revision] = await modules.db
      .select()
      .from(modules.reportVersions)
      .where(
        modules.eq(
          modules.reportVersions.id,
          completed.attempt.updatedReportVersionId!,
        ),
      );
    expect(revision).toMatchObject({
      version: 2,
      status: "draft",
      clientVisible: false,
    });
    const portal = await modules.getPortalEngagement(
      clientActor,
      ids.engagementA,
    );
    expect(portal.retestNotes.map((note) => note.body)).toEqual([
      "Retest is scheduled.",
    ]);
    expect(portal.retestNotes.map((note) => note.body)).not.toContain(
      "Use the regression account.",
    );
  });

  it("refuses to complete a finished retest, reopen a closed finding, or assign a client", async () => {
    await expect(
      modules.completeRetest(testerActor, {
        attemptId,
        outcome: "fixed",
        comparison: {},
      }),
    ).rejects.toBeInstanceOf(modules.WorkspaceTransitionError);
    await expect(
      modules.scheduleRetest(testerActor, {
        attemptId,
        assignedTo: ids.tester,
        scheduledFor: new Date(),
      }),
    ).rejects.toBeInstanceOf(modules.WorkspaceTransitionError);

    const closedId = randomUUID();
    await modules.db.insert(modules.findings).values({
      id: closedId,
      organisationId: ids.orgA,
      engagementId: ids.engagementA,
      identifier: "F-CLOSED",
      title: "Closed finding",
      status: "closed",
      severity: "low",
      clientVisible: true,
      publishedAt: new Date(),
    });
    const [closedAttempt] = await modules.db
      .insert(modules.retestAttempts)
      .values({
        organisationId: ids.orgA,
        findingId: closedId,
        requestedBy: ids.clientUser,
      })
      .returning();
    await expect(
      modules.completeRetest(testerActor, {
        attemptId: closedAttempt!.id,
        outcome: "not_remediated",
        comparison: {},
      }),
    ).rejects.toThrow("closed finding");
    const [closed] = await modules.db
      .select()
      .from(modules.findings)
      .where(modules.eq(modules.findings.id, closedId));
    expect(closed).toMatchObject({ status: "closed", version: 1 });

    const raceId = randomUUID();
    await modules.db.insert(modules.findings).values({
      id: raceId,
      organisationId: ids.orgA,
      engagementId: ids.engagementA,
      identifier: "F-RACE",
      title: "Raced retest finding",
      status: "ready_for_retest",
      severity: "medium",
      clientVisible: true,
      publishedAt: new Date(),
    });
    const [raceAttempt] = await modules.db
      .insert(modules.retestAttempts)
      .values({
        organisationId: ids.orgA,
        findingId: raceId,
        requestedBy: ids.clientUser,
      })
      .returning();
    await expect(
      modules.scheduleRetest(testerActor, {
        attemptId: raceAttempt!.id,
        assignedTo: ids.clientUser,
        scheduledFor: new Date(),
      }),
    ).rejects.toThrow("active internal members");
    const complete = () =>
      modules.completeRetest(testerActor, {
        attemptId: raceAttempt!.id,
        outcome: "fixed",
        comparison: {},
      });
    const results = await Promise.allSettled([complete(), complete()]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    const rejected = results.find((r) => r.status === "rejected");
    expect(rejected?.reason).toBeInstanceOf(modules.WorkspaceTransitionError);
    const [raced] = await modules.db
      .select()
      .from(modules.findings)
      .where(modules.eq(modules.findings.id, raceId));
    expect(raced).toMatchObject({ status: "resolved", version: 2 });
    const transitions = await modules.db
      .select()
      .from(modules.findingTransitions)
      .where(modules.eq(modules.findingTransitions.findingId, raceId));
    expect(transitions.map((row) => [row.fromStatus, row.toStatus])).toEqual(
      expect.arrayContaining([
        ["ready_for_retest", "retested"],
        ["retested", "resolved"],
      ]),
    );
    expect(transitions).toHaveLength(2);
    expect(transitions.every((row) => row.overrideReason === null)).toBe(true);
  });

  it.each([
    {
      from: "published" as const,
      outcome: "not_remediated" as const,
      to: "retested",
      path: [
        ["published", "ready_for_retest"],
        ["ready_for_retest", "retested"],
      ],
    },
    {
      from: "resolved" as const,
      outcome: "fixed" as const,
      to: "resolved",
      path: [
        ["resolved", "ready_for_retest"],
        ["ready_for_retest", "retested"],
        ["retested", "resolved"],
      ],
    },
  ])(
    "completes a retest on a $from finding through the legal workflow path",
    async ({ from, outcome, to, path }) => {
      const findingId = randomUUID();
      await modules.db.insert(modules.findings).values({
        id: findingId,
        organisationId: ids.orgA,
        engagementId: ids.engagementA,
        identifier: `F-${from.toUpperCase()}`,
        title: `Retest from ${from}`,
        status: from,
        severity: "medium",
        clientVisible: true,
        publishedAt: new Date(),
      });
      const [attempt] = await modules.db
        .insert(modules.retestAttempts)
        .values({
          organisationId: ids.orgA,
          findingId,
          requestedBy: ids.clientUser,
        })
        .returning();
      const completed = await modules.completeRetest(testerActor, {
        attemptId: attempt!.id,
        outcome,
        comparison: {},
      });
      expect(completed.attempt).toMatchObject({ status: "completed", outcome });
      expect(completed.finding).toMatchObject({ status: to, version: 2 });
      const transitions = await modules.db
        .select()
        .from(modules.findingTransitions)
        .where(modules.eq(modules.findingTransitions.findingId, findingId))
        .orderBy(modules.asc(modules.findingTransitions.createdAt));
      expect(
        transitions.map((row) => [row.fromStatus, row.toStatus]).sort(),
      ).toEqual([...path].sort());
      expect(transitions.every((row) => row.overrideReason === null)).toBe(
        true,
      );
    },
  );

  it("rejects portal writes on a cancelled engagement", async () => {
    await modules.db
      .update(modules.engagements)
      .set({ status: "cancelled" })
      .where(modules.eq(modules.engagements.id, ids.engagementA));
    try {
      const { EngagementReadOnlyError } = await import("./engagement-guards");
      await expect(
        modules.addPortalComment(clientActor, {
          targetType: "finding",
          targetId: ids.findingVisible,
          body: "Late comment",
        }),
      ).rejects.toBeInstanceOf(EngagementReadOnlyError);
      await expect(
        modules.submitRemediationUpdate(clientActor, {
          findingId: ids.findingVisible,
          status: "in_progress",
        }),
      ).rejects.toBeInstanceOf(EngagementReadOnlyError);
    } finally {
      await modules.db
        .update(modules.engagements)
        .set({ status: "proposed" })
        .where(modules.eq(modules.engagements.id, ids.engagementA));
    }
  });

  it("hides named-user, infected and unscanned evidence from the portal", async () => {
    const named = randomUUID();
    const own = randomUUID();
    const pending = randomUUID();
    const infected = randomUUID();
    await modules.db.insert(modules.evidence).values([
      {
        ...evidenceRow(named, "named.txt", "client_visible"),
        restrictions: { userIds: [ids.tester] },
      },
      {
        ...evidenceRow(own, "own.txt", "client_visible"),
        restrictions: { userIds: [ids.clientUser] },
      },
      {
        ...evidenceRow(pending, "pending.txt", "client_visible"),
        malwareScanStatus: "pending",
      },
      {
        ...evidenceRow(infected, "infected.txt", "client_visible"),
        malwareScanStatus: "infected",
      },
    ]);
    try {
      const portal = await modules.getPortalEngagement(
        clientActor,
        ids.engagementA,
      );
      const visible = portal.evidence.map((item) => item.id);
      expect(visible).toContain(ids.evidenceVisible);
      expect(visible).toContain(own);
      expect(visible).not.toContain(named);
      expect(visible).not.toContain(pending);
      expect(visible).not.toContain(infected);
    } finally {
      await modules.db
        .delete(modules.evidence)
        .where(
          modules.inArray(modules.evidence.id, [named, own, pending, infected]),
        );
    }
  });

  function evidenceRow(
    id: string,
    filename: string,
    classification: "internal" | "restricted" | "client_visible",
  ) {
    return {
      id,
      organisationId: ids.orgA,
      clientId: ids.clientA,
      engagementId: ids.engagementA,
      originalFilename: filename,
      storageProvider: "local",
      storageKey: `${ids.orgA}/${ids.engagementA}/${id}`,
      mediaType: "text/plain",
      sizeBytes: 10,
      sha256: id.replaceAll("-", "").padEnd(64, "0").slice(0, 64),
      uploadedBy: ids.tester,
      classification,
      malwareScanStatus: "clean",
    } as const;
  }
});

function reportDefinition(): ReportTemplateDefinition {
  return {
    sections: [{ id: "findings", type: "findings", title: "Findings" }],
    reusableContent: {},
    variables: {},
    branding: { primaryColour: "#174b6b", accentColour: "#d59b2d" },
    typography: { bodyFont: "Arial", headingFont: "Arial", bodySize: 11 },
    header: {},
    footer: { showPageNumbers: true },
    classification: "Confidential",
  };
}

async function load() {
  const [{ db, sqlClient }, schema, service, api, drizzle, guards] =
    await Promise.all([
      import("@/db"),
      import("@/db/schema"),
      import("./client-portal"),
      import("@/lib/api/authentication"),
      import("drizzle-orm"),
      import("./engagement-guards"),
    ]);
  return {
    db,
    sqlClient,
    ...schema,
    ...service,
    ...api,
    ...drizzle,
    WorkspaceTransitionError: guards.WorkspaceTransitionError,
  };
}
