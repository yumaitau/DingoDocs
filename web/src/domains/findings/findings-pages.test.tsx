// @vitest-environment jsdom
import {
  onlineManager,
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GroupGuard } from "@/app/guards";
import { EngagementPage } from "@/domains/engagements/engagement-page";
import { browserNavigation } from "@/lib/api";
import { sessionQueryKey } from "@/lib/session";
import { aiConfirmation, FindingAssistPanel } from "./assist-panel";
import FindingsLibraryPage, { type Template } from "./findings-library";
import { FindingsSection, type FindingRow } from "./findings-section";

const engagementProps = {
  engagementId: "11111111-1111-4111-8111-111111111111",
  organisationId: "org-1",
  userId: "user-1",
  timeZone: "Australia/Sydney",
};

const findingIdOne = "22222222-2222-4222-8222-222222222222";
const findingIdTwo = "33333333-3333-4333-8333-333333333333";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderRoutes(
  routes: Parameters<typeof createMemoryRouter>[0],
  initialEntry: string,
) {
  const router = createMemoryRouter(routes, { initialEntries: [initialEntry] });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router, client };
}

function sampleFinding(overrides: Partial<FindingRow> = {}): FindingRow {
  return {
    id: findingIdOne,
    engagementId: engagementProps.engagementId,
    identifier: "F-001",
    title: "Broken object level authorisation",
    status: "draft",
    severity: "high",
    version: 1,
    templateVersion: 1,
    approvedVersion: null,
    cve: "CVE-2026-1001",
    epssScore: "0.42",
    kev: true,
    cvssScore: "8.1",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    likelihood: "likely",
    impact: "major",
    cwe: "CWE-639",
    owasp: "API1:2023",
    attackTechniques: ["T1190"],
    complianceTags: ["Essential Eight"],
    executiveSummary: "Users can access records belonging to other accounts.",
    technicalDetail: "Missing tenant ownership check on invoice lookup.",
    reproductionSteps: "1. Authenticate as user A.\n2. Request invoice B.",
    proofOfConcept: "GET /api/invoices/9002 HTTP/1.1",
    businessImpact: "Unauthorised disclosure of customer invoices.",
    technicalImpact: "Cross-tenant read and update access.",
    remediation: "Enforce tenant scoping on every invoice query.",
    verificationGuidance: "Repeat request with a second tenant token.",
    references: ["https://owasp.org/API-Security/"],
    mappings: [{ framework: "OWASP", reference: "API1:2023", title: "BOLA" }],
    clientOwner: "Platform Engineering",
    dueAt: "2026-09-30T00:00:00Z",
    evidenceIds: ["ev-b", "ev-a"],
    comments: [
      {
        id: "comment-1",
        body: "Verified against staging API.",
        visibility: "team",
        parentId: null,
        authorName: "Priya Tester",
        fromClient: false,
        createdAt: "2026-12-01T00:00:00.000Z",
      },
    ],
    remediationUpdates: [
      {
        id: "update-1",
        status: "partially_remediated",
        owner: "Platform",
        note: "Deployed in 4.2.1",
        submittedByName: "Dana Client",
        createdAt: "2026-12-02T00:00:00.000Z",
      },
    ],
    comparison: {
      latest: { version: 3 },
      changes: [{ field: "remediation" }, { field: "technicalDetail" }],
    },
    ...overrides,
  };
}

function sampleTemplate(overrides: Partial<Template> = {}): Template {
  return {
    id: "tpl-v1",
    stableKey: "bola-api",
    version: 1,
    title: "Broken object level authorisation",
    summary: "Endpoint returns records across tenant boundaries.",
    executiveDescription: "Customer records can be read by another user.",
    technicalDescription: "Identifier lookup does not filter by account.",
    businessImpact: "Confidential customer records exposed.",
    technicalImpact: "Read access to arbitrary record identifiers.",
    likelihood: "likely",
    severity: "high",
    riskRationale: "Exploitable by any authenticated standard user.",
    remediation: "Scope database queries by the authenticated organisation.",
    verificationSteps: "Confirm HTTP 404 when requesting another account ID.",
    references: ["https://owasp.org/API-Security/"],
    tags: ["api", "authz"],
    assessmentTypes: ["API Assessment"],
    mappings: [{ framework: "CWE", reference: "CWE-639" }],
    reviewStatus: "draft",
    supersededAt: null,
    ...overrides,
  };
}

describe("FindingsSection", () => {
  function mountWithScore(overrides: Partial<FindingRow>) {
    const posts: Array<{ url: string; body: unknown }> = [];
    let finding = sampleFinding({ cvssScore: "8.5", ...overrides });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          finding = { ...finding, version: 2, cvssScore: "9.3" };
          finding.cvssCheck = null;
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          findings: [finding],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          canAuthorFindings: true,
          timeZone: "UTC",
        });
      }),
    );
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    return posts;
  }

  it("shows a stored CVSS score that differs and changes it only on request", async () => {
    const posts = mountWithScore({
      cvssCheck: {
        storedScore: "8.5",
        calculatedScore: "9.3",
        rating: "Critical",
      },
    });
    const notice = await screen.findByRole("region", {
      name: "CVSS score check",
    });
    expect(notice).toHaveTextContent(
      "The stored score is 8.5. The vector gives 9.3 (Critical). The severity of this finding is high and does not change by itself.",
    );
    expect(screen.getByText(/check the CVSS score/)).toBeInTheDocument();
    expect(posts).toEqual([]);

    fireEvent.click(within(notice).getByRole("button", { name: "Use 9.3" }));
    await waitFor(() =>
      expect(posts).toEqual([
        {
          url: `/api/app/findings/findings/${findingIdOne}/accept-cvss-score`,
          body: {
            engagementId: engagementProps.engagementId,
            expectedVersion: "1",
            calculatedScore: "9.3",
          },
        },
      ]),
    );
    await waitFor(() =>
      expect(
        screen.queryByRole("region", { name: "CVSS score check" }),
      ).not.toBeInTheDocument(),
    );
    expect(screen.getByLabelText("CVSS score")).toHaveValue("9.3");
  });

  it("offers no new CVSS score for a published finding or an invalid vector", async () => {
    mountWithScore({
      status: "published",
      cvssCheck: {
        storedScore: "8.5",
        calculatedScore: "9.3",
        rating: "Critical",
      },
    });
    expect(
      await screen.findByText(/Reports already issued stay as they are/),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Use 9.3" }),
    ).not.toBeInTheDocument();
    cleanup();

    mountWithScore({
      cvssCheck: {
        storedScore: "8.5",
        problem: "Unknown CVSS metric: XX is not part of CVSS:4.0",
      },
    });
    expect(
      await screen.findByText(/Unknown CVSS metric: XX is not part/),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Use / }),
    ).not.toBeInTheDocument();
  });

  function mountEditor(failFirstRefresh = false) {
    let status = 200;
    let finish!: () => void;
    const saving = new Promise<void>((resolve) => {
      finish = resolve;
    });
    let finding = sampleFinding();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith("/narrative") || url.endsWith("/apply-template")) {
          const submitted = JSON.parse(String(init?.body));
          await saving;
          finding = sampleFinding({
            version: 2,
            executiveSummary: submitted.executiveSummary ?? "Template text",
          });
          return jsonResponse({ ok: true });
        }
        if (status !== 200)
          return jsonResponse(
            { error: { message: "Refresh failed", code: "error" } },
            status,
          );
        if (url === "/api/app/session")
          return jsonResponse({
            user: {
              id: "user-1",
              name: "Tester",
              email: "tester@example.test",
            },
            organisation: {
              organisationId: "org-1",
              name: "Acme",
              role: "consultant",
            },
            isClient: false,
            mfa: { blocked: false },
          });
        if (url.includes("/findings/")) {
          if (finding.version === 2 && failFirstRefresh) {
            failFirstRefresh = false;
            return jsonResponse({ error: { message: "Offline" } }, 503);
          }
          return jsonResponse({
            findings: [finding],
            templates: [],
            evidence: [],
            assets: [],
            qaIssues: [],
            captionImages: {},
            timeZone: "UTC",
          });
        }
        return jsonResponse({
          ...engagementProps,
          engagement: {
            name: "Acme",
            health: "on_track",
            type: "Web",
            reference: "ACME",
          },
          counts: {},
        });
      }),
    );
    const { client } = renderRoutes(
      [
        {
          element: <GroupGuard group="app" />,
          children: [{ path: "/engagements/:id", element: <EngagementPage /> }],
        },
        { path: "/sign-in", element: <p>Signed out</p> },
      ],
      `/engagements/${engagementProps.engagementId}?view=findings`,
    );
    return {
      finish,
      reconnectExpired: () => {
        status = 401;
        client.setQueryData(sessionQueryKey, (current) => current, {
          updatedAt: Date.now() - 60_000,
        });
        onlineManager.setOnline(false);
        onlineManager.setOnline(true);
      },
      refresh: (code: number, key: string) => {
        status = code;
        return client.invalidateQueries({ queryKey: [key] });
      },
    };
  }

  it("keeps drafts on reconnect when the session expired offline", async () => {
    const { reconnectExpired } = mountEditor();
    const field = await screen.findByLabelText("Executive summary");
    fireEvent.input(field, { target: { value: "Offline draft" } });
    reconnectExpired();
    await screen.findAllByText(/Your session expired/);
    expect(screen.getByLabelText("Executive summary")).toHaveValue(
      "Offline draft",
    );
  });

  it("locks narrative and visual fields during save until the new version loads", async () => {
    const { finish } = mountEditor();
    const field = await screen.findByLabelText("Executive summary");
    fireEvent.input(field, { target: { value: "Submitted text" } });
    fireEvent.submit(field.closest("form")!);
    await waitFor(() => expect(field).toBeDisabled());
    expect(screen.getByLabelText("Technical detail")).toHaveAttribute(
      "contenteditable",
      "false",
    );
    expect(screen.queryByText("Insert screenshot")).toBeNull();
    finish();
    await screen.findByText(/Finding v2/);
    expect(screen.getByLabelText("Executive summary")).toBeEnabled();
    expect(screen.getByLabelText("Executive summary")).toHaveValue(
      "Submitted text",
    );
    expect(screen.queryByText("Unsaved changes")).toBeNull();
  });

  it.each(["Save new version", "Apply latest approved template"])(
    "keeps the saved finding locked after %s until refresh loads its new version",
    async (action) => {
      const { finish } = mountEditor(true);
      const field = await screen.findByLabelText("Executive summary");
      const narrative = action === "Save new version";
      if (narrative)
        fireEvent.input(field, { target: { value: "Submitted text" } });
      fireEvent.submit(
        screen.getByRole("button", { name: action }).closest("form")!,
      );
      finish();
      const refresh = await screen.findByRole("button", {
        name: "Refresh findings",
      });
      expect(field).toBeDisabled();
      if (narrative) expect(field).toHaveValue("Submitted text");
      expect(screen.getByLabelText("Technical detail")).toHaveAttribute(
        "contenteditable",
        "false",
      );
      expect(
        screen.getByRole("button", { name: "Save new version" }),
      ).toBeDisabled();
      expect(
        screen.getByRole("button", { name: "Apply latest approved template" }),
      ).toBeDisabled();
      const filter = screen.getByLabelText("Filter findings");
      fireEvent.change(filter, { target: { value: "no match" } });
      fireEvent.change(filter, { target: { value: "" } });
      expect(screen.getByLabelText("Executive summary")).toBeDisabled();
      const load = await screen.findByRole("button", {
        name: "Load saved version",
      });
      fireEvent.click(narrative ? refresh : load);
      await screen.findByText(/Finding v2/);
      const current = screen.getByLabelText("Executive summary");
      expect(current).toBeEnabled();
      expect(current).toHaveValue(
        narrative ? "Submitted text" : "Template text",
      );
      fireEvent.input(current, { target: { value: "Next edit" } });
      expect(
        new FormData(current.closest("form")!).get("expectedVersion"),
      ).toBe("2");
      expect(
        screen.getByRole("button", { name: "Save new version" }),
      ).toBeEnabled();
    },
  );

  it.each([
    [503, "findings"],
    [503, "engagements"],
    [401, "findings"],
    [401, "engagements"],
  ] as const)("keeps drafts on %i refreshing %s", async (code, key) => {
    const { refresh } = mountEditor();
    const field = await screen.findByLabelText("Executive summary");
    fireEvent.input(field, { target: { value: "Copy this draft" } });
    await refresh(code, key);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      code === 401 ? /session expired/i : /could not refresh/i,
    );
    if (code === 401)
      expect(within(alert).getByRole("link")).toHaveAttribute(
        "target",
        "_blank",
      );
    expect(screen.getByLabelText("Executive summary")).toHaveValue(
      "Copy this draft",
    );
    await refresh(200, key);
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect(screen.getByLabelText("Executive summary")).toHaveValue(
      "Copy this draft",
    );
  });

  it.each(["paste", "screenshot"])(
    "marks visual %s as an edit and preserves it across filters",
    async (kind) => {
      mountEditor();
      const editor = await screen.findByLabelText("Technical detail");
      expect(screen.queryByText("Unsaved changes")).toBeNull();
      if (kind === "paste") {
        fireEvent.paste(editor, {
          clipboardData: {
            getData: (type: string) =>
              type === "text/plain" ? "Pasted notes" : "",
            files: [],
          },
        });
      } else {
        // jsdom provides layout stubs for elements but not text ranges.
        vi.spyOn(document, "createRange").mockImplementation(() =>
          Object.assign(new Range(), {
            getClientRects: () => editor.getClientRects(),
            getBoundingClientRect: () => editor.getBoundingClientRect(),
          }),
        );
        vi.spyOn(window, "prompt").mockReturnValue(
          "https://example.test/proof.png",
        );
        fireEvent.click(screen.getAllByText("Insert screenshot")[0]);
        // Tiptap restores focus and scrolls the selection on the next frame.
        await waitFor(() => expect(editor).toHaveFocus());
      }
      const detail = () =>
        new FormData(
          screen.getByLabelText("Executive summary").closest("form")!,
        ).get("technicalDetail");
      const text = kind === "paste" ? "Pasted notes" : "proof.png";
      await waitFor(() => expect(detail()).toContain(text));
      expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
      const filter = screen.getByLabelText("Filter findings");
      fireEvent.change(filter, { target: { value: "nothing matches" } });
      fireEvent.change(filter, { target: { value: "" } });
      expect(detail()).toContain(text);
    },
  );

  it("keeps local text and its base version when a colleague saves before a refresh", async () => {
    let finding = sampleFinding();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [finding],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          timeZone: "Australia/Sydney",
        }),
      ),
    );
    const { client } = renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    const local = "Totals, credits & returns\nCheck the second page";
    fireEvent.input(await screen.findByLabelText("Executive summary"), {
      target: { value: local },
    });
    finding = sampleFinding({
      version: 2,
      title: "Updated by Lee",
      executiveSummary: "New totals",
    });
    await client.invalidateQueries();
    expect(
      await screen.findByRole("heading", { name: "Updated by Lee" }),
    ).toBeInTheDocument();
    const summary = screen.getByLabelText("Executive summary");
    expect(summary).toHaveValue(local);
    expect(new FormData(summary.closest("form")!).get("expectedVersion")).toBe(
      "1",
    );
    expect(screen.getByRole("alert")).toHaveTextContent(/copy.*reload/i);
    expect(
      screen.getByRole("button", { name: "Save new version" }),
    ).toBeDisabled();
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("renders empty state and disables finding creation when no approved templates exist", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
        }),
      ),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(
      await screen.findByText(
        "No findings have been created for this engagement.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Approve a finding template in the library before creating an engagement finding.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Create finding" }),
    ).toBeDisabled();
    expect(
      screen.queryByRole("heading", { name: "QA lint" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Bulk update" }),
    ).not.toBeInTheDocument();
  });

  it("keeps long QA lists out of the way without dropping issues", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [],
          templates: [],
          evidence: [],
          assets: [],
          captionImages: {},
          qaIssues: Array.from({ length: 475 }, (_, i) => ({
            code: "unused",
            message: `Unused screenshot ${i + 1}`,
          })),
        }),
      ),
    );
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    expect(await screen.findByText("Unused screenshot 1")).toBeVisible();
    const toggle = screen.getByText("Show 470 more issues");
    expect(screen.queryByText("Unused screenshot 475")).toBeNull();
    fireEvent.click(toggle);
    expect(screen.getByText("Unused screenshot 475")).toBeVisible();
  });

  it("renders QA lint issues, creates a finding with assets, and submits bulk updates", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        if (init?.method === "POST") {
          posts.push({
            url,
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          findings: [
            sampleFinding({
              id: findingIdOne,
              identifier: "F-001",
              title: "Broken object level authorisation",
              comparison: null,
            }),
            sampleFinding({
              id: findingIdTwo,
              identifier: "F-002",
              title: "Verbose error stack traces",
              severity: "low",
              comparison: null,
            }),
          ],
          templates: [
            { id: "tpl-approved", title: "SQL injection", version: 2 },
          ],
          evidence: [],
          assets: [
            { id: "asset-1", name: "Customer API" },
            { id: "asset-2", name: "Admin portal" },
          ],
          qaIssues: [
            {
              code: "missing_evidence",
              findingId: findingIdTwo,
              message: "F-002 has no linked evidence.",
            },
          ],
          captionImages: {},
        });
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(
      await screen.findByRole("heading", { name: "QA lint" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("F-002 has no linked evidence."),
    ).toBeInTheDocument();

    const createButton = screen.getByRole("button", { name: "Create finding" });
    expect(createButton).toBeEnabled();
    const createForm = createButton.closest("form")!;
    fireEvent.change(within(createForm).getByLabelText("Approved template"), {
      target: { value: "tpl-approved" },
    });
    fireEvent.change(within(createForm).getByLabelText("Finding identifier"), {
      target: { value: "F-003" },
    });
    fireEvent.click(within(createForm).getByLabelText("Customer API"));
    fireEvent.submit(createForm);

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/findings/engagements/${engagementProps.engagementId}/findings`,
      body: {
        templateId: "tpl-approved",
        identifier: "F-003",
        assetIds: "asset-1",
      },
    });

    const selectCheckboxes = screen.getAllByLabelText("Select");
    expect(selectCheckboxes).toHaveLength(2);
    fireEvent.click(selectCheckboxes[0]);
    fireEvent.click(selectCheckboxes[1]);

    const bulkForm = screen
      .getByRole("button", { name: "Apply bulk update" })
      .closest("form")!;
    fireEvent.change(within(bulkForm).getByLabelText("Status"), {
      target: { value: "ready_for_review" },
    });
    fireEvent.change(within(bulkForm).getByLabelText("Severity"), {
      target: { value: "high" },
    });
    fireEvent.change(within(bulkForm).getByLabelText("Client visible"), {
      target: { value: "false" },
    });
    fireEvent.submit(bulkForm);

    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]).toEqual({
      url: `/api/app/findings/engagements/${engagementProps.engagementId}/bulk-update`,
      body: {
        ids: [findingIdOne, findingIdTwo],
        status: "ready_for_review",
        severity: "high",
        clientVisible: "false",
      },
    });
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Apply bulk update" }),
      ).toBeDisabled(),
    );
  });

  it("removes selected false positives with a reason, after asking", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url: String(input),
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          findings: [
            sampleFinding({
              id: findingIdOne,
              identifier: "F-001",
              title: "High issue",
              severity: "high",
              comparison: null,
            }),
            sampleFinding({
              id: findingIdTwo,
              identifier: "F-002",
              title: "Low issue",
              severity: "low",
              comparison: null,
            }),
          ],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
        });
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(await screen.findByText("High issue")).toBeInTheDocument();
    fireEvent.click(screen.getAllByLabelText("Select")[0]);
    fireEvent.click(screen.getAllByLabelText("Select")[1]);
    fireEvent.click(screen.getByText("Remove selected findings"));
    const removal = screen
      .getByRole("button", { name: "Remove 2 findings" })
      .closest("form")!;
    fireEvent.change(within(removal).getByLabelText("Reason (optional)"), {
      target: { value: "False positive" },
    });
    fireEvent.click(
      within(removal).getByRole("button", { name: "Remove 2 findings" }),
    );
    expect(posts).toHaveLength(0);
    fireEvent.click(
      within(
        screen.getByRole("dialog", { name: "Remove 2 findings?" }),
      ).getByRole("button", { name: "Remove" }),
    );
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/findings/engagements/${engagementProps.engagementId}/remove-findings`,
      body: { ids: [findingIdOne, findingIdTwo], reason: "False positive" },
    });
  });

  it("shows removed findings and lets an author restore a soft-deleted draft", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url: String(input),
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          findings: [],
          removedFindings: [
            {
              id: findingIdOne,
              identifier: "F-001",
              title: "Accidental deletion",
              severity: "medium",
              status: "draft",
              deletedAt: "2026-12-29T12:00:00.000Z",
              canRestore: true,
            },
          ],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          timeZone: "Australia/Sydney",
          canAuthorFindings: true,
          canApproveFindings: false,
        });
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    fireEvent.click(await screen.findByText("Removed findings (1)"));
    expect(screen.getByText("Accidental deletion")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Restore F-001" }));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/findings/engagements/${engagementProps.engagementId}/restore-findings`,
      body: { ids: findingIdOne },
    });
  });

  it("preserves bulk selections across severity filters and supports Select visible and Clear selection", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url: String(input),
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          findings: [
            sampleFinding({
              id: findingIdOne,
              identifier: "F-001",
              title: "High issue",
              severity: "high",
              comparison: null,
            }),
            sampleFinding({
              id: findingIdTwo,
              identifier: "F-002",
              title: "Low issue",
              severity: "low",
              comparison: null,
            }),
          ],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
        });
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(await screen.findByText("High issue")).toBeInTheDocument();
    const applyBtn = screen.getByRole("button", { name: "Apply bulk update" });
    expect(applyBtn).toBeDisabled();

    // Filter to high severity and select visible (F-001).
    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "high" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Select visible" }));
    expect(screen.getByText("1 selected")).toBeInTheDocument();

    // Switch filter to low severity: F-001 remains selected outside filter.
    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "low" },
    });
    expect(
      screen.getByText("1 selected (1 outside filter)"),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Select visible" }));
    expect(
      screen.getByText("2 selected (1 outside filter)"),
    ).toBeInTheDocument();

    // Submit while filtered: both F-001 and F-002 are submitted.
    const bulkForm = applyBtn.closest("form")!;
    fireEvent.change(within(bulkForm).getByLabelText("Status"), {
      target: { value: "ready_for_review" },
    });
    fireEvent.submit(bulkForm);
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/findings/engagements/${engagementProps.engagementId}/bulk-update`,
      body: {
        ids: [findingIdOne, findingIdTwo],
        status: "ready_for_review",
        severity: "",
        clientVisible: "",
      },
    });
    await waitFor(() =>
      expect(screen.getByText("0 selected")).toBeInTheDocument(),
    );

    // Select visible then clear selection.
    fireEvent.click(screen.getByRole("button", { name: "Select visible" }));
    expect(screen.getByText("1 selected")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(screen.getByText("0 selected")).toBeInTheDocument();
    expect(applyBtn).toBeDisabled();
  });

  it("handles narrative saves, template apply banners, transitions, comments, and stable sorted evidence-link forms", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    let getCount = 0;
    let version = 1;

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        if (init?.method === "POST") {
          if (url.endsWith("/apply-template") || url.endsWith("/narrative"))
            version += 1;
          posts.push({
            url,
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        getCount += 1;
        // Return the same evidence set in reversed order on refetches to verify
        // the sorted form key prevents unmounting unsaved checkbox state.
        const evidenceIds =
          getCount === 1 ? ["ev-b", "ev-a"] : ["ev-a", "ev-b"];
        return jsonResponse({
          findings: [sampleFinding({ evidenceIds, version })],
          templates: [{ id: "tpl-1", title: "BOLA", version: 3 }],
          evidence: [
            {
              id: "ev-a",
              originalFilename: "invoice-request.png",
              version: 1,
              classification: "internal",
            },
            {
              id: "ev-b",
              originalFilename: "response-trace.txt",
              version: 2,
              classification: "restricted",
            },
          ],
          assets: [],
          qaIssues: [],
          captionImages: {
            [findingIdOne]: [{ id: "ev-a", name: "invoice-request.png" }],
          },
        });
      }),
    );

    const { client } = renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(
      await screen.findByText("Template v3 available"),
    ).toBeInTheDocument();
    expect(screen.getByText("Changed: remediation")).toBeInTheDocument();
    expect(screen.getByText("Changed: technicalDetail")).toBeInTheDocument();

    // Template comparison apply banner.
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Apply latest approved template" })
        .closest("form")!,
    );
    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url ===
            `/api/app/findings/findings/${findingIdOne}/apply-template`,
        ),
      ).toBe(true),
    );
    expect(posts[0].body).toEqual({
      engagementId: engagementProps.engagementId,
    });

    // Narrative save.
    await screen.findByText(/Finding v2/);
    await waitFor(() => expect(screen.getByLabelText("Title")).toBeEnabled());
    const narrativeForm = screen
      .getByRole("button", { name: "Save new version" })
      .closest("form")!;
    fireEvent.change(within(narrativeForm).getByLabelText("Title"), {
      target: { value: "Updated BOLA finding title" },
    });
    fireEvent.click(
      within(narrativeForm).getByLabelText(
        "Lock severity (skip risk-matrix override)",
      ),
    );
    fireEvent.change(within(narrativeForm).getByLabelText("Change summary"), {
      target: { value: "Clarified tenant scope reproduction" },
    });
    fireEvent.submit(narrativeForm);

    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url === `/api/app/findings/findings/${findingIdOne}/narrative`,
        ),
      ).toBe(true),
    );
    const narrativePost = posts.find(
      (p) => p.url === `/api/app/findings/findings/${findingIdOne}/narrative`,
    )!;
    expect(narrativePost.body.engagementId).toBe(engagementProps.engagementId);
    expect(narrativePost.body.expectedVersion).toBe("2");
    expect(narrativePost.body.title).toBe("Updated BOLA finding title");
    expect(narrativePost.body.severityLocked).toBe("on");
    expect(narrativePost.body.changeSummary).toBe(
      "Clarified tenant scope reproduction",
    );

    // Workflow transition form.
    fireEvent.click(screen.getByText("Workflow transition"));
    const transitionForm = screen
      .getByRole("button", { name: "Apply transition" })
      .closest("form")!;
    fireEvent.change(within(transitionForm).getByLabelText("Move to"), {
      target: { value: "ready_for_review" },
    });
    fireEvent.change(within(transitionForm).getByLabelText("Comment"), {
      target: { value: "Ready for QA check" },
    });
    fireEvent.click(
      within(transitionForm).getByLabelText("Authorised workflow override"),
    );
    fireEvent.change(within(transitionForm).getByLabelText("Override reason"), {
      target: { value: "Expedited client briefing" },
    });
    fireEvent.submit(transitionForm);

    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url === `/api/app/findings/findings/${findingIdOne}/transition`,
        ),
      ).toBe(true),
    );
    expect(
      posts.find(
        (p) =>
          p.url === `/api/app/findings/findings/${findingIdOne}/transition`,
      )?.body,
    ).toEqual({
      engagementId: engagementProps.engagementId,
      toStatus: "ready_for_review",
      comment: "Ready for QA check",
      override: "on",
      overrideReason: "Expedited client briefing",
    });

    // Evidence linking and sorted-key stability across reordered refetch.
    fireEvent.click(screen.getByText("Linked evidence and screenshots (2)"));
    const evidenceForm = screen
      .getByRole("button", { name: "Link selected evidence" })
      .closest("form")!;
    const traceCheckbox = within(evidenceForm).getByLabelText(
      /response-trace\.txt/,
    ) as HTMLInputElement;
    expect(traceCheckbox.checked).toBe(true);
    // Uncheck locally, then trigger a refetch returning reversed evidenceIds.
    fireEvent.click(traceCheckbox);
    expect(traceCheckbox.checked).toBe(false);

    const priorGetCount = getCount;
    await client.invalidateQueries({ queryKey: ["findings"] });
    await waitFor(() => expect(getCount).toBeGreaterThan(priorGetCount));

    // The form must remain mounted and preserve the unsaved checkbox toggle.
    expect(
      screen
        .getByRole("button", { name: "Link selected evidence" })
        .closest("form"),
    ).toBe(evidenceForm);
    expect(traceCheckbox.checked).toBe(false);

    fireEvent.submit(evidenceForm);
    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url ===
            `/api/app/findings/findings/${findingIdOne}/evidence-links`,
        ),
      ).toBe(true),
    );
    expect(
      posts.find(
        (p) =>
          p.url === `/api/app/findings/findings/${findingIdOne}/evidence-links`,
      )?.body,
    ).toEqual({
      engagementId: engagementProps.engagementId,
      evidenceIds: "ev-a",
      // The unticked file was shown, so the server removes its link.
      shownEvidenceIds: ["ev-a", "ev-b"],
    });

    // Comments section.
    fireEvent.click(screen.getByText("Comments (1)"));
    expect(
      screen.getByText("Verified against staging API."),
    ).toBeInTheDocument();
    expect(screen.getByText("Priya Tester")).toBeInTheDocument();
    expect(screen.getByText("Client remediation (1)")).toBeVisible();
    expect(screen.getByText("Deployed in 4.2.1")).toBeVisible();
    expect(screen.getByText(/Dana Client .*owner Platform/)).toBeVisible();
    // A reply goes to the same thread and keeps that thread's visibility.
    fireEvent.click(screen.getByRole("button", { name: "Reply" }));
    fireEvent.change(screen.getByLabelText("Reply to comment"), {
      target: { value: "Agreed, thanks." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send reply" }));
    await screen.findByRole("button", { name: "Reply" });
    expect(posts.pop()).toEqual({
      url: `/api/app/findings/findings/${findingIdOne}/comments`,
      body: {
        engagementId: engagementProps.engagementId,
        parentId: "comment-1",
        body: "Agreed, thanks.",
      },
    });
    const commentForm = screen
      .getByRole("button", { name: "Add comment" })
      .closest("form")!;
    fireEvent.change(
      within(commentForm).getByPlaceholderText(
        "Review note or implementation comment",
      ),
      { target: { value: "Client confirmed fix is scheduled." } },
    );
    fireEvent.change(commentForm.querySelector('select[name="visibility"]')!, {
      target: { value: "client" },
    });
    fireEvent.submit(commentForm);

    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url === `/api/app/findings/findings/${findingIdOne}/comments`,
        ),
      ).toBe(true),
    );
    expect(
      posts.find(
        (p) => p.url === `/api/app/findings/findings/${findingIdOne}/comments`,
      )?.body,
    ).toEqual({
      engagementId: engagementProps.engagementId,
      body: "Client confirmed fix is scheduled.",
      visibility: "client",
    });
  });

  it("disables evidence linking when no engagement evidence has been uploaded", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [sampleFinding({ evidenceIds: [], comparison: null })],
          templates: [{ id: "tpl-1", title: "BOLA", version: 1 }],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
        }),
      ),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(
      await screen.findByText("Linked evidence and screenshots (0)"),
    ).toBeInTheDocument();
    expect(screen.getByText("Upload evidence first.")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Link selected evidence" }),
    ).toBeDisabled();
  });

  it("filters engagement findings by search query, severity, and status with reset", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [
            sampleFinding({
              id: findingIdOne,
              identifier: "F-001",
              title: "Broken object level authorisation",
              severity: "high",
              status: "draft",
              cve: "CVE-2026-1001",
              comparison: null,
            }),
            sampleFinding({
              id: findingIdTwo,
              identifier: "F-002",
              title: "Verbose error stack traces",
              severity: "low",
              status: "published",
              cve: null,
              cwe: "CWE-209",
              comparison: null,
            }),
          ],
          templates: [{ id: "tpl-1", title: "BOLA", version: 1 }],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
        }),
      ),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(
      await screen.findByText("Broken object level authorisation"),
    ).toBeInTheDocument();
    expect(screen.getByText("Verbose error stack traces")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("2 findings");

    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "low" },
    });
    expect(screen.queryByText("Broken object level authorisation")).toBeNull();
    expect(screen.getByText("Verbose error stack traces")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 2 findings",
    );

    fireEvent.change(screen.getByLabelText("Filter status"), {
      target: { value: "draft" },
    });
    expect(
      screen.getByText("No findings match the active filter."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(
      screen.getByText("Broken object level authorisation"),
    ).toBeInTheDocument();
    expect(screen.getByText("Verbose error stack traces")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter findings"), {
      target: { value: "CWE-209" },
    });
    expect(screen.queryByText("Broken object level authorisation")).toBeNull();
    expect(screen.getByText("Verbose error stack traces")).toBeInTheDocument();
  });
});

describe("FindingAssistPanel", () => {
  it("generates an untrusted draft, accepts it into the target field, and enriches intel", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        posts.push({
          url,
          body: JSON.parse(String(init?.body ?? "{}")) as Record<
            string,
            unknown
          >,
        });
        if (url.endsWith("/assist")) {
          return jsonResponse({
            ok: true,
            data: {
              draft: "Restrict invoice lookups to the active organisation.",
              field: "executiveSummary",
            },
          });
        }
        if (url.endsWith("/enrich-intel")) {
          return jsonResponse({
            ok: true,
            data: { error: "No CVE is recorded on this finding." },
          });
        }
        return jsonResponse({ ok: true });
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: (
            <FindingAssistPanel
              engagementId={engagementProps.engagementId}
              findingId={findingIdOne}
              images={[{ id: "img-1", name: "admin-view.png" }]}
            />
          ),
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    fireEvent.click(screen.getByText("AI assist and intel"));
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "executive" },
    });
    fireEvent.change(screen.getByLabelText("Confirmation"), {
      target: { value: aiConfirmation },
    });
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Generate untrusted draft" })
        .closest("form")!,
    );

    expect(
      await screen.findByText(
        "Restrict invoice lookups to the active organisation.",
      ),
    ).toBeInTheDocument();
    expect(posts[0]).toEqual({
      url: `/api/app/findings/findings/${findingIdOne}/assist`,
      body: {
        engagementId: engagementProps.engagementId,
        findingId: findingIdOne,
        action: "executive",
        confirmation: aiConfirmation,
      },
    });

    fireEvent.submit(
      screen
        .getByRole("button", { name: "Accept into executiveSummary" })
        .closest("form")!,
    );

    expect(await screen.findByRole("status")).toHaveTextContent(
      "Draft accepted into executiveSummary.",
    );
    expect(posts[1]).toEqual({
      url: `/api/app/findings/findings/${findingIdOne}/assist/accept`,
      body: {
        engagementId: engagementProps.engagementId,
        findingId: findingIdOne,
        field: "executiveSummary",
        draft: "Restrict invoice lookups to the active organisation.",
      },
    });
    expect(
      screen.queryByText(
        "Restrict invoice lookups to the active organisation.",
      ),
    ).not.toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Enrich EPSS / KEV / Exploit-DB" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No CVE is recorded on this finding.",
    );
    expect(posts[2]).toEqual({
      url: `/api/app/findings/findings/${findingIdOne}/enrich-intel`,
      body: { engagementId: engagementProps.engagementId },
    });
  });

  it("shows the evidence image picker for vision caption and displays the manual copy notice", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        posts.push({
          url: String(input),
          body: JSON.parse(String(init?.body ?? "{}")) as Record<
            string,
            unknown
          >,
        });
        return jsonResponse({
          ok: true,
          data: {
            draft: "Login portal showing unrestricted admin navigation.",
            field: "caption",
          },
        });
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: (
            <FindingAssistPanel
              engagementId={engagementProps.engagementId}
              findingId={findingIdOne}
              images={[{ id: "img-42", name: "admin-portal.png" }]}
            />
          ),
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    fireEvent.click(screen.getByText("AI assist and intel"));
    expect(
      screen.queryByLabelText("Evidence image to send"),
    ).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "vision_caption" },
    });
    const imagePicker = screen.getByLabelText("Evidence image to send");
    expect(
      within(imagePicker).getByRole("option", { name: "Select an image" }),
    ).toBeInTheDocument();
    fireEvent.change(imagePicker, { target: { value: "img-42" } });
    fireEvent.change(screen.getByLabelText("Confirmation"), {
      target: { value: aiConfirmation },
    });
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Generate untrusted draft" })
        .closest("form")!,
    );

    expect(
      await screen.findByText(
        "Login portal showing unrestricted admin navigation.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Copy this caption into an evidence note manually."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Accept into / }),
    ).not.toBeInTheDocument();
    expect(posts[0].body).toEqual({
      engagementId: engagementProps.engagementId,
      findingId: findingIdOne,
      action: "vision_caption",
      evidenceId: "img-42",
      confirmation: aiConfirmation,
    });

    // When no linked images exist, vision caption displays the empty picker option.
    cleanup();
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: (
            <FindingAssistPanel
              engagementId={engagementProps.engagementId}
              findingId={findingIdOne}
              images={[]}
            />
          ),
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    fireEvent.click(screen.getByText("AI assist and intel"));
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "vision_caption" },
    });
    expect(
      within(screen.getByLabelText("Evidence image to send")).getByRole(
        "option",
        { name: "No accessible linked images" },
      ),
    ).toBeInTheDocument();
  });

  it("redirects to sign-in on 401 responses for assist, accept, and enrich intel", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let phase: "assist-401" | "accept-401" | "enrich-401" = "assist-401";

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        const url = String(input);
        if (url.endsWith("/assist") && phase === "accept-401") {
          return jsonResponse({
            ok: true,
            data: { draft: "Use prepared statements.", field: "remediation" },
          });
        }
        return jsonResponse(
          {
            error: {
              code: "authentication_required",
              message: "Session expired",
            },
          },
          401,
        );
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: (
            <FindingAssistPanel
              engagementId={engagementProps.engagementId}
              findingId={findingIdOne}
              images={[]}
            />
          ),
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    fireEvent.click(screen.getByText("AI assist and intel"));
    fireEvent.change(screen.getByLabelText("Confirmation"), {
      target: { value: aiConfirmation },
    });

    // 401 on draft generation.
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Generate untrusted draft" })
        .closest("form")!,
    );
    await waitFor(() => expect(assign).toHaveBeenCalledTimes(1));
    expect(assign).toHaveBeenLastCalledWith(
      expect.stringMatching(/^\/sign-in\?next=/),
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    // 401 on draft acceptance.
    phase = "accept-401";
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Generate untrusted draft" })
        .closest("form")!,
    );
    expect(
      await screen.findByText("Use prepared statements."),
    ).toBeInTheDocument();
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Accept into remediation" })
        .closest("form")!,
    );
    await waitFor(() => expect(assign).toHaveBeenCalledTimes(2));
    expect(assign).toHaveBeenLastCalledWith(
      expect.stringMatching(/^\/sign-in\?next=/),
    );

    // 401 on intel enrichment.
    phase = "enrich-401";
    fireEvent.click(
      screen.getByRole("button", { name: "Enrich EPSS / KEV / Exploit-DB" }),
    );
    await waitFor(() => expect(assign).toHaveBeenCalledTimes(3));
    expect(assign).toHaveBeenLastCalledWith(
      expect.stringMatching(/^\/sign-in\?next=/),
    );
  });
});

describe("FindingsLibraryPage", () => {
  it("keeps focus and the open panel when removing a filter", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          templates: [],
          clients: [],
          matrices: [],
          timeZone: "Australia/Sydney",
          pagination: { page: 1, pageSize: 25, total: 0 },
        }),
      ),
    );
    renderRoutes(
      [{ path: "/findings-library", element: <FindingsLibraryPage /> }],
      "/findings-library?tag=api&framework=OWASP",
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Filter, 2 applied" }),
    );
    fireEvent.click(
      screen.getByRole("link", { name: "Remove Tag filter, api" }),
    );
    const button = await screen.findByRole("button", {
      name: "Filter, 1 applied",
    });
    expect(button).toHaveFocus();
    expect(button).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByLabelText("Tag")).toHaveValue("");
    expect(screen.getByLabelText("Framework")).toHaveValue("OWASP");
  });

  it("reads and updates search params and submits risk matrix configuration", async () => {
    const requestedUrls: string[] = [];
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        if (init?.method === "POST") {
          posts.push({
            url,
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        requestedUrls.push(url);
        return jsonResponse({
          templates: [],
          clients: [{ id: "client-1", name: "Harbour Bank" }],
          matrices: [
            {
              id: "mat-1",
              name: "Standard Matrix",
              version: 2,
              clientId: null,
              isDefault: true,
            },
            {
              id: "mat-2",
              name: "Harbour Matrix",
              version: 1,
              clientId: "client-1",
              isDefault: false,
            },
          ],
          timeZone: "Australia/Sydney",
          pagination: { page: 1, pageSize: 25, total: 0 },
        });
      }),
    );

    const { router } = renderRoutes(
      [{ path: "/findings-library", element: <FindingsLibraryPage /> }],
      "/findings-library?q=auth&severity=high&tag=api&framework=OWASP&assessmentType=Web",
    );

    expect(await screen.findByText("Standard Matrix · v2")).toBeInTheDocument();
    expect(screen.getByText("Organisation · default")).toBeInTheDocument();
    expect(screen.getByText("Harbour Matrix · v1")).toBeInTheDocument();
    expect(screen.getByText("Client: Harbour Bank")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Reset" })).toHaveAttribute(
      "href",
      "/findings-library",
    );
    expect(requestedUrls[0]).toBe(
      "/api/app/findings/library?q=auth&severity=high&tag=api&framework=OWASP&assessmentType=Web",
    );

    const searchForm = screen
      .getByRole("button", { name: "Search" })
      .closest("form")!;
    expect(within(searchForm).getByLabelText("Search templates")).toHaveValue(
      "auth",
    );
    expect(within(searchForm).getByLabelText("Severity")).toHaveValue("high");
    const filters = within(searchForm).getByRole("button", {
      name: "Filter, 3 applied",
    });
    expect(filters).toHaveAttribute("aria-expanded", "false");
    expect(within(searchForm).getByLabelText("Tag")).not.toBeVisible();
    expect(
      within(searchForm).getByRole("link", { name: "Remove Tag filter, api" }),
    ).toHaveAttribute(
      "href",
      "/findings-library?q=auth&severity=high&framework=OWASP&assessmentType=Web",
    );
    fireEvent.click(filters);
    expect(within(searchForm).getByLabelText("Tag")).toBeVisible();
    expect(within(searchForm).getByLabelText("Tag")).toHaveValue("api");
    expect(within(searchForm).getByLabelText("Framework")).toHaveValue("OWASP");
    expect(within(searchForm).getByLabelText("Assessment type")).toHaveValue(
      "Web",
    );

    fireEvent.change(within(searchForm).getByLabelText("Search templates"), {
      target: { value: "  csrf  " },
    });
    fireEvent.change(within(searchForm).getByLabelText("Severity"), {
      target: { value: "" },
    });
    fireEvent.change(within(searchForm).getByLabelText("Tag"), {
      target: { value: "" },
    });
    fireEvent.change(within(searchForm).getByLabelText("Framework"), {
      target: { value: "CWE-352" },
    });
    fireEvent.change(within(searchForm).getByLabelText("Assessment type"), {
      target: { value: "" },
    });
    fireEvent.click(filters);
    expect(within(searchForm).getByLabelText("Framework")).not.toBeVisible();
    fireEvent.submit(searchForm);

    await waitFor(() =>
      expect(router.state.location.search).toBe("?q=csrf&framework=CWE-352"),
    );
    await waitFor(() =>
      expect(requestedUrls).toContain(
        "/api/app/findings/library?q=csrf&framework=CWE-352",
      ),
    );

    const matrixForm = screen
      .getByRole("button", { name: "Save risk matrix version" })
      .closest("form")!;
    fireEvent.change(within(matrixForm).getByLabelText("Matrix name"), {
      target: { value: "Harbour Custom Matrix" },
    });
    fireEvent.change(within(matrixForm).getByLabelText("Client scope"), {
      target: { value: "client-1" },
    });
    fireEvent.click(
      within(matrixForm).getByLabelText("Default matrix for this scope"),
    );
    fireEvent.submit(matrixForm);

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].url).toBe("/api/app/findings/risk-matrices");
    expect(posts[0].body.name).toBe("Harbour Custom Matrix");
    expect(posts[0].body.clientId).toBe("client-1");
    expect(posts[0].body.isDefault).toBe("on");
    expect(String(posts[0].body.definition)).toContain('"colour"');
  });

  it("creates and revises templates and enforces superseded review guards and changes_requested reason limits", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        if (init?.method === "POST") {
          posts.push({
            url,
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          templates: [
            sampleTemplate({
              id: "tpl-superseded-draft",
              stableKey: "legacy-csrf",
              version: 1,
              title: "Legacy CSRF v1",
              reviewStatus: "draft",
              supersededAt: "2026-10-01T00:00:00Z",
            }),
            sampleTemplate({
              id: "tpl-superseded-review",
              stableKey: "legacy-xss",
              version: 1,
              title: "Legacy XSS v1",
              reviewStatus: "in_review",
              supersededAt: "2026-10-02T00:00:00Z",
            }),
            sampleTemplate({
              id: "tpl-superseded-changes",
              stableKey: "legacy-ssrf",
              version: 1,
              title: "Legacy SSRF v1",
              reviewStatus: "changes_requested",
              supersededAt: "2026-10-03T00:00:00Z",
            }),
            sampleTemplate({
              id: "tpl-active-draft",
              stableKey: "api-rate-limit",
              version: 1,
              title: "Active rate limit v1",
              reviewStatus: "draft",
              supersededAt: null,
            }),
            sampleTemplate({
              id: "tpl-active-review",
              stableKey: "api-bola",
              version: 2,
              title: "Active BOLA v2",
              reviewStatus: "in_review",
              supersededAt: null,
            }),
          ],
          clients: [],
          matrices: [],
          timeZone: "Australia/Sydney",
          pagination: { page: 1, pageSize: 25, total: 0 },
        });
      }),
    );

    renderRoutes(
      [{ path: "/findings-library", element: <FindingsLibraryPage /> }],
      "/findings-library",
    );

    expect(await screen.findByText("Legacy CSRF v1")).toBeInTheDocument();

    // Create a new draft template.
    const createForm = screen
      .getByRole("button", { name: "Create draft template" })
      .closest("form")!;
    fireEvent.change(within(createForm).getByLabelText("Stable key"), {
      target: { value: "ssrf-metadata" },
    });
    fireEvent.change(within(createForm).getByLabelText("Title"), {
      target: { value: "Server-side request forgery" },
    });
    fireEvent.change(within(createForm).getByLabelText("Severity"), {
      target: { value: "critical" },
    });
    fireEvent.change(within(createForm).getByLabelText("Summary"), {
      target: { value: "Application fetches attacker-supplied URLs." },
    });
    fireEvent.change(
      within(createForm).getByLabelText("Technical description"),
      {
        target: { value: "Webhook handler performs unvalidated HTTP GET." },
      },
    );
    fireEvent.change(within(createForm).getByLabelText("Remediation"), {
      target: { value: "Validate hostnames and block private IP ranges." },
    });
    fireEvent.submit(createForm);

    await waitFor(() =>
      expect(posts.some((p) => p.url === "/api/app/findings/templates")).toBe(
        true,
      ),
    );
    expect(
      posts.find((p) => p.url === "/api/app/findings/templates")?.body,
    ).toMatchObject({
      stableKey: "ssrf-metadata",
      title: "Server-side request forgery",
      severity: "critical",
      summary: "Application fetches attacker-supplied URLs.",
      technicalDescription: "Webhook handler performs unvalidated HTTP GET.",
      remediation: "Validate hostnames and block private IP ranges.",
    });

    // Superseded versions must have no review transition buttons and no revise form.
    const supersededDraftCard = screen
      .getByRole("heading", { name: "Legacy CSRF v1" })
      .closest("article")!;
    expect(
      within(supersededDraftCard).getByText(
        "No further review transition is available for this version.",
      ),
    ).toBeInTheDocument();
    expect(
      within(supersededDraftCard).queryByRole("button", { name: "in review" }),
    ).not.toBeInTheDocument();
    expect(
      within(supersededDraftCard).queryByText("Create revised version"),
    ).not.toBeInTheDocument();

    const supersededReviewCard = screen
      .getByRole("heading", { name: "Legacy XSS v1" })
      .closest("article")!;
    expect(
      within(supersededReviewCard).getByText(
        "No further review transition is available for this version.",
      ),
    ).toBeInTheDocument();
    expect(
      within(supersededReviewCard).queryByRole("button", {
        name: "changes requested",
      }),
    ).not.toBeInTheDocument();
    expect(
      within(supersededReviewCard).queryByRole("button", { name: "approved" }),
    ).not.toBeInTheDocument();

    const supersededChangesCard = screen
      .getByRole("heading", { name: "Legacy SSRF v1" })
      .closest("article")!;
    expect(
      within(supersededChangesCard).getByText(
        "No further review transition is available for this version.",
      ),
    ).toBeInTheDocument();
    expect(
      within(supersededChangesCard).queryByRole("button", {
        name: "in review",
      }),
    ).not.toBeInTheDocument();

    // Active draft version retains the transition to in_review.
    const activeDraftCard = screen
      .getByRole("heading", { name: "Active rate limit v1" })
      .closest("article")!;
    fireEvent.submit(
      within(activeDraftCard)
        .getByRole("button", { name: "in review" })
        .closest("form")!,
    );
    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url === "/api/app/findings/templates/tpl-active-draft/review",
        ),
      ).toBe(true),
    );
    expect(
      posts.find(
        (p) => p.url === "/api/app/findings/templates/tpl-active-draft/review",
      )?.body,
    ).toEqual({ toStatus: "in_review" });

    // Active in_review version: revise form and changes_requested reason field with maxLength 2000.
    const activeCard = screen
      .getByRole("heading", { name: "Active BOLA v2" })
      .closest("article")!;
    fireEvent.click(within(activeCard).getByText("Create revised version"));
    const reviseForm = within(activeCard)
      .getByRole("button", { name: "Create v3" })
      .closest("form")!;
    expect(
      within(reviseForm).queryByLabelText("Stable key"),
    ).not.toBeInTheDocument();
    fireEvent.change(within(reviseForm).getByLabelText("Title"), {
      target: { value: "Active BOLA v3 draft" },
    });
    fireEvent.submit(reviseForm);

    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url === "/api/app/findings/templates/tpl-active-review/revise",
        ),
      ).toBe(true),
    );
    expect(
      posts.find(
        (p) => p.url === "/api/app/findings/templates/tpl-active-review/revise",
      )?.body,
    ).toMatchObject({
      title: "Active BOLA v3 draft",
    });

    const reasonInput = within(activeCard).getByPlaceholderText(
      "Required changes",
    ) as HTMLTextAreaElement;
    expect(reasonInput).toBeRequired();
    expect(reasonInput).toHaveAttribute("maxlength", "2000");

    fireEvent.change(reasonInput, {
      target: { value: "Add concrete API verification steps." },
    });
    fireEvent.submit(
      within(activeCard)
        .getByRole("button", { name: "changes requested" })
        .closest("form")!,
    );

    await waitFor(() =>
      expect(
        posts.some(
          (p) =>
            p.url === "/api/app/findings/templates/tpl-active-review/review",
        ),
      ).toBe(true),
    );
    expect(
      posts.find(
        (p) => p.url === "/api/app/findings/templates/tpl-active-review/review",
      )?.body,
    ).toEqual({
      toStatus: "changes_requested",
      reason: "Add concrete API verification steps.",
    });
  });

  it("moves between pages without losing the filters", async () => {
    const requestedUrls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        requestedUrls.push(String(input));
        const page = Number(
          new URL(String(input), "http://localhost").searchParams.get("page") ??
            1,
        );
        return jsonResponse({
          templates: [
            sampleTemplate({
              id: `tpl-${page}`,
              title: `Page ${page} finding`,
            }),
          ],
          clients: [],
          matrices: [],
          timeZone: "Australia/Sydney",
          pagination: { page, pageSize: 25, total: 60 },
        });
      }),
    );
    const { router } = renderRoutes(
      [{ path: "/findings-library", element: <FindingsLibraryPage /> }],
      "/findings-library?severity=high",
    );
    expect(await screen.findByText("1 to 25 of 60 templates")).toBeVisible();
    const pages = screen.getByRole("navigation", { name: "Template pages" });
    expect(
      within(pages).getByRole("button", { name: "Previous" }),
    ).toBeDisabled();

    fireEvent.click(within(pages).getByRole("link", { name: "Next" }));
    expect(
      await screen.findByRole("heading", { name: "Page 2 finding" }),
    ).toBeVisible();
    expect(router.state.location.search).toBe("?severity=high&page=2");
    expect(requestedUrls).toContain(
      "/api/app/findings/library?severity=high&page=2",
    );

    fireEvent.click(
      within(
        screen.getByRole("navigation", { name: "Template pages" }),
      ).getByRole("link", { name: "Next" }),
    );
    expect(await screen.findByText("51 to 60 of 60 templates")).toBeVisible();
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();

    // A new search starts again at the first page, and reviewStatus filters cleanly.
    fireEvent.change(screen.getByLabelText("Review status"), {
      target: { value: "draft" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Search" }).closest("form")!,
    );
    await waitFor(() =>
      expect(router.state.location.search).toBe(
        "?severity=high&reviewStatus=draft",
      ),
    );
    expect(requestedUrls).toContain(
      "/api/app/findings/library?severity=high&reviewStatus=draft",
    );

    // Clearing filters removes trailing query marks on page 1 navigation.
    fireEvent.click(screen.getByRole("link", { name: "Reset" }));
    await waitFor(() => expect(router.state.location.search).toBe(""));
    fireEvent.click(
      within(
        screen.getByRole("navigation", { name: "Template pages" }),
      ).getByRole("link", { name: "Next" }),
    );
    expect(
      await screen.findByRole("heading", { name: "Page 2 finding" }),
    ).toBeVisible();
    expect(
      within(
        screen.getByRole("navigation", { name: "Template pages" }),
      ).getByRole("link", { name: "Previous" }),
    ).toHaveAttribute("href", "/findings-library");
  });

  it("hides template creation, revision, review, and matrix write forms when canManageTemplates is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          canManageTemplates: false,
          templates: [
            {
              id: "tpl-ro",
              stableKey: "weak-tls",
              version: 1,
              title: "Weak TLS configuration",
              summary: "Legacy protocols are accepted.",
              executiveDescription: null,
              technicalDescription: "TLS 1.0 and 1.1 enabled.",
              businessImpact: null,
              technicalImpact: null,
              likelihood: null,
              severity: "medium",
              riskRationale: null,
              remediation: "Disable TLS 1.0 and 1.1.",
              verificationSteps: null,
              references: [],
              tags: ["tls"],
              assessmentTypes: ["Web application"],
              mappings: [],
              reviewStatus: "draft",
              supersededAt: null,
            },
          ],
          clients: [],
          matrices: [
            {
              id: "m-1",
              name: "Standard 5x5",
              version: 2,
              clientId: null,
              isDefault: true,
            },
          ],
          timeZone: "Australia/Sydney",
          pagination: { page: 1, pageSize: 25, total: 1 },
        }),
      ),
    );

    renderRoutes(
      [{ path: "/findings-library", element: <FindingsLibraryPage /> }],
      "/findings-library",
    );

    expect(
      await screen.findByRole("heading", { name: "Weak TLS configuration" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Standard 5x5 · v2")).toBeInTheDocument();
    expect(screen.queryByText("New finding template")).toBeNull();
    expect(screen.queryByText("Risk matrix configuration")).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Save risk matrix version" }),
    ).toBeNull();
    expect(screen.queryByText("Create revised version")).toBeNull();
    expect(screen.queryByText("Independent review")).toBeNull();
  });

  const sampleFinding = {
    id: findingIdOne,
    engagementId: engagementProps.engagementId,
    identifier: "F-901",
    title: "Gated finding check",
    status: "ready_for_review",
    severity: "high",
    version: 1,
    templateVersion: null,
    approvedVersion: null,
    cve: null,
    epssScore: null,
    kev: false,
    cvssScore: null,
    cvssVector: null,
    likelihood: null,
    impact: null,
    cwe: null,
    owasp: null,
    attackTechniques: [],
    complianceTags: [],
    executiveSummary: "Summary",
    technicalDetail: null,
    reproductionSteps: null,
    proofOfConcept: null,
    businessImpact: null,
    technicalImpact: null,
    remediation: null,
    verificationGuidance: null,
    references: [],
    mappings: [],
    clientOwner: null,
    dueAt: null,
    evidenceIds: [],
    comments: [],
    remediationUpdates: [],
    comparison: null,
  };

  const renderFindings = (findings: object[], query = "") => {
    let rows = findings;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: rows,
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          timeZone: "Australia/Sydney",
        }),
      ),
    );
    const view = renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}${query}`,
    );
    return { ...view, setRows: (next: object[]) => (rows = next) };
  };
  const manyFindings = (count: number) =>
    Array.from({ length: count }, (_, index) => ({
      ...sampleFinding,
      id: `finding-${index + 1}`,
      identifier: `F-${index + 1}`,
      title: `Finding number ${index + 1}`,
    }));
  const details = (identifier: string) =>
    screen.findByRole("button", { name: `Details for ${identifier}` });

  it("keeps findings open on small engagements and compact on larger ones", async () => {
    const { client, setRows } = renderFindings(manyFindings(3));
    expect(await details("F-1")).toHaveAttribute("aria-expanded", "true");
    // A fourth finding opens for editing and leaves the others open.
    setRows(manyFindings(4));
    await client.invalidateQueries({ queryKey: ["findings"] });
    expect(await details("F-4")).toHaveAttribute("aria-expanded", "true");
    expect(await details("F-1")).toHaveAttribute("aria-expanded", "true");
  });

  it("keeps unsaved edits when a finding is closed and reopened", async () => {
    renderFindings(manyFindings(4));
    const toggle = await details("F-2");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(
      screen.getByRole("heading", { name: "Finding number 2" }),
    ).toBeVisible();
    expect(screen.queryByLabelText("Title")).toBeNull();
    fireEvent.click(toggle);
    fireEvent.change(screen.getByLabelText("Title"), {
      target: { value: "Unsaved title" },
    });
    fireEvent.click(toggle);
    expect(screen.getByLabelText("Title")).not.toBeVisible();
    fireEvent.click(toggle);
    expect(screen.getByLabelText("Title")).toBeVisible();
    expect(screen.getByLabelText("Title")).toHaveValue("Unsaved title");
  });

  it("shows affected assets and saves changes to them", async () => {
    const posts: Array<{ url: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          findings: [{ ...sampleFinding, assetIds: ["a1", "a2"] }],
          templates: [],
          evidence: [],
          assets: [
            { id: "a1", name: "Host 1" },
            { id: "a2", name: "Host 2" },
            { id: "a3", name: "Host 3" },
          ],
          qaIssues: [],
          captionImages: {},
          timeZone: "Australia/Sydney",
        });
      }),
    );
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    const summary = await screen.findByText("Affected assets (2)");
    expect(screen.getByText(/no template · 2 assets/)).toBeVisible();
    const details = summary.closest("details")!;
    details.open = true;
    fireEvent(details, new Event("toggle"));
    const form = (
      await screen.findByRole("button", { name: "Save affected assets" })
    ).closest("form")!;
    fireEvent.click(within(form).getByLabelText("Host 1"));
    fireEvent.click(within(form).getByLabelText("Host 3"));
    fireEvent.submit(form);
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/findings/findings/${sampleFinding.id}/assets`,
      body: {
        engagementId: engagementProps.engagementId,
        shownAssetIds: ["a1", "a2"],
        assetIds: ["a2", "a3"],
      },
    });
  });

  it("keeps unsaved edits when a filter hides the finding", async () => {
    renderFindings(manyFindings(4));
    fireEvent.click(await details("F-2"));
    fireEvent.input(screen.getByLabelText("Title"), {
      target: { value: "Unsaved title" },
    });
    const filter = screen.getByLabelText("Filter findings");
    fireEvent.change(filter, { target: { value: "F-3" } });
    expect(screen.getAllByRole("article")).toHaveLength(1);
    expect(screen.getByText("Showing 1 of 4 findings")).toBeVisible();
    fireEvent.change(filter, { target: { value: "" } });
    expect(screen.getAllByRole("article")).toHaveLength(4);
    expect(screen.getByLabelText("Title")).toBeVisible();
    expect(screen.getByLabelText("Title")).toHaveValue("Unsaved title");
  });

  it("opens and scrolls to the finding a link points at", async () => {
    const scrolled: Element[] = [];
    Element.prototype.scrollIntoView = function () {
      scrolled.push(this);
    };
    try {
      renderFindings(manyFindings(6), "?view=findings&finding=finding-5");
      const toggle = await details("F-5");
      expect(toggle).toHaveAttribute("aria-expanded", "true");
      expect(await details("F-4")).toHaveAttribute("aria-expanded", "false");
      expect(scrolled).toEqual([toggle.closest("article")]);
    } finally {
      delete (Element.prototype as Partial<Element>).scrollIntoView;
    }
  });

  it("gates FindingsSection authoring and workflow forms by role capability flags", async () => {
    // Reviewer: can approve/transition, cannot author/create/comment/link
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [sampleFinding],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          canAuthorFindings: false,
          canApproveFindings: true,
        }),
      ),
    );
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    expect(
      await screen.findByRole("heading", { name: "Gated finding check" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Create engagement finding" }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Save new version" }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Link selected evidence" }),
    ).toBeNull();
    expect(screen.queryByRole("button", { name: "Add comment" })).toBeNull();
    expect(
      screen.getByRole("heading", { name: "Bulk update" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Apply transition" }),
    ).toBeInTheDocument();
    cleanup();

    // Read-only or archived: neither authoring nor workflow controls appear
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [sampleFinding],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          canAuthorFindings: false,
          canApproveFindings: false,
        }),
      ),
    );
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    expect(
      await screen.findByRole("heading", { name: "Gated finding check" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Bulk update" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Apply transition" }),
    ).toBeNull();
  });

  it("filters transition and bulk statuses by permission and locks non-editable findings", async () => {
    const draftFinding = {
      id: "f-draft",
      identifier: "F-101",
      title: "Draft SQLi",
      severity: "high",
      severityLocked: true,
      status: "draft",
      version: 1,
      approvedVersion: null,
      templateVersion: 1,
      cvssScore: null,
      cvssVector: null,
      likelihood: null,
      impact: null,
      cwe: null,
      owasp: null,
      cve: null,
      epssScore: null,
      kev: false,
      attackTechniques: [],
      complianceTags: [],
      executiveSummary: null,
      technicalDetail: null,
      reproductionSteps: null,
      proofOfConcept: null,
      businessImpact: null,
      technicalImpact: null,
      remediation: null,
      verificationGuidance: null,
      references: [],
      mappings: [],
      clientOwner: null,
      dueAt: null,
      clientVisible: false,
      publishedAt: null,
      assetIds: [],
      evidenceIds: [],
      comments: [],
      remediationUpdates: [],
      comparison: {
        latest: { version: 2 },
        changes: [{ field: "remediation" }],
      },
    };
    const reviewFinding = {
      ...draftFinding,
      id: "f-review",
      identifier: "F-102",
      title: "In-review XSS",
      severityLocked: false,
      status: "ready_for_review",
    };

    // Tester (canAuthor=true, canApprove=false): sees only valid authoring transitions,
    // no override controls, and read-only authoring on ready_for_review findings.
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [draftFinding, reviewFinding],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          canAuthorFindings: true,
          canApproveFindings: false,
        }),
      ),
    );
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    expect(
      await screen.findByRole("heading", { name: "Draft SQLi" }),
    ).toBeInTheDocument();

    // Bulk update status select lists only authoring statuses for a tester.
    const bulkForm = document.getElementById("bulk-findings")!;
    const bulkOptions = Array.from(
      within(bulkForm).getByLabelText<HTMLSelectElement>("Status").options,
    ).map((o) => o.value);
    expect(bulkOptions).toEqual([
      "",
      "draft",
      "in_progress",
      "ready_for_review",
      "remediation_in_progress",
      "ready_for_retest",
    ]);

    // First finding (draft, open by default): only in_progress & ready_for_review, no override.
    const draftCard = screen
      .getByRole("heading", { name: "Draft SQLi" })
      .closest("article")!;
    const draftMoveTo = Array.from(
      within(draftCard).getByLabelText<HTMLSelectElement>("Move to").options,
    ).map((o) => o.value);
    expect(draftMoveTo).toEqual(["in_progress", "ready_for_review"]);
    expect(
      within(draftCard).queryByLabelText("Authorised workflow override"),
    ).toBeNull();
    expect(
      within(draftCard).getByLabelText(
        "Lock severity (skip risk-matrix override)",
      ),
    ).toBeChecked();
    expect(
      within(draftCard).getByRole("button", { name: "Save new version" }),
    ).toBeInTheDocument();

    // Second finding (ready_for_review): authoring disabled, template apply hidden,
    // no transitions available for a tester, and severityLocked=false renders unchecked.
    const reviewCard = screen
      .getByRole("heading", { name: "In-review XSS" })
      .closest("article")!;
    expect(
      within(reviewCard).getByLabelText(
        "Lock severity (skip risk-matrix override)",
      ),
    ).not.toBeChecked();
    expect(
      within(reviewCard).getByText(
        /Content can only be edited while the finding is in draft/i,
      ),
    ).toBeInTheDocument();
    expect(
      within(reviewCard).queryByRole("button", { name: "Save new version" }),
    ).toBeNull();
    expect(
      within(reviewCard).queryByRole("button", {
        name: "Apply latest approved template",
      }),
    ).toBeNull();
    expect(
      within(reviewCard).getByText(
        "No transitions are available for your role from this status.",
      ),
    ).toBeInTheDocument();
    cleanup();

    // Approver-only reviewer (canAuthor=false, canApprove=true) on draft finding:
    // Move to is disabled until Authorised workflow override is ticked, then offers all other statuses.
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          findings: [draftFinding],
          templates: [],
          evidence: [],
          assets: [],
          qaIssues: [],
          captionImages: {},
          canAuthorFindings: false,
          canApproveFindings: true,
        }),
      ),
    );
    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );
    expect(
      await screen.findByRole("heading", { name: "Draft SQLi" }),
    ).toBeInTheDocument();
    const approverMove = screen.getByLabelText<HTMLSelectElement>("Move to");
    expect(approverMove).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Apply transition" }),
    ).toBeDisabled();
    fireEvent.click(screen.getByLabelText("Authorised workflow override"));
    expect(approverMove).toBeEnabled();
    const overrideValues = Array.from(approverMove.options).map((o) => o.value);
    expect(overrideValues).not.toContain("draft");
    expect(overrideValues).toContain("in_progress");
    expect(overrideValues).toContain("published");
    expect(overrideValues).toContain("closed");
    expect(
      screen.getByRole("button", { name: "Apply transition" }),
    ).toBeEnabled();
  });

  it("creates a blank finding without a template, preserves edits on 401, and guards beforeunload", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    let narrativeStatus = 401;
    const draftFinding = {
      id: "find-unsaved-1",
      engagementId: engagementProps.engagementId,
      identifier: "WEB-010",
      title: "Draft SSRF",
      status: "draft",
      severity: "high",
      version: 1,
      templateVersion: null,
      approvedVersion: null,
      cve: null,
      epssScore: null,
      kev: false,
      cvssScore: null,
      cvssVector: null,
      likelihood: null,
      impact: null,
      cwe: null,
      owasp: null,
      attackTechniques: [],
      complianceTags: [],
      executiveSummary: "Initial summary",
      technicalDetail: "",
      reproductionSteps: "",
      proofOfConcept: "",
      businessImpact: "",
      technicalImpact: "",
      remediation: "",
      verificationGuidance: "",
      references: [],
      mappings: [],
      clientOwner: null,
      dueAt: null,
      evidenceIds: [],
      assetIds: [],
      comments: [],
      remediationUpdates: [],
      comparison: null,
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        if (init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as Record<string, unknown>;
          posts.push({ url, body });
          if (url.endsWith("/narrative")) {
            if (narrativeStatus === 401) {
              return jsonResponse(
                {
                  error: {
                    code: "authentication_required",
                    message: "Session expired",
                  },
                },
                401,
              );
            }
            return jsonResponse({ ok: true });
          }
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          findings: [draftFinding],
          templates: [],
          evidence: [],
          assets: [{ id: "asset-1", name: "Checkout API" }],
          qaIssues: [],
          captionImages: {},
          timeZone: "Australia/Sydney",
          canAuthorFindings: true,
          canApproveFindings: true,
        });
      }),
    );

    renderRoutes(
      [
        {
          path: "/engagements/:id",
          element: <FindingsSection {...engagementProps} />,
        },
      ],
      `/engagements/${engagementProps.engagementId}`,
    );

    expect(
      await screen.findByRole("heading", { name: "Draft SSRF" }),
    ).toBeInTheDocument();

    // 1. Blank finding creation works even when templates[] is empty.
    fireEvent.click(
      screen.getByText("Or create a blank finding without a template"),
    );
    fireEvent.change(screen.getByLabelText("Blank finding identifier"), {
      target: { value: "CUST-009" },
    });
    fireEvent.change(screen.getByLabelText("Finding title"), {
      target: { value: "Bespoke auth bypass" },
    });
    const blankBtn = screen.getByRole("button", {
      name: "Create blank finding",
    });
    fireEvent.submit(blankBtn.closest("form")!);
    await waitFor(() =>
      expect(posts).toContainEqual({
        url: `/api/app/findings/engagements/${engagementProps.engagementId}/custom-finding`,
        body: expect.objectContaining({
          identifier: "CUST-009",
          title: "Bespoke auth bypass",
          severity: "medium",
        }),
      }),
    );

    // 2. Typing a comment does not arm the narrative beforeunload guard.
    const commentBox = screen.getByPlaceholderText(
      "Review note or implementation comment",
    );
    fireEvent.input(commentBox, { target: { value: "Quick review note" } });
    expect(screen.queryByText("Unsaved changes")).toBeNull();
    const commentUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(commentUnload);
    expect(commentUnload.defaultPrevented).toBe(false);

    // 3. Editing finding narrative marks card dirty and guards beforeunload.
    const pocInput = screen.getByLabelText("Proof of concept");
    fireEvent.input(pocInput, { target: { value: "curl -i https://target/" } });
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    const dirtyUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(dirtyUnload);
    expect(dirtyUnload.defaultPrevented).toBe(true);

    // 4. Saving narrative when session expired (401) keeps typed PoC and shows recovery alert.
    const changeSummary = screen.getByLabelText("Change summary");
    fireEvent.change(changeSummary, { target: { value: "Added PoC" } });
    const saveBtn = screen.getByRole("button", { name: "Save new version" });
    fireEvent.submit(saveBtn.closest("form")!);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Your session expired. Your edits are still on this page.",
    );
    expect(
      within(alert).getByRole("link", { name: "Sign in in a new tab" }),
    ).toHaveAttribute("target", "_blank");
    expect(assign).not.toHaveBeenCalled();
    expect(pocInput).toHaveValue("curl -i https://target/");

    // 4. Retrying save after re-auth succeeds and clears beforeunload + badge.
    narrativeStatus = 200;
    fireEvent.submit(saveBtn.closest("form")!);
    await waitFor(() =>
      expect(screen.queryByText("Unsaved changes")).toBeNull(),
    );
    const cleanUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(cleanUnload);
    expect(cleanUnload.defaultPrevented).toBe(false);

    // 5. Comment form controls expose accessible names for screen readers and keyboard users.
    expect(screen.getByLabelText("Finding comment")).toBeInTheDocument();
    expect(screen.getByLabelText("Comment visibility")).toBeInTheDocument();
  });
});
