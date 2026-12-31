import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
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
import { browserNavigation } from "@/lib/api";
import { SessionProvider, type AppSession } from "@/lib/session";
import PortalEngagementPage from "./engagement-page";
import { formatDate } from "@/lib/utils";
import { formatDateTime, latestRemediation } from "./format";
import PortalPage from "./portal-page";
import PortalSecurityPage from "./security-page";
import type { PortalEngagementData, PortalListData } from "./types";

const session: AppSession = {
  user: {
    id: "u",
    name: "Portal",
    email: "portal@example.com",
    emailVerified: true,
    image: null,
    timeZone: "UTC",
    twoFactorEnabled: false,
    role: null,
  },
  session: { id: "s", expiresAt: "", createdAt: "" },
  organisation: {
    organisationId: "o",
    slug: "o",
    name: "Org",
    role: "client_user",
    timeZone: "UTC",
  },
  isClient: true,
  mfa: { inScope: false, satisfied: false, blocked: false },
};

const engagementId = "0197f30f-122c-7000-8000-000000000004";
const findingId = "0197f30f-122c-7000-8000-000000000201";

function engagementData(accessLevel = "standard"): PortalEngagementData {
  return {
    jiraConnected: true,
    engagement: {
      id: engagementId,
      organisationId: "o",
      clientId: "c",
      name: "Northstar customer portal assessment",
      reference: "NS-1",
      type: "Web application",
      status: "in_progress",
      startDate: null,
      endDate: null,
      objectives: null,
      securityClassification: null,
      clientName: "Northstar",
      contactId: "k",
      accessLevel,
    },
    approvedScope: null,
    scope: [],
    findings: [
      {
        id: findingId,
        identifier: "ARMY-PORTAL-001",
        title: "Synthetic published portal finding",
        status: "published",
        severity: "high",
        executiveSummary: "Summary with **bold** text",
        businessImpact: null,
        remediation: null,
        verificationGuidance: null,
        clientOwner: null,
        dueAt: null,
        retestStatus: null,
        version: 1,
        publishedAt: "2026-01-01T00:00:00.000Z",
      },
    ],
    reports: [
      {
        id: "r",
        title: "Report",
        reportStatus: "client_review",
        versionId: "rv",
        version: 1,
        versionStatus: "client_review",
        reviewRevision: "initial",
        publishedAt: null,
        clientApprovedAt: null,
      },
    ],
    evidence: [],
    comments: [],
    remediationUpdates: [
      {
        id: "u1",
        findingId,
        status: "partially_remediated",
        owner: "Synthetic remediation owner",
        note: "Synthetic note",
        createdAt: "2026-01-02T00:00:00.000Z",
      },
    ],
    retestAttempts: [],
    retestNotes: [],
    analytics: {
      openBySeverity: { high: 1 },
      remediationStatusCounts: { partially_remediated: 1 },
      retestOutcomeCounts: {},
      overdueCount: 0,
      openCount: 1,
    },
  };
}

type Handler = (url: URL, init: RequestInit) => unknown;

function mockFetch(handler: Handler) {
  const calls: Array<{ url: URL; init: RequestInit }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = new URL(input, "http://localhost");
      calls.push({ url, init });
      const body = handler(url, init);
      if (body instanceof Response) return body;
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
  return calls;
}

function renderAt(path: string, routePath: string, element: React.ReactNode) {
  const router = createMemoryRouter(
    [
      {
        path: routePath,
        element: <SessionProvider value={session}>{element}</SessionProvider>,
      },
    ],
    { initialEntries: [path] },
  );
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("portal engagement page", () => {
  it("renders the finding article with the remediation form the e2e suite drives", async () => {
    const calls = mockFetch((url) => {
      if (url.pathname.endsWith("/submit-remediation")) return { ok: true };
      return engagementData();
    });
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(
      await screen.findByRole("heading", {
        name: "Northstar customer portal assessment",
      }),
    ).toBeVisible();
    const article = screen
      .getAllByRole("article")
      .find((node) =>
        node.textContent?.includes("Synthetic published portal finding"),
      )!;
    const finding = within(article);
    // History lists the existing update with the humanised status.
    const update = finding
      .getAllByRole("listitem")
      .find((node) => node.textContent?.includes("Synthetic note"))!;
    expect(
      within(update).getByText("partially remediated", { exact: true }),
    ).toBeVisible();
    expect(update).toHaveTextContent("Synthetic remediation owner");

    fireEvent.change(finding.getByLabelText("Status"), {
      target: { value: "risk_accepted" },
    });
    fireEvent.change(finding.getByLabelText("Owner"), {
      target: { value: "Owner X" },
    });
    fireEvent.change(finding.getByLabelText("Update note"), {
      target: { value: "Note X" },
    });
    fireEvent.click(finding.getByRole("button", { name: "Save update" }));
    await waitFor(() =>
      expect(
        calls.some((c) => c.url.pathname.endsWith("/submit-remediation")),
      ).toBe(true),
    );
    const post = calls.find((c) =>
      c.url.pathname.endsWith("/submit-remediation"),
    )!;
    expect(post.url.pathname).toBe(
      `/api/app/portal/engagements/${engagementId}/submit-remediation`,
    );
    expect(new Headers(post.init.headers).get("X-DingoDocs-Action")).toBe("1");
    expect(JSON.parse(String(post.init.body))).toEqual({
      status: "risk_accepted",
      owner: "Owner X",
      note: "Note X",
      findingId,
    });
  });

  it("links the CSV and XLSX downloads to the portal export route and offers evidence preview and download", async () => {
    const data = engagementData();
    data.evidence = [
      {
        id: "ev-portal-1",
        originalFilename: "remediation-proof.txt",
        mediaType: "text/plain",
        sha256: "abcdef0123456789abcdef0123456789",
        version: 1,
        createdAt: "2026-01-03T00:00:00.000Z",
      },
    ];
    mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    for (const format of ["CSV", "XLSX"])
      expect(
        await screen.findByRole("link", { name: `Download ${format}` }),
      ).toHaveAttribute(
        "href",
        `/api/portal/engagements/${engagementId}/findings/export?format=${format.toLowerCase()}`,
      );
    expect(
      screen.getByRole("button", { name: "Approve report" }),
    ).toBeVisible();
    expect(screen.getByRole("link", { name: "View report" })).toHaveAttribute(
      "href",
      "/api/portal/reports/rv/preview",
    );
    expect(screen.getByRole("link", { name: "Preview" })).toHaveAttribute(
      "href",
      "/api/v1/evidence/ev-portal-1/preview",
    );
    const downloadBtn = screen.getByRole("button", { name: "Download" });
    expect(downloadBtn.closest("form")).toHaveAttribute(
      "action",
      "/api/v1/evidence/ev-portal-1/download",
    );
    expect(downloadBtn.closest("form")).toHaveAttribute("method", "post");
  });

  it("preserves an unfinished question while checking another severity", async () => {
    mockFetch(() => engagementData());
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    const title = await screen.findByText("Synthetic published portal finding");
    const question = screen.getByRole("textbox", {
      name: /Add comment on ARMY-PORTAL/,
    });
    expect(
      screen.getByLabelText(/Remediation evidence for ARMY-PORTAL/),
    ).toBeVisible();
    expect(screen.getByLabelText(/Retest note for ARMY-PORTAL/)).toBeVisible();
    fireEvent.input(question, { target: { value: "Which statement?" } });
    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "low" },
    });
    expect(title).not.toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByDisplayValue("Which statement?")).toBeVisible();
  });

  it("filters published findings by search, severity, and status and resets cleanly", async () => {
    const data = engagementData();
    data.findings.push({
      id: "0197f30f-122c-7000-8000-000000000202",
      identifier: "ARMY-PORTAL-002",
      title: "TLS 1.0 still accepted on legacy gateway",
      status: "resolved",
      severity: "low",
      executiveSummary: "Legacy cipher enabled.",
      businessImpact: null,
      remediation: null,
      verificationGuidance: null,
      clientOwner: "Platform Ops",
      dueAt: null,
      retestStatus: null,
      version: 1,
      publishedAt: "2026-01-02T00:00:00.000Z",
    });
    mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(
      await screen.findByText("Synthetic published portal finding"),
    ).toBeVisible();
    expect(screen.getByText("bold").tagName).toBe("STRONG");
    expect(
      screen.getByText("TLS 1.0 still accepted on legacy gateway"),
    ).toBeVisible();

    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "low" },
    });
    expect(screen.queryByText("Synthetic published portal finding")).toBeNull();
    expect(
      screen.getByText("TLS 1.0 still accepted on legacy gateway"),
    ).toBeVisible();
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 2 published findings.",
    );

    fireEvent.change(screen.getByLabelText("Filter status"), {
      target: { value: "published" },
    });
    expect(
      screen.getByText("No published findings match the active filter."),
    ).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(
      screen.getByText("Synthetic published portal finding"),
    ).toBeVisible();
    expect(
      screen.getByText("TLS 1.0 still accepted on legacy gateway"),
    ).toBeVisible();

    // Matches remediation update owner as well as finding fields.
    fireEvent.change(screen.getByLabelText("Filter published findings"), {
      target: { value: "Synthetic remediation owner" },
    });
    expect(
      screen.getByText("Synthetic published portal finding"),
    ).toBeVisible();
    expect(
      screen.queryByText("TLS 1.0 still accepted on legacy gateway"),
    ).toBeNull();
  });

  it("displays the client approval timestamp and locked-comments guidance on finalised reports, plus reopen guidance on closed findings", async () => {
    const data = engagementData();
    data.findings[0]!.status = "closed";
    data.reports = [
      {
        ...data.reports[0],
        reportStatus: "approved",
        versionStatus: "approved",
        clientApprovedAt: "2026-12-27T11:00:00.000Z",
      },
    ];
    mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(await screen.findByText(/approved 27 Dec 2026/)).toBeVisible();
    expect(
      screen.getByText(
        /This report version is finalised and locked for comments/,
      ),
    ).toBeVisible();
    expect(
      screen.getByText(
        /If you disagree with closure or need to share late remediation details, post a comment below to ask the assessment team to reopen it\./,
      ),
    ).toBeVisible();
    expect(
      screen.getByText(
        "Post a comment below if you believe it should be reopened.",
      ),
    ).toBeVisible();
  });

  it("shows clear empty states in engagement analytics before findings or remediation updates exist", async () => {
    const data = engagementData();
    data.findings = [];
    data.remediationUpdates = [];
    data.analytics = {
      openBySeverity: {},
      remediationStatusCounts: {},
      retestOutcomeCounts: {},
      overdueCount: 0,
      openCount: 0,
    };
    mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(await screen.findByText("None open")).toBeVisible();
    expect(screen.getByText("No updates yet")).toBeVisible();
  });

  it("lists affected assets and finds a finding by asset", async () => {
    const data = engagementData();
    data.findings[0]!.affectedAssets = ["10.0.0.9", "10.0.0.10"];
    mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    const heading = await screen.findByRole("heading", {
      name: "Affected assets (2)",
    });
    expect(heading.nextElementSibling).toHaveTextContent("10.0.0.910.0.0.10");
    const search = screen.getByPlaceholderText(
      "Identifier, title, owner, or asset",
    );
    fireEvent.change(search, { target: { value: "10.0.0.9" } });
    expect(heading).toBeVisible();
    fireEvent.change(search, { target: { value: "10.0.0.77" } });
    expect(
      screen.queryByRole("heading", { name: "Affected assets (2)" }),
    ).toBeNull();
  });

  it("names comment authors and offers one retest at a time", async () => {
    const data = engagementData();
    const comment = {
      targetType: "finding",
      targetId: findingId,
      parentId: null,
      createdAt: "2026-01-02T00:00:00.000Z",
      editedAt: null,
    };
    data.comments = [
      {
        ...comment,
        id: "c1",
        body: "Is it fixed?",
        contactName: "Dana Client",
      },
      { ...comment, id: "c2", body: "Not yet.", contactName: null },
    ];
    data.retestAttempts = [
      {
        id: "a1",
        findingId,
        status: "requested",
        outcome: null,
        scheduledFor: null,
        requestedAt: "2026-01-03T00:00:00.000Z",
        completedAt: null,
      },
    ];
    const calls = mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(await screen.findByText(/^Dana Client ·/)).toBeVisible();
    expect(screen.getByText(/^Assessment team ·/)).toBeVisible();
    expect(
      screen.getByText(
        "A retest has been requested. The assessment team will schedule it.",
      ),
    ).toBeVisible();
    expect(screen.queryByRole("button", { name: "Request retest" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Cancel retest" }));
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Cancel retest",
      }),
    );
    await waitFor(() =>
      expect(
        calls
          .filter((call) => call.init?.method === "POST")
          .map((call) => [
            call.url.pathname,
            JSON.parse(String(call.init?.body)),
          ]),
      ).toEqual([
        [
          `/api/app/portal/engagements/${engagementId}/cancel-retest`,
          { attemptId: "a1" },
        ],
      ]),
    );
  });

  it("hides every write control for read-only grants", async () => {
    mockFetch(() => engagementData("read_only"));
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    await screen.findByText("read_only access");
    for (const name of [
      "Save update",
      "Upload evidence",
      "Request retest",
      "Post comment",
      "Push to Jira",
      "Approve report",
    ])
      expect(screen.queryByRole("button", { name })).toBeNull();
    const findingCard = document.querySelector("article");
    expect(findingCard).not.toBeNull();
    expect(findingCard!.querySelector(".lg\\:grid-cols-2")).toBeNull();
  });

  it("hides write controls and shows a read-only banner for archived engagements", async () => {
    const data = engagementData("standard");
    data.engagement.status = "archived";
    mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(
      await screen.findByText(
        "This engagement is archived. Shared records remain available for review and download, and new updates are disabled.",
      ),
    ).toBeVisible();
    for (const name of [
      "Save update",
      "Upload evidence",
      "Request retest",
      "Post comment",
      "Push to Jira",
      "Approve report",
    ])
      expect(screen.queryByRole("button", { name })).toBeNull();
  });

  it("shows the retry delay after a remediation upload is rate limited", async () => {
    mockFetch((url) =>
      url.pathname.endsWith("/upload-remediation-evidence")
        ? Response.json(
            {
              error: {
                code: "upload_rate_limited",
                message: "Too many uploads.",
              },
            },
            { status: 429, headers: { "Retry-After": "17" } },
          )
        : engagementData(),
    );
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    const form = (
      await screen.findByRole("button", { name: "Upload evidence" })
    ).closest("form")!;
    fireEvent.submit(form);
    expect(await within(form).findByText(/17 seconds/)).toBeVisible();
  });

  it("lists the files sent for a finding, and offers Jira only when connected", async () => {
    const data = engagementData();
    data.jiraConnected = false;
    data.findings[0].evidenceIds = ["ev-fix"];
    data.evidence = [
      {
        id: "ev-fix",
        originalFilename: "fix.png",
        mediaType: "image/png",
        sha256: "a".repeat(64),
        version: 1,
        createdAt: "2026-01-03T00:00:00.000Z",
      },
      {
        id: "ev-other",
        originalFilename: "other.txt",
        mediaType: "text/plain",
        sha256: "b".repeat(64),
        version: 1,
        createdAt: "2026-01-03T00:00:00.000Z",
      },
    ];
    mockFetch(() => data);
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    const upload = (
      await screen.findByRole("button", { name: "Upload evidence" })
    ).closest("form")!;
    expect(within(upload).getByText(/^fix\.png ·/)).toBeVisible();
    expect(within(upload).queryByText(/other\.txt/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Push to Jira" })).toBeNull();
  });

  it("surfaces Jira push status when Jira is disconnected or succeeds", async () => {
    let jiraResponse: { ok: true; data?: string } = {
      ok: true,
      data: "Jira is not connected",
    };
    mockFetch((url) => {
      if (url.pathname.endsWith("/push-finding-to-jira")) return jiraResponse;
      return engagementData();
    });
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    const pushButton = await screen.findByRole("button", {
      name: "Push to Jira",
    });
    fireEvent.click(pushButton);
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Jira is not connected",
    );

    jiraResponse = { ok: true };
    fireEvent.click(pushButton);
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("Pushed to Jira"),
    );
  });

  it("renders the not-found page for a 404", async () => {
    mockFetch(
      () =>
        new Response(
          JSON.stringify({
            error: { code: "not_found", message: "x" },
            requestId: "r",
          }),
          { status: 404 },
        ),
    );
    renderAt(
      `/portal/engagements/${engagementId}`,
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeVisible();
  });
});

describe("portal list page", () => {
  it("searches shared records via ?q= and shows the no-match text", async () => {
    const calls = mockFetch((url): PortalListData => {
      const q = url.searchParams.get("q") ?? "";
      return { query: q, engagements: [], results: [] };
    });
    const router = renderAt("/portal", "/portal", <PortalPage />);
    expect(
      await screen.findByRole("heading", { name: "Your engagements" }),
    ).toBeVisible();
    expect(
      await screen.findByRole("heading", {
        name: "No engagements have been shared",
      }),
    ).toBeVisible();
    fireEvent.change(screen.getByLabelText("Search shared records"), {
      target: { value: "nothing-here" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() =>
      expect(router.state.location.search).toBe("?q=nothing-here"),
    );
    expect(
      await screen.findByRole("heading", { name: "Search results" }),
    ).toBeVisible();
    expect(
      screen.getByText("No shared records match", { exact: false }),
    ).toBeVisible();
    expect(
      calls.some((c) => c.url.searchParams.get("q") === "nothing-here"),
    ).toBe(true);
  });

  it("falls back to /portal for unsafe search result hrefs while keeping safe API and SPA links", async () => {
    mockFetch((): PortalListData => ({
      query: "report",
      engagements: [],
      results: [
        {
          type: "report",
          id: "r1",
          title: "Safe preview",
          subtitle: "PDF",
          href: "/api/portal/reports/r1/preview",
          rank: 1,
        },
        {
          type: "finding",
          id: "f1",
          title: "Unsafe external link",
          subtitle: "Should fall back",
          href: "javascript:alert(1)",
          rank: 2,
        },
        {
          type: "finding",
          id: "f2",
          title: "Unsafe protocol-relative link",
          subtitle: "Should fall back",
          href: "//evil.example.test/phish",
          rank: 3,
        },
      ],
    }));
    renderAt("/portal?q=report", "/portal", <PortalPage />);
    expect(
      await screen.findByRole("link", { name: /Safe preview/ }),
    ).toHaveAttribute("href", "/api/portal/reports/r1/preview");
    expect(
      screen.getByRole("link", { name: /Unsafe external link/ }),
    ).toHaveAttribute("href", "/portal");
    expect(
      screen.getByRole("link", { name: /Unsafe protocol-relative link/ }),
    ).toHaveAttribute("href", "/portal");
  });

  it("caps portal search length and clears query parameter when searching blank text", async () => {
    mockFetch(() => ({ query: "", engagements: [], results: [] }));
    const router = renderAt("/portal?q=invoice", "/portal", <PortalPage />);
    const input = await screen.findByLabelText("Search shared records");
    expect(input).toHaveAttribute("maxlength", "200");

    fireEvent.change(input, { target: { value: "   " } });
    fireEvent.submit(input.closest("form")!);
    await waitFor(() =>
      expect(
        router.state.location.pathname + router.state.location.search,
      ).toBe("/portal"),
    );
  });
});

describe("portal security page", () => {
  it("lists devices with a confirmed revoke", async () => {
    mockFetch(() => ({
      devices: [
        {
          id: "d1",
          userAgent: null,
          ipAddress: null,
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          expiresAt: "2026-01-01T08:00:00.000Z",
        },
      ],
      currentSessionId: "d1",
    }));
    renderAt("/portal/security", "/portal/security", <PortalSecurityPage />);
    expect(
      await screen.findByRole("heading", { name: "Account security" }),
    ).toBeVisible();
    expect(await screen.findByText("Unknown browser")).toBeVisible();
    expect(screen.getByText("This device")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(
      await screen.findByRole("dialog", { name: "Sign out this device?" }),
    ).toBeVisible();
  });

  it("redirects to sign-in when revoking a session returns 401", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    mockFetch((url) => {
      if (url.pathname.endsWith("/revoke-session")) {
        return new Response(
          JSON.stringify({
            error: {
              code: "authentication_required",
              message: "Session expired",
            },
          }),
          { status: 401, headers: { "content-type": "application/json" } },
        );
      }
      return {
        devices: [
          {
            id: "d1",
            userAgent: "Firefox",
            ipAddress: "198.51.100.10",
            createdAt: "2026-01-01T00:00:00.000Z",
            updatedAt: "2026-01-01T00:00:00.000Z",
            expiresAt: "2026-01-01T08:00:00.000Z",
          },
        ],
        currentSessionId: "d1",
      };
    });
    try {
      renderAt("/portal/security", "/portal/security", <PortalSecurityPage />);
      fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
      const dialog = await screen.findByRole("dialog", {
        name: "Sign out this device?",
      });
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Sign out device" }),
      );
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith(
          expect.stringMatching(/^\/sign-in\?next=/),
        ),
      );
      expect(screen.queryByRole("alert")).toBeNull();
    } finally {
      assignSpy.mockRestore();
    }
  });

  it("shows an empty state when there are no active sessions", async () => {
    mockFetch(() => ({
      devices: [],
      currentSessionId: "",
    }));
    renderAt("/portal/security", "/portal/security", <PortalSecurityPage />);
    expect(await screen.findByText("No active sessions.")).toBeVisible();
  });

  it("encodes engagement IDs in portal engagement links", async () => {
    const list: PortalListData = {
      query: "",
      engagements: [
        {
          id: "eng/1?foo=bar",
          organisationId: "o",
          clientId: "c",
          name: "Encoded engagement",
          reference: "ENC-1",
          type: "Web",
          status: "in_progress",
          startDate: null,
          endDate: null,
          objectives: null,
          securityClassification: null,
          clientName: "Acme",
          contactId: "k",
          accessLevel: "standard",
        },
      ],
      results: [],
    };
    mockFetch(() => list);
    renderAt("/portal", "/portal", <PortalPage />);
    const link = await screen.findByRole("link", {
      name: /Encoded engagement/i,
    });
    expect(link).toHaveAttribute(
      "href",
      "/portal/engagements/eng%2F1%3Ffoo%3Dbar",
    );
  });

  it("shows a Reset link when a portal search query is active", async () => {
    const list: PortalListData = {
      query: "token",
      engagements: [],
      results: [],
    };
    mockFetch(() => list);
    renderAt("/portal?q=token", "/portal", <PortalPage />);
    const resetLink = await screen.findByRole("link", { name: "Reset" });
    expect(resetLink).toHaveAttribute("href", "/portal");
  });

  it("hides the remediation update form on closed and resolved findings in PortalEngagementPage", async () => {
    const data: PortalEngagementData = {
      engagement: {
        id: "eng-1",
        organisationId: "org-1",
        clientId: "client-1",
        name: "External Test",
        reference: "EXT-1",
        type: "Web",
        status: "reporting",
        accessLevel: "standard",
        clientName: "Harbour Bank",
        securityClassification: "CONFIDENTIAL",
        contactId: "contact-1",
        objectives: null,
        startDate: null,
        endDate: null,
      },
      approvedScope: null,
      scope: [],
      findings: [
        {
          id: "f-closed",
          identifier: "WEB-1",
          title: "Fixed Header Issue",
          severity: "low",
          status: "closed",
          executiveSummary: null,
          businessImpact: null,
          remediation: null,
          verificationGuidance: null,
          retestStatus: null,
          dueAt: null,
          clientOwner: null,
          version: 1,
          publishedAt: "2026-08-01T00:00:00Z",
          affectedAssets: [],
        },
        {
          id: "f-resolved",
          identifier: "WEB-2",
          title: "Patched Cookie Flag",
          severity: "medium",
          status: "resolved",
          executiveSummary: null,
          businessImpact: null,
          remediation: null,
          verificationGuidance: null,
          retestStatus: null,
          dueAt: null,
          clientOwner: null,
          version: 1,
          publishedAt: "2026-08-01T00:00:00Z",
          affectedAssets: [],
        },
      ],
      reports: [],
      evidence: [],
      comments: [
        {
          id: "c-closed",
          targetType: "finding",
          targetId: "f-closed",
          parentId: null,
          body: "Agreed this header fix is deployed.",
          createdAt: "2026-08-02T00:00:00Z",
          editedAt: null,
          contactName: "Client IT",
          canEdit: true,
          canRemove: true,
        },
      ],
      remediationUpdates: [],
      retestAttempts: [],
      retestNotes: [],
      analytics: {
        openBySeverity: {},
        remediationStatusCounts: {},
        retestOutcomeCounts: {},
        overdueCount: 0,
        openCount: 0,
      },
    };
    mockFetch(() => data);
    renderAt(
      "/portal/engagements/eng-1",
      "/portal/engagements/:id",
      <PortalEngagementPage />,
    );
    expect(
      await screen.findByText(
        "This finding is closed, so remediation updates are closed.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "This finding is resolved, so remediation updates are closed.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "This finding is closed, so remediation evidence uploads are closed.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "This finding is resolved, so remediation evidence uploads are closed.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save update" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Upload evidence" }),
    ).toBeNull();
    expect(screen.queryByRole("button", { name: "Edit" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
  });

  it("preserves client remediation notes on 401 session expiry with a new-tab sign-in link", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    mockFetch((url) => {
      if (url.pathname.endsWith("/submit-remediation")) {
        return new Response(
          JSON.stringify({
            error: {
              code: "authentication_required",
              message: "Session expired",
            },
          }),
          { status: 401, headers: { "content-type": "application/json" } },
        );
      }
      return engagementData();
    });
    try {
      renderAt(
        "/portal/engagements/eng-1",
        "/portal/engagements/:id",
        <PortalEngagementPage />,
      );
      const noteInput = await screen.findByLabelText("Update note");
      fireEvent.change(noteInput, {
        target: { value: "Deployed token binding fix to prod-au-1" },
      });
      fireEvent.submit(noteInput.closest("form")!);

      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent(
        "Your session expired. Your edits are still on this page.",
      );
      expect(
        within(alert).getByRole("link", { name: "Sign in in a new tab" }),
      ).toHaveAttribute("target", "_blank");
      expect(assignSpy).not.toHaveBeenCalled();
      expect(noteInput).toHaveValue("Deployed token binding fix to prod-au-1");
    } finally {
      assignSpy.mockRestore();
    }
  });

  it("shows inline Preview only for safe evidence media types and keeps Download for PDF and ZIP", async () => {
    const data = engagementData("standard");
    data.evidence = [
      {
        id: "ev-img",
        originalFilename: "client-shot.png",
        mediaType: "image/png",
        version: 1,
        sha256: "a".repeat(64),
        createdAt: "2026-01-01T00:00:00.000Z",
      },
      {
        id: "ev-pdf",
        originalFilename: "client-doc.pdf",
        mediaType: "application/pdf",
        version: 1,
        sha256: "b".repeat(64),
        createdAt: "2026-01-01T00:00:00.000Z",
      },
      {
        id: "ev-zip",
        originalFilename: "client-archive.zip",
        mediaType: "application/zip",
        version: 1,
        sha256: "c".repeat(64),
        createdAt: "2026-01-01T00:00:00.000Z",
      },
    ];
    mockFetch(() => data);
    const router = createMemoryRouter(
      [{ path: "/portal/engagements/:id", element: <PortalEngagementPage /> }],
      { initialEntries: [`/portal/engagements/${engagementId}`] },
    );
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <SessionProvider value={session}>
        <QueryClientProvider client={client}>
          <RouterProvider router={router} />
        </QueryClientProvider>
      </SessionProvider>,
    );
    expect(await screen.findByText("client-shot.png")).toBeInTheDocument();
    expect(screen.getByText("client-doc.pdf")).toBeInTheDocument();
    expect(screen.getByText("client-archive.zip")).toBeInTheDocument();
    const previewLinks = screen
      .getAllByRole("link", { name: "Preview" })
      .filter((link) =>
        link.getAttribute("href")?.includes("/api/v1/evidence/"),
      );
    expect(previewLinks).toHaveLength(1);
    expect(previewLinks[0]).toHaveAttribute(
      "href",
      "/api/v1/evidence/ev-img/preview",
    );
  });
});

describe("latestRemediation", () => {
  it("keeps the newest status per finding regardless of input order", () => {
    const latest = latestRemediation([
      {
        findingId: "a",
        status: "remediated",
        createdAt: "2026-01-03T00:00:00Z",
      },
      {
        findingId: "a",
        status: "in_progress",
        createdAt: "2026-01-01T00:00:00Z",
      },
    ]);
    expect(latest.get("a")).toBe("remediated");
  });

  it("handles invalid dates and unknown time zones without throwing", () => {
    expect(formatDate("not-a-date")).toBe("Not set");
    expect(formatDate("2026-07-01")).toContain("2026");
    expect(formatDateTime("not-a-date", "Australia/Sydney")).toBe("Not set");
    expect(formatDateTime("2026-07-01T00:00:00Z", "Invalid/Zone")).toBe(
      "2026-07-01T00:00:00.000Z",
    );
    const withInvalid = latestRemediation([
      { findingId: "a", status: "in_progress", createdAt: "not-a-date" },
      {
        findingId: "a",
        status: "remediated",
        createdAt: "2026-01-03T00:00:00Z",
      },
    ]);
    expect(withInvalid.get("a")).toBe("remediated");
  });
});
