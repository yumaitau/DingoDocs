import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { EngagementRetests, PortalAdministration } from "./types";
import { ClientPortalSection, RetestingSection } from "./workspace";

const engagementId = "0197f30f-122c-7000-8000-000000000004";
const props = {
  engagementId,
  organisationId: "o",
  userId: "u",
  timeZone: "UTC",
};

const retests: EngagementRetests = {
  attempts: [
    {
      attempt: {
        id: "a1",
        findingId: "f1",
        assignedTo: null,
        status: "requested",
        outcome: null,
        notes: "Client asked for a retest",
        scheduledFor: null,
        originalFindingVersion: 1,
        requestedAt: "2026-01-01T00:00:00.000Z",
        completedAt: null,
      },
      finding: {
        id: "f1",
        identifier: "F-001",
        title: "Broken object level authorisation",
      },
    },
    {
      attempt: {
        id: "a2",
        findingId: "f2",
        assignedTo: "m1",
        status: "completed",
        outcome: "partially_remediated",
        notes: null,
        scheduledFor: "2026-01-02T00:00:00.000Z",
        originalFindingVersion: 2,
        requestedAt: "2026-01-01T00:00:00.000Z",
        completedAt: "2026-01-03T00:00:00.000Z",
      },
      finding: { id: "f2", identifier: "F-002", title: "Weak session timeout" },
    },
  ],
  notes: [
    {
      id: "n1",
      retestAttemptId: "a2",
      visibility: "client",
      body: "Retest is scheduled",
      createdAt: "2026-01-02T00:00:00.000Z",
    },
  ],
  attachments: [
    {
      retestAttemptId: "a2",
      evidenceId: "e1",
      filename: "retest.png",
      classification: "internal",
    },
  ],
  availableEvidence: [{ id: "e1", filename: "retest.png" }],
  members: [{ userId: "m1", name: "Retest Consultant" }],
};

const administration: PortalAdministration = {
  clientId: "c",
  contacts: [{ id: "k1", name: "Portal Client", email: "client@example.com" }],
  grants: [
    {
      id: "g1",
      contactId: "k1",
      accessLevel: "standard",
      name: "Portal Client",
      email: "client@example.com",
    },
  ],
  findings: [
    {
      id: "f1",
      identifier: "F-001",
      title: "Shared finding",
      status: "published",
      publishedAt: "2026-01-01T00:00:00.000Z",
      clientVisible: true,
    },
    {
      id: "f3",
      identifier: "F-003",
      title: "Draft finding",
      status: "draft",
      publishedAt: null,
      clientVisible: false,
    },
  ],
  reports: [
    {
      reportId: "r1",
      title: "Final report",
      version: 1,
      versionId: "rv1",
      versionStatus: "published",
      clientVisible: false,
    },
    {
      reportId: "r2",
      title: "Internal report",
      version: 1,
      versionId: "rv2",
      versionStatus: "internal_review",
      clientVisible: false,
    },
  ],
  availableMemberCount: 3,
};

function mockFetch(data: unknown) {
  const calls: Array<{ url: URL; init: RequestInit }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = new URL(input, "http://localhost");
      calls.push({ url, init });
      const body = init.method === "POST" ? { ok: true } : data;
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
  return calls;
}

function renderSection(node: React.ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return {
    ...render(
      <QueryClientProvider client={client}>
        <MemoryRouter>{node}</MemoryRouter>
      </QueryClientProvider>,
    ),
    client,
  };
}

const posts = (calls: Array<{ url: URL; init: RequestInit }>) =>
  calls.filter((c) => c.init.method === "POST");

// The screens.e2e checkSelectOptions walk reads every select inside <details>.
function selectSchema(container: HTMLElement) {
  return Array.from(container.querySelectorAll("details select")).map(
    (select) => [
      (select as HTMLSelectElement).name,
      Array.from((select as HTMLSelectElement).options).map((o) => o.value),
    ],
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("RetestingSection", () => {
  it("renders attempts, notes and evidence, and posts every retest action", async () => {
    const calls = mockFetch(retests);
    const { container } = renderSection(<RetestingSection {...props} />);
    expect(
      await screen.findByRole("heading", { name: "Retesting" }),
    ).toBeVisible();
    expect(screen.getByText("2 attempts")).toBeVisible();
    expect(calls[0].url.pathname).toBe(
      `/api/app/portal/engagements/${engagementId}/retests`,
    );
    const open = screen
      .getByRole("heading", { name: "Broken object level authorisation" })
      .closest("article")!;
    const done = screen
      .getByRole("heading", { name: "Weak session timeout" })
      .closest("article")!;
    expect(
      within(done).getByText("Retest is scheduled", { exact: false }),
    ).toBeVisible();
    expect(within(done).getByText("retest.png · internal")).toBeVisible();
    // Completed attempts only offer notes and evidence.
    expect(
      within(done).queryByRole("button", { name: "Save schedule" }),
    ).toBeNull();
    expect(
      within(done).queryByRole("button", {
        name: "Complete and create report revision",
      }),
    ).toBeNull();

    expect(selectSchema(container)).toEqual([
      ["assignedTo", ["", "m1"]],
      ["visibility", ["internal", "client"]],
      ["evidenceId", ["", "e1"]],
      [
        "outcome",
        [
          "fixed",
          "partially_remediated",
          "not_remediated",
          "risk_accepted",
          "unable_to_verify",
        ],
      ],
      ["visibility", ["internal", "client"]],
      ["evidenceId", ["", "e1"]],
    ]);

    const form = within(open);
    fireEvent.change(form.getByLabelText("Assignee"), {
      target: { value: "m1" },
    });
    fireEvent.change(form.getByLabelText("Scheduled for"), {
      target: { value: "2026-08-01T10:00" },
    });
    fireEvent.click(form.getByRole("button", { name: "Save schedule" }));
    fireEvent.change(form.getByLabelText("Note"), {
      target: { value: "Use the regression account" },
    });
    fireEvent.click(form.getByRole("button", { name: "Add note" }));
    fireEvent.change(form.getByLabelText("Evidence"), {
      target: { value: "e1" },
    });
    fireEvent.click(form.getByRole("button", { name: "Attach" }));
    fireEvent.change(form.getByLabelText("Outcome"), {
      target: { value: "not_remediated" },
    });
    fireEvent.change(form.getByLabelText("Comparison with original finding"), {
      target: { value: "Still vulnerable" },
    });
    fireEvent.click(
      form.getByRole("button", { name: "Complete and create report revision" }),
    );
    await waitFor(() => expect(posts(calls)).toHaveLength(4));
    const sent = Object.fromEntries(
      posts(calls).map((c) => [
        c.url.pathname,
        JSON.parse(String(c.init.body)),
      ]),
    );
    const hidden = { attemptId: "a1", engagementId };
    expect(sent["/api/app/portal/schedule-retest"]).toEqual({
      ...hidden,
      assignedTo: "m1",
      scheduledFor: "2026-08-01T10:00",
    });
    expect(sent["/api/app/portal/add-retest-note"]).toEqual({
      ...hidden,
      visibility: "internal",
      body: "Use the regression account",
    });
    expect(sent["/api/app/portal/attach-retest-evidence"]).toEqual({
      ...hidden,
      evidenceId: "e1",
    });
    expect(sent["/api/app/portal/complete-retest"]).toEqual({
      ...hidden,
      outcome: "not_remediated",
      comparison: "Still vulnerable",
      notes: "",
    });
    for (const c of posts(calls))
      expect(new Headers(c.init.headers).get("X-DingoDocs-Action")).toBe("1");
  });

  it("cancels an unfinished retest with a reason, then offers no controls", async () => {
    const first = retests.attempts[0];
    const attempt = { ...first.attempt, status: "requested", outcome: null };
    const calls = mockFetch({ ...retests, attempts: [{ ...first, attempt }] });
    renderSection(<RetestingSection {...props} />);
    fireEvent.change(
      await screen.findByLabelText("Reason for the client (optional)"),
      { target: { value: "Not deployed yet" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Cancel retest" }));
    expect(posts(calls)).toHaveLength(0);
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Cancel retest",
      }),
    );
    await waitFor(() => expect(posts(calls)).toHaveLength(1));
    expect(posts(calls)[0].url.pathname).toBe("/api/app/portal/cancel-retest");
    expect(JSON.parse(String(posts(calls)[0].init.body))).toMatchObject({
      attemptId: attempt.id,
      reason: "Not deployed yet",
    });
    cleanup();
    mockFetch({
      ...retests,
      attempts: [{ ...first, attempt: { ...attempt, status: "cancelled" } }],
    });
    renderSection(<RetestingSection {...props} />);
    expect(await screen.findByText("cancelled")).toBeVisible();
    expect(screen.queryByText("Retest controls")).toBeNull();
  });

  it("shows the empty state", async () => {
    mockFetch({ ...retests, attempts: [], notes: [], attachments: [] });
    renderSection(<RetestingSection {...props} />);
    expect(
      await screen.findByText("No retest requests have been submitted."),
    ).toBeVisible();
  });

  it("retains the saved assignee after scheduling a retest and refetching", async () => {
    let assigned: string | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string, init: RequestInit = {}) => {
        if (init.method === "POST") {
          const body = JSON.parse(String(init.body)) as { assignedTo: string };
          assigned = body.assignedTo;
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            ...retests,
            attempts: [
              {
                ...retests.attempts[0]!,
                attempt: {
                  ...retests.attempts[0]!.attempt,
                  assignedTo: assigned,
                  scheduledFor: assigned ? "2026-08-01T10:00:00.000Z" : null,
                },
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    renderSection(<RetestingSection {...props} />);
    const assignee = (await screen.findByLabelText(
      "Assignee",
    )) as HTMLSelectElement;
    expect(assignee.value).toBe("");
    fireEvent.change(assignee, { target: { value: "m1" } });
    fireEvent.change(screen.getByLabelText("Scheduled for"), {
      target: { value: "2026-08-01T10:00" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save schedule" }));
    await waitFor(() =>
      expect(
        (screen.getByLabelText("Assignee") as HTMLSelectElement).value,
      ).toBe("m1"),
    );
  });
});

describe("ClientPortalSection", () => {
  it("renders the 'Client portal' heading and posts grant, revoke, share and hide", async () => {
    const calls = mockFetch(administration);
    const { container } = renderSection(<ClientPortalSection {...props} />);
    expect(
      await screen.findByRole("heading", { name: "Client portal" }),
    ).toBeVisible();
    expect(calls[0].url.pathname).toBe(
      `/api/app/portal/engagements/${engagementId}/administration`,
    );
    expect(selectSchema(container)).toEqual([
      ["contactId", ["", "k1"]],
      ["accessLevel", ["standard", "administrator", "read_only"]],
    ]);
    const base = `/api/app/portal/engagements/${engagementId}`;

    fireEvent.change(screen.getByLabelText("Client contact"), {
      target: { value: "k1" },
    });
    fireEvent.change(screen.getByLabelText("Access level"), {
      target: { value: "read_only" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Grant access" }));
    await waitFor(() => expect(posts(calls)).toHaveLength(1));
    expect(posts(calls)[0].url.pathname).toBe(`${base}/grant-access`);
    expect(JSON.parse(String(posts(calls)[0].init.body))).toEqual({
      contactId: "k1",
      accessLevel: "read_only",
    });

    // Unpublished findings and non-shareable report versions cannot be shared.
    const draft = screen.getByText("F-003 · Draft finding").closest("li")!;
    expect(within(draft).getByRole("button", { name: "Share" })).toBeDisabled();
    const internal = screen.getByText("Internal report · v1").closest("li")!;
    expect(
      within(internal).getByRole("button", { name: "Share" }),
    ).toBeDisabled();

    const shared = screen.getByText("F-001 · Shared finding").closest("li")!;
    fireEvent.click(within(shared).getByRole("button", { name: "Hide" }));
    const report = screen.getByText("Final report · v1").closest("li")!;
    fireEvent.click(within(report).getByRole("button", { name: "Share" }));
    await waitFor(() => expect(posts(calls)).toHaveLength(3));
    expect(posts(calls)[1].url.pathname).toBe(`${base}/set-finding-visibility`);
    expect(JSON.parse(String(posts(calls)[1].init.body))).toEqual({
      visible: "false",
      findingId: "f1",
    });
    expect(posts(calls)[2].url.pathname).toBe(`${base}/set-report-visibility`);
    expect(JSON.parse(String(posts(calls)[2].init.body))).toEqual({
      visible: "true",
      reportVersionId: "rv1",
    });

    const grant = screen
      .getByText("client@example.com · standard")
      .closest("li")!;
    fireEvent.click(within(grant).getByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Revoke portal access?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Revoke access" }),
    );
    await waitFor(() => expect(posts(calls)).toHaveLength(4));
    expect(posts(calls)[3].url.pathname).toBe(`${base}/revoke-access`);
    expect(JSON.parse(String(posts(calls)[3].init.body))).toEqual({
      grantId: "g1",
    });
  });

  it("surfaces the action error message", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string, init: RequestInit = {}) =>
        init.method === "POST"
          ? new Response(
              JSON.stringify({
                error: {
                  code: "not_found",
                  message: "The requested portal resource was not found",
                },
              }),
              { status: 404 },
            )
          : new Response(JSON.stringify(administration), { status: 200 }),
      ),
    );
    renderSection(<ClientPortalSection {...props} />);
    fireEvent.change(await screen.findByLabelText("Client contact"), {
      target: { value: "k1" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Grant access" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The requested portal resource was not found",
    );
  });

  it("disables Share for archived reports while keeping Hide enabled for shared versions", async () => {
    mockFetch({
      ...administration,
      reports: [
        {
          reportId: "r-arch-hidden",
          title: "Archived report",
          reportStatus: "archived",
          version: 1,
          versionId: "rv-arch-1",
          versionStatus: "published",
          clientVisible: false,
        },
        {
          reportId: "r-arch-shared",
          title: "Archived shared report",
          reportStatus: "archived",
          version: 1,
          versionId: "rv-arch-2",
          versionStatus: "published",
          clientVisible: true,
        },
        {
          reportId: "r-sup",
          title: "Revised report",
          reportStatus: "draft",
          version: 2,
          versionId: "rv-sup-2",
          versionStatus: "draft",
          clientVisible: false,
        },
        {
          reportId: "r-sup",
          title: "Revised report",
          reportStatus: "draft",
          version: 1,
          versionId: "rv-sup-1",
          versionStatus: "superseded",
          clientVisible: true,
        },
      ],
    });
    renderSection(<ClientPortalSection {...props} />);
    const archivedHidden = (
      await screen.findByText("Archived report · v1")
    ).closest("li")!;
    expect(archivedHidden).toHaveTextContent("published · report archived");
    expect(
      within(archivedHidden).getByRole("button", { name: "Share" }),
    ).toBeDisabled();

    const archivedShared = screen
      .getByText("Archived shared report · v1")
      .closest("li")!;
    expect(
      within(archivedShared).getByRole("button", { name: "Hide" }),
    ).toBeEnabled();

    const supersededShared = screen
      .getByText("Revised report · v1")
      .closest("li")!;
    expect(
      within(supersededShared).getByRole("button", { name: "Hide" }),
    ).toBeEnabled();
  });

  it("disables Grant access, links to client contacts, and shows empty states when contacts, findings, or reports are absent", async () => {
    mockFetch({
      ...administration,
      clientId: "client-42",
      contacts: [],
      grants: [],
      findings: [],
      reports: [],
    });
    renderSection(<ClientPortalSection {...props} />);
    expect(
      await screen.findByRole("button", { name: "Grant access" }),
    ).toBeDisabled();
    expect(
      screen.getByRole("link", { name: "Manage client contacts" }),
    ).toHaveAttribute("href", "/clients/client-42");
    expect(
      screen.getByText(/No linked portal contacts for this client yet/i),
    ).toBeVisible();
    expect(
      screen.getByText("No findings on this engagement yet."),
    ).toBeVisible();
    expect(
      screen.getByText("No reports on this engagement yet."),
    ).toBeVisible();
  });

  it("hides portal access, visibility, and retest controls when capability flags are false", async () => {
    mockFetch({
      ...administration,
      canManageAccess: false,
      canManageVisibility: false,
    });
    renderSection(<ClientPortalSection {...props} />);
    expect(await screen.findByText("Portal Client")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Grant access" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Share" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Hide" })).toBeNull();
    expect(screen.getByText("Shared")).toBeVisible();
    expect(screen.getAllByText("Internal")).toHaveLength(3);
    cleanup();

    mockFetch({
      ...retests,
      canManageRetests: false,
    });
    renderSection(<RetestingSection {...props} />);
    expect(
      await screen.findByRole("heading", {
        name: "Broken object level authorisation",
      }),
    ).toBeVisible();
    expect(screen.queryByText("Retest controls")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save schedule" })).toBeNull();
    expect(
      screen.getByText("Retest is scheduled", { exact: false }),
    ).toBeVisible();
  });

  it("invalidates engagement, findings, and reports caches on retest completion and portal visibility changes", async () => {
    mockFetch(retests);
    const { client: retestClient } = renderSection(
      <RetestingSection {...props} />,
    );
    const retestInvalidate = vi.spyOn(retestClient, "invalidateQueries");
    await screen.findByRole("heading", {
      name: "Broken object level authorisation",
    });
    fireEvent.change(screen.getByLabelText("Outcome"), {
      target: { value: "fixed" },
    });
    fireEvent.change(
      screen.getByLabelText("Comparison with original finding"),
      { target: { value: "Patch verified" } },
    );
    fireEvent.click(
      screen.getByRole("button", {
        name: "Complete and create report revision",
      }),
    );
    await waitFor(() => {
      const keys = retestInvalidate.mock.calls.map(([arg]) =>
        JSON.stringify((arg as { queryKey?: unknown }).queryKey),
      );
      expect(keys).toContain(JSON.stringify(["engagements"]));
      expect(keys).toContain(JSON.stringify(["reports"]));
      expect(keys).toContain(
        JSON.stringify(["findings", "engagement", engagementId]),
      );
      expect(keys).toContain(
        JSON.stringify(["portal", "administration", engagementId]),
      );
    });
    cleanup();

    mockFetch(administration);
    const { client: portalClient } = renderSection(
      <ClientPortalSection {...props} />,
    );
    const portalInvalidate = vi.spyOn(portalClient, "invalidateQueries");
    const reportRow = (await screen.findByText("Final report · v1")).closest(
      "li",
    )!;
    fireEvent.click(within(reportRow).getByRole("button", { name: "Share" }));
    await waitFor(() => {
      const keys = portalInvalidate.mock.calls.map(([arg]) =>
        JSON.stringify((arg as { queryKey?: unknown }).queryKey),
      );
      expect(keys).toContain(JSON.stringify(["reports"]));
      expect(keys).toContain(JSON.stringify(["engagements"]));
    });
  });

  it("prefills scheduledFor in timeZone and hides schedule/complete forms for closed findings while keeping cancel", async () => {
    const closedAndScheduled: EngagementRetests = {
      ...retests,
      attempts: [
        {
          attempt: {
            ...retests.attempts[0].attempt,
            id: "att-scheduled",
            status: "scheduled",
            assignedTo: "u-tester",
            scheduledFor: "2026-08-15T01:30:00Z",
          },
          finding: {
            ...retests.attempts[0].finding,
            id: "f-open",
            title: "Open finding retest",
            status: "ready_for_retest",
          },
        },
        {
          attempt: {
            ...retests.attempts[0].attempt,
            id: "att-closed",
            status: "requested",
            scheduledFor: null,
          },
          finding: {
            ...retests.attempts[0].finding,
            id: "f-closed",
            title: "Closed finding retest",
            status: "closed",
          },
        },
      ],
    };
    mockFetch(closedAndScheduled);
    renderSection(<RetestingSection {...props} timeZone="Australia/Sydney" />);

    const openCard = (
      await screen.findByRole("heading", { name: "Open finding retest" })
    ).closest("article")!;
    // 2026-08-15T01:30:00Z is 11:30 in Australia/Sydney (AEST, UTC+10).
    expect(within(openCard).getByLabelText("Scheduled for")).toHaveValue(
      "2026-08-15T11:30",
    );
    expect(
      within(openCard).getByRole("button", { name: "Save schedule" }),
    ).toBeInTheDocument();

    const closedCard = screen
      .getByRole("heading", { name: "Closed finding retest" })
      .closest("article")!;
    expect(
      within(closedCard).queryByRole("button", { name: "Save schedule" }),
    ).toBeNull();
    expect(
      within(closedCard).queryByRole("button", {
        name: "Complete and create report revision",
      }),
    ).toBeNull();
    expect(
      within(closedCard).getByText(/This finding is closed/),
    ).toBeInTheDocument();
    expect(
      within(closedCard).getByRole("button", { name: "Cancel retest" }),
    ).toBeInTheDocument();
  });
});
