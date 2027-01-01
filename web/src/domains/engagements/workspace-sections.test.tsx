// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Component, type ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { browserNavigation } from "@/lib/api";
import type { Engagement, Workspace } from "./types";
import { ActionForm, formatDateTime } from "./ui";
import { EngagementWorkspaceSection } from "./workspace-sections";

const engagementId = "11111111-1111-4111-8111-111111111111";
const secondEngagementId = "22222222-2222-4222-8222-222222222222";
const baseProps = {
  engagementId,
  organisationId: "org-1",
  userId: "user-1",
  timeZone: "Australia/Sydney",
};

class ErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    return this.state.error ? (
      <p role="alert">boundary: {this.state.error.message}</p>
    ) : (
      this.props.children
    );
  }
}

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

function mount(node: ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const rendered = render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ErrorBoundary>{node}</ErrorBoundary>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...rendered, client };
}

function sampleEngagement(overrides: Partial<Engagement> = {}): Engagement {
  return {
    id: engagementId,
    organisationId: "org-1",
    clientId: "client-1",
    name: "Harbour API Assessment",
    reference: "ENG-2026-01",
    type: "API Assessment",
    status: "testing",
    startDate: "2026-08-01",
    endDate: "2026-08-14",
    reportingDeadline: "2026-08-21",
    objectives: "Assess authentication and authorisation controls.",
    securityClassification: "Confidential",
    health: "on_track",
    progress: 50,
    programId: null,
    recurrence: null,
    createdAt: "2026-07-20T00:00:00Z",
    updatedAt: "2026-08-02T00:00:00Z",
    archivedAt: null,
    ...overrides,
  };
}

function sampleWorkspace(overrides: Partial<Workspace> = {}): Workspace {
  return {
    engagement: sampleEngagement(),
    scopeVersions: [],
    currentScope: null,
    currentScopeItems: [],
    assets: [],
    rules: [],
    members: [],
    availableMembers: [],
    ruleAcknowledgements: [],
    notes: [],
    timeline: [],
    tasks: [],
    timeEntries: [],
    ...overrides,
  };
}

function stubWorkspaceApi(
  workspace: Workspace,
  extras?: {
    methodology?: unknown;
    postStatus?: number;
    postBody?: unknown;
  },
) {
  const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "POST") {
        posts.push({
          url,
          body: JSON.parse(String(init.body ?? "{}")) as Record<
            string,
            unknown
          >,
        });
        return jsonResponse(
          extras?.postBody ?? { ok: true },
          extras?.postStatus ?? 200,
        );
      }
      if (url.endsWith("/methodology")) {
        return jsonResponse(
          extras?.methodology ?? {
            runbooks: [],
            templates: [],
            links: { findings: [], evidence: [], tasks: [] },
          },
        );
      }
      return jsonResponse(workspace);
    }),
  );
  return posts;
}

describe("EngagementWorkspaceSection loading, errors, fallback, and ActionForm state", () => {
  it("shows loading state, renders NotFound on 404, surfaces 403 errors, and renders fallback for unknown tabs", async () => {
    let release!: () => void;
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            release = () => resolve(jsonResponse(sampleWorkspace()));
          }),
      ),
    );

    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading");
    release();
    expect(
      await screen.findByRole("heading", { name: "Scope" }),
    ).toBeInTheDocument();

    cleanup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          { error: { code: "not_found", message: "Engagement not found" } },
          404,
        ),
      ),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Assets" />);
    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();

    cleanup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          { error: { code: "permission_denied", message: "Access denied" } },
          403,
        ),
      ),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Tasks" />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "boundary: Access denied",
    );

    cleanup();
    mount(<EngagementWorkspaceSection {...baseProps} title="Custom Tab" />);
    expect(
      screen.getByRole("heading", { name: "Custom Tab" }),
    ).toBeInTheDocument();
    expect(screen.getByText("No custom tab records yet")).toBeInTheDocument();
  });

  it("redirects ActionForm to sign-in on 401 and clears stale domain errors when path changes", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let status = 400;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          {
            error: {
              code: status === 401 ? "authentication_required" : "domain_error",
              message:
                status === 401
                  ? "Session expired"
                  : "Archived engagements cannot be modified",
            },
          },
          status,
        ),
      ),
    );

    const { rerender, client } = mount(
      <ActionForm
        path={`/api/app/engagements/engagements/${engagementId}/create-asset`}
      >
        <input aria-label="Asset name" name="name" defaultValue="API" />
        <button type="submit">Submit</button>
      </ActionForm>,
    );

    fireEvent.submit(
      screen.getByRole("button", { name: "Submit" }).closest("form")!,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Archived engagements cannot be modified",
    );

    // Switching engagements changes path and must clear the stale error alert.
    rerender(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <ErrorBoundary>
            <ActionForm
              path={`/api/app/engagements/engagements/${secondEngagementId}/create-asset`}
            >
              <input aria-label="Asset name" name="name" defaultValue="API" />
              <button type="submit">Submit</button>
            </ActionForm>
          </ErrorBoundary>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await waitFor(() =>
      expect(screen.queryByRole("alert")).not.toBeInTheDocument(),
    );

    status = 401;
    fireEvent.submit(
      screen.getByRole("button", { name: "Submit" }).closest("form")!,
    );
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(
        expect.stringMatching(/^\/sign-in\?next=/),
      ),
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("preserves edits on 401 and guards beforeunload when ActionForm sets preserveOnAuthError and warnUnsaved", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let status = 401;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          status === 401
            ? {
                error: {
                  code: "authentication_required",
                  message: "Session expired",
                },
              }
            : { ok: true },
          status,
        ),
      ),
    );

    mount(
      <ActionForm
        path={`/api/app/engagements/engagements/${engagementId}/create-workspace-note`}
        preserveOnAuthError
        warnUnsaved
      >
        <textarea aria-label="Note body" name="content" />
        <button type="submit">Save note</button>
      </ActionForm>,
    );

    const textarea = screen.getByLabelText("Note body");
    fireEvent.input(textarea, {
      target: { value: "Long testing journal entry" },
    });
    const dirtyUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(dirtyUnload);
    expect(dirtyUnload.defaultPrevented).toBe(true);

    fireEvent.submit(
      screen.getByRole("button", { name: "Save note" }).closest("form")!,
    );
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Your session expired. Your edits are still on this page.",
    );
    expect(
      within(alert).getByRole("link", { name: "Sign in in a new tab" }),
    ).toHaveAttribute("target", "_blank");
    expect(assign).not.toHaveBeenCalled();
    expect(textarea).toHaveValue("Long testing journal entry");

    status = 200;
    fireEvent.submit(
      screen.getByRole("button", { name: "Save note" }).closest("form")!,
    );
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    const cleanUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(cleanUnload);
    expect(cleanUnload.defaultPrevented).toBe(false);
  });
});

describe("Managed engagement workspace sections", () => {
  it("renders ScopeSection draft creation, item addition, item edit, and version approval", async () => {
    const draftPosts = stubWorkspaceApi(sampleWorkspace());
    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);

    expect(await screen.findByText("No version")).toBeInTheDocument();
    expect(
      screen.getByText("No scope items in this version."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByText("Create scope"));
    const summaryInput = screen.getByLabelText("Change summary");
    expect(summaryInput).toHaveAttribute("maxlength", "500");
    fireEvent.change(summaryInput, { target: { value: "Initial API scope" } });
    fireEvent.submit(summaryInput.closest("form")!);

    await waitFor(() => expect(draftPosts).toHaveLength(1));
    expect(draftPosts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/create-scope-draft`,
      body: { changeSummary: "Initial API scope" },
    });

    cleanup();
    const editPosts = stubWorkspaceApi(
      sampleWorkspace({
        scopeVersions: [
          {
            id: "sv-1",
            version: 1,
            status: "approved",
            changeSummary: "Initial",
            createdBy: "user-1",
          },
          {
            id: "sv-2",
            version: 2,
            status: "draft",
            changeSummary: "Added staging host",
            createdBy: "user-1",
          },
        ],
        currentScope: {
          id: "sv-2",
          version: 2,
          status: "draft",
          changeSummary: "Added staging host",
          createdBy: "user-1",
        },
        currentScopeItems: [
          {
            id: "item-1",
            name: "Payments API",
            type: "API",
            value: "https://api.example.test",
            scopeStatus: "excluded",
            exclusionReason: "Third-party processor",
            testingRestrictions: "No load testing",
            environment: "Production",
            approvedMethods: ["Authenticated scan", "Manual"],
          },
        ],
      }),
    );

    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);
    expect(await screen.findByText("Version 2 · draft")).toBeInTheDocument();
    // Testers must be able to read the limits on a target.
    expect(
      screen.getByText("No load testing", { selector: "p" }),
    ).toBeVisible();
    expect(screen.getByText("API · Production")).toBeVisible();
    expect(
      screen.getByText("Approved methods: Authenticated scan, Manual"),
    ).toBeVisible();
    expect(
      screen.getByText("Reason: Third-party processor"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Version history: v1 approved · v2 draft"),
    ).toBeInTheDocument();

    const addForm = screen
      .getByRole("button", { name: "Add item" })
      .closest("form")!;
    expect(within(addForm).getByLabelText("Name")).toHaveAttribute(
      "maxlength",
      "160",
    );
    expect(within(addForm).getByLabelText("Target")).toHaveAttribute(
      "maxlength",
      "2000",
    );
    fireEvent.change(within(addForm).getByLabelText("Name"), {
      target: { value: "Customer Portal" },
    });
    fireEvent.change(within(addForm).getByLabelText("Type"), {
      target: { value: "Web application" },
    });
    fireEvent.change(within(addForm).getByLabelText("Target"), {
      target: { value: "https://portal.example.test" },
    });
    fireEvent.submit(addForm);

    await waitFor(() => expect(editPosts).toHaveLength(1));
    expect(editPosts[0].url).toBe(
      `/api/app/engagements/engagements/${engagementId}/add-scope-item`,
    );
    expect(editPosts[0].body).toMatchObject({
      scopeVersionId: "sv-2",
      name: "Customer Portal",
      type: "Web application",
      value: "https://portal.example.test",
      scopeStatus: "in_scope",
    });

    fireEvent.click(screen.getByText("Edit item"));
    const updateForm = screen
      .getByRole("button", { name: "Save changes" })
      .closest("form")!;
    fireEvent.change(within(updateForm).getByLabelText("Name"), {
      target: { value: "Payments Gateway" },
    });
    fireEvent.submit(updateForm);

    await waitFor(() => expect(editPosts).toHaveLength(2));
    expect(editPosts[1].url).toBe(
      `/api/app/engagements/engagements/${engagementId}/update-scope-item`,
    );
    expect(editPosts[1].body).toMatchObject({
      scopeVersionId: "sv-2",
      itemId: "item-1",
      name: "Payments Gateway",
      type: "API",
      environment: "Production",
      approvedMethods: "Authenticated scan, Manual",
    });

    fireEvent.submit(
      screen.getByRole("button", { name: "Approve scope" }).closest("form")!,
    );
    await waitFor(() => expect(editPosts).toHaveLength(3));
    expect(editPosts[2]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/approve-scope-version`,
      body: { scopeVersionId: "sv-2" },
    });

    // Confirmed draft scope item removal posts to delete-scope-item.
    fireEvent.click(
      screen.getByRole("button", { name: "Remove Payments API" }),
    );
    const removeScopeDialog = await screen.findByRole("dialog", {
      name: "Remove scope item?",
    });
    fireEvent.click(
      within(removeScopeDialog).getByRole("button", { name: "Remove item" }),
    );
    await waitFor(() => expect(editPosts).toHaveLength(4));
    expect(editPosts[3]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/delete-scope-item`,
      body: { scopeVersionId: "sv-2", itemId: "item-1" },
    });
  });

  it("renders AssetsSection empty and populated states and creates assets linked to scope items", async () => {
    const posts = stubWorkspaceApi(
      sampleWorkspace({
        currentScopeItems: [
          {
            id: "scope-1",
            name: "Core API",
            type: "API",
            value: "api.example.test",
            scopeStatus: "in_scope",
            exclusionReason: null,
            testingRestrictions: null,
          },
        ],
        assets: [
          {
            id: "asset-1",
            name: "Identity Provider",
            type: "API",
            identifier: "idp.example.test",
            criticality: "critical",
          },
        ],
      }),
    );

    mount(<EngagementWorkspaceSection {...baseProps} title="Assets" />);
    expect(await screen.findByText("1 asset")).toBeInTheDocument();
    expect(screen.getByText("Identity Provider")).toBeInTheDocument();

    const form = screen
      .getByRole("button", { name: "Add asset" })
      .closest("form")!;
    fireEvent.change(within(form).getByLabelText("Name"), {
      target: { value: "Billing API" },
    });
    fireEvent.change(within(form).getByLabelText("Type"), {
      target: { value: "API" },
    });
    fireEvent.change(within(form).getByLabelText("Identifier"), {
      target: { value: "billing.example.test" },
    });
    fireEvent.click(within(form).getByLabelText("Core API (api.example.test)"));
    fireEvent.submit(form);

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].url).toBe(
      `/api/app/engagements/engagements/${engagementId}/create-asset`,
    );
    expect(posts[0].body).toMatchObject({
      name: "Billing API",
      type: "API",
      identifier: "billing.example.test",
      scopeItemIds: "scope-1",
    });

    // Inline edit opens on demand, submits update-asset, and closes cleanly.
    fireEvent.click(
      screen.getByRole("button", { name: "Edit Identity Provider" }),
    );
    const editForm = screen.getByRole("form", {
      name: "Edit Identity Provider",
    });
    fireEvent.change(within(editForm).getByLabelText("Name"), {
      target: { value: "SSO Identity Provider" },
    });
    fireEvent.change(within(editForm).getByLabelText("Environment"), {
      target: { value: "Production" },
    });
    fireEvent.submit(editForm);

    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/update-asset`,
      body: {
        assetId: "asset-1",
        name: "SSO Identity Provider",
        type: "API",
        identifier: "idp.example.test",
        environment: "Production",
        owner: "",
        criticality: "critical",
      },
    });
    await waitFor(() =>
      expect(
        screen.queryByRole("form", { name: "Edit Identity Provider" }),
      ).toBeNull(),
    );

    // Confirmed asset removal posts to delete-asset.
    fireEvent.click(
      screen.getByRole("button", { name: "Remove Identity Provider" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Remove asset?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove asset" }),
    );
    await waitFor(() => expect(posts).toHaveLength(3));
    expect(posts[2]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/delete-asset`,
      body: { assetId: "asset-1" },
    });

    // When canManageScope is false, add/edit/remove controls stay hidden.
    cleanup();
    stubWorkspaceApi(
      sampleWorkspace({
        canManageScope: false,
        assets: [
          {
            id: "asset-1",
            name: "Identity Provider",
            type: "API",
            identifier: "idp.example.test",
            criticality: "critical",
          },
        ],
      }),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Assets" />);
    expect(await screen.findByText("Identity Provider")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add asset" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Edit Identity Provider" }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Remove Identity Provider" }),
    ).toBeNull();
  });

  it("tells a reviewer who can approve a draft scope", async () => {
    stubWorkspaceApi(
      sampleWorkspace({
        canManageScope: false,
        canEditEngagement: false,
        currentScope: { id: "sv-1", version: 1, status: "draft" } as never,
      }),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);
    expect(
      await screen.findByText(/waits for approval by an engagement manager/),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve scope" })).toBeNull();
  });

  it("renders RulesSection lifecycle from creation through approval and acknowledgement", async () => {
    const createPosts = stubWorkspaceApi(sampleWorkspace());
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("No rules")).toBeInTheDocument();

    const createForm = screen
      .getByRole("button", { name: "Save draft version" })
      .closest("form")!;
    fireEvent.change(
      within(createForm).getByLabelText("Stop-testing procedure"),
      { target: { value: "Halt immediately on service degradation." } },
    );
    fireEvent.change(
      within(createForm).getByLabelText("Escalation procedure"),
      { target: { value: "Phone SOC on-call lead." } },
    );
    fireEvent.change(within(createForm).getByLabelText("Evidence handling"), {
      target: { value: "Store encrypted inside DingoDocs." },
    });
    fireEvent.change(within(createForm).getByLabelText("Data destruction"), {
      target: { value: "Purge local artefacts after report sign-off." },
    });
    fireEvent.submit(createForm);

    await waitFor(() => expect(createPosts).toHaveLength(1));
    expect(createPosts[0].url).toBe(
      `/api/app/engagements/engagements/${engagementId}/create-rules-version`,
    );

    // Draft rules show Approve rules and hide Create new version.
    cleanup();
    const approvePosts = stubWorkspaceApi(
      sampleWorkspace({
        rules: [
          {
            id: "rules-1",
            version: 1,
            permittedTestTimes: "09:00-17:00 AEST",
            sourceIpAddresses: ["203.0.113.10"],
            approvedTooling: ["Burp Suite"],
            prohibitedTechniques: ["DoS"],
            stopTestingProcedure: "Halt on outage.",
            escalationProcedure: "Call SOC.",
            evidenceHandling: "Encrypted store only.",
            dataDestruction: "Wipe after 30 days.",
            approvedAt: null,
          },
        ],
      }),
    );
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("Version 1 · draft")).toBeInTheDocument();
    expect(screen.queryByText("Create new version")).not.toBeInTheDocument();
    // The approver signs off these two as well, so they must be readable.
    expect(screen.getByText("Encrypted store only.")).toBeInTheDocument();
    expect(screen.getByText("Wipe after 30 days.")).toBeInTheDocument();
    fireEvent.submit(
      screen.getByRole("button", { name: "Approve rules" }).closest("form")!,
    );
    await waitFor(() => expect(approvePosts).toHaveLength(1));
    expect(approvePosts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/approve-rules`,
      body: { rulesId: "rules-1" },
    });

    // Approved unacknowledged rules show Acknowledge rules for assigned members.
    cleanup();
    const ackPosts = stubWorkspaceApi(
      sampleWorkspace({
        members: [
          {
            id: "m-self",
            userId: baseProps.userId,
            role: "consultant",
            name: "Alice Tester",
            email: "alice@example.test",
          },
        ],
        rules: [
          {
            id: "rules-1",
            version: 1,
            permittedTestTimes: null,
            sourceIpAddresses: [],
            approvedTooling: [],
            prohibitedTechniques: [],
            stopTestingProcedure: "Halt on outage.",
            escalationProcedure: "Call SOC.",
            approvedAt: "2026-08-01T00:00:00Z",
          },
        ],
        ruleAcknowledgements: [],
      }),
    );
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("Version 1 · approved")).toBeInTheDocument();
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Acknowledge rules" })
        .closest("form")!,
    );
    await waitFor(() => expect(ackPosts).toHaveLength(1));
    expect(ackPosts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/acknowledge-rules`,
      body: { rulesId: "rules-1" },
    });

    // Approved and acknowledged rules display Acknowledged pill.
    cleanup();
    stubWorkspaceApi(
      sampleWorkspace({
        rules: [
          {
            id: "rules-1",
            version: 1,
            permittedTestTimes: null,
            sourceIpAddresses: [],
            approvedTooling: [],
            prohibitedTechniques: [],
            stopTestingProcedure: null,
            escalationProcedure: null,
            approvedAt: "2026-08-01T00:00:00Z",
          },
        ],
        ruleAcknowledgements: [{ rulesId: "rules-1", userId: "user-1" }],
      }),
    );
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("Acknowledged")).toBeInTheDocument();
  });

  it("disables TeamSection assignment when no members are available and assigns members when present", async () => {
    stubWorkspaceApi(sampleWorkspace());
    mount(<EngagementWorkspaceSection {...baseProps} title="Team" />);

    expect(
      await screen.findByText("No team members assigned."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No active organisation members are available."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Assign member" }),
    ).toBeDisabled();

    cleanup();
    const posts = stubWorkspaceApi(
      sampleWorkspace({
        members: [
          {
            id: "mem-1",
            userId: "user-1",
            role: "lead_consultant",
            name: "Alex Morgan",
            email: "alex@example.test",
          },
        ],
        availableMembers: [
          {
            userId: "user-1",
            role: "organisation_owner",
            name: "Alex Morgan",
            email: "alex@example.test",
          },
          {
            userId: "user-2",
            role: "consultant",
            name: "Sam Taylor",
            email: "sam@example.test",
          },
        ],
      }),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Team" />);

    expect(await screen.findByText("Alex Morgan")).toBeInTheDocument();
    expect(screen.getByText("lead consultant")).toBeInTheDocument();
    expect(
      screen.getByRole("option", {
        name: "Alex Morgan (alex@example.test) · assigned",
      }),
    ).toBeInTheDocument();
    const assignBtn = screen.getByRole("button", { name: "Assign member" });
    expect(assignBtn).toBeEnabled();
    const form = assignBtn.closest("form")!;
    fireEvent.change(within(form).getByLabelText("Organisation member"), {
      target: { value: "user-2" },
    });
    fireEvent.change(within(form).getByLabelText("Engagement role"), {
      target: { value: "reviewer" },
    });
    fireEvent.submit(form);

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/assign-engagement-member`,
      body: { userId: "user-2", role: "reviewer" },
    });

    // Update Alex Morgan's role inline.
    const roleSelect = screen.getByLabelText("Role for Alex Morgan");
    fireEvent.change(roleSelect, { target: { value: "engagement_manager" } });
    fireEvent.submit(roleSelect.closest("form")!);
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/assign-engagement-member`,
      body: { userId: "user-1", role: "engagement_manager" },
    });

    // Remove Alex Morgan via confirmation modal.
    fireEvent.click(screen.getByRole("button", { name: "Remove Alex Morgan" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Remove team member?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove member" }),
    );
    await waitFor(() => expect(posts).toHaveLength(3));
    expect(posts[2]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/remove-engagement-member`,
      body: { userId: "user-1" },
    });

    // When canManageMembers is false, assign/update/remove controls stay hidden.
    cleanup();
    stubWorkspaceApi(
      sampleWorkspace({
        canManageMembers: false,
        members: [
          {
            id: "mem-1",
            userId: "user-1",
            role: "lead_consultant",
            name: "Alex Morgan",
            email: "alex@example.test",
          },
        ],
      }),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Team" />);
    expect(await screen.findByText("Alex Morgan")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Assign member" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Remove Alex Morgan" }),
    ).toBeNull();
  });

  it("renders MethodologySection empty states, progress roll-ups, runbook application, and step updates", async () => {
    stubWorkspaceApi(sampleWorkspace(), {
      methodology: {
        runbooks: [],
        templates: [],
        links: { findings: [], evidence: [], tasks: [] },
      },
    });
    mount(<EngagementWorkspaceSection {...baseProps} title="Methodology" />);

    expect(
      await screen.findByText(
        "Publish a reusable procedure in Runbooks before applying it here.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No methodology runbooks applied yet."),
    ).toBeInTheDocument();

    cleanup();
    const posts = stubWorkspaceApi(sampleWorkspace(), {
      methodology: {
        templates: [
          {
            id: "rb-tpl-1",
            name: "OWASP API Top 10",
            description: "API checks",
            assessmentTypes: ["API"],
            version: 2,
            status: "published",
            steps: [
              { id: "s1", position: 1, title: "BOLA", procedure: "Test IDs" },
            ],
          },
        ],
        runbooks: [
          {
            id: "rb-1",
            templateName: "Web Baseline",
            templateVersion: 1,
            status: "in_progress",
            steps: [
              {
                id: "step-1",
                position: 1,
                title: "Verify TLS config",
                objective: "Confirm strong ciphers",
                procedure: "Inspect server handshake.",
                expectedEvidence: "testssl output",
                status: "completed",
                notes: "TLS 1.3 enforced",
                findingId: null,
                evidenceId: "ev-1",
                taskId: null,
              },
              {
                id: "step-2",
                position: 2,
                title: "Test session rotation",
                objective: null,
                procedure: "Inspect cookie after login.",
                expectedEvidence: null,
                status: "in_progress",
                notes: null,
                findingId: null,
                evidenceId: null,
                taskId: null,
              },
            ],
          },
        ],
        links: {
          findings: [
            { id: "f-1", label: "F-001", title: "Session fixation" },
            { id: "f-2", label: "F-002" },
          ],
          evidence: [{ id: "ev-1", label: "tls-scan.txt" }],
          tasks: [{ id: "t-1", label: "Confirm cookie flags" }],
        },
      },
    });

    mount(<EngagementWorkspaceSection {...baseProps} title="Methodology" />);
    expect(await screen.findByText("Web Baseline")).toBeInTheDocument();
    expect(screen.getByText("50%")).toBeInTheDocument();
    expect(
      screen.getByText("Snapshot v1 · 1/2 steps complete"),
    ).toBeInTheDocument();

    // What was recorded shows without opening the edit form.
    expect(
      screen.getByText("TLS 1.3 enforced", { selector: "p" }),
    ).toBeVisible();
    expect(screen.getByRole("link", { name: "tls-scan.txt" })).toHaveAttribute(
      "href",
      `/engagements/${engagementId}?view=evidence`,
    );

    // Finding options omit dangling separator when title is missing.
    expect(
      screen.getAllByRole("option", { name: "F-001 · Session fixation" }),
    ).toHaveLength(2);
    expect(screen.getAllByRole("option", { name: "F-002" })).toHaveLength(2);

    fireEvent.click(screen.getByText("Apply published runbook"));
    const applyForm = screen
      .getByRole("button", { name: "Apply snapshot" })
      .closest("form")!;
    fireEvent.change(within(applyForm).getByLabelText("Runbook"), {
      target: { value: "rb-tpl-1" },
    });
    fireEvent.submit(applyForm);

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/apply-runbook-template`,
      body: { templateId: "rb-tpl-1" },
    });

    const stepForms = screen
      .getAllByRole("button", { name: "Save execution record" })
      .map((btn) => btn.closest("form")!);
    fireEvent.change(within(stepForms[1]!).getByLabelText("Execution status"), {
      target: { value: "completed" },
    });
    fireEvent.change(within(stepForms[1]!).getByLabelText("Testing notes"), {
      target: { value: "Session token rotates on login." },
    });
    fireEvent.change(within(stepForms[1]!).getByLabelText("Linked finding"), {
      target: { value: "f-1" },
    });
    fireEvent.submit(stepForms[1]!);

    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/runbook-steps/step-2/update`,
      body: {
        status: "completed",
        notes: "Session token rotates on login.",
        findingId: "f-1",
        evidenceId: "",
        taskId: "",
      },
    });
  });

  it("adds several targets at once and says what was skipped", async () => {
    const posts = stubWorkspaceApi(
      sampleWorkspace({
        currentScope: { id: "sv-1", version: 1, status: "draft" },
        scopeVersions: [{ id: "sv-1", version: 1, status: "draft" }],
      } as Partial<Workspace>),
      { postBody: { ok: true, data: { added: 2, skipped: 1, assets: 1 } } },
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);
    fireEvent.click(await screen.findByText("Add several targets"));
    const form = screen
      .getByRole("button", { name: "Add targets" })
      .closest("form")!;
    fireEvent.change(within(form).getByLabelText("Targets, one per line"), {
      target: { value: "10.0.0.1\n10.0.0.2" },
    });
    fireEvent.change(within(form).getByLabelText("Type"), {
      target: { value: "Host" },
    });
    fireEvent.click(within(form).getByLabelText("Also add them to Assets"));
    fireEvent.submit(form);
    expect(
      await screen.findByText(
        "Added 2 targets and 1 asset. Skipped 1 already in this version.",
      ),
    ).toBeVisible();
    expect(posts[0]).toMatchObject({
      url: `/api/app/engagements/engagements/${engagementId}/add-scope-targets`,
      body: {
        scopeVersionId: "sv-1",
        targets: "10.0.0.1\n10.0.0.2",
        type: "Host",
        createAssets: "on",
      },
    });
  });

  it("searches a long scope without losing an open edit", async () => {
    stubWorkspaceApi(
      sampleWorkspace({
        currentScope: { id: "sv-1", version: 1, status: "draft" },
        currentScopeItems: Array.from({ length: 12 }, (_, index) => ({
          id: `item-${index}`,
          name: `host-${index}`,
          type: "Host",
          value: `10.0.0.${index}`,
          scopeStatus: "in_scope",
          exclusionReason: null,
          testingRestrictions: index === 3 ? "Weekends only" : null,
        })),
      } as Partial<Workspace>),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);
    const search = await screen.findByLabelText("Search scope items");
    const name = screen.getByDisplayValue("host-0");
    fireEvent.change(name, { target: { value: "unsaved name" } });
    fireEvent.change(search, { target: { value: "weekends" } });
    expect(screen.getAllByRole("article")).toHaveLength(1);
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 12 items",
    );
    fireEvent.change(search, { target: { value: "" } });
    expect(screen.getAllByRole("article")).toHaveLength(12);
    expect(screen.getByDisplayValue("unsaved name")).toBe(name);
  });

  it("keeps the row being edited when a filter would hide it", async () => {
    const asset = { type: "Host", criticality: "low" };
    stubWorkspaceApi(
      sampleWorkspace({
        assets: ["alpha", "bravo", "charlie"].map((name) => ({
          ...asset,
          id: name,
          name,
          identifier: `${name}.test`,
        })),
      }),
    );
    mount(<EngagementWorkspaceSection {...baseProps} title="Assets" />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit alpha" }));
    const form = screen.getByRole("form", { name: "Edit alpha" });
    fireEvent.change(within(form).getByLabelText("Owner"), {
      target: { value: "Unsaved owner" },
    });
    fireEvent.change(screen.getByLabelText("Search assets"), {
      target: { value: "bravo" },
    });
    expect(screen.queryByRole("heading", { name: "charlie" })).toBeNull();
    expect(screen.getByRole("heading", { name: "bravo" })).toBeVisible();
    expect(
      within(screen.getByRole("form", { name: "Edit alpha" })).getByLabelText(
        "Owner",
      ),
    ).toHaveValue("Unsaved owner");
    // Closing the edit lets the filter apply to it.
    fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("heading", { name: "alpha" })).toBeNull();
  });

  it("keeps a link the user cannot open, and can hide finished steps", async () => {
    const step = {
      objective: null,
      procedure: "Do it.",
      expectedEvidence: null,
      notes: null,
      findingId: null,
      evidenceId: null,
      taskId: null,
    };
    const posts = stubWorkspaceApi(sampleWorkspace(), {
      methodology: {
        templates: [],
        runbooks: [
          {
            id: "rb-1",
            templateName: "Web Baseline",
            templateVersion: 1,
            status: "in_progress",
            steps: Array.from({ length: 6 }, (_, index) => ({
              ...step,
              id: `step-${index}`,
              position: index + 1,
              title: `Step title ${index + 1}`,
              status: index ? "not_started" : "completed",
              evidenceId: index ? null : "ev-hidden",
              completedAt: index ? null : "2026-12-01T00:00:00.000Z",
            })),
          },
        ],
        links: { findings: [], evidence: [], tasks: [] },
      },
    });
    mount(<EngagementWorkspaceSection {...baseProps} title="Methodology" />);
    expect(
      await screen.findByText("Evidence: linked, but not available to you"),
    ).toBeVisible();
    expect(screen.getByText(/^Completed 1 Dec 2026/)).toBeVisible();
    fireEvent.submit(
      screen
        .getAllByRole("button", { name: "Save execution record" })[0]!
        .closest("form")!,
    );
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]!.body).toMatchObject({ evidenceId: "ev-hidden" });

    fireEvent.click(
      screen.getByLabelText("Show outstanding steps only (5 of 6)"),
    );
    expect(screen.queryByText("1. Step title 1")).toBeNull();
    expect(screen.getByText("2. Step title 2")).toBeVisible();
  });

  it("corrects timeline events and time entries in place", async () => {
    const workspace = sampleWorkspace({
      canApproveFindings: false,
      timeline: [
        {
          id: "tl-1",
          occurredAt: "2026-08-03T02:00:00Z",
          phase: "Recon",
          description: "Typo hree",
          commands: null,
          consultantId: "user-1",
          attackMappings: ["T1190", "T1566"],
          clientVisible: false,
        },
        {
          id: "tl-2",
          occurredAt: "2026-08-03T03:00:00Z",
          phase: "Exploit",
          description: "Someone else's",
          commands: null,
          consultantId: "user-2",
          attackMappings: [],
          clientVisible: false,
        },
      ],
      timeEntries: [
        {
          id: "te-1",
          userId: "user-1",
          category: "Testing",
          hours: "3.50",
          billable: false,
          description: null,
          startedAt: "2026-08-03T01:00:00Z",
        },
      ],
    } as Partial<Workspace>);
    const posts = stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit Recon event" }),
    );
    expect(
      screen.queryByRole("button", { name: "Edit Exploit event" }),
    ).toBeNull();
    const event = screen.getByRole("form", { name: "Edit Recon event" });
    expect(within(event).queryByLabelText("Client visible")).toBeNull();
    fireEvent.change(within(event).getByLabelText("Description"), {
      target: { value: "Typo here" },
    });
    // A filter does not hide the event being edited.
    fireEvent.change(screen.getByLabelText("Search timeline"), {
      target: { value: "exploit" },
    });
    fireEvent.submit(screen.getByRole("form", { name: "Edit Recon event" }));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/update-timeline-entry`,
      body: {
        entryId: "tl-1",
        occurredAt: "2026-08-03T12:00",
        endedAt: "",
        phase: "Recon",
        description: "Typo here",
        operator: "",
        sourceHost: "",
        destinationHost: "",
        tool: "",
        commands: "",
        commandOutput: "",
        attackMappings: "T1190, T1566",
        detectionStatus: "",
        timeToDetectSeconds: "",
        detectionNotes: "",
      },
    });

    cleanup();
    const timePosts = stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Time Tracking" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit Testing entry" }),
    );
    const entry = screen.getByRole("form", { name: "Edit Testing entry" });
    fireEvent.change(within(entry).getByLabelText("Hours"), {
      target: { value: "4" },
    });
    fireEvent.submit(entry);
    await waitFor(() => expect(timePosts).toHaveLength(1));
    expect(timePosts[0]!.body).toEqual({
      entryId: "te-1",
      category: "Testing",
      hours: "4",
      startedAt: "2026-08-03T11:00",
      description: "",
    });
  });

  it("renders Notes, Timeline, Tasks, and Time Tracking sections and submits each form", async () => {
    const workspace = sampleWorkspace({
      assets: [
        {
          id: "asset-1",
          name: "Customer API",
          type: "API",
          identifier: "api.example.test",
          criticality: "high",
        },
      ],
      members: [
        {
          id: "mem-1",
          userId: "user-1",
          role: "consultant",
          name: "Casey Lee",
          email: "casey@example.test",
        },
      ],
      notes: [
        {
          id: "note-1",
          title: "Kick-off summary",
          kind: "testing_journal",
          visibility: "client",
          authorId: "user-1",
          content: { text: "Staging credentials verified." },
        },
        {
          id: "note-2",
          title: "Raw metadata",
          kind: "note",
          visibility: "team",
          authorId: "user-1",
          content: { count: 2 },
        },
      ],
      timeline: [
        {
          id: "tl-1",
          occurredAt: "2026-08-03T02:00:00Z",
          phase: "Initial access",
          description: "Tested unauthenticated token endpoint.",
          commands: "curl -i https://api.example.test/token",
          consultantId: "user-1",
          attackMappings: ["T1190", "T1190"],
          clientVisible: true,
        },
      ],
      tasks: [
        {
          id: "task-1",
          engagementId,
          title: "Retest token validation",
          description: "Verify audience claim checks.",
          status: "in_progress",
          priority: "urgent",
          assigneeId: "user-1",
          dueAt: "2026-08-12T04:00:00Z",
        },
        {
          id: "task-2",
          engagementId,
          title: "Verify logout revocation",
          description: null,
          status: "cancelled",
          priority: "normal",
          assigneeId: null,
          dueAt: null,
        },
      ],
      timeEntries: [
        {
          id: "te-1",
          userId: "user-1",
          category: "Testing",
          hours: "3.5",
          billable: true,
          description: "API endpoint testing",
          startedAt: "2026-08-03T01:00:00Z",
        },
        {
          id: "te-2",
          userId: "user-2",
          category: "Reporting",
          hours: "1.25",
          billable: false,
          description: "",
          startedAt: "2026-08-04T01:00:00Z",
        },
        {
          id: "te-3",
          userId: "user-2",
          category: "Admin",
          hours: "not-a-number",
          billable: false,
          description: null,
          startedAt: "2026-08-04T02:00:00Z",
        },
      ],
    });

    // NotesSection
    const notePosts = stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Notes" />);
    expect(
      await screen.findByText("Staging credentials verified."),
    ).toBeInTheDocument();
    expect(screen.getByText('{"count":2}')).toBeInTheDocument();
    const noteForm = screen
      .getByRole("button", { name: "Save entry" })
      .closest("form")!;
    fireEvent.change(within(noteForm).getByLabelText("Title"), {
      target: { value: "Day 2 progress" },
    });
    fireEvent.change(within(noteForm).getByLabelText("Content"), {
      target: { value: "Completed OAuth flow testing." },
    });
    fireEvent.click(within(noteForm).getByLabelText("Customer API"));
    fireEvent.submit(noteForm);
    await waitFor(() => expect(notePosts).toHaveLength(1));
    expect(notePosts[0].url).toBe(
      `/api/app/engagements/engagements/${engagementId}/create-workspace-note`,
    );
    expect(notePosts[0].body).toMatchObject({
      title: "Day 2 progress",
      body: "Completed OAuth flow testing.",
      assetIds: "asset-1",
    });

    // Without canApproveFindings, author can edit/remove team note but not client-visible note.
    expect(
      screen.queryByRole("button", { name: "Edit Kick-off summary" }),
    ).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Edit Raw metadata" }));
    const noteEditForm = screen.getByRole("form", {
      name: "Edit Raw metadata",
    });
    fireEvent.change(within(noteEditForm).getByLabelText("Title"), {
      target: { value: "Refined metadata" },
    });
    fireEvent.submit(noteEditForm);
    await waitFor(() => expect(notePosts).toHaveLength(2));
    expect(notePosts[1]).toMatchObject({
      url: `/api/app/engagements/engagements/${engagementId}/update-workspace-note`,
      body: {
        noteId: "note-2",
        title: "Refined metadata",
        kind: "note",
        visibility: "team",
      },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Remove Raw metadata" }),
    );
    const noteDeleteDialog = await screen.findByRole("dialog", {
      name: "Remove note?",
    });
    fireEvent.click(
      within(noteDeleteDialog).getByRole("button", { name: "Remove note" }),
    );
    await waitFor(() => expect(notePosts).toHaveLength(3));
    expect(notePosts[2]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/delete-workspace-note`,
      body: { noteId: "note-2" },
    });

    // TimelineSection
    cleanup();
    const timelinePosts = stubWorkspaceApi({
      ...workspace,
      canApproveFindings: true,
    });
    mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
    expect(
      await screen.findByRole("img", {
        name: "Attack chain by ATT&CK technique",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("curl -i https://api.example.test/token"),
    ).toBeInTheDocument();
    // The section count and the attack chain node.
    expect(screen.getAllByText("1 event")).toHaveLength(2);

    const tlForm = screen
      .getByRole("button", { name: "Add event" })
      .closest("form")!;
    fireEvent.change(within(tlForm).getByLabelText("Occurred at"), {
      target: { value: "2026-08-05T10:30" },
    });
    fireEvent.change(within(tlForm).getByLabelText("Phase"), {
      target: { value: "Discovery" },
    });
    fireEvent.change(within(tlForm).getByLabelText("Description"), {
      target: { value: "Enumerated OpenAPI documentation." },
    });
    fireEvent.change(within(tlForm).getByLabelText("ATT&CK IDs"), {
      target: { value: "T1595" },
    });
    fireEvent.click(within(tlForm).getByLabelText("Client visible"));
    fireEvent.submit(tlForm);
    await waitFor(() => expect(timelinePosts).toHaveLength(1));
    expect(timelinePosts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/create-timeline-entry`,
      body: {
        occurredAt: "2026-08-05T10:30",
        endedAt: "",
        phase: "Discovery",
        description: "Enumerated OpenAPI documentation.",
        operator: "",
        sourceHost: "",
        destinationHost: "",
        tool: "",
        commands: "",
        commandOutput: "",
        attackMappings: "T1595",
        detectionStatus: "",
        timeToDetectSeconds: "",
        detectionNotes: "",
        clientVisible: "on",
      },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Remove Initial access event" }),
    );
    const tlDeleteDialog = await screen.findByRole("dialog", {
      name: "Remove timeline event?",
    });
    fireEvent.click(
      within(tlDeleteDialog).getByRole("button", { name: "Remove event" }),
    );
    await waitFor(() => expect(timelinePosts).toHaveLength(2));
    expect(timelinePosts[1]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/delete-timeline-entry`,
      body: { entryId: "tl-1" },
    });

    // TasksSection
    cleanup();
    const taskPosts = stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Tasks" />);
    expect(
      await screen.findByText("Retest token validation"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        `Assigned to Casey Lee · Due ${formatDateTime("2026-08-12T04:00:00Z", baseProps.timeZone)}`,
      ),
    ).toBeInTheDocument();
    expect(screen.getAllByText("Unassigned").length).toBeGreaterThanOrEqual(2);
    // Filter tasks without colliding with Add task form labels or Status selects.
    expect(screen.getByLabelText("Title")).toHaveAttribute("name", "title");
    expect(screen.getByLabelText("Priority")).toHaveAttribute(
      "name",
      "priority",
    );
    expect(screen.getByLabelText("Assignee")).toHaveAttribute(
      "name",
      "assigneeId",
    );
    fireEvent.change(screen.getByLabelText("Workflow state"), {
      target: { value: "open" },
    });
    expect(screen.getByText("Showing 1 of 2 tasks")).toBeInTheDocument();
    expect(screen.queryByText("Verify logout revocation")).toBeNull();
    fireEvent.change(screen.getByLabelText("Owner filter"), {
      target: { value: "unassigned" },
    });
    expect(
      screen.getByText("No tasks match the active filter."),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("Verify logout revocation")).toBeInTheDocument();
    const statusSelects = screen.getAllByLabelText("Status");
    expect(statusSelects[0]).toHaveValue("in_progress");
    expect(statusSelects[1]).toHaveValue("cancelled");
    fireEvent.change(statusSelects[0], { target: { value: "cancelled" } });
    await waitFor(() => expect(taskPosts).toHaveLength(1));
    expect(taskPosts[0]).toEqual({
      url: "/api/app/engagements/update-task-status",
      body: { taskId: "task-1", status: "cancelled" },
    });
    const taskForm = screen
      .getByRole("button", { name: "Create task" })
      .closest("form")!;
    fireEvent.change(within(taskForm).getByLabelText("Title"), {
      target: { value: "Draft executive summary" },
    });
    fireEvent.change(within(taskForm).getByLabelText("Priority"), {
      target: { value: "high" },
    });
    fireEvent.change(within(taskForm).getByLabelText("Assignee"), {
      target: { value: "user-1" },
    });
    fireEvent.submit(taskForm);
    await waitFor(() => expect(taskPosts).toHaveLength(2));
    expect(taskPosts[1].url).toBe(
      `/api/app/engagements/engagements/${engagementId}/create-workspace-task`,
    );
    expect(taskPosts[1].body).toMatchObject({
      title: "Draft executive summary",
      priority: "high",
      assigneeId: "user-1",
    });

    // Inline task edit opens on demand, pre-fills values, and submits update-workspace-task.
    fireEvent.click(
      screen.getByRole("button", { name: "Edit Retest token validation" }),
    );
    const editTaskForm = screen.getByRole("form", {
      name: "Edit Retest token validation",
    });
    expect(within(editTaskForm).getByLabelText("Due")).toHaveValue(
      "2026-08-12T14:00",
    );
    fireEvent.change(within(editTaskForm).getByLabelText("Title"), {
      target: { value: "Retest JWT audience validation" },
    });
    fireEvent.change(within(editTaskForm).getByLabelText("Priority"), {
      target: { value: "high" },
    });
    fireEvent.submit(editTaskForm);
    await waitFor(() => expect(taskPosts).toHaveLength(3));
    expect(taskPosts[2]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/update-workspace-task`,
      body: {
        taskId: "task-1",
        title: "Retest JWT audience validation",
        priority: "high",
        assigneeId: "user-1",
        dueAt: "2026-08-12T14:00",
        description: "Verify audience claim checks.",
      },
    });

    // TimeSection
    cleanup();
    const timePosts = stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Time Tracking" />);
    expect(await screen.findByText("4.75 hours")).toBeInTheDocument();
    const summary = screen.getByLabelText("Time summary");
    expect(within(summary).getByText("4.75h")).toBeInTheDocument();
    expect(within(summary).getByText("3.50h")).toBeInTheDocument();
    expect(within(summary).getByText("1.25h")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Download CSV" }).getAttribute("href"),
    ).toMatch(/^\/api\/app\/engagements\/engagements\/[^/]+\/time\.csv$/);
    expect(screen.getByText("3.5h · billable")).toBeInTheDocument();
    expect(screen.getByText("1.25h · non-billable")).toBeInTheDocument();
    expect(screen.getAllByText(/No description/)).toHaveLength(2);
    // Author can remove their own entry, but not another user's entry without canEditEngagement.
    expect(
      screen.getByRole("button", { name: "Remove Testing entry" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Remove Reporting entry" }),
    ).toBeNull();

    const timeForm = screen
      .getByRole("button", { name: "Log time" })
      .closest("form")!;
    fireEvent.change(within(timeForm).getByLabelText("Category"), {
      target: { value: "Review" },
    });
    fireEvent.change(within(timeForm).getByLabelText("Hours"), {
      target: { value: "2.0" },
    });
    fireEvent.change(within(timeForm).getByLabelText("Started at"), {
      target: { value: "2026-08-05T14:00" },
    });
    fireEvent.change(within(timeForm).getByLabelText("Description"), {
      target: { value: "Peer review of findings" },
    });
    fireEvent.submit(timeForm);
    await waitFor(() => expect(timePosts).toHaveLength(1));
    expect(timePosts[0]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/log-workspace-time`,
      body: {
        category: "Review",
        hours: "2.0",
        startedAt: "2026-08-05T14:00",
        description: "Peer review of findings",
        billable: "on",
      },
    });

    // Confirm removing the author's own time entry.
    fireEvent.click(
      screen.getByRole("button", { name: "Remove Testing entry" }),
    );
    const deleteDialog = await screen.findByRole("dialog", {
      name: "Remove time entry?",
    });
    fireEvent.click(
      within(deleteDialog).getByRole("button", { name: "Remove entry" }),
    );
    await waitFor(() => expect(timePosts).toHaveLength(2));
    expect(timePosts[1]).toEqual({
      url: `/api/app/engagements/engagements/${engagementId}/delete-time-entry`,
      body: { entryId: "te-1" },
    });

    // Engagement editors can remove entries logged by other consultants too.
    cleanup();
    stubWorkspaceApi({ ...workspace, canEditEngagement: true });
    mount(<EngagementWorkspaceSection {...baseProps} title="Time Tracking" />);
    expect(
      await screen.findByRole("button", { name: "Remove Reporting entry" }),
    ).toBeInTheDocument();
  });

  it("displays asset environment/owner metadata, timeline client-visible badges, and filters across Assets, Notes, and Timeline", async () => {
    const workspace = sampleWorkspace({
      assets: [
        {
          id: "a1",
          name: "Customer API",
          type: "API",
          identifier: "api.example.test",
          environment: "Production",
          owner: "Platform Team",
          criticality: "critical",
        },
        {
          id: "a2",
          name: "Marketing Blog",
          type: "Web application",
          identifier: "blog.example.test",
          environment: "Staging",
          owner: null,
          criticality: "low",
        },
      ],
      notes: [
        {
          id: "n1",
          title: "OAuth token replay",
          kind: "testing_journal",
          visibility: "client",
          content: { text: "Verified token revocation window." },
        },
        {
          id: "n2",
          title: "Internal recon scratchpad",
          kind: "note",
          visibility: "private",
          content: { text: "Checked subdomain enumeration." },
        },
      ],
      timeline: [
        {
          id: "t1",
          occurredAt: "2026-08-03T02:00:00Z",
          phase: "Initial access",
          description: "Verified SSO redirect handling.",
          commands: "curl -i https://api.example.test/sso",
          attackMappings: ["T1190"],
          clientVisible: true,
        },
        {
          id: "t2",
          occurredAt: "2026-08-03T03:00:00Z",
          phase: "Reconnaissance",
          description: "Internal port sweep.",
          commands: "nmap -sV 10.0.0.5",
          attackMappings: ["T1595"],
          clientVisible: false,
        },
      ],
    });

    // Assets metadata + filtering (without colliding with form field labels)
    stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Assets" />);
    expect(
      await screen.findByText("Production · Owner: Platform Team"),
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/Criticality/i)).toHaveAttribute(
      "name",
      "criticality",
    );
    fireEvent.change(screen.getByLabelText("Risk level"), {
      target: { value: "critical" },
    });
    expect(screen.getByText("Showing 1 of 2 assets")).toBeInTheDocument();
    expect(screen.queryByText("Marketing Blog")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("Marketing Blog")).toBeInTheDocument();

    // Notes filtering (without colliding with Type/Visibility form labels)
    cleanup();
    stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Notes" />);
    expect(await screen.findByText("OAuth token replay")).toBeInTheDocument();
    expect(screen.getByLabelText(/Type/i)).toHaveAttribute("name", "kind");
    expect(screen.getByLabelText(/Visibility/i)).toHaveAttribute(
      "name",
      "visibility",
    );
    fireEvent.change(screen.getByLabelText("Audience"), {
      target: { value: "private" },
    });
    expect(screen.getByText("Showing 1 of 2 entries")).toBeInTheDocument();
    expect(screen.queryByText("OAuth token replay")).toBeNull();
    expect(screen.getByText("Internal recon scratchpad")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("OAuth token replay")).toBeInTheDocument();

    // Timeline client-visible badge + ATT&CK/audience filtering
    cleanup();
    stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
    expect(await screen.findByText("client visible")).toBeInTheDocument();
    expect(screen.getByLabelText(/Client visible/i)).toHaveAttribute(
      "name",
      "clientVisible",
    );
    fireEvent.change(screen.getByLabelText("Audience"), {
      target: { value: "internal" },
    });
    expect(screen.getByText("Showing 1 of 2 events")).toBeInTheDocument();
    expect(screen.queryByText("Verified SSO redirect handling.")).toBeNull();
    expect(screen.getByText("Internal port sweep.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search timeline"), {
      target: { value: "T1190" },
    });
    expect(
      screen.getByText("No timeline events match the active filter."),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(
      screen.getByText("Verified SSO redirect handling."),
    ).toBeInTheDocument();
  });

  it("gates Scope, Rules of Engagement, and Methodology controls on canManageScope, canEditEngagement, and archived status", async () => {
    const methodologyPayload = {
      runbooks: [
        {
          id: "erb-1",
          templateName: "Web App Baseline",
          templateVersion: 1,
          status: "in_progress",
          steps: [
            {
              id: "step-1",
              position: 1,
              title: "Check auth headers",
              objective: "Verify session hardening",
              procedure: "Inspect Set-Cookie attributes.",
              expectedEvidence: "HTTP response capture",
              status: "not_started",
              notes: null,
              findingId: null,
              evidenceId: null,
              taskId: null,
            },
          ],
        },
      ],
      templates: [
        {
          id: "rt-1",
          name: "Web App Baseline",
          version: 1,
          status: "published",
          steps: [
            { id: "ts-1", position: 1, title: "Step 1", procedure: "Do 1" },
          ],
        },
      ],
      links: { findings: [], evidence: [], tasks: [] },
    };

    // Consultant: canManageScope=true, canEditEngagement=false
    const consultantWs = sampleWorkspace({
      canManageScope: true,
      canEditEngagement: false,
      currentScope: {
        id: "sv-1",
        version: 1,
        status: "draft",
        changeSummary: "Initial",
        createdBy: "user-1",
      },
      currentScopeItems: [
        {
          id: "si-1",
          name: "Customer API",
          type: "API",
          value: "https://api.example.test",
          scopeStatus: "in_scope",
          exclusionReason: null,
          testingRestrictions: null,
        },
      ],
      rules: [
        {
          id: "r-1",
          version: 1,
          approvedAt: null,
          permittedTestTimes: "Business hours",
          sourceIpAddresses: ["203.0.113.10"],
          approvedTooling: ["Burp"],
          prohibitedTechniques: ["DoS"],
          stopTestingProcedure: "Call SOC",
          escalationProcedure: "Email CISO",
        },
      ],
    });

    stubWorkspaceApi(consultantWs, { methodology: methodologyPayload });
    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);
    expect(await screen.findByText("Add scope item")).toBeInTheDocument();
    expect(screen.getByText("Edit item")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve scope" })).toBeNull();

    cleanup();
    stubWorkspaceApi(consultantWs, { methodology: methodologyPayload });
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("Business hours")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve rules" })).toBeNull();

    cleanup();
    stubWorkspaceApi(consultantWs, { methodology: methodologyPayload });
    mount(<EngagementWorkspaceSection {...baseProps} title="Methodology" />);
    expect(await screen.findByText("Web App Baseline")).toBeInTheDocument();
    expect(screen.queryByText("Apply published runbook")).toBeNull();
    expect(screen.getByText("Update execution record")).toBeInTheDocument();

    // Read-only reviewer: canManageScope=false, canEditEngagement=false
    const viewerWs = sampleWorkspace({
      canManageScope: false,
      canEditEngagement: false,
      currentScope: consultantWs.currentScope,
      currentScopeItems: consultantWs.currentScopeItems,
      rules: [
        {
          ...consultantWs.rules[0],
          approvedAt: "2026-08-01T00:00:00Z",
        },
      ],
    });

    cleanup();
    stubWorkspaceApi(viewerWs, { methodology: methodologyPayload });
    mount(<EngagementWorkspaceSection {...baseProps} title="Scope" />);
    expect(await screen.findByText("Customer API")).toBeInTheDocument();
    expect(screen.queryByText("Add scope item")).toBeNull();
    expect(screen.queryByText("Edit item")).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve scope" })).toBeNull();

    cleanup();
    stubWorkspaceApi(viewerWs, { methodology: methodologyPayload });
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("Business hours")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Acknowledge rules" }),
    ).toBeNull();
    expect(screen.queryByText("Create new version")).toBeNull();

    cleanup();
    stubWorkspaceApi(viewerWs, { methodology: methodologyPayload });
    mount(<EngagementWorkspaceSection {...baseProps} title="Methodology" />);
    expect(await screen.findByText("Web App Baseline")).toBeInTheDocument();
    expect(screen.queryByText("Apply published runbook")).toBeNull();
    expect(screen.queryByText("Update execution record")).toBeNull();

    // Archived engagement: hides write/approve controls even when flags are true
    const archivedWs = sampleWorkspace({
      engagement: sampleEngagement({
        status: "archived",
        archivedAt: "2026-09-01T00:00:00Z",
      }),
      canManageScope: true,
      canEditEngagement: true,
      rules: [
        {
          ...consultantWs.rules[0],
          approvedAt: "2026-08-01T00:00:00Z",
        },
      ],
      ruleAcknowledgements: [
        {
          rulesId: "r-1",
          userId: baseProps.userId,
        },
      ],
    });

    cleanup();
    stubWorkspaceApi(archivedWs, { methodology: methodologyPayload });
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("Acknowledged")).toBeInTheDocument();
    expect(screen.queryByText("Create new version")).toBeNull();

    cleanup();
    stubWorkspaceApi(archivedWs, { methodology: methodologyPayload });
    mount(<EngagementWorkspaceSection {...baseProps} title="Methodology" />);
    expect(await screen.findByText("Web App Baseline")).toBeInTheDocument();
    expect(screen.queryByText("Apply published runbook")).toBeNull();
    expect(screen.queryByText("Update execution record")).toBeNull();
  });

  it("hides Acknowledge rules for non-assigned managers, gates TaskStatusSelect by role/assignee, and preserves former task assignees on edit", async () => {
    const nonMemberAdminWs = sampleWorkspace({
      canManageScope: true,
      canEditEngagement: true,
      members: [
        {
          id: "m-other",
          userId: "user-other",
          role: "consultant",
          name: "Assigned Tester",
          email: "assigned@example.test",
        },
      ],
      rules: [
        {
          id: "r-approved",
          version: 1,
          permittedTestTimes: "Business hours",
          sourceIpAddresses: [],
          approvedTooling: [],
          prohibitedTechniques: [],
          stopTestingProcedure: null,
          escalationProcedure: null,
          approvedAt: "2026-08-01T00:00:00Z",
        },
      ],
      ruleAcknowledgements: [],
    });
    stubWorkspaceApi(nonMemberAdminWs);
    mount(
      <EngagementWorkspaceSection {...baseProps} title="Rules of Engagement" />,
    );
    expect(await screen.findByText("Business hours")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Acknowledge rules" }),
    ).toBeNull();

    cleanup();
    const readOnlyTasksWs = sampleWorkspace({
      canManageScope: false,
      canEditEngagement: false,
      members: [
        {
          id: "m-self",
          userId: baseProps.userId,
          role: "read_only",
          name: "Self Viewer",
          email: "self@example.test",
        },
        {
          id: "m-other",
          userId: "user-other",
          role: "consultant",
          name: "Other Tester",
          email: "other@example.test",
        },
      ],
      tasks: [
        {
          id: "t-other",
          engagementId: baseProps.engagementId,
          title: "Someone else task",
          description: null,
          status: "todo",
          priority: "normal",
          assigneeId: "user-other",
          dueAt: null,
        },
        {
          id: "t-mine",
          engagementId: baseProps.engagementId,
          title: "My assigned task",
          description: null,
          status: "in_progress",
          priority: "high",
          assigneeId: baseProps.userId,
          dueAt: null,
        },
      ],
    });
    stubWorkspaceApi(readOnlyTasksWs);
    mount(<EngagementWorkspaceSection {...baseProps} title="Tasks" />);
    const otherRow = (await screen.findByText("Someone else task")).closest(
      "article",
    )!;
    expect(within(otherRow).queryByLabelText("Status")).toBeNull();
    const myRow = screen.getByText("My assigned task").closest("article")!;
    expect(within(myRow).getByLabelText("Status")).toBeInTheDocument();

    cleanup();
    const formerAssigneeWs = sampleWorkspace({
      canManageScope: true,
      members: [
        {
          id: "m-current",
          userId: "user-current",
          role: "consultant",
          name: "Current Tester",
          email: "current@example.test",
        },
      ],
      availableMembers: [
        {
          userId: "user-former",
          name: "Alice Former",
          email: "alice@example.test",
          role: "consultant",
        },
      ],
      tasks: [
        {
          id: "t-former",
          engagementId: baseProps.engagementId,
          title: "Legacy task",
          description: null,
          status: "todo",
          priority: "normal",
          assigneeId: "user-former",
          dueAt: null,
        },
      ],
    });
    stubWorkspaceApi(formerAssigneeWs);
    mount(<EngagementWorkspaceSection {...baseProps} title="Tasks" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit Legacy task" }),
    );
    const editForm = screen.getByRole("form", { name: "Edit Legacy task" });
    const assigneeSelect = within(editForm).getByLabelText(
      "Assignee",
    ) as HTMLSelectElement;
    expect(assigneeSelect).toHaveValue("user-former");
    expect(
      within(assigneeSelect).getByRole("option", {
        name: "Alice Former (former member)",
      }),
    ).toBeInTheDocument();
  });

  it("renders red-team oplog pills, flags unlisted RoE sources, and filters timeline by detection status", async () => {
    const oplogWs = sampleWorkspace({
      canManageScope: true,
      rules: [
        {
          id: "r-approved",
          version: 1,
          approvedAt: "2026-08-01T00:00:00Z",
          permittedTestTimes: "Business hours",
          sourceIpAddresses: ["203.0.113.10"],
          approvedTooling: ["impacket"],
          prohibitedTechniques: [],
          stopTestingProcedure: null,
          escalationProcedure: null,
        },
      ],
      timeline: [
        {
          id: "tl-1",
          occurredAt: "2026-08-03T02:00:00Z",
          endedAt: "2026-08-03T02:05:00Z",
          phase: "Lateral Movement",
          description: "Kerberoasted SQL service account.",
          operator: "alice.red",
          sourceHost: "203.0.113.10",
          destinationHost: "dc01.corp.internal",
          tool: "impacket-GetUserSPNs",
          commands: "impacket-GetUserSPNs corp.internal/svc -request",
          commandOutput: "$krb5tgs$23$*svc_sql$",
          attackMappings: ["T1558.003"],
          detectionStatus: "alerted",
          detectionNotes: "SIEM Event 4769 fired.",
          timeToDetectSeconds: 45,
          clientVisible: false,
          consultantId: baseProps.userId,
        },
        {
          id: "tl-2",
          occurredAt: "2026-08-03T03:00:00Z",
          phase: "Exfiltration",
          description: "DNS beacon from unapproved egress node.",
          operator: "bob.red",
          sourceHost: "198.51.100.99",
          destinationHost: "c2.example.test",
          tool: "Sliver",
          commands: null,
          attackMappings: ["T1048"],
          detectionStatus: "missed",
          clientVisible: false,
          consultantId: baseProps.userId,
          rulesCheck: {
            result: "outside",
            rulesVersion: 1,
            source: "unlisted",
            sourceReason: "Not in the listed sources: 203.0.113.10.",
            time: "not_checked",
            timeReason: "The permitted times could not be read.",
          },
        },
      ],
    });
    stubWorkspaceApi(oplogWs);
    mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);

    expect(
      await screen.findByText("Kerberoasted SQL service account."),
    ).toBeInTheDocument();
    expect(screen.getByText(/ · alice\.red$/)).toBeInTheDocument();
    expect(
      screen.getByText(
        "tool: impacket-GetUserSPNs · 203.0.113.10 -> dc01.corp.internal",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("alerted (45s)")).toBeInTheDocument();
    expect(screen.getByText("missed")).toBeInTheDocument();
    // Only the entry the server found outside the listed sources is flagged.
    expect(screen.getAllByText("unlisted RoE source")).toHaveLength(1);
    expect(screen.getByText("$krb5tgs$23$*svc_sql$")).toBeInTheDocument();
    expect(screen.getByText("SIEM Event 4769 fired.")).toBeInTheDocument();

    // Detection filter narrows to missed events only.
    fireEvent.change(screen.getByLabelText("Detection"), {
      target: { value: "missed" },
    });
    expect(screen.getByText("Showing 1 of 2 events")).toBeInTheDocument();
    expect(screen.queryByText("Kerberoasted SQL service account.")).toBeNull();
    expect(
      screen.getByText("DNS beacon from unapproved egress node."),
    ).toBeInTheDocument();

    // Reset restores both events, and oplog form inputs exist inside the collapsible details.
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(
      screen.getByText("Kerberoasted SQL service account."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Red-team oplog and detection details"),
    ).toBeInTheDocument();

    // Download oplog CSV link points to the engagement CSV endpoint.
    expect(
      screen.getByRole("link", { name: "Download oplog CSV" }),
    ).toHaveAttribute(
      "href",
      `/api/app/engagements/engagements/${engagementId}/oplog.csv`,
    );

    // Import oplog CSV form posts pasted CSV and renders the returned summary.
    const importPosts = stubWorkspaceApi(oplogWs, {
      postBody: {
        ok: true,
        data: { imported: 2, skipped: 0, format: "ghostwriter" },
      },
    });
    cleanup();
    mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
    expect(
      await screen.findByText("Kerberoasted SQL service account."),
    ).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Oplog CSV content"), {
      target: {
        value:
          "start_date,source_ip,dest_ip,tool,description\n2026-08-03 02:00:00Z,203.0.113.10,dc01,Sliver,Beacon",
      },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Import oplog CSV" }).closest("form")!,
    );
    await waitFor(() => expect(importPosts).toHaveLength(1));
    expect(importPosts[0]!.url).toBe(
      `/api/app/engagements/engagements/${engagementId}/import-oplog`,
    );
    expect(
      await screen.findByText("Imported 2 events (ghostwriter format)."),
    ).toBeInTheDocument();
  });

  describe("operation log", () => {
    const check = (
      result: "outside" | "not_checked" | "within",
      time: "within" | "outside" | "not_checked",
    ) => ({
      result,
      rulesVersion: 2,
      source: "listed" as const,
      sourceReason: "Within 203.0.113.0/28.",
      time,
      timeReason: "Permitted times: “Mon-Fri 09:00-17:00 AEST”.",
    });
    const entry = (id: string, extra: object) => ({
      id,
      occurredAt: "2026-08-03T02:00:00Z",
      phase: `Phase ${id}`,
      description: `Description ${id}`,
      commands: null,
      attackMappings: [],
      clientVisible: false,
      consultantId: baseProps.userId,
      version: 3,
      operator: "alice",
      sourceHost: "203.0.113.5",
      destinationHost: "dc01",
      tool: "nmap",
      evidence: [],
      unavailableEvidence: 0,
      rulesCheck: check("within", "within"),
      ...extra,
    });
    const logWorkspace = (extra: object = {}) =>
      sampleWorkspace({
        canManageScope: true,
        canApproveFindings: true,
        evidenceOptions: [
          { id: "ev-1", label: "session.mp4" },
          { id: "ev-2", label: "screen.png" },
        ],
        timeline: [
          entry("one", {
            evidence: [
              { id: "ev-1", filename: "session.mp4", mediaType: "video/mp4" },
            ],
            unavailableEvidence: 2,
          }),
          entry("two", {
            operator: "Bob",
            tool: "Sliver",
            rulesCheck: { ...check("outside", "outside"), approvedLater: true },
          }),
          entry("three", {
            operator: "ALICE",
            destinationHost: null,
            rulesCheck: check("not_checked", "not_checked"),
          }),
        ],
        ...extra,
      });
    const choose = (label: string, value: string) =>
      fireEvent.change(screen.getByLabelText(label), { target: { value } });

    it("narrows by operator, hosts and tool together with search", async () => {
      stubWorkspaceApi(logWorkspace());
      mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
      await screen.findByText("Description one");
      expect(
        within(screen.getByLabelText("Operator", { selector: "select" }))
          .getAllByRole("option")
          .map((option) => option.textContent),
      ).toEqual(["All", "ALICE", "Bob"]);
      fireEvent.change(
        screen.getByLabelText("Operator", { selector: "select" }),
        { target: { value: "ALICE" } },
      );
      expect(screen.getByText("Showing 2 of 3 events")).toBeInTheDocument();
      choose("Destination host", "dc01");
      expect(screen.getByText("Showing 1 of 3 events")).toBeInTheDocument();
      choose("Destination host", "__none__");
      expect(screen.getByText("Description three")).toBeInTheDocument();
      expect(screen.queryByText("Description one")).toBeNull();
      choose("Search timeline", "Description one");
      expect(
        screen.getByText("No timeline events match the active filter."),
      ).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Reset" }));
      choose("Detection", "__none__");
      expect(screen.getByText("Showing 3 of 3 events")).toBeInTheDocument();
      choose("Detection", "missed");
      expect(
        screen.getByText("No timeline events match the active filter."),
      ).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Reset" }));
      choose("Tool used", "Sliver");
      expect(screen.getByText("Showing 1 of 3 events")).toBeInTheDocument();
      expect(screen.getByText("Description two")).toBeInTheDocument();
    });

    it("shows linked files and sends the links and the opened version with a correction", async () => {
      const posts = stubWorkspaceApi(logWorkspace());
      mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
      expect(
        await screen.findByRole("link", { name: "session.mp4" }),
      ).toHaveAttribute("href", "/api/v1/evidence/ev-1/preview");
      expect(
        screen.getByText("2 linked files not available to you"),
      ).toBeInTheDocument();
      fireEvent.click(
        screen.getByRole("button", { name: "Edit Phase one event" }),
      );
      const form = screen.getByRole("form", { name: "Edit Phase one event" });
      expect(
        within(form).getByRole("checkbox", { name: "session.mp4" }),
      ).toBeChecked();
      expect(
        within(form).getByText(
          "2 other linked files you can't open will stay linked.",
        ),
      ).toBeInTheDocument();
      fireEvent.click(
        within(form).getByRole("checkbox", { name: "session.mp4" }),
      );
      fireEvent.submit(form);
      await waitFor(() => expect(posts).toHaveLength(1));
      const body = posts[0]!.body as Record<string, unknown>;
      expect(body).toMatchObject({ evidenceLinks: "1", expectedVersion: "3" });
      expect(body).not.toHaveProperty("evidenceIds");
    });

    it("lists what is outside the rules and what could not be checked", async () => {
      stubWorkspaceApi(logWorkspace());
      mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
      const draft = (await screen.findAllByLabelText("Description"))[0]!;
      fireEvent.change(draft, { target: { value: "Half written" } });
      fireEvent.click(screen.getByRole("button", { name: "Deconfliction" }));
      expect(
        screen.getByText(
          "Rules of engagement version 2, approved after this activity",
        ),
      ).toBeVisible();
      expect(screen.getByText("1 outside the rules")).toBeVisible();
      expect(screen.getByText("1 not checked")).toBeVisible();
      expect(screen.getByText("1 within the rules")).toBeVisible();
      expect(
        screen
          .getAllByRole("heading", { level: 3 })
          .map((heading) => heading.textContent)
          .filter((text) => text?.startsWith("Phase")),
      ).toEqual(["Phase two", "Phase three"]);
      expect(screen.getAllByText(/Mon-Fri 09:00-17:00 AEST/)[0]).toBeVisible();
      expect(
        screen.getByRole("link", { name: "Download deconfliction CSV" }),
      ).toHaveAttribute(
        "href",
        `/api/app/engagements/engagements/${engagementId}/deconfliction.csv`,
      );
      fireEvent.click(screen.getByRole("button", { name: "Log" }));
      expect(draft).toHaveValue("Half written");
    });

    it("opens the detection view and keeps a half-written entry", async () => {
      stubWorkspaceApi(logWorkspace());
      mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
      const draft = (await screen.findAllByLabelText("Description"))[0]!;
      fireEvent.change(draft, { target: { value: "Half written" } });
      fireEvent.click(screen.getByRole("button", { name: "Detection" }));
      expect(screen.getByRole("button", { name: "Detection" })).toHaveAttribute(
        "aria-pressed",
        "true",
      );
      expect(screen.getByText(/detection figures did not load/)).toBeVisible();
      expect(draft).not.toBeVisible();
      fireEvent.click(screen.getByRole("button", { name: "Log" }));
      expect(draft).toHaveValue("Half written");
    });

    it("does not call an entry compared when the server sent no result", async () => {
      stubWorkspaceApi(
        logWorkspace({ timeline: [entry("old", { rulesCheck: undefined })] }),
      );
      mount(<EngagementWorkspaceSection {...baseProps} title="Timeline" />);
      fireEvent.click(
        await screen.findByRole("button", { name: "Deconfliction" }),
      );
      expect(screen.getByText("1 not checked")).toBeVisible();
      expect(screen.getByText("0 within the rules")).toBeVisible();
    });
  });

  it("names a departed assignee on their tasks and in the owner filter", async () => {
    const workspace = sampleWorkspace({
      formerMembers: [{ userId: "gone-1", name: "Sam Tester" }],
    });
    workspace.tasks = [
      { ...workspace.tasks[0], assigneeId: "gone-1", dueAt: null },
    ];
    stubWorkspaceApi(workspace);
    mount(<EngagementWorkspaceSection {...baseProps} title="Tasks" />);
    expect(
      await screen.findByText(/Assigned to Sam Tester \(former member\)/),
    ).toBeVisible();
    expect(
      within(screen.getByLabelText("Owner filter")).getByRole("option", {
        name: "Sam Tester (former member)",
      }),
    ).toBeInTheDocument();
  });
});
