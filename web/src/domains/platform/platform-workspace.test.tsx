import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import type { ReactNode } from "react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { browserNavigation } from "@/lib/api";
import { SessionProvider, type AppSession } from "@/lib/session";
import { TimeRollupTable } from "./analytics-charts";
import AnalyticsPage, { analyticsClientHref } from "./analytics-page";
import AuditPage from "./audit-page";
import DashboardPage from "./dashboard-page";
import LandingPage from "./landing-page";
import PreferencesPage from "./preferences-page";
import SettingsPage, { ScimDomainsForm, ScimTokenForm } from "./settings-page";
import { AppShell } from "./shells";
import { EngagementAuditSection } from "./workspace";

class MemoryStorage implements Storage {
  private items = new Map<string, string>();
  get length() {
    return this.items.size;
  }
  clear() {
    this.items.clear();
  }
  getItem(key: string) {
    return this.items.get(key) ?? null;
  }
  key(index: number) {
    return [...this.items.keys()][index] ?? null;
  }
  removeItem(key: string) {
    this.items.delete(key);
  }
  setItem(key: string, value: string) {
    this.items.set(key, String(value));
  }
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderRoute(
  path: string,
  element: ReactNode,
  initial = path,
  session?: AppSession,
) {
  const router = createMemoryRouter(
    [
      {
        path: "*",
        element: session ? (
          <SessionProvider value={session}>{element}</SessionProvider>
        ) : (
          element
        ),
        errorElement: <p>Route error</p>,
      },
    ],
    { initialEntries: [initial] },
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

function makeSession(isClient: boolean): AppSession {
  return {
    user: {
      id: "u-1",
      name: "Jordan Taylor",
      email: "jordan@example.invalid",
      emailVerified: true,
      image: null,
      timeZone: "Australia/Sydney",
      twoFactorEnabled: true,
      role: null,
    },
    session: { id: "s-1", expiresAt: "", createdAt: "" },
    organisation: {
      organisationId: "org-1",
      slug: "harbour-sec",
      name: "Harbour Security",
      role: isClient ? "client_user" : "organisation_owner",
      timeZone: "Australia/Sydney",
    },
    isClient,
    mfa: { inScope: false, satisfied: true, blocked: false },
  };
}

function makeAnalyticsPayload(overrides: Record<string, unknown> = {}) {
  return {
    filters: {
      period: "90",
      severity: "all",
      status: "open",
    },
    clientOptions: [{ id: "c-1", name: "Harbour Bank" }],
    summary: { total: 0, highRisk: 0, pastDue: 0, remediated: 0 },
    severityCounts: [],
    statusCounts: [],
    workflowCounts: [],
    ageBands: [{ key: "0_29", label: "0-29 days", value: 0 }],
    monthlyCounts: [],
    metrics: {
      meanRemediationDays: null,
      retestPassRate: null,
      retestTotal: 0,
      slaOverdue: 0,
      topCwes: [],
    },
    timeByUser: [],
    timeByEngagement: [],
    clients: [],
    findings: [],
    views: [],
    slaPolicies: [],
    canManageSla: true,
    ...overrides,
  };
}

type SettingsFixture = {
  organisationName: string;
  userId: string;
  grantableRoles: string[];
  members: Array<{
    userId: string;
    name: string;
    email: string;
    role: string;
    activeSessions: number;
  }>;
  pendingInvitations: Array<{
    id: string;
    email: string;
    role: string;
    expiresAtLabel: string;
  }>;
  retentionPreview: Array<{
    id: string;
    filename: string;
    retentionUntilLabel: string;
  }>;
  retentionBytesLabel: string;
  activeHolds: Array<{ id: string; reason: string; filename: string }>;
  dataRegion: string;
  mfaMode: string | null;
  mfaGracePeriodDays: number | null;
  jira: {
    configured: boolean;
    defaultEnabled?: boolean;
    defaultBaseUrl?: string;
    defaultEmail?: string;
    defaultProjectKey?: string;
    defaultIssueType?: string;
  };
  scimDomains: Array<{
    domain: string;
    verified: boolean;
    txtName: string;
    txtValue: string;
  }>;
  saml: {
    entityId: string;
    acsUrl: string;
    metadataUrl: string;
    loginUrl: string;
  };
  sso: {
    protocol: "oidc" | "saml" | null;
    issuer: string | null;
    clientId: string | null;
    entryPoint: string | null;
    hasCertificate: boolean;
    scimGroupRolesJson: string | null;
    groupRolesJson: string | null;
    emailAttribute: string | null;
    groupsAttribute: string | null;
    jitProvisioning: boolean;
    allowIdpInitiated: boolean;
    idpEnforcesMfa: boolean;
  };
};

function makeSettingsPayload(
  overrides: Partial<SettingsFixture> = {},
): SettingsFixture {
  return {
    organisationName: "Harbour Security",
    userId: "admin-1",
    grantableRoles: [
      "organisation_administrator",
      "lead_consultant",
      "consultant",
      "read_only",
    ],
    members: [],
    pendingInvitations: [],
    retentionPreview: [],
    retentionBytesLabel: "0",
    activeHolds: [],
    dataRegion: "ap-southeast-2",
    mfaMode: "optional",
    mfaGracePeriodDays: 0,
    jira: { configured: false },
    scimDomains: [],
    saml: {
      entityId: "https://app.example.invalid/saml/harbour",
      acsUrl: "https://app.example.invalid/api/auth/sso/saml/harbour/acs",
      metadataUrl:
        "https://app.example.invalid/api/auth/sso/saml/harbour/metadata",
      loginUrl: "https://app.example.invalid/api/auth/sso/saml/harbour/login",
    },
    sso: {
      protocol: null,
      issuer: null,
      clientId: null,
      entryPoint: null,
      hasCertificate: false,
      scimGroupRolesJson: null,
      groupRolesJson: null,
      emailAttribute: null,
      groupsAttribute: null,
      jitProvisioning: false,
      allowIdpInitiated: false,
      idpEnforcesMfa: false,
    },
    ...overrides,
  };
}

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  Element.prototype.scrollIntoView ??= () => {};
  vi.stubGlobal("localStorage", new MemoryStorage());
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: globalThis.localStorage,
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("LandingPage", () => {
  it("renders proof points, workflow stages, and sign-up CTA when open", async () => {
    const fetchMock = vi.fn(async () => json({ signUpOpen: true }));
    vi.stubGlobal("fetch", fetchMock);

    renderRoute("/", <LandingPage />);
    expect(
      screen.getByRole("heading", { name: "Defensible pentests." }),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/app/platform/landing",
        expect.anything(),
      ),
    );
    expect(screen.getByRole("link", { name: "Start free" })).toHaveAttribute(
      "href",
      "/sign-up",
    );
    expect(screen.getByText("Evidence-first")).toBeInTheDocument();
    expect(screen.getByText("Self-hosted")).toBeInTheDocument();
    expect(screen.getByText("Private by default")).toBeInTheDocument();
    expect(screen.getByText("Shape the engagement")).toBeInTheDocument();
    expect(screen.getByText("Review what matters")).toBeInTheDocument();
    expect(screen.getByText("Deliver with confidence")).toBeInTheDocument();
  });

  it("switches the hero CTA to Sign in when sign-up is closed", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => json({ signUpOpen: false })),
    );

    renderRoute("/", <LandingPage />);
    await waitFor(() =>
      expect(screen.queryByRole("link", { name: "Start free" })).toBeNull(),
    );
    const signInLinks = screen.getAllByRole("link", { name: "Sign in" });
    expect(signInLinks).toHaveLength(2);
    for (const link of signInLinks)
      expect(link).toHaveAttribute("href", "/sign-in");
  });
});

describe("DashboardPage", () => {
  it("shows loading state then empty states across sections", async () => {
    let resolveLoad!: (response: Response) => void;
    const load = new Promise<Response>((resolve) => {
      resolveLoad = resolve;
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(() => load),
    );

    renderRoute("/dashboard", <DashboardPage />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading");

    resolveLoad(
      json({
        greeting: "Good afternoon, Jordan",
        metrics: {
          activeEngagements: 0,
          reportsInReview: 0,
          highRiskFindings: 0,
          overdueTasks: 0,
        },
        upcoming: [],
        recentFindings: [],
        assignedTasks: [],
      }),
    );

    expect(
      await screen.findByRole("heading", { name: "Good afternoon, Jordan" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No engagements start in the next 30 days"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Plan an engagement" }),
    ).toHaveAttribute("href", "/engagements/new");
    expect(screen.getByText("Your task queue is clear")).toBeInTheDocument();
    expect(screen.getByText("You are all caught up.")).toBeInTheDocument();
    expect(
      screen.getByText("No findings have been created yet"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Open findings library" }),
    ).toHaveAttribute("href", "/findings-library");
  });

  it("clamps invalid progress widths safely and renders On track pills", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          greeting: "Good morning, Jordan",
          metrics: {
            activeEngagements: 3,
            reportsInReview: 0,
            highRiskFindings: 0,
            overdueTasks: 0,
          },
          upcoming: [
            {
              id: "eng-over",
              name: "Overbooked Scope",
              reference: "ENG-101",
              health: "on_track",
              progress: 140,
              client: "Harbour Bank",
              startDateLabel: "28 Dec 2026",
            },
            {
              id: "eng-neg",
              name: "Negative Scope",
              reference: "ENG-102",
              health: "at_risk",
              progress: -10,
              client: "Harbour Bank",
              startDateLabel: "29 Dec 2026",
            },
            {
              id: "eng-nan",
              name: "Malformed Scope",
              reference: "ENG-103",
              health: "on_track",
              progress: "not-a-number",
              client: "Harbour Bank",
              startDateLabel: "30 Dec 2026",
            },
          ],
          recentFindings: [],
          assignedTasks: [],
        }),
      ),
    );

    renderRoute("/dashboard", <DashboardPage />);
    const overLink = await screen.findByRole("link", {
      name: /Overbooked Scope/i,
    });
    const negLink = screen.getByRole("link", { name: /Negative Scope/i });
    const nanLink = screen.getByRole("link", { name: /Malformed Scope/i });

    expect(within(overLink).getByText("On track")).toBeInTheDocument();
    expect(within(negLink).getByText("At risk")).toBeInTheDocument();
    expect(within(overLink).getByText("100%")).toBeInTheDocument();
    expect(within(negLink).getByText("0%")).toBeInTheDocument();
    expect(within(nanLink).getByText("0%")).toBeInTheDocument();
    expect(within(nanLink).queryByText(/NaN/)).toBeNull();
    expect(
      (overLink.querySelector('[style*="width"]') as HTMLElement).style.width,
    ).toBe("100%");
    expect(
      (negLink.querySelector('[style*="width"]') as HTMLElement).style.width,
    ).toBe("0%");
    expect(
      (nanLink.querySelector('[style*="width"]') as HTMLElement).style.width,
    ).toBe("0%");
  });

  it("hides engagement creation links when canCreateEngagement is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          greeting: "Good afternoon, Jordan",
          canCreateEngagement: false,
          metrics: {
            activeEngagements: 0,
            reportsInReview: 0,
            highRiskFindings: 0,
            overdueTasks: 0,
          },
          upcoming: [],
          recentFindings: [],
          assignedTasks: [],
        }),
      ),
    );

    renderRoute("/dashboard", <DashboardPage />);
    expect(
      await screen.findByRole("heading", { name: "Good afternoon, Jordan" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "New engagement" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "Plan an engagement" }),
    ).not.toBeInTheDocument();
  });

  it("propagates loader errors to the route error boundary", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json(
          {
            error: {
              code: "internal_error",
              message: "Dashboard unavailable",
            },
          },
          500,
        ),
      ),
    );

    renderRoute("/dashboard", <DashboardPage />);
    expect(await screen.findByText("Route error")).toBeInTheDocument();
  });
});

describe("AnalyticsPage and TimeRollupTable", () => {
  it("keeps focus and a closed panel when removing a filter", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        json(
          makeAnalyticsPayload({
            filters: {
              period: "90",
              status: "open",
              severity: url.includes("severity=high") ? "high" : "all",
            },
          }),
        ),
      ),
    );
    renderRoute("/analytics", <AnalyticsPage />, "/analytics?severity=high");
    fireEvent.click(
      await screen.findByRole("link", { name: "Remove Severity filter, High" }),
    );
    const button = await screen.findByRole("button", { name: "Filter" });
    expect(button).toHaveFocus();
    expect(button).toHaveAttribute("aria-expanded", "false");
    expect(
      within(
        screen.getByRole("form", { name: "Analytics filters" }),
      ).getByLabelText("Severity"),
    ).toHaveValue("all");
  });

  it("renders empty states, N/A metric fallbacks, and unavailable client option", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json(
          makeAnalyticsPayload({
            filters: {
              period: "30",
              severity: "high",
              status: "open",
              clientId: "deleted-client",
            },
          }),
        ),
      ),
    );

    renderRoute(
      "/analytics",
      <AnalyticsPage />,
      "/analytics?period=30&severity=high&status=open&clientId=deleted-client",
    );

    expect(
      await screen.findByRole("heading", { name: "Risk analytics" }),
    ).toBeInTheDocument();
    expect(screen.getByText("No saved views yet.")).toBeInTheDocument();
    expect(screen.getByText("No SLA policies yet.")).toBeInTheDocument();
    expect(screen.getByText("No CWE values in view.")).toBeInTheDocument();
    expect(
      screen.getByText("No clients have findings in this view."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No findings match these filters."),
    ).toBeInTheDocument();
    expect(screen.getAllByText("No time entries yet.")).toHaveLength(2);
    expect(screen.getAllByText("N/A")).toHaveLength(2);

    const filterForm = screen.getByRole("form", { name: "Analytics filters" });
    fireEvent.click(
      within(filterForm).getByRole("button", { name: /^Filter/ }),
    );
    const clientSelect = within(filterForm).getByLabelText(
      "Client",
    ) as HTMLSelectElement;
    expect(clientSelect.value).toBe("deleted-client");
    expect(
      within(clientSelect).getByRole("option", { name: "Unavailable client" }),
    ).toHaveValue("deleted-client");

    expect(
      analyticsClientHref(
        { period: "30", severity: "high", status: "open" },
        "c-1",
      ),
    ).toBe("/analytics?period=30&severity=high&status=open&clientId=c-1");
  });

  it("enforces SLA bounds, saves policies, displays 400 errors, and redirects on 401", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let slaAttempt = 0;
    let slaPolicies: Array<{
      id: string;
      severity: string;
      days: number;
      clientName: string | null;
    }> = [];

    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/app/engagements/upsert-sla-policy") {
        slaAttempt += 1;
        if (slaAttempt === 1) {
          const body = JSON.parse(String(init?.body)) as {
            severity: string;
            days: string;
          };
          expect(body.severity).toBe("high");
          expect(body.days).toBe("14");
          slaPolicies = [
            { id: "sla-1", severity: "high", days: 14, clientName: null },
          ];
          return json({ ok: true });
        }
        if (slaAttempt === 2) {
          return json(
            {
              error: {
                code: "validation_error",
                message: "Days must be between 1 and 3650",
              },
            },
            400,
          );
        }
        return json(
          {
            error: {
              code: "authentication_required",
              message: "Authentication required",
            },
          },
          401,
        );
      }
      return json(
        makeAnalyticsPayload({
          slaPolicies,
          timeByUser: [
            {
              userId: "u-1",
              userName: "Jordan Taylor",
              hours: 12,
              billable: 10,
              nonBillable: 2,
            },
          ],
          findings: [
            {
              id: "f-1",
              identifier: "WEB-001",
              title: "Missing CSRF token",
              severity: "high",
              status: "in_review",
              dueAt: null,
              engagementId: "eng-1",
              engagementName: "Web Portal",
              clientName: "Harbour Bank",
            },
          ],
          clients: [
            {
              id: "c-1",
              name: "Harbour Bank",
              total: 1,
              highRisk: 1,
              pastDue: 0,
            },
          ],
        }),
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    renderRoute("/analytics", <AnalyticsPage />);
    expect(await screen.findByPlaceholderText("View name")).toBeInTheDocument();
    expect(screen.getByText("Missing CSRF token")).toBeInTheDocument();
    expect(screen.getByText("Not set")).toBeInTheDocument();
    expect(screen.getByText("Jordan Taylor")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /Filter client/i }),
    ).toHaveAttribute(
      "href",
      "/analytics?period=90&severity=all&status=open&clientId=c-1",
    );

    const slaSection = screen
      .getByRole("heading", { name: "SLA by severity" })
      .closest("section")!;
    const severitySelect = within(slaSection).getByLabelText("Severity");
    const daysInput = within(slaSection).getByLabelText("Days");
    expect(daysInput).toHaveAttribute("min", "1");
    expect(daysInput).toHaveAttribute("max", "3650");
    expect(daysInput).toHaveAttribute("step", "1");

    fireEvent.change(severitySelect, { target: { value: "high" } });
    fireEvent.change(daysInput, { target: { value: "14" } });
    fireEvent.submit(daysInput.closest("form")!);

    expect(
      await within(slaSection).findByText("High · Organisation"),
    ).toBeInTheDocument();
    expect(within(slaSection).getByText("14 days")).toBeInTheDocument();

    fireEvent.change(daysInput, { target: { value: "30" } });
    fireEvent.submit(daysInput.closest("form")!);
    expect(await within(slaSection).findByRole("alert")).toHaveTextContent(
      "Days must be between 1 and 3650",
    );

    fireEvent.submit(daysInput.closest("form")!);
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(
        expect.stringMatching(/^\/sign-in\?next=/),
      ),
    );
  });

  it("renders populated and empty states in TimeRollupTable", () => {
    const { rerender } = render(
      <TimeRollupTable
        nameHeader="Engagement"
        rows={[
          {
            id: "eng-1",
            name: "Cloud Review",
            hours: 16,
            billable: 14,
            nonBillable: 2,
          },
        ]}
      />,
    );
    expect(screen.getByText("Engagement")).toBeInTheDocument();
    expect(screen.getByText("Cloud Review")).toBeInTheDocument();
    expect(screen.getByText("16")).toBeInTheDocument();
    expect(screen.getByText("14")).toBeInTheDocument();

    rerender(<TimeRollupTable nameHeader="User" rows={[]} />);
    expect(screen.getByText("No time entries yet.")).toBeInTheDocument();
  });
});

describe("SettingsPage and security forms", () => {
  it("disables invite controls when no grantable roles exist and falls back to the first role", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          json(makeSettingsPayload({ grantableRoles: [] })),
        )
        .mockResolvedValueOnce(
          json(
            makeSettingsPayload({
              grantableRoles: ["read_only", "lead_consultant"],
            }),
          ),
        ),
    );

    renderRoute("/settings", <SettingsPage />);
    const emptyInviteSection = (
      await screen.findByRole("heading", { name: "Invite a team member" })
    ).closest("section")!;
    expect(within(emptyInviteSection).getByLabelText("Role")).toBeDisabled();
    expect(
      within(emptyInviteSection).getByRole("button", { name: "Send invite" }),
    ).toBeDisabled();

    cleanup();
    renderRoute("/settings", <SettingsPage />);
    const inviteSection = (
      await screen.findByRole("heading", { name: "Invite a team member" })
    ).closest("section")!;
    const roleSelect = within(inviteSection).getByLabelText(
      "Role",
    ) as HTMLSelectElement;
    expect(roleSelect.disabled).toBe(false);
    expect(roleSelect.value).toBe("read_only");
  });

  it("handles invitations, confirmed revocations, force logout, and dual member errors", async () => {
    const posted: Array<{ url: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/platform/settings") {
          return json(
            makeSettingsPayload({
              pendingInvitations: [
                {
                  id: "inv-1",
                  email: "newbie@example.invalid",
                  role: "consultant",
                  expiresAtLabel: "30 Dec 2026",
                },
              ],
              members: [
                {
                  userId: "u-active",
                  name: "Morgan Active",
                  email: "morgan@example.invalid",
                  role: "consultant",
                  activeSessions: 2,
                },
                {
                  userId: "u-idle",
                  name: "Sam Idle",
                  email: "sam@example.invalid",
                  role: "read_only",
                  activeSessions: 0,
                },
              ],
            }),
          );
        }
        const body = init?.body ? JSON.parse(String(init.body)) : {};
        posted.push({ url, body });
        if (url === "/api/app/platform/update-member-role") {
          return json(
            { error: { code: "forbidden", message: "Role change denied" } },
            403,
          );
        }
        if (url === "/api/app/platform/revoke-user-sessions") {
          return json(
            {
              error: {
                code: "internal_error",
                message: "Session revocation failed",
              },
            },
            500,
          );
        }
        return json({ ok: true });
      }),
    );

    renderRoute("/settings", <SettingsPage />);
    const inviteSection = (
      await screen.findByRole("heading", { name: "Invite a team member" })
    ).closest("section")!;

    const emailInput = within(inviteSection).getByLabelText(
      "Invitee email address",
    ) as HTMLInputElement;
    fireEvent.change(emailInput, {
      target: { value: "invitee@example.invalid" },
    });
    fireEvent.submit(emailInput.closest("form")!);
    await waitFor(() =>
      expect(posted).toContainEqual({
        url: "/api/app/platform/create-invitation",
        body: { email: "invitee@example.invalid", role: "consultant" },
      }),
    );

    fireEvent.click(
      within(inviteSection).getByRole("button", { name: "Revoke" }),
    );
    const revokeDialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(revokeDialog).getByRole("button", { name: "Revoke invitation" }),
    );
    await waitFor(() =>
      expect(posted).toContainEqual({
        url: "/api/app/platform/revoke-invitation",
        body: { invitationId: "inv-1" },
      }),
    );

    const membersSection = screen
      .getByRole("heading", { name: "Members, roles, and sessions" })
      .closest("section")!;
    const forceButtons = within(membersSection).getAllByRole("button", {
      name: "Force logout",
    });
    expect(forceButtons[0]).toBeEnabled();
    expect(forceButtons[1]).toBeDisabled();

    const morganSelect = within(membersSection).getByLabelText(
      "Role for morgan@example.invalid",
    );
    fireEvent.submit(morganSelect.closest("form")!);
    expect(await within(membersSection).findByRole("alert")).toHaveTextContent(
      "Role change denied",
    );

    fireEvent.click(forceButtons[0]);
    const logoutDialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(logoutDialog).getByRole("button", { name: "Force logout" }),
    );

    await waitFor(() => {
      const alerts = within(membersSection).getAllByRole("alert");
      expect(alerts.map((node) => node.textContent)).toEqual([
        "Role change denied",
        "Session revocation failed",
      ]);
    });
  });

  it("enforces legal hold and data region bounds and handles hold release and retention purge", async () => {
    const posted: Array<{ url: string; body: unknown }> = [];
    let retentionPreview: Array<{
      id: string;
      filename: string;
      retentionUntilLabel: string;
    }> = [];

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/platform/settings") {
          return json(
            makeSettingsPayload({
              activeHolds: [
                {
                  id: "hold-1",
                  filename: "capture.png",
                  reason: "Regulatory audit",
                },
              ],
              retentionPreview,
              retentionBytesLabel: retentionPreview.length ? "1024" : "0",
            }),
          );
        }
        posted.push({
          url,
          body: init?.body ? JSON.parse(String(init.body)) : {},
        });
        return json({ ok: true });
      }),
    );

    renderRoute("/settings", <SettingsPage />);
    const holdsSection = (
      await screen.findByRole("heading", { name: "Legal holds" })
    ).closest("section")!;
    const reasonInput = within(holdsSection).getByLabelText(
      "Legal or regulatory reason",
    );
    expect(reasonInput).toHaveAttribute("maxLength", "500");
    expect(screen.getByLabelText("Data region")).toHaveAttribute(
      "maxLength",
      "64",
    );

    fireEvent.change(within(holdsSection).getByLabelText("Evidence UUID"), {
      target: { value: "00000000-0000-0000-0000-000000000001" },
    });
    fireEvent.change(reasonInput, { target: { value: "Litigation hold" } });
    fireEvent.submit(reasonInput.closest("form")!);
    await waitFor(() =>
      expect(posted).toContainEqual({
        url: "/api/app/platform/place-legal-hold",
        body: {
          evidenceId: "00000000-0000-0000-0000-000000000001",
          reason: "Litigation hold",
        },
      }),
    );

    fireEvent.click(
      within(holdsSection).getByRole("button", { name: "Release" }),
    );
    const releaseDialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(releaseDialog).getByRole("button", { name: "Release hold" }),
    );
    await waitFor(() =>
      expect(posted).toContainEqual({
        url: "/api/app/platform/release-legal-hold",
        body: { holdId: "hold-1" },
      }),
    );

    const retentionSection = screen
      .getByRole("heading", { name: "Retention preview and purge" })
      .closest("section")!;
    expect(
      within(retentionSection).getByRole("button", {
        name: "Purge permanently",
      }),
    ).toBeDisabled();

    cleanup();
    retentionPreview = [
      {
        id: "ev-9",
        filename: "expired.log",
        retentionUntilLabel: "1 Dec 2026",
      },
    ];
    renderRoute("/settings", <SettingsPage />);
    const activeRetention = (
      await screen.findByRole("heading", {
        name: "Retention preview and purge",
      })
    ).closest("section")!;
    const purgeButton = within(activeRetention).getByRole("button", {
      name: "Purge permanently",
    });
    expect(purgeButton).toBeEnabled();
    const confirmInput =
      within(activeRetention).getByLabelText("Purge confirmation");
    fireEvent.change(confirmInput, { target: { value: "PURGE 1" } });
    fireEvent.submit(confirmInput.closest("form")!);
    await waitFor(() =>
      expect(posted).toContainEqual({
        url: "/api/app/platform/purge-retention",
        body: { confirmation: "PURGE 1" },
      }),
    );
  });

  it("preserves MFA, Jira, and SSO confirmation messages across settings refetches", async () => {
    let settings = makeSettingsPayload();
    let settingsFetches = 0;

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/platform/settings") {
          settingsFetches += 1;
          return json(settings);
        }
        const body = init?.body ? JSON.parse(String(init.body)) : {};
        if (url === "/api/app/platform/save-mfa-policy") {
          settings = {
            ...settings,
            mfaMode: body.mfaMode,
            mfaGracePeriodDays: Number(body.mfaGracePeriodDays),
          };
          return json({
            ok: true,
            data: { message: "MFA requirement saved." },
          });
        }
        if (url === "/api/app/platform/save-jira-connection") {
          settings = {
            ...settings,
            jira: {
              configured: true,
              defaultEnabled: true,
              defaultBaseUrl: body.baseUrl,
              defaultEmail: body.email,
              defaultProjectKey: body.projectKey,
              defaultIssueType: body.issueType,
            },
          };
          return json({
            ok: true,
            data: { message: "Jira connection saved." },
          });
        }
        if (url === "/api/app/platform/test-jira-connection") {
          return json({ ok: true, data: { message: "Connected to Jira." } });
        }
        if (url === "/api/app/platform/save-sso-policy") {
          settings = {
            ...settings,
            sso: {
              ...settings.sso,
              protocol: body.protocol,
              issuer: body.issuer,
              clientId: body.clientId,
              hasCertificate: true,
            },
          };
          return json({ ok: true, data: { message: "SSO policy saved." } });
        }
        throw new Error(`unexpected ${url}`);
      }),
    );

    renderRoute("/settings", <SettingsPage />);

    const mfaSection = (
      await screen.findByRole("heading", {
        name: "Multi-factor authentication",
      })
    ).closest("section")!;
    const mfaSelect = within(mfaSection).getByLabelText("Requirement");
    const graceInput = within(mfaSection).getByLabelText("Grace period (days)");
    fireEvent.change(mfaSelect, { target: { value: "admin_required" } });
    fireEvent.change(graceInput, { target: { value: "7" } });
    fireEvent.submit(mfaSelect.closest("form")!);

    expect(await within(mfaSection).findByRole("status")).toHaveTextContent(
      "MFA requirement saved.",
    );
    await waitFor(() => {
      expect(settingsFetches).toBe(2);
      expect(
        (
          within(mfaSection).getByLabelText(
            "Grace period (days)",
          ) as HTMLInputElement
        ).defaultValue,
      ).toBe("7");
    });
    expect(within(mfaSection).getByRole("status")).toHaveTextContent(
      "MFA requirement saved.",
    );

    const jiraSection = screen
      .getByRole("heading", { name: "Jira (one-way)" })
      .closest("section")!;
    const apiTokenInput = within(jiraSection).getByLabelText("API token");
    expect(apiTokenInput).toHaveAttribute("maxLength", "4096");
    expect(within(jiraSection).getByLabelText("Project key")).toHaveAttribute(
      "maxLength",
      "32",
    );
    expect(within(jiraSection).getByLabelText("Issue type")).toHaveAttribute(
      "maxLength",
      "64",
    );

    fireEvent.change(within(jiraSection).getByLabelText("Base URL"), {
      target: { value: "https://jira.example.invalid" },
    });
    fireEvent.change(within(jiraSection).getByLabelText("Email"), {
      target: { value: "ops@example.invalid" },
    });
    fireEvent.change(apiTokenInput, {
      target: { value: "sample-jira-token" },
    });
    fireEvent.change(within(jiraSection).getByLabelText("Project key"), {
      target: { value: "SEC" },
    });
    fireEvent.change(within(jiraSection).getByLabelText("Issue type"), {
      target: { value: "Task" },
    });
    fireEvent.submit(apiTokenInput.closest("form")!);

    expect(await within(jiraSection).findByRole("status")).toHaveTextContent(
      "Jira connection saved.",
    );
    await waitFor(() => {
      expect(settingsFetches).toBe(3);
      expect(
        (within(jiraSection).getByLabelText("API token") as HTMLInputElement)
          .value,
      ).toBe("");
    });
    expect(within(jiraSection).getByRole("status")).toHaveTextContent(
      "Jira connection saved.",
    );

    const testBtn = within(jiraSection).getByRole("button", {
      name: "Test connection",
    });
    fireEvent.submit(testBtn.closest("form")!);
    await waitFor(() =>
      expect(
        within(jiraSection)
          .getAllByRole("status")
          .some((node) => node.textContent?.includes("Connected to Jira.")),
      ).toBe(true),
    );

    const ssoSection = screen
      .getByRole("heading", { name: "Per-organisation SSO" })
      .closest("section")!;
    expect(
      (
        within(ssoSection).getByLabelText(
          "SP entity ID (audience)",
        ) as HTMLInputElement
      ).value,
    ).toBe("https://app.example.invalid/saml/harbour");

    const issuerInput = within(ssoSection).getByLabelText(
      "Issuer (SAML: IdP entity ID)",
    );
    const clientIdInput = within(ssoSection).getByLabelText("Client ID");
    expect(issuerInput).toHaveAttribute("maxLength", "500");
    expect(clientIdInput).toHaveAttribute("maxLength", "200");
    expect(
      within(ssoSection).getByLabelText("SAML email attribute"),
    ).toHaveAttribute("maxLength", "256");
    expect(
      within(ssoSection).getByLabelText("SAML groups attribute"),
    ).toHaveAttribute("maxLength", "256");

    fireEvent.change(within(ssoSection).getByLabelText("Protocol"), {
      target: { value: "saml" },
    });
    fireEvent.change(issuerInput, {
      target: { value: "https://idp.example.invalid" },
    });
    fireEvent.change(clientIdInput, { target: { value: "dingo-client" } });
    fireEvent.submit(issuerInput.closest("form")!);

    expect(await within(ssoSection).findByRole("status")).toHaveTextContent(
      "SSO policy saved.",
    );
    await waitFor(() => {
      expect(settingsFetches).toBe(4);
      expect(
        within(ssoSection).getByLabelText("SAML IdP certificate (configured)"),
      ).toBeInTheDocument();
    });
    expect(within(ssoSection).getByRole("status")).toHaveTextContent(
      "SSO policy saved.",
    );
  });

  it("handles ScimTokenForm secrets, stale state clearing, and 401 redirects", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let attempt = 0;
    let releaseSecond!: () => void;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        attempt += 1;
        if (attempt === 1) {
          return json({
            ok: true,
            data: {
              message: "Copy this token now.",
              secret: "sample-scim-secret",
            },
          });
        }
        if (attempt === 2) {
          return await new Promise<Response>((resolve) => {
            releaseSecond = () =>
              resolve(
                json(
                  {
                    error: {
                      code: "internal_error",
                      message: "Token rotation failed",
                    },
                  },
                  500,
                ),
              );
          });
        }
        return json(
          {
            error: {
              code: "authentication_required",
              message: "Authentication required",
            },
          },
          401,
        );
      }),
    );

    renderRoute("/settings", <ScimTokenForm />);
    const form = screen
      .getByRole("button", { name: "Create SCIM token" })
      .closest("form")!;

    fireEvent.submit(form);
    expect(await screen.findByLabelText("One-time secret")).toHaveValue(
      "sample-scim-secret",
    );

    fireEvent.submit(form);
    // The previous one-time secret must clear as soon as a retry starts,
    // not only once the retry resolves.
    expect(
      await screen.findByRole("button", { name: "Creating…" }),
    ).toBeDisabled();
    expect(screen.queryByLabelText("One-time secret")).toBeNull();
    expect(screen.queryByText("Copy this token now.")).toBeNull();

    releaseSecond();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Token rotation failed",
    );
    expect(screen.queryByLabelText("One-time secret")).toBeNull();

    fireEvent.submit(form);
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(
        expect.stringMatching(/^\/sign-in\?next=/),
      ),
    );
  });

  it("manages SCIM domains empty state, add/reset, verify, and confirmed remove", async () => {
    const posted: Array<{ url: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        posted.push({
          url,
          body: init?.body ? JSON.parse(String(init.body)) : {},
        });
        return json({ ok: true, data: { message: "Updated domain." } });
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { rerender } = render(
      <QueryClientProvider client={client}>
        <ScimDomainsForm domains={[]} />
      </QueryClientProvider>,
    );
    expect(
      screen.getByText(
        "No domains yet. SCIM can't create users until a domain is verified.",
      ),
    ).toBeInTheDocument();

    const domainInput = screen.getByLabelText(
      "Email domain",
    ) as HTMLInputElement;
    expect(domainInput).toHaveAttribute("maxLength", "253");
    fireEvent.change(domainInput, { target: { value: "harbour.invalid" } });
    fireEvent.submit(domainInput.closest("form")!);

    expect(await screen.findByRole("status")).toHaveTextContent(
      "Updated domain.",
    );
    expect(domainInput.value).toBe("");
    expect(posted).toContainEqual({
      url: "/api/app/platform/add-scim-domain",
      body: { domain: "harbour.invalid" },
    });

    rerender(
      <QueryClientProvider client={client}>
        <ScimDomainsForm
          domains={[
            {
              domain: "pending.invalid",
              verified: false,
              txtName: "_dingodocs.pending.invalid",
              txtValue: "verify-token-123",
            },
            {
              domain: "verified.invalid",
              verified: true,
              txtName: "_dingodocs.verified.invalid",
              txtValue: "verify-token-456",
            },
          ]}
        />
      </QueryClientProvider>,
    );

    expect(screen.getByText("Pending verification")).toBeInTheDocument();
    expect(screen.getByText("Verified")).toBeInTheDocument();
    expect(screen.getByText("_dingodocs.pending.invalid")).toBeInTheDocument();

    fireEvent.submit(
      screen.getByRole("button", { name: "Verify" }).closest("form")!,
    );
    await waitFor(() =>
      expect(posted).toContainEqual({
        url: "/api/app/platform/verify-scim-domain",
        body: { domain: "pending.invalid" },
      }),
    );

    const removeButtons = screen.getAllByRole("button", { name: "Remove" });
    fireEvent.click(removeButtons[0]);
    const removeDialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(removeDialog).getByRole("button", { name: "Remove domain" }),
    );
    await waitFor(() =>
      expect(posted).toContainEqual({
        url: "/api/app/platform/remove-scim-domain",
        body: { domain: "pending.invalid" },
      }),
    );
  });
});

describe("AuditPage, EngagementAuditSection, PreferencesPage, and AppShell", () => {
  it("truncates populated AuditPage IDs and falls back on null and empty-string fields", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          filters: { q: "", action: "", targetType: "", format: "" },
          csvHref: "/api/exports/audit?format=csv",
          rows: [
            {
              id: "row-1",
              action: "finding.updated",
              targetType: "finding",
              targetId: "12345678-aaaa-bbbb-cccc",
              actorId: "abcdef12-dddd-eeee-ffff",
              requestId: "req-1234567890-extra",
              createdAtLabel: "27 Dec 2026",
            },
            {
              id: "row-2",
              action: "retention.ran",
              targetType: "organisation",
              targetId: null,
              actorId: null,
              requestId: null,
              createdAtLabel: "27 Dec 2026",
            },
            {
              id: "row-3",
              action: "scim.synced",
              targetType: "scim",
              targetId: "",
              actorId: "",
              requestId: "",
              createdAtLabel: "27 Dec 2026",
            },
          ],
        }),
      ),
    );

    renderRoute("/audit", <AuditPage />);
    expect(await screen.findByText("finding.updated")).toBeInTheDocument();
    expect(screen.getByText("finding · 12345678")).toBeInTheDocument();
    expect(screen.getByText("abcdef12")).toBeInTheDocument();
    expect(screen.getByText("req-12345678")).toBeInTheDocument();

    expect(screen.getByText("organisation · system")).toBeInTheDocument();
    expect(screen.getByText("scim · system")).toBeInTheDocument();
    expect(screen.getAllByText("system")).toHaveLength(2);
    expect(screen.getAllByText("n/a")).toHaveLength(2);
  });

  it("renders EngagementAuditSection loading and empty states", async () => {
    let resolveAudit!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            resolveAudit = resolve;
          }),
      ),
    );

    renderRoute(
      "/engagements/eng-1",
      <EngagementAuditSection
        engagementId="eng-1"
        organisationId="org-1"
        userId="u-1"
        timeZone="Australia/Sydney"
      />,
    );
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(screen.getByText("Loading audit history…")).toBeInTheDocument();

    resolveAudit(json({ events: [] }));
    expect(
      await screen.findByText("No audit history for this engagement."),
    ).toBeInTheDocument();
    expect(screen.getByText("0 events")).toBeInTheDocument();
  });

  it("renders ClientPortalShell for client users and AppShell for staff on PreferencesPage", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/notifications")
          return json({ notifications: [], unreadCount: 0 });
        return json({
          timeZone: "Australia/Sydney",
          timeZones: ["UTC", "Australia/Sydney"],
          currentDisplay: "27 Dec 2026, 4:00 pm AEDT",
          isClient: true,
        });
      }),
    );

    renderRoute(
      "/account/preferences",
      <PreferencesPage />,
      "/account/preferences",
      makeSession(true),
    );
    expect(
      await screen.findByRole("navigation", { name: "Client portal" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Personal preferences" }),
    ).toBeInTheDocument();

    cleanup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/notifications")
          return json({ notifications: [], unreadCount: 0 });
        return json({
          timeZone: "Australia/Sydney",
          timeZones: ["UTC", "Australia/Sydney"],
          currentDisplay: "27 Dec 2026, 4:00 pm AEDT",
          isClient: false,
        });
      }),
    );

    renderRoute(
      "/account/preferences",
      <PreferencesPage />,
      "/account/preferences",
      makeSession(false),
    );
    expect(
      await screen.findByRole("navigation", { name: "Primary" }),
    ).toBeInTheDocument();
  });

  it("derives Unicode-safe and blank-safe avatar initials in AppShell", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => json({ notifications: [], unreadCount: 0 })),
    );

    renderRoute(
      "/dashboard",
      <AppShell organisationName="Harbour Security" userName="A🦘B">
        <h1>Home</h1>
      </AppShell>,
    );
    const securityLink = screen.getByRole("link", { name: /A🦘B/ });
    expect(securityLink.querySelector("span")?.textContent).toBe("A🦘");

    cleanup();
    renderRoute(
      "/dashboard",
      <AppShell organisationName="Harbour Security" userName="   ">
        <h1>Home</h1>
      </AppShell>,
    );
    expect(screen.getByText("?")).toBeInTheDocument();
  });

  it("hides the Save SLA form when canManageSla is false and drills down high-risk findings to high_risk", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/app/platform/dashboard") {
          return json({
            greeting: "Good morning",
            organisationName: "Harbour Security",
            metrics: {
              activeEngagements: 1,
              reportsInReview: 0,
              highRiskFindings: 3,
              overdueTasks: 0,
            },
            upcoming: [],
            recentFindings: [],
            assignedTasks: [],
          });
        }
        return json(makeAnalyticsPayload({ canManageSla: false }));
      }),
    );

    renderRoute("/dashboard", <DashboardPage />);
    const highRiskCard = (
      await screen.findByText("High-risk findings")
    ).closest("a");
    expect(highRiskCard).toHaveAttribute(
      "href",
      "/analytics?severity=high_risk&status=open",
    );

    cleanup();
    renderRoute("/analytics", <AnalyticsPage />);
    expect(
      await screen.findByRole("heading", { name: "Risk analytics" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Filter/ }));
    expect(
      screen.getByRole("option", { name: "High & critical" }),
    ).toHaveAttribute("value", "high_risk");
    expect(screen.queryByRole("button", { name: "Save SLA" })).toBeNull();
  });
});
