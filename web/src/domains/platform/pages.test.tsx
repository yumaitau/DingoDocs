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
import AnalyticsPage from "./analytics-page";
import DashboardPage from "./dashboard-page";
import TeamPage from "./team-page";

function mountRoute(path: string, element: React.ReactElement, initial = path) {
  const router = createMemoryRouter([{ path, element }], {
    initialEntries: [initial],
  });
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
  vi.restoreAllMocks();
});

describe("platform core pages", () => {
  it("renders active team members, filters by search and role, and shows empty state on TeamPage", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          Response.json({
            members: [
              {
                id: "u1",
                name: "Alex Rivera",
                email: "alex@example.test",
                role: "lead_consultant",
              },
              {
                id: "u2",
                name: "Sam Client",
                email: "sam@client.test",
                role: "client_user",
              },
            ],
          }),
        )
        .mockResolvedValueOnce(Response.json({ members: [] })),
    );

    mountRoute("/team", <TeamPage />);
    expect(await screen.findByText("Alex Rivera")).toBeInTheDocument();
    expect(screen.getByText("alex@example.test")).toBeInTheDocument();
    expect(screen.getByText("lead consultant")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("2 members");

    fireEvent.change(screen.getByLabelText("Filter role"), {
      target: { value: "client_user" },
    });
    expect(screen.queryByText("Alex Rivera")).toBeNull();
    expect(screen.getByText("Sam Client")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 2 members",
    );

    fireEvent.change(screen.getByLabelText("Search team"), {
      target: { value: "nobody" },
    });
    expect(
      screen.getByText("No team members match the active filter."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("Alex Rivera")).toBeInTheDocument();

    cleanup();
    mountRoute("/team", <TeamPage />);
    expect(await screen.findByText("No team members.")).toBeInTheDocument();

    cleanup();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        Response.json({
          canManageUsers: false,
          members: [
            {
              id: "u1",
              name: "Alex Rivera",
              email: "alex@example.test",
              role: "consultant",
            },
          ],
        }),
      ),
    );
    mountRoute("/team", <TeamPage />);
    expect(await screen.findByText("Alex Rivera")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Invite member/ })).toBeNull();
  });

  it("renders DashboardPage metrics, upcoming engagements, tasks, and recent findings", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        Response.json({
          greeting: "Good morning, Sam",
          metrics: {
            activeEngagements: 3,
            reportsInReview: 1,
            highRiskFindings: 4,
            overdueTasks: 2,
          },
          upcoming: [
            {
              id: "eng-1",
              name: "External Perimeter",
              reference: "ENG-2026-01",
              health: "at_risk",
              progress: 45,
              client: "Harbour Bank",
              startDateLabel: "28 Dec 2026",
            },
          ],
          recentFindings: [
            {
              id: "f-1",
              engagementId: "eng-1",
              engagementName: "External Perimeter",
              clientName: "Harbour Bank",
              identifier: "EXT-001",
              title: "Exposed admin portal",
              severity: "critical",
              status: "published",
              updatedAtLabel: "27 Dec 2026",
            },
          ],
          assignedTasks: [
            {
              id: "t-1",
              engagementId: "eng-1",
              engagementName: "External Perimeter",
              title: "Retest TLS ciphers",
              priority: "urgent",
              dueLabel: "29 Dec 2026",
            },
            {
              id: "t-2",
              engagementId: null,
              engagementName: null,
              title: "Quarterly review",
              priority: "normal",
              dueLabel: "No due date",
            },
          ],
        }),
      ),
    );

    mountRoute("/dashboard", <DashboardPage />);
    expect(
      await screen.findByRole("heading", { name: "Good morning, Sam" }),
    ).toBeInTheDocument();
    expect(screen.getAllByText("External Perimeter").length).toBeGreaterThan(0);
    expect(screen.getByText("At risk")).toBeInTheDocument();
    expect(screen.getByText("Retest TLS ciphers")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /Retest TLS ciphers/i }),
    ).toHaveAttribute("href", "/engagements/eng-1?view=tasks");
    expect(
      screen.getByRole("link", { name: /Quarterly review/i }),
    ).toHaveAttribute("href", "/tasks?filter=mine");
    expect(
      screen.getByText("Harbour Bank · External Perimeter"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /EXT-001.*Exposed admin portal/i }),
    ).toHaveAttribute("href", "/engagements/eng-1?view=findings&finding=f-1");
  });

  it("submits analytics filters via SPA navigation, sanitises saved-view links, and redirects on mfa_required", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        return Response.json(
          { error: { code: "mfa_required", message: "MFA required" } },
          { status: 403 },
        );
      }
      const search = new URL(url, "http://localhost").searchParams;
      return Response.json({
        filters: {
          period: search.get("period") ?? "90",
          severity: search.get("severity") ?? "all",
          status: search.get("status") ?? "open",
        },
        clientOptions: [{ id: "c1", name: "Harbour Bank" }],
        summary: { total: 2, highRisk: 1, pastDue: 0, remediated: 1 },
        severityCounts: [{ key: "high", label: "High", value: 1 }],
        statusCounts: [{ key: "open", label: "Open", value: 1 }],
        workflowCounts: [],
        ageBands: [{ key: "0_29", label: "0-29 days", value: 2 }],
        monthlyCounts: [{ month: "2026-12", label: "Dec", value: 2 }],
        metrics: {
          meanRemediationDays: 4,
          retestPassRate: 100,
          retestTotal: 1,
          slaOverdue: 0,
          topCwes: [{ cwe: "CWE-79", count: 1 }],
        },
        timeByUser: [],
        timeByEngagement: [],
        clients: [
          {
            id: "c1",
            name: "Harbour Bank",
            total: 2,
            highRisk: 1,
            pastDue: 0,
          },
        ],
        findings: [],
        views: [
          {
            id: "v-safe",
            name: "High Open",
            href: "/analytics?severity=high",
          },
          {
            id: "v-bad",
            name: "Evil Redirect",
            href: "https://evil.example/phish",
          },
        ],
        slaPolicies: [],
      });
    });
    vi.stubGlobal("fetch", fetchMock);

    const router = mountRoute("/analytics", <AnalyticsPage />);
    expect(
      await screen.findByRole("heading", { name: "Risk analytics" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "High Open" })).toHaveAttribute(
      "href",
      "/analytics?severity=high",
    );
    expect(screen.getByRole("link", { name: "Evil Redirect" })).toHaveAttribute(
      "href",
      "/analytics",
    );

    const filterForm = screen.getByRole("form", { name: "Analytics filters" });
    fireEvent.click(
      within(filterForm).getByRole("button", { name: /^Filter/ }),
    );
    fireEvent.change(within(filterForm).getByLabelText("Severity"), {
      target: { value: "high" },
    });
    fireEvent.submit(filterForm);
    await waitFor(() =>
      expect(router.state.location.search).toContain("severity=high"),
    );

    const viewInput = screen.getByPlaceholderText("View name");
    fireEvent.change(viewInput, { target: { value: "My View" } });
    fireEvent.submit(viewInput.closest("form")!);
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith("/account/security"),
    );
  });

  it("removes saved analytics views and confirmed SLA policies when permitted", async () => {
    const posts: Array<{ url: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url: String(url),
            body: JSON.parse(String(init.body)),
          });
          return Response.json({ ok: true });
        }
        return Response.json({
          filters: { period: "90", severity: "all", status: "open" },
          clientOptions: [{ id: "c1", name: "Harbour Bank" }],
          summary: { total: 0, highRisk: 0, pastDue: 0, remediated: 0 },
          severityCounts: [],
          statusCounts: [],
          workflowCounts: [],
          ageBands: [],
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
          views: [
            { id: "v-1", name: "High Open", href: "/analytics?severity=high" },
          ],
          slaPolicies: [
            { id: "sla-1", severity: "critical", days: 7, clientName: null },
            {
              id: "sla-2",
              severity: "high",
              days: 14,
              clientName: "Harbour Bank",
            },
          ],
          canManageSla: true,
        });
      }),
    );

    mountRoute("/analytics", <AnalyticsPage />);
    const removeViewBtn = await screen.findByRole("button", {
      name: "Remove view High Open",
    });
    fireEvent.submit(removeViewBtn.closest("form")!);
    await waitFor(() =>
      expect(posts).toContainEqual({
        url: "/api/app/engagements/delete-view",
        body: { viewId: "v-1" },
      }),
    );

    fireEvent.click(
      screen.getByRole("button", {
        name: "Remove High SLA for Harbour Bank",
      }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Remove SLA policy?",
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove SLA" }));
    await waitFor(() =>
      expect(posts).toContainEqual({
        url: "/api/app/engagements/delete-sla-policy",
        body: { policyId: "sla-2" },
      }),
    );
  });
});
