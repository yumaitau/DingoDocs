import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  EngagementWorkspaceSection,
  external,
  panels,
} from "./workspace-sections";

const engagementId = "0197f30f-122c-7000-8000-000000000004";

function renderTab(
  title: string,
  rows: unknown[],
  extra?: Record<string, unknown>,
) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    void input;
    return new Response(JSON.stringify({ rows, ...extra }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <EngagementWorkspaceSection
          title={title}
          engagementId={engagementId}
          organisationId="org"
          userId="user"
          timeZone="Australia/Sydney"
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return fetchMock;
}

afterEach(() => vi.unstubAllGlobals());

describe("engagement Reports / QA / Audit History tabs", () => {
  it("are rendered from engagements' own panels, not other domains' stubs", () => {
    expect(Object.keys(panels).sort()).toEqual([
      "Audit History",
      "QA",
      "Reports",
    ]);
    expect(Object.keys(external).sort()).toEqual([
      "Client Portal",
      "Evidence",
      "Findings",
      "Retesting",
    ]);
  });

  it.each([
    ["Reports", "reports", "No reports for this engagement yet", "0 reports"],
    ["QA", "qa", "No findings are in QA review.", "0 findings"],
    [
      "Audit History",
      "audit",
      "No audit history for this engagement.",
      "0 events",
    ],
  ])(
    "%s shows its heading and empty state",
    async (title, path, empty, state) => {
      const fetchMock = renderTab(title, []);
      expect(await screen.findByRole("heading", { name: title })).toBeTruthy();
      expect(screen.getByText(empty)).toBeTruthy();
      expect(screen.getByText(state)).toBeTruthy();
      expect(String(fetchMock.mock.calls[0]![0])).toContain(
        `/api/app/engagements/engagements/${engagementId}/${path}`,
      );
      expect(screen.queryByText(/Not yet ported/)).toBeNull();
    },
  );

  it("lists report rows with links, version, portal visibility, and create link", async () => {
    renderTab("Reports", [
      {
        id: "r1",
        title: "Final report",
        status: "changes_requested",
        currentVersion: 2,
        clientVisible: true,
        updatedAt: "2026-10-01T00:00:00.000Z",
      },
    ]);
    const link = await screen.findByRole("link", { name: "Final report" });
    expect(link.getAttribute("href")).toBe("/reports/r1");
    expect(screen.getByText("changes requested")).toBeTruthy();
    expect(screen.getByText("Shared in portal")).toBeTruthy();
    expect(screen.getByText(/Version 2 · Updated/)).toBeTruthy();
    expect(screen.getByText("1 report")).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "New report" }).getAttribute("href"),
    ).toBe(`/reports?engagementId=${engagementId}`);
  });

  it("hides report creation links on the Reports tab when canCreateReport is false", async () => {
    renderTab(
      "Reports",
      [
        {
          id: "r1",
          title: "Final report",
          status: "published",
          updatedAt: "2026-10-01T00:00:00.000Z",
        },
      ],
      { canCreateReport: false },
    );
    expect(
      await screen.findByRole("link", { name: "Final report" }),
    ).toBeTruthy();
    expect(screen.queryByRole("link", { name: "New report" })).toBeNull();
  });

  it("lists QA findings linking to the findings tab", async () => {
    renderTab("QA", [
      {
        id: "f1",
        identifier: "F-001",
        title: "SQLi",
        severity: "critical",
        status: "ready_for_review",
      },
    ]);
    const link = await screen.findByRole("link", { name: "F-001" });
    expect(link.getAttribute("href")).toBe(
      `/engagements/${engagementId}?view=findings&finding=f1`,
    );
    expect(screen.getByText("ready for review")).toBeTruthy();
  });
});

it("shows the outgoing reader separately from the person revoking access", async () => {
  renderTab("Audit History", [
    {
      id: "a1",
      action: "portal.access_revoked",
      targetType: "engagement",
      actorName: "Alex Morgan",
      createdAt: "2027-01-01T00:00:00.000Z",
      portalAccess: "Portal account · Kit Brown (kit@example.test) · standard",
    },
  ]);
  expect(await screen.findByText("engagement · Alex Morgan")).toBeTruthy();
  expect(screen.getByText(/Kit Brown/)).toBeTruthy();
});
