// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import PortalPage from "./portal-page";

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

describe("PortalPage security posture summary", () => {
  it("renders open breakdown, recurring issues, risk-accepted register, CSV link, and per-engagement badges", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          query: "",
          results: [],
          engagements: [
            {
              id: "eng-2025",
              organisationId: "org-1",
              clientId: "client-1",
              name: "Harbour Annual 2025",
              reference: "HB-2025",
              type: "Web application",
              status: "complete",
              startDate: "2025-05-01",
              endDate: "2025-05-15",
              objectives: null,
              securityClassification: "Confidential",
              clientName: "Harbour Bank",
              contactId: "contact-1",
              accessLevel: "standard",
              findingSummary: {
                total: 3,
                open: 1,
                criticalHighOpen: 1,
                riskAccepted: 1,
                resolved: 1,
              },
            },
            {
              id: "eng-2026",
              organisationId: "org-1",
              clientId: "client-1",
              name: "Harbour Annual 2026",
              reference: "HB-2026",
              type: "Web application",
              status: "reporting",
              startDate: "2026-05-01",
              endDate: "2026-05-15",
              objectives: null,
              securityClassification: "Confidential",
              clientName: "Harbour Bank",
              contactId: "contact-1",
              accessLevel: "standard",
              findingSummary: {
                total: 2,
                open: 2,
                criticalHighOpen: 1,
                riskAccepted: 0,
                resolved: 0,
              },
            },
          ],
          posture: {
            sharedEngagements: 2,
            totalFindings: 5,
            openFindings: 3,
            resolvedFindings: 1,
            riskAcceptedCount: 1,
            openBySeverity: {
              critical: 1,
              high: 1,
              medium: 1,
              low: 0,
              informational: 0,
            },
            openDefinition:
              "Counts client-visible findings still open across your shared assessments (published, remediation in progress, ready for retest, or retested). Excludes resolved, closed, and risk-accepted findings.",
            recurringTotal: 1,
            recurringFindings: [
              {
                title: "BOLA in account statement export",
                severity: "critical",
                reason: "recurring_and_failed_retest",
                assessmentCount: 2,
                failedRetestCount: 1,
                occurrences: [
                  {
                    engagementId: "eng-2025",
                    engagementName: "Harbour Annual 2025",
                    engagementReference: "HB-2025",
                    findingId: "f-2025",
                    identifier: "HB25-001",
                    status: "published",
                    severity: "critical",
                    failedRetests: 0,
                  },
                  {
                    engagementId: "eng-2026",
                    engagementName: "Harbour Annual 2026",
                    engagementReference: "HB-2026",
                    findingId: "f-2026",
                    identifier: "HB26-001",
                    status: "retested",
                    severity: "critical",
                    failedRetests: 1,
                  },
                ],
              },
            ],
            riskAcceptedItems: [
              {
                findingId: "f-ra",
                engagementId: "eng-2025",
                engagementName: "Harbour Annual 2025",
                engagementReference: "HB-2025",
                identifier: "HB25-003",
                title: "Legacy TLS 1.1 on partner gateway",
                severity: "medium",
                clientOwner: "Risk Committee",
                acceptedBy: "Dana CISO",
                rationale: "Accepted until Q3 partner cutover",
                acceptedAt: "2025-06-10T00:00:00Z",
              },
            ],
          },
        }),
      ),
    );

    const router = createMemoryRouter(
      [{ path: "/portal", element: <PortalPage /> }],
      { initialEntries: ["/portal"] },
    );
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );

    expect(
      await screen.findByRole("heading", {
        name: "Security posture across shared tests",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText(/critical: 1/i)).toBeInTheDocument();
    expect(
      screen.getByText("BOLA in account statement export"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Recurring across tests and failed retest/),
    ).toBeInTheDocument();
    expect(
      screen.getByText("HB25-003: Legacy TLS 1.1 on partner gateway"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Accepted until Q3 partner cutover/),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /Download posture summary \(CSV\)/i }),
    ).toHaveAttribute("href", "/api/portal/posture/export");
    expect(screen.getByText("1 open (1 critical/high)")).toBeInTheDocument();
  });
});
