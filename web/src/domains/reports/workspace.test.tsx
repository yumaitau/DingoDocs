// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { Component, type ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EngagementReportsSection } from "./workspace";

const props = {
  engagementId: "11111111-1111-4111-8111-111111111111",
  organisationId: "o",
  userId: "u",
  timeZone: "UTC",
};

class Boundary extends Component<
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

function mount(node: ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Boundary>{node}</Boundary>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return client;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("EngagementReportsSection", () => {
  it("shows a loading state instead of flashing zero reports while pending", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise<Response>(() => {})),
    );
    mount(<EngagementReportsSection {...props} />);
    expect(screen.getByText("Loading reports…")).toBeInTheDocument();
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(
      screen.queryByText("No reports for this engagement yet"),
    ).not.toBeInTheDocument();
  });

  it("surfaces a failed request to the error boundary", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              error: { code: "forbidden", message: "Access denied" },
              requestId: "r",
            }),
            {
              status: 403,
              headers: { "content-type": "application/json" },
            },
          ),
      ),
    );
    mount(<EngagementReportsSection {...props} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "boundary: Access denied",
    );
  });

  it("renders report rows, version, portal sharing status, and count once loaded", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              reports: [
                {
                  id: "rep-1",
                  title: "Q4 Web Assessment",
                  status: "published",
                  currentVersion: 2,
                  clientVisible: true,
                  updatedAt: "2026-12-20T00:00:00Z",
                },
                {
                  id: "rep-2",
                  title: "Internal Draft",
                  status: "draft",
                  currentVersion: 1,
                  clientVisible: false,
                  updatedAt: "2026-12-21T00:00:00Z",
                },
              ],
            }),
            {
              status: 200,
              headers: { "content-type": "application/json" },
            },
          ),
      ),
    );
    mount(<EngagementReportsSection {...props} />);
    expect(
      await screen.findByRole("link", { name: "Q4 Web Assessment" }),
    ).toHaveAttribute("href", "/reports/rep-1");
    expect(screen.getByText("2 reports")).toBeInTheDocument();
    expect(screen.getByText(/Version 2 · Updated/)).toBeInTheDocument();
    expect(screen.getByText(/Version 1 · Updated/)).toBeInTheDocument();
    expect(screen.getAllByText("Shared in portal")).toHaveLength(1);
    expect(screen.getByText("published")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "New report" })).toHaveAttribute(
      "href",
      `/reports?engagementId=${encodeURIComponent(props.engagementId)}`,
    );
  });

  it("hides report creation links when canCreateReport is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ reports: [], canCreateReport: false })),
    );
    mount(<EngagementReportsSection {...props} />);
    expect(
      await screen.findByText("No reports for this engagement yet"),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "New report" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Create a report" })).toBeNull();
  });
});
