// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { Component, type ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { formatBytes, formatDateTime, refreshEngagementQueries } from "./ui";
import { EngagementQaSection, EvidenceSection } from "./workspace";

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

function respond(status: number, body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        }),
    ),
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("findings workspace sections", () => {
  it("surface a failed page-data request to the error boundary instead of rendering an empty tab", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    respond(403, {
      error: { code: "mfa_required", message: "MFA required" },
      requestId: "r",
    });
    mount(<EvidenceSection {...props} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "boundary: MFA required",
    );
  });

  it("renders QA rows with the TS text when the request succeeds", async () => {
    respond(200, {
      findings: [
        {
          id: "f1",
          identifier: "WEB-001",
          title: "Broken access",
          severity: "high",
          status: "peer_reviewed",
        },
      ],
    });
    mount(<EngagementQaSection {...props} />);
    expect(
      await screen.findByRole("link", { name: "WEB-001" }),
    ).toHaveAttribute(
      "href",
      `/engagements/${props.engagementId}?view=findings`,
    );
    expect(screen.getByText("1 findings")).toBeInTheDocument();
    expect(screen.getByText("peer reviewed")).toBeInTheDocument();
  });

  it("refreshes engagement queries as well as findings queries after an action", async () => {
    const client = new QueryClient();
    const spy = vi.spyOn(client, "invalidateQueries");
    await refreshEngagementQueries(client);
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(2));
    expect(spy.mock.calls.map(([filters]) => filters?.queryKey)).toEqual([
      ["findings"],
      ["engagements"],
    ]);
  });

  it("handles invalid dates, invalid time zones, and negative byte sizes safely", () => {
    expect(formatDateTime("not-a-date", "Australia/Sydney")).toBe("Not set");
    expect(formatDateTime("2026-07-01T00:00:00Z", "Invalid/Zone")).toBe(
      "2026-07-01T00:00:00.000Z",
    );
    expect(formatBytes(-5)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
  });
});
