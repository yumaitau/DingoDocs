import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import AuditPage from "./audit-page";

function renderAudit(initial = "/audit") {
  const router = createMemoryRouter(
    [{ path: "/audit", element: <AuditPage /> }],
    {
      initialEntries: [initial],
    },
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

describe("audit page", () => {
  it("trims filter params on SPA submit and falls back on unsafe CSV hrefs", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      const search = new URL(url, "http://localhost").searchParams;
      return Response.json({
        filters: {
          q: search.get("q") ?? "",
          action: search.get("action") ?? "",
          targetType: search.get("targetType") ?? "",
          format: "",
        },
        csvHref: "https://evil.example/steal.csv",
        rows: [],
      });
    });
    vi.stubGlobal("fetch", fetchMock);

    const router = renderAudit();
    expect(
      await screen.findByRole("heading", { name: "Audit Log" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Export CSV" })).toHaveAttribute(
      "href",
      "/api/exports/audit?format=csv",
    );

    const searchInput = screen.getByLabelText("Search");
    expect(searchInput).toHaveAttribute("maxLength", "200");
    fireEvent.change(searchInput, { target: { value: "  finding  " } });
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "   " },
    });
    fireEvent.change(screen.getByLabelText("Target type"), {
      target: { value: " finding " },
    });
    fireEvent.submit(screen.getByRole("form", { name: "Audit filters" }));

    await waitFor(() =>
      expect(router.state.location.search).toBe(
        "?q=finding&targetType=finding",
      ),
    );
  });
});
