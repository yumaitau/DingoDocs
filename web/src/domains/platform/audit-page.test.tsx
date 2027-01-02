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
import AuditPage, { auditNavigation } from "./audit-page";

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

  it("renders readable actor names, Reset link, and pagination across pages", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const search = new URL(url, "http://localhost").searchParams;
        const page = Number(search.get("page") || "1");
        return Response.json({
          filters: {
            q: search.get("q") ?? "",
            action: search.get("action") ?? "",
            targetType: search.get("targetType") ?? "",
            format: "",
          },
          csvHref: "/api/exports/audit?action=report.published&format=csv",
          pagination: { page, pageSize: 50, total: 120 },
          rows: [
            {
              id: `ev-${page}`,
              action: `report.published.${page}`,
              targetType: "report",
              targetId: "12345678-1111-2222-3333-444444444444",
              actorId: "abcdef12-1111-2222-3333-444444444444",
              actorName: "Alex Morgan",
              actorEmail: "alex@example.test",
              impersonatedUserId: "99999999-1111-2222-3333-444444444444",
              impersonatedUserName: "Jordan Lee",
              impersonatedUserEmail: "jordan@example.test",
              requestId: "req-1234567890",
              createdAtLabel: "28 Dec 2026, 12:00 am AEDT",
            },
          ],
        });
      }),
    );

    const router = renderAudit("/audit?action=report.published");
    expect(await screen.findByText("Alex Morgan")).toBeInTheDocument();
    expect(screen.getByText("alex@example.test")).toBeInTheDocument();
    expect(screen.getByText("Acting as Jordan Lee")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "1 to 50 of 120 events",
    );
    expect(screen.getByRole("link", { name: "Reset" })).toHaveAttribute(
      "href",
      "/audit",
    );

    fireEvent.click(screen.getByRole("link", { name: "Next" }));
    expect(await screen.findByText("report.published.2")).toBeInTheDocument();
    expect(router.state.location.search).toBe(
      "?action=report.published&page=2",
    );
    expect(screen.getByRole("status")).toHaveTextContent(
      "51 to 100 of 120 events",
    );
  });

  it("waits for fresh audit data before redirecting ?format=csv", async () => {
    const replace = vi
      .spyOn(auditNavigation, "replace")
      .mockImplementation(() => {});
    let resolveCsv!: (value: Response) => void;
    const fetchMock = vi.fn((url: string) => {
      const search = new URL(url, "http://localhost").searchParams;
      if (search.get("format") === "csv") {
        return new Promise<Response>((resolve) => {
          resolveCsv = resolve;
        });
      }
      return Promise.resolve(
        Response.json({
          filters: { q: "", action: "a", targetType: "", format: "" },
          csvHref: "/api/exports/audit?action=a&format=csv",
          rows: [],
        }),
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    try {
      const router = renderAudit("/audit?action=a");
      expect(
        await screen.findByRole("heading", { name: "Audit Log" }),
      ).toBeInTheDocument();

      await router.navigate("/audit?action=b&format=csv");
      await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
      expect(replace).not.toHaveBeenCalled();

      resolveCsv(
        Response.json({
          filters: { q: "", action: "b", targetType: "", format: "csv" },
          csvHref: "/api/exports/audit?action=b&format=csv",
          rows: [],
        }),
      );
      await waitFor(() =>
        expect(replace).toHaveBeenCalledWith(
          "/api/exports/audit?action=b&format=csv",
        ),
      );
      expect(replace).toHaveBeenCalledTimes(1);
    } finally {
      replace.mockRestore();
    }
  });

  it("displays SIEM delivery status warning, CSV truncation notice, service key attribution, and empty text", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          filters: { q: "", action: "", targetType: "", format: "" },
          csvHref: "/api/exports/audit?format=csv",
          exportLimit: 10000,
          siem: {
            configured: true,
            waiting: 3,
            deadLetter: 2,
            lastConfirmedDeliveryAt: "2027-01-01T10:00:00.000Z",
            lastFailureAt: "2027-01-01T10:05:00.000Z",
            lastError: "HTTP 503",
          },
          pagination: { page: 1, pageSize: 50, total: 10042 },
          rows: [
            {
              id: "ev-svc-1",
              action: "finding.created",
              targetType: "finding",
              targetId: "12345678-1111-2222-3333-444444444444",
              actorId: "abcdef12-1111-2222-3333-444444444444",
              actorName: "Dana Owner",
              actorEmail: "dana@example.test",
              apiKeyId: "99999999-1111-2222-3333-444444444444",
              apiKeyKind: "service",
              apiKeyPrefix: "dd_svc_abcd",
              serviceAccountId: "88888888-1111-2222-3333-444444444444",
              serviceAccountName: "Nightly Nuclei Bot",
              requestId: "req-svc-1",
              createdAtLabel: "2 Jan 2027, 10:00 am AEDT",
            },
            {
              id: "ev-human-key-create",
              action: "api_key.created",
              targetType: "api_key",
              targetId: "77777777-1111-2222-3333-444444444444",
              actorId: "abcdef12-1111-2222-3333-444444444444",
              actorName: "Dana Owner",
              actorEmail: "dana@example.test",
              serviceAccountId: "66666666-1111-2222-3333-444444444444",
              serviceAccountName: "Human Created Bot",
              requestId: "req-human-1",
              createdAtLabel: "2 Jan 2027, 10:01 am AEDT",
            },
          ],
        }),
      ),
    );

    renderAudit();
    expect(
      await screen.findByText(/SIEM forwarding: Configured/),
    ).toBeInTheDocument();
    expect(screen.getByText("Waiting: 3")).toBeInTheDocument();
    expect(screen.getByText("Given up: 2")).toBeInTheDocument();
    expect(
      screen.getByText(/Last confirmed delivery: 2027-01-01T10:00:00.000Z/),
    ).toBeInTheDocument();

    const alerts = screen.getAllByRole("alert");
    expect(
      alerts.some(
        (el) =>
          /SIEM delivery warning: 2 event\(s\) given up\..*siem-resend/.test(
            el.textContent ?? "",
          ) && /HTTP 503/.test(el.textContent ?? ""),
      ),
    ).toBe(true);
    expect(
      alerts.some((el) =>
        /CSV export is limited to 10,000 events/.test(el.textContent ?? ""),
      ),
    ).toBe(true);

    expect(
      screen.getByText("Service key: Nightly Nuclei Bot (dd_svc_abcd)"),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Human Created Bot/)).not.toBeInTheDocument();
  });

  it("keeps the expected empty-state text when no events match", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          filters: { q: "", action: "", targetType: "", format: "" },
          csvHref: "/api/exports/audit?format=csv",
          rows: [],
        }),
      ),
    );
    renderAudit();
    expect(
      await screen.findByText("No audit events recorded yet."),
    ).toBeInTheDocument();
  });
});
