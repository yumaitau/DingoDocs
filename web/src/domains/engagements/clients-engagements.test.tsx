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
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ClientPage, ClientsPage, NewClientPage } from "./clients";
import { EngagementsPage, NewEngagementPage } from "./engagements";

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

function renderRoutes(
  routes: Array<{ path: string; element: React.ReactNode }>,
  initialEntry: string,
) {
  const router = createMemoryRouter(routes, { initialEntries: [initialEntry] });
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

describe("ClientsPage, NewClientPage, and ClientPage", () => {
  it("lists clients with filtered counts, encoded links, and Clear reset", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          rows: [
            {
              id: "client/1?x=2",
              name: "Northstar Bank",
              legalName: "Northstar Bank Pty Ltd",
              industry: "Financial Services",
              securityClassification: "CONFIDENTIAL",
              address: null,
              reportPreferences: null,
              retentionPolicy: null,
              updatedAt: "2026-12-20T00:00:00Z",
            },
          ],
          total: 4,
        }),
      ),
    );

    const router = renderRoutes(
      [{ path: "/clients", element: <ClientsPage /> }],
      "/clients?q=Northstar",
    );

    const clientLink = await screen.findByRole("link", {
      name: /Northstar Bank/,
    });
    expect(clientLink).toHaveAttribute("href", "/clients/client%2F1%3Fx%3D2");
    expect(screen.getByText("1 of 4 clients")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Clear" }));
    await waitFor(() =>
      expect(
        router.state.location.pathname + router.state.location.search,
      ).toBe("/clients"),
    );

    cleanup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({ rows: [], total: 0, canCreateClient: false }),
      ),
    );
    renderRoutes([{ path: "/clients", element: <ClientsPage /> }], "/clients");
    expect(await screen.findByText("No clients yet")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /New client/ })).toBeNull();
  });

  it("paginates ClientsPage across pages", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        const url = new URL(input, "http://localhost");
        const page = Number(url.searchParams.get("page") || "1");
        return jsonResponse({
          rows: [
            {
              id: `client-${page}`,
              name: `Client Page ${page}`,
              legalName: null,
              industry: "Tech",
              securityClassification: "CONFIDENTIAL",
              address: null,
              reportPreferences: null,
              retentionPolicy: null,
              updatedAt: "2026-12-20T00:00:00Z",
            },
          ],
          total: 52,
          pagination: { page, pageSize: 25, total: 52 },
        });
      }),
    );
    const router = renderRoutes(
      [{ path: "/clients", element: <ClientsPage /> }],
      "/clients",
    );
    expect(
      await screen.findByRole("link", { name: /Client Page 1/ }),
    ).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "1 to 25 of 52 clients",
    );
    fireEvent.click(screen.getByRole("link", { name: "Next" }));
    expect(
      await screen.findByRole("link", { name: /Client Page 2/ }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname + router.state.location.search).toBe(
      "/clients?page=2",
    );
  });

  it("renders NewClientPage and submits create-client", async () => {
    const calls: Array<{ url: string; method: string; body: string }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        const method = init?.method ?? "GET";
        calls.push({ url, method, body: String(init?.body ?? "") });
        if (method === "POST" && url.endsWith("/create-client")) {
          return jsonResponse({ ok: true, redirect: "/clients/c-new" });
        }
        return jsonResponse({ ok: true });
      }),
    );

    const router = renderRoutes(
      [
        { path: "/clients/new", element: <NewClientPage /> },
        { path: "/clients/:id", element: <h1>Created client page</h1> },
      ],
      "/clients/new",
    );

    fireEvent.change(await screen.findByLabelText("Client name"), {
      target: { value: "Southern Cross Health" },
    });
    fireEvent.change(screen.getByLabelText("Legal name"), {
      target: { value: "Southern Cross Health Pty Ltd" },
    });
    fireEvent.change(screen.getByLabelText("Industry"), {
      target: { value: "Healthcare" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Create client" }).closest("form")!,
    );

    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/clients/c-new"),
    );
    const post = calls.find((c) => c.method === "POST");
    expect(post?.url).toBe("/api/app/engagements/create-client");
    expect(JSON.parse(post?.body ?? "{}")).toEqual({
      name: "Southern Cross Health",
      legalName: "Southern Cross Health Pty Ltd",
      industry: "Healthcare",
    });
  });

  it("renders ClientPage profile, contacts, defaults submission, and 404 NotFound", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url,
            body: JSON.parse(String(init.body ?? "{}")) as Record<
              string,
              unknown
            >,
          });
          return jsonResponse({ ok: true });
        }
        if (url.endsWith("/clients/missing")) {
          return jsonResponse(
            { error: { code: "not_found", message: "Client not found" } },
            404,
          );
        }
        return jsonResponse({
          client: {
            id: "c-1",
            organisationId: "org-1",
            name: "Harbour Logistics",
            legalName: "Harbour Logistics Ltd",
            industry: "Logistics",
            securityClassification: "RESTRICTED",
            address: "10 Circular Quay, Sydney",
            reportPreferences: {
              pageSize: "A4",
              redactionTerms: "HarbourInternal",
            },
            retentionPolicy: {
              evidenceDays: 90,
              findingDays: 365,
              reportDays: 730,
              engagementDays: 365,
            },
            updatedAt: "2026-12-20T00:00:00Z",
          },
          erasure: {
            contacts: 1,
            engagements: 3,
            findings: 4,
            reports: 1,
            versions: 2,
            evidence: 1,
            cleanupItems: 7,
            templates: 0,
            programmes: 0,
            opportunities: 0,
            riskMatrices: 0,
            slaPolicies: 0,
            blocked: true,
            holds: 1,
            retainUntil: "2027-01-01T00:00:00Z",
          },
          contacts: [
            {
              id: "k-1",
              name: "Alex Morgan",
              email: "alex@example.test",
              contactType: "primary",
              role: "Head of Security",
              userId: "outside-list",
              portalUserEmail: "linked@example.test",
              portalUserLinked: true,
            },
          ],
          portalUsers: [
            {
              id: "u-portal-1",
              name: "Sam Client",
              email: "sam@example.test",
              role: "client_user",
            },
          ],
          canManageContacts: true,
          canCreateEngagement: true,
          engagements: [
            {
              id: "eng-1",
              name: "Harbour API Assessment",
              reference: "ENG-2026-010",
              type: "API Assessment",
              status: "testing",
              startDate: "2026-07-01",
              endDate: "2026-07-15",
              progress: 40,
            },
          ],
          engagementCount: 3,
        });
      }),
    );

    renderRoutes(
      [{ path: "/clients/:id", element: <ClientPage /> }],
      "/clients/c-1",
    );

    expect(
      await screen.findByRole("heading", { name: "Harbour Logistics" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /New engagement/ }),
    ).toHaveAttribute("href", "/engagements/new?clientId=c-1");
    expect(
      screen.getByRole("link", { name: "Harbour API Assessment" }),
    ).toHaveAttribute("href", "/engagements/eng-1");
    expect(
      screen.getByText("Showing latest 1 of 3 visible engagements."),
    ).toBeInTheDocument();
    expect(screen.getByText("Alex Morgan")).toBeInTheDocument();
    expect(screen.getByText("portal account")).toBeInTheDocument();
    expect(screen.getByText(/Removal blocked/)).toHaveTextContent(
      "Active holds: 1. Latest retention date: 2027-01-01 00:00:00.000 UTC",
    );
    expect(screen.getByText(/dingodocs erase-client/)).toHaveTextContent(
      "dingodocs erase-client --org org-1 --client c-1",
    );
    expect(screen.getByText("10 Circular Quay, Sydney")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "View engagements" }),
    ).toHaveAttribute("href", "/engagements?q=Harbour%20Logistics");
    expect(screen.getByLabelText("Default page size")).toHaveValue("A4");
    expect(screen.getByLabelText("Evidence days")).toHaveValue(90);

    fireEvent.change(screen.getByLabelText("Contact name"), {
      target: { value: "Sam Client" },
    });
    fireEvent.change(screen.getByLabelText("Contact email"), {
      target: { value: "sam@example.test" },
    });
    fireEvent.change(screen.getByLabelText("Contact type"), {
      target: { value: "technical" },
    });
    fireEvent.change(screen.getByLabelText("Job title"), {
      target: { value: "Security Engineer" },
    });
    fireEvent.change(screen.getByLabelText("Portal account"), {
      target: { value: "u-portal-1" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Add contact" }).closest("form")!,
    );
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: "/api/app/engagements/create-client-contact",
      body: expect.objectContaining({
        clientId: "c-1",
        name: "Sam Client",
        email: "sam@example.test",
        contactType: "technical",
        role: "Security Engineer",
        userId: "u-portal-1",
      }),
    });

    const contactLinkSelect = screen.getByLabelText(
      "Portal account for Alex Morgan",
    );
    expect(contactLinkSelect).toHaveValue("outside-list");
    expect(contactLinkSelect).toHaveDisplayValue(/linked@example.test/);
    fireEvent.change(contactLinkSelect, { target: { value: "u-portal-1" } });
    fireEvent.submit(contactLinkSelect.closest("form")!);
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]).toEqual({
      url: "/api/app/engagements/update-client-contact",
      body: {
        clientId: "c-1",
        contactId: "k-1",
        userId: "u-portal-1",
      },
    });

    fireEvent.click(screen.getByRole("button", { name: "Remove Alex Morgan" }));
    const removeDialog = await screen.findByRole("dialog", {
      name: "Remove client contact?",
    });
    fireEvent.click(
      within(removeDialog).getByRole("button", { name: "Remove contact" }),
    );
    await waitFor(() => expect(posts).toHaveLength(3));
    expect(posts[2]).toEqual({
      url: "/api/app/engagements/delete-client-contact",
      body: {
        clientId: "c-1",
        contactId: "k-1",
      },
    });

    fireEvent.change(screen.getByLabelText("Default page size"), {
      target: { value: "LETTER" },
    });
    fireEvent.change(screen.getByLabelText("Engagement days"), {
      target: { value: "180" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Save defaults" }).closest("form")!,
    );

    await waitFor(() => expect(posts).toHaveLength(4));
    expect(posts[3]).toEqual({
      url: "/api/app/engagements/save-client-defaults",
      body: expect.objectContaining({
        clientId: "c-1",
        pageSize: "LETTER",
        engagementDays: "180",
      }),
    });

    cleanup();
    renderRoutes(
      [{ path: "/clients/:id", element: <ClientPage /> }],
      "/clients/missing",
    );
    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();
  });

  it("edits client profile inline on demand and hides editing for read-only users", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    let canManageContacts = true;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url,
            body: JSON.parse(String(init.body ?? "{}")) as Record<
              string,
              unknown
            >,
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          client: {
            id: "c-1",
            name: "Harbour Logistics",
            legalName: "Harbour Logistics Ltd",
            tradingName: "Harbour Freight",
            industry: "Logistics",
            securityClassification: "RESTRICTED",
            address: "10 Circular Quay, Sydney",
            notes: "Out-of-hours testing preferred.",
            reportPreferences: {},
            retentionPolicy: {},
            updatedAt: "2026-12-20T00:00:00Z",
          },
          contacts: [],
          portalUsers: [],
          canManageContacts,
          canCreateEngagement: false,
          engagements: [],
          engagementCount: 0,
        });
      }),
    );

    renderRoutes(
      [{ path: "/clients/:id", element: <ClientPage /> }],
      "/clients/c-1",
    );

    expect(await screen.findByText("Harbour Freight")).toBeInTheDocument();
    expect(
      screen.getByText("Out-of-hours testing preferred."),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText("Client name")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Edit profile" }));
    fireEvent.change(screen.getByLabelText("Client name"), {
      target: { value: "Harbour Group" },
    });
    fireEvent.change(screen.getByLabelText("Trading name"), {
      target: { value: "Harbour Maritime" },
    });
    fireEvent.change(screen.getByLabelText("Security classification"), {
      target: { value: "PROTECTED" },
    });
    fireEvent.change(screen.getByLabelText("Notes"), {
      target: { value: "Escalate P1 findings immediately." },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Save profile" }).closest("form")!,
    );

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: "/api/app/engagements/update-client",
      body: {
        clientId: "c-1",
        name: "Harbour Group",
        legalName: "Harbour Logistics Ltd",
        tradingName: "Harbour Maritime",
        industry: "Logistics",
        securityClassification: "PROTECTED",
        address: "10 Circular Quay, Sydney",
        notes: "Escalate P1 findings immediately.",
      },
    });
    await waitFor(() =>
      expect(screen.queryByLabelText("Client name")).not.toBeInTheDocument(),
    );

    cleanup();
    canManageContacts = false;
    renderRoutes(
      [{ path: "/clients/:id", element: <ClientPage /> }],
      "/clients/c-1",
    );
    expect(
      await screen.findByRole("heading", { name: "Harbour Logistics" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Edit profile" }),
    ).not.toBeInTheDocument();
  });
});

describe("EngagementsPage and NewEngagementPage", () => {
  it("toggles filter pills, resets filters, and clamps progress width", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          rows: [
            {
              id: "eng-1",
              name: "API Security Review",
              reference: "ENG-2026-001",
              type: "API Assessment",
              status: "in_progress",
              health: "at_risk",
              progress: 140,
              startDate: "2026-07-01",
              endDate: "2026-07-15",
            },
          ],
        }),
      ),
    );

    const router = renderRoutes(
      [{ path: "/engagements", element: <EngagementsPage /> }],
      "/engagements?q=API&filter=at_risk",
    );

    expect(
      await screen.findByRole("link", { name: "API Security Review" }),
    ).toHaveAttribute("href", "/engagements/eng-1");
    expect(screen.getByRole("link", { name: "At risk" })).toHaveAttribute(
      "aria-current",
      "true",
    );
    expect(screen.getByText("140%")).toBeInTheDocument();

    const progressBar = screen
      .getByText("140%")
      .closest("td")!
      .querySelector('[style*="width"]') as HTMLElement;
    expect(progressBar.style.width).toBe("100%");

    // Clicking the active filter toggles it off while keeping the search query.
    fireEvent.click(screen.getByRole("link", { name: "At risk" }));
    await waitFor(() =>
      expect(
        router.state.location.pathname + router.state.location.search,
      ).toBe("/engagements?q=API"),
    );

    // Reset clears both search and filter.
    fireEvent.click(await screen.findByRole("link", { name: "Reset" }));
    await waitFor(() =>
      expect(
        router.state.location.pathname + router.state.location.search,
      ).toBe("/engagements"),
    );

    cleanup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ rows: [], canCreateEngagement: false })),
    );
    renderRoutes(
      [{ path: "/engagements", element: <EngagementsPage /> }],
      "/engagements",
    );
    expect(
      await screen.findByRole("heading", { name: "Engagements" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /New engagement/ })).toBeNull();
  });

  it("renders pagination controls, range status, and client names across pages", async () => {
    const requested: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        requested.push(input);
        const url = new URL(input, "http://localhost");
        const page = Number(url.searchParams.get("page") || "1");
        return jsonResponse({
          rows: [
            {
              id: `eng-p${page}`,
              clientName: "Harbour Bank",
              name: `Assessment page ${page}`,
              reference: `ENG-2026-0${page}`,
              type: "API Assessment",
              status: "testing",
              health: "on_track",
              progress: 50,
              startDate: "2026-07-01",
              endDate: "2026-07-15",
            },
          ],
          pagination: { page, pageSize: 25, total: 60 },
        });
      }),
    );

    const router = renderRoutes(
      [{ path: "/engagements", element: <EngagementsPage /> }],
      "/engagements?filter=active",
    );

    expect(
      await screen.findByRole("link", { name: "Assessment page 1" }),
    ).toBeInTheDocument();
    const reference = screen.getByText("ENG-2026-01");
    expect(reference).toHaveClass("whitespace-nowrap");
    expect(reference.closest("td")).toHaveTextContent(
      "Harbour Bank · ENG-2026-01 · API Assessment",
    );
    expect(screen.getByRole("status")).toHaveTextContent(
      "1 to 25 of 60 engagements",
    );
    expect(screen.getByText("Page 1 of 3")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();

    fireEvent.click(screen.getByRole("link", { name: "Next" }));
    expect(
      await screen.findByRole("link", { name: "Assessment page 2" }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname + router.state.location.search).toBe(
      "/engagements?filter=active&page=2",
    );
    expect(screen.getByRole("status")).toHaveTextContent(
      "26 to 50 of 60 engagements",
    );
    expect(requested.some((url) => url.includes("page=2"))).toBe(true);
  });

  it("disables Create engagement when no clients exist and enables it when clients are present", async () => {
    let clients: Array<{ id: string; name: string }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ clients })),
    );

    renderRoutes(
      [{ path: "/engagements/new", element: <NewEngagementPage /> }],
      "/engagements/new",
    );
    expect(
      await screen.findByText("Create a client before creating an engagement."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Create engagement" }),
    ).toBeDisabled();

    cleanup();
    clients = [{ id: "c-1", name: "Northstar Bank" }];
    renderRoutes(
      [{ path: "/engagements/new", element: <NewEngagementPage /> }],
      "/engagements/new",
    );
    expect(
      await screen.findByRole("option", { name: "Northstar Bank" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Create engagement" }),
    ).toBeEnabled();

    // Prefills client and name from query parameters, ignoring unknown clientId.
    cleanup();
    clients = [
      { id: "c-1", name: "Northstar Bank" },
      { id: "c-2", name: "Harbour Logistics" },
    ];
    renderRoutes(
      [{ path: "/engagements/new", element: <NewEngagementPage /> }],
      "/engagements/new?clientId=c-2&name=Q3%20Cloud%20Review",
    );
    expect(await screen.findByLabelText("Client")).toHaveValue("c-2");
    expect(screen.getByLabelText("Engagement name")).toHaveValue(
      "Q3 Cloud Review",
    );

    cleanup();
    renderRoutes(
      [{ path: "/engagements/new", element: <NewEngagementPage /> }],
      "/engagements/new?clientId=unknown",
    );
    expect(await screen.findByLabelText("Client")).toHaveValue("");
  });

  it("renders read-only report and retention defaults on ClientPage when canManageContacts is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          client: {
            id: "c-ro",
            name: "Northstar Bank",
            legalName: "Northstar Bank Pty Ltd",
            industry: "Finance",
            securityClassification: "CONFIDENTIAL",
            address: null,
            reportPreferences: {
              pageSize: "A4",
              redactionTerms: "Project Raven",
            },
            retentionPolicy: {
              evidenceDays: 90,
              findingDays: 365,
              reportDays: 730,
              engagementDays: 1095,
            },
            updatedAt: "2026-12-20T00:00:00Z",
          },
          contacts: [],
          engagements: [],
          canManageContacts: false,
          canCreateEngagement: false,
        }),
      ),
    );

    renderRoutes(
      [{ path: "/clients/:id", element: <ClientPage /> }],
      "/clients/c-ro",
    );
    expect(
      await screen.findByRole("heading", { name: "Northstar Bank" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save defaults" })).toBeNull();
    expect(screen.getByText("A4")).toBeInTheDocument();
    expect(screen.getByText("Project Raven")).toBeInTheDocument();
    expect(screen.getByText("90 days")).toBeInTheDocument();
    expect(screen.getByText("730 days")).toBeInTheDocument();
  });
});
