import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMemoryRouter, MemoryRouter, RouterProvider } from "react-router";
import { GroupGuard } from "@/app/guards";
import { RouteError } from "@/app/router";
import { AuthLayout } from "@/domains/authcore/auth-layout";
import { api, browserNavigation } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { getDictionary, LOCALE_STORAGE_KEY, locales } from "./i18n";
import { AppShell, ClientPortalShell, isActivePath } from "./shells";
import { Result } from "./ui";

type FetchCall = { url: string; init?: RequestInit };

function mockFetch(handler: (call: FetchCall) => unknown) {
  const calls: FetchCall[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      const body = handler({ url, init });
      return new Response(JSON.stringify(body ?? {}), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
  return calls;
}

function renderShell(path: string, portal = false) {
  const Shell = portal ? ClientPortalShell : AppShell;
  const router = createMemoryRouter(
    [
      {
        path: "*",
        element: (
          <Shell organisationName="Acme Security" userName="Owner Person">
            <h1>Page</h1>
          </Shell>
        ),
      },
    ],
    { initialEntries: [path] },
  );
  const client = new QueryClient();
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

// Node 26 ships an experimental global localStorage that shadows jsdom's
// (undefined without --localstorage-file); give the tests a real Storage.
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

beforeEach(() => {
  // cmdk measures its list; jsdom has no ResizeObserver.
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
});

describe("AppShell (app-shell.tsx parity)", () => {
  it("renders 13 primary and 5 administration links and marks the active one", async () => {
    mockFetch(() => ({ notifications: [], unreadCount: 0 }));
    renderShell("/engagements/abc");
    const primary = screen.getByRole("navigation", { name: "Primary" });
    const admin = screen.getByRole("navigation", { name: "Administration" });
    expect(within(primary).getAllByRole("link")).toHaveLength(13);
    expect(within(admin).getAllByRole("link")).toHaveLength(5);
    expect(
      within(primary).getByRole("link", { name: "Engagements" }),
    ).toHaveAttribute("aria-current", "page");
    expect(
      within(primary).getByRole("link", { name: "Dashboard" }),
    ).not.toHaveAttribute("aria-current");
    expect(
      screen.getByRole("button", { name: "Sign out Owner Person" }),
    ).toBeInTheDocument();
    // Desktop sidebar + mobile header each render a bell (CSS hides one).
    await waitFor(() =>
      expect(
        screen.getAllByRole("button", { name: "Notifications" }),
      ).toHaveLength(2),
    );
  });

  it("switches language, persists it and relabels navigation", async () => {
    mockFetch(() => ({ notifications: [], unreadCount: 0 }));
    renderShell("/dashboard");
    const select = screen.getByLabelText("Language");
    fireEvent.change(select, { target: { value: "de" } });
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("de");
    expect(await screen.findByLabelText("Sprache")).toHaveValue("de");
    expect(screen.getByRole("link", { name: "Übersicht" })).toBeInTheDocument();
  });

  it("opens the command palette with Ctrl+K and lists every destination", async () => {
    mockFetch(() => ({ notifications: [], unreadCount: 0 }));
    renderShell("/dashboard");
    act(() => {
      fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    });
    const dialog = await screen.findByRole("dialog", {
      name: "Command palette",
    });
    for (const label of Object.values(getDictionary("en").nav))
      expect(
        within(dialog).getByRole("option", { name: label }),
      ).toBeInTheDocument();
    expect(
      within(dialog).getByRole("option", { name: "Create engagement" }),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByPlaceholderText(
        "Search pages, clients, engagements, or actions",
      ),
    ).toBeInTheDocument();
  });

  it("returns focus to the button that opened the palette or the drawer", async () => {
    mockFetch(() => ({ notifications: [], unreadCount: 0 }));
    renderShell("/dashboard");
    for (const [name, dialogName] of [
      [/^Search or jump to/, "Command palette"],
      ["Open command palette", "Command palette"],
      ["Open navigation", "Navigation"],
    ] as const) {
      const opener = screen.getByRole("button", { name });
      fireEvent.click(opener);
      const dialog = await screen.findByRole("dialog", { name: dialogName });
      fireEvent.keyDown(dialog, { key: "Escape" });
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
      await waitFor(() => expect(opener).toHaveFocus());
    }
  });

  it("moves focus from the drawer to the palette, then back to the menu button", async () => {
    mockFetch(() => ({ notifications: [], unreadCount: 0 }));
    renderShell("/dashboard");
    const menu = screen.getByRole("button", { name: "Open navigation" });
    fireEvent.click(menu);
    const drawer = await screen.findByRole("dialog", { name: "Navigation" });
    fireEvent.click(
      within(drawer).getByRole("button", { name: /^Search or jump to/ }),
    );
    const palette = await screen.findByRole("dialog", {
      name: "Command palette",
    });
    // Outlast the drawer's deferred focus hand-back before checking.
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
    expect(palette).toContainElement(document.activeElement as HTMLElement);
    fireEvent.keyDown(palette, { key: "Escape" });
    await waitFor(() => expect(menu).toHaveFocus());
  });

  it("returns focus to the bell when Escape closes notifications", async () => {
    mockFetch(() => ({ notifications: [], unreadCount: 0 }));
    renderShell("/dashboard");
    const bell = (
      await screen.findAllByRole("button", { name: "Notifications" })
    )[0];
    fireEvent.click(bell);
    const markAll = await screen.findByRole("button", {
      name: "Mark all read",
    });
    markAll.focus();
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Mark all read" }),
      ).toBeNull(),
    );
    expect(bell).toHaveFocus();
  });

  it("notification bell shows unread count, navigates and marks read", async () => {
    const calls = mockFetch(({ init }) =>
      init?.method === "POST"
        ? { notifications: [], unreadCount: 0 }
        : {
            notifications: [
              {
                id: "n1",
                title: "Army navigation notification",
                eventType: "x",
                actionUrl: "/clients",
                readAt: null,
                createdAt: "2026-01-01T00:00:00.000Z",
              },
            ],
            unreadCount: 1,
          },
    );
    const router = renderShell("/dashboard");
    const bells = await screen.findAllByRole("button", {
      name: "Notifications, 1 unread",
    });
    fireEvent.click(bells[0]);
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Army navigation notification",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/clients"),
    );
    const post = calls.find((c) => c.init?.method === "POST");
    expect(post?.url).toBe("/api/notifications");
    expect(JSON.parse(String(post?.init?.body))).toEqual({ id: "n1" });
    expect(new Headers(post?.init?.headers).get("X-DingoDocs-Action")).toBe(
      "1",
    );
  });

  it("ignores unsafe notification action URLs", async () => {
    mockFetch(({ init }) =>
      init?.method === "POST"
        ? { notifications: [], unreadCount: 0 }
        : {
            notifications: [
              {
                id: "n2",
                title: "Unsafe redirect notification",
                eventType: "x",
                actionUrl: "/\\evil.example.test/phish",
                readAt: null,
                createdAt: "2026-01-01T00:00:00.000Z",
              },
            ],
            unreadCount: 1,
          },
    );
    const router = renderShell("/dashboard");
    const bells = await screen.findAllByRole("button", {
      name: "Notifications, 1 unread",
    });
    fireEvent.click(bells[0]);
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Unsafe redirect notification",
      }),
    );
    expect(router.state.location.pathname).toBe("/dashboard");
  });

  it("surfaces command palette search failures and caps query length at 200 characters", async () => {
    const searchUrls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.startsWith("/api/search")) {
          searchUrls.push(url);
          return new Response(
            JSON.stringify({
              error: {
                code: "internal_error",
                message: "Search index unavailable",
              },
            }),
            { status: 503, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({ notifications: [], unreadCount: 0 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    renderShell("/dashboard");
    act(() => {
      fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    });
    const input = (await screen.findByPlaceholderText(
      "Search pages, clients, engagements, or actions",
    )) as HTMLInputElement;
    expect(input).toHaveAttribute("maxLength", "200");
    const longQuery = "a".repeat(250);
    fireEvent.change(input, { target: { value: longQuery } });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Search index unavailable",
    );
    expect(screen.queryByText("No matching commands")).toBeNull();
    expect(searchUrls).toHaveLength(1);
    const parsed = new URL(searchUrls[0], "http://localhost");
    expect(parsed.searchParams.get("q")).toHaveLength(200);
  });

  it("does not refetch notifications when closing the popover and surfaces mark-read failures", async () => {
    const calls: FetchCall[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, init });
        if (init?.method === "POST") {
          return new Response(
            JSON.stringify({
              error: {
                code: "service_unavailable",
                message: "Notifications could not be updated",
              },
            }),
            { status: 503, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            notifications: [
              {
                id: "n1",
                title: "Unread alert",
                eventType: "x",
                actionUrl: "/clients",
                readAt: null,
                createdAt: "2026-01-01T00:00:00.000Z",
              },
            ],
            unreadCount: 1,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    renderShell("/dashboard");
    const bells = await screen.findAllByRole("button", {
      name: "Notifications, 1 unread",
    });
    const getCountBeforeOpen = calls.filter(
      (c) => !c.init?.method || c.init.method === "GET",
    ).length;
    fireEvent.click(bells[0]);
    await screen.findByRole("button", { name: "Unread alert" });
    const getCountAfterOpen = calls.filter(
      (c) => !c.init?.method || c.init.method === "GET",
    ).length;
    expect(getCountAfterOpen).toBe(getCountBeforeOpen + 1);

    fireEvent.click(screen.getByRole("button", { name: "Mark all read" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Notifications could not be updated",
    );

    fireEvent.click(bells[0]);
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Mark all read" }),
      ).toBeNull(),
    );
    const getCountAfterClose = calls.filter(
      (c) => !c.init?.method || c.init.method === "GET",
    ).length;
    expect(getCountAfterClose).toBe(getCountAfterOpen);
  });

  it("redirects on 401 when marking notifications read and routes API search hits via browserNavigation", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.startsWith("/api/search")) {
          return new Response(
            JSON.stringify({
              results: [
                {
                  type: "report",
                  id: "r1",
                  title: "Q4 Report PDF",
                  subtitle: "PDF preview",
                  href: "/api/reports/r1/preview",
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (init?.method === "POST") {
          return new Response(
            JSON.stringify({
              error: {
                code: "authentication_required",
                message: "Authentication required",
              },
            }),
            { status: 401, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            notifications: [
              {
                id: "n1",
                title: "Session alert",
                eventType: "x",
                actionUrl: "/clients",
                readAt: null,
                createdAt: "2026-01-01T00:00:00.000Z",
              },
            ],
            unreadCount: 1,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    try {
      renderShell("/dashboard");
      const bells = await screen.findAllByRole("button", {
        name: "Notifications, 1 unread",
      });
      fireEvent.click(bells[0]);
      await screen.findByRole("button", { name: "Session alert" });
      fireEvent.click(screen.getByRole("button", { name: "Mark all read" }));
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith(
          expect.stringMatching(/^\/sign-in\?next=/),
        ),
      );

      assignSpy.mockClear();
      act(() => {
        fireEvent.keyDown(window, { key: "k", ctrlKey: true });
      });
      const input = await screen.findByPlaceholderText(
        "Search pages, clients, engagements, or actions",
      );
      fireEvent.change(input, { target: { value: "Q4 Report" } });
      fireEvent.click(
        await screen.findByRole("option", { name: /Q4 Report PDF/ }),
      );
      expect(assignSpy).toHaveBeenCalledWith("/api/reports/r1/preview");
    } finally {
      assignSpy.mockRestore();
    }
  });

  it("redirects when command palette search receives 401", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.startsWith("/api/search")) {
          return new Response(
            JSON.stringify({
              error: {
                code: "authentication_required",
                message: "Authentication required",
              },
            }),
            { status: 401, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({ notifications: [], unreadCount: 0 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    try {
      renderShell("/dashboard");
      act(() => {
        fireEvent.keyDown(window, { key: "k", ctrlKey: true });
      });
      const input = await screen.findByPlaceholderText(
        "Search pages, clients, engagements, or actions",
      );
      fireEvent.change(input, { target: { value: "expired" } });
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith(
          expect.stringMatching(/^\/sign-in\?next=/),
        ),
      );
    } finally {
      assignSpy.mockRestore();
    }
  });
});

describe("ClientPortalShell", () => {
  it("shows clients their notifications", async () => {
    mockFetch(({ init }) =>
      init?.method === "POST"
        ? { notifications: [], unreadCount: 0 }
        : {
            notifications: [
              {
                id: "n1",
                title: "Report published: Final report",
                eventType: "report.published",
                actionUrl: "/portal/engagements/e1",
                readAt: null,
                createdAt: "2026-01-01T00:00:00.000Z",
              },
            ],
            unreadCount: 1,
          },
    );
    const router = renderShell("/portal", true);
    fireEvent.click(
      await screen.findByRole("button", { name: "Notifications, 1 unread" }),
    );
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Report published: Final report",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/portal/engagements/e1"),
    );
  });

  it("keeps the portal navigation names", () => {
    renderShell("/portal/security", true);
    const nav = screen.getByRole("navigation", { name: "Client portal" });
    expect(within(nav).getByRole("link", { name: "Security" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    for (const name of ["Engagements", "Preferences"])
      expect(within(nav).getByRole("link", { name })).toBeInTheDocument();
    expect(
      screen.getByText("Restricted to engagements explicitly", {
        exact: false,
      }),
    ).toBeInTheDocument();
  });
});

describe("i18n", () => {
  it("has every nav key in all four locales", () => {
    const keys = Object.keys(getDictionary("en").nav).sort();
    expect(keys).toHaveLength(18);
    for (const locale of locales)
      expect(Object.keys(getDictionary(locale).nav).sort()).toEqual(keys);
  });
  it("matches nested destinations only on path boundaries", () => {
    expect(isActivePath("/reports/1", "/reports")).toBe(true);
    expect(isActivePath("/reportsx", "/reports")).toBe(false);
  });
});

describe("signing out while a page is loading", () => {
  it("goes to /sign-in when the page's request is refused meanwhile", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      });
    let refusePage!: () => void;
    const pageResponse = new Promise<Response>((resolve) => {
      refusePage = () =>
        resolve(json(401, { error: { code: "authentication_required" } }));
    });
    let finishSignOut!: () => void;
    const signOutResponse = new Promise<Response>((resolve) => {
      finishSignOut = () => resolve(json(200, { success: true }));
    });
    const fetchMock = vi.fn((url: string) => {
      if (String(url).includes("/slow-page")) return pageResponse;
      if (String(url).includes("/sign-out")) return signOutResponse;
      return Promise.resolve(json(200, {}));
    });
    vi.stubGlobal("fetch", fetchMock);

    function SlowPage() {
      const query = useQuery({
        queryKey: ["portal", "slow-page"],
        queryFn: () => api("/api/app/slow-page"),
      });
      if (query.error) throw query.error;
      return <h1>Page</h1>;
    }
    const visited: string[] = [];
    const router = createMemoryRouter(
      [
        {
          path: "/portal",
          errorElement: <RouteError />,
          element: (
            <ClientPortalShell
              organisationName="Acme Security"
              userName="Portal Person"
            >
              <SlowPage />
            </ClientPortalShell>
          ),
        },
        { path: "/sign-in", element: <h1>Welcome back</h1> },
      ],
      { initialEntries: ["/portal"] },
    );
    router.subscribe(({ location }) =>
      visited.push(location.pathname + location.search),
    );
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Sign out Portal Person" }),
    );
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([url]) => String(url).includes("/sign-out")),
      ).toBe(true),
    );
    // The session is gone on the server before the browser hears about it.
    await act(async () => {
      refusePage();
      // React Query hands the result to the page on a later tick.
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    await act(async () => {
      finishSignOut();
      await signOutResponse;
    });
    await screen.findByRole("heading", { name: "Welcome back" });
    expect(new Set(visited)).toEqual(new Set(["/sign-in"]));
  });

  it("shows a client the portal menu, not the staff menu, while MFA enrolment is required", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async (url: string) =>
          new Response(
            JSON.stringify(
              String(url).includes("/api/app/session")
                ? {
                    user: {
                      id: "u1",
                      name: "Portal Person",
                      email: "p@x.test",
                    },
                    session: { id: "s1", expiresAt: "", createdAt: "" },
                    organisation: {
                      organisationId: "o1",
                      name: "Acme Security",
                    },
                    isClient: true,
                    mfa: { inScope: true, satisfied: false, blocked: true },
                  }
                : {},
            ),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    const router = createMemoryRouter(
      [
        {
          element: <GroupGuard group="app" />,
          children: [
            { path: "/account/security", element: <h1>Account security</h1> },
          ],
        },
      ],
      { initialEntries: ["/account/security"] },
    );
    render(
      <QueryClientProvider client={new QueryClient()}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );
    await screen.findByRole("heading", { name: "Account security" });
    expect(
      screen.getByRole("navigation", { name: "Client portal" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Clients" })).toBeNull();
  });

  it("lands on plain /sign-in under GroupGuard without spurious 401 session refetch, then guards /portal again", async () => {
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      });
    let signedIn = true;
    const sessionCalls: number[] = [];
    const fetchMock = vi.fn(async (url: string) => {
      if (String(url).includes("/api/app/session")) {
        const status = signedIn ? 200 : 401;
        sessionCalls.push(status);
        if (!signedIn) {
          return json(401, { error: { code: "authentication_required" } });
        }
        return json(200, {
          user: {
            id: "u1",
            name: "Portal Person",
            email: "portal@example.invalid",
            emailVerified: true,
            image: null,
            timeZone: "Australia/Sydney",
            twoFactorEnabled: false,
            role: null,
          },
          session: { id: "s1", expiresAt: "", createdAt: "" },
          organisation: {
            organisationId: "o1",
            slug: "acme",
            name: "Acme Security",
            role: "client_user",
            timeZone: "Australia/Sydney",
          },
          isClient: true,
          mfa: { inScope: false, satisfied: true, blocked: false },
        });
      }
      if (String(url).includes("/sign-out")) {
        signedIn = false;
        return json(200, { success: true });
      }
      return json(200, {});
    });
    vi.stubGlobal("fetch", fetchMock);

    const visited: string[] = [];
    const router = createMemoryRouter(
      [
        {
          element: <GroupGuard group="portal" />,
          children: [
            {
              errorElement: <RouteError />,
              children: [
                { path: "/portal", element: <h1>Your engagements</h1> },
              ],
            },
          ],
        },
        {
          element: <AuthLayout />,
          children: [
            {
              path: "/sign-in",
              lazy: async () => ({
                Component: function LazySignIn() {
                  return <h1>Welcome back</h1>;
                },
              }),
            },
          ],
        },
      ],
      { initialEntries: ["/portal"] },
    );
    router.subscribe(({ location }) =>
      visited.push(location.pathname + location.search),
    );
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );

    await screen.findByRole("heading", { name: "Your engagements" });
    fireEvent.click(
      screen.getByRole("button", { name: "Sign out Portal Person" }),
    );
    await screen.findByRole("heading", { name: "Welcome back" });
    expect(visited.filter((path) => path !== "/portal")).toEqual(["/sign-in"]);
    expect(router.state.location.pathname + router.state.location.search).toBe(
      "/sign-in",
    );
    expect(sessionCalls).toEqual([200]);

    // Visiting /portal again after sign-out must still guard and preserve next=.
    await act(async () => {
      await router.navigate("/portal");
    });
    await waitFor(() =>
      expect(
        router.state.location.pathname + router.state.location.search,
      ).toBe("/sign-in?next=%2Fportal"),
    );
  });

  it("does not ask for notifications before multi-factor set-up is finished", async () => {
    const fetchMock = vi.fn(async (_url: string) =>
      Response.json({ notifications: [], unreadCount: 0 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const queryClient = new QueryClient();
    const shell = (blocked: boolean) => (
      <QueryClientProvider client={queryClient}>
        <SessionProvider
          value={{
            user: {
              id: "u1",
              name: "Case User",
              email: "case@example.test",
              emailVerified: true,
              image: null,
              timeZone: "Australia/Sydney",
              twoFactorEnabled: false,
              role: "user",
            },
            session: { id: "s1", expiresAt: "", createdAt: "" },
            organisation: null,
            isClient: false,
            mfa: { inScope: true, satisfied: !blocked, blocked },
          }}
        >
          <MemoryRouter>
            <AppShell organisationName="Dingo Security" userName="Case User">
              <p>Body</p>
            </AppShell>
          </MemoryRouter>
        </SessionProvider>
      </QueryClientProvider>
    );
    const asked = () =>
      fetchMock.mock.calls.filter(([url]) => url === "/api/notifications");
    const { rerender } = render(shell(true));
    await screen.findByText("Body");
    expect(asked()).toHaveLength(0);
    rerender(shell(false));
    await waitFor(() => expect(asked().length).toBeGreaterThan(0));
    vi.unstubAllGlobals();
  });

  it("hides admin-only sidebar and command palette routes for non-admin roles", async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const sessionFor = (role: string) => ({
      user: {
        id: "u1",
        name: "Case User",
        email: "case@example.test",
        emailVerified: true,
        image: null,
        timeZone: "Australia/Sydney",
        twoFactorEnabled: false,
        role: null,
      },
      session: {
        id: "s1",
        expiresAt: "2027-01-01T00:00:00Z",
        createdAt: "2026-12-01T00:00:00Z",
      },
      organisation: {
        organisationId: "org1",
        slug: "dingo",
        name: "Dingo Security",
        role,
        timeZone: "Australia/Sydney",
      },
      isClient: false,
      mfa: { inScope: false, satisfied: true, blocked: false },
    });

    const { rerender } = render(
      <QueryClientProvider client={queryClient}>
        <SessionProvider value={sessionFor("consultant")}>
          <MemoryRouter initialEntries={["/dashboard"]}>
            <AppShell organisationName="Dingo Security" userName="Case User">
              <p>Body</p>
            </AppShell>
          </MemoryRouter>
        </SessionProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByRole("link", { name: "Team" })).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Preferences" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Audit Log" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Integrations" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Settings" })).toBeNull();

    rerender(
      <QueryClientProvider client={queryClient}>
        <SessionProvider value={sessionFor("organisation_owner")}>
          <MemoryRouter initialEntries={["/dashboard"]}>
            <AppShell organisationName="Dingo Security" userName="Case User">
              <p>Body</p>
            </AppShell>
          </MemoryRouter>
        </SessionProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByRole("link", { name: "Audit Log" })).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Integrations" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Settings" })).toBeInTheDocument();
  });

  it("hides Create engagement in command palette for consultants and skips redundant notification POSTs", async () => {
    const calls = mockFetch(() => ({
      notifications: [
        {
          id: "n-read",
          title: "Already read alert",
          eventType: "finding.published",
          actionUrl: "/clients",
          readAt: "2026-12-27T01:00:00.000Z",
          createdAt: "2026-12-27T00:00:00.000Z",
        },
      ],
      unreadCount: 0,
    }));
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={queryClient}>
        <SessionProvider
          value={{
            user: {
              id: "u1",
              name: "Case User",
              email: "case@example.test",
              emailVerified: true,
              image: null,
              timeZone: "Australia/Sydney",
              twoFactorEnabled: false,
              role: null,
            },
            session: {
              id: "s1",
              expiresAt: "2027-01-01T00:00:00Z",
              createdAt: "2026-12-01T00:00:00Z",
            },
            organisation: {
              organisationId: "org1",
              slug: "dingo",
              name: "Dingo Security",
              role: "consultant",
              timeZone: "Australia/Sydney",
            },
            isClient: false,
            mfa: { inScope: false, satisfied: true, blocked: false },
          }}
        >
          <MemoryRouter initialEntries={["/dashboard"]}>
            <AppShell organisationName="Dingo Security" userName="Case User">
              <p>Body</p>
            </AppShell>
          </MemoryRouter>
        </SessionProvider>
      </QueryClientProvider>,
    );

    // Command palette hides Quick actions -> Create engagement for consultant
    act(() => {
      fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    });
    const dialog = await screen.findByRole("dialog", {
      name: "Command palette",
    });
    expect(
      within(dialog).queryByRole("option", { name: "Create engagement" }),
    ).toBeNull();
    fireEvent.keyDown(dialog, { key: "Escape" });

    // Notification bell skips POST on Mark all read (0 unread) and already-read item click
    const bell = (
      await screen.findAllByRole("button", { name: "Notifications" })
    )[0];
    fireEvent.click(bell);
    const markAll = await screen.findByRole("button", {
      name: "Mark all read",
    });
    fireEvent.click(markAll);
    const itemBtn = await screen.findByRole("button", {
      name: "Already read alert",
    });
    fireEvent.click(itemBtn);
    expect(calls.some((c) => c.init?.method === "POST")).toBe(false);
  });

  it("copies one-time secrets from platform Result", async () => {
    const writeText = vi.fn(async () => {});
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    render(
      <Result
        state={{
          message: "Copy this SCIM token now.",
          secret: "dd_scim_secret_token",
        }}
      />,
    );
    expect(screen.getByLabelText("One-time secret")).toHaveValue(
      "dd_scim_secret_token",
    );
    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    expect(await screen.findByRole("button", { name: "Copied" })).toBeVisible();
    expect(writeText).toHaveBeenCalledWith("dd_scim_secret_token");
  });
});
