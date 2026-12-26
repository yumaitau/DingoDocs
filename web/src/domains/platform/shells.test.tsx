import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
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
import { createMemoryRouter, RouterProvider } from "react-router";
import { getDictionary, LOCALE_STORAGE_KEY, locales } from "./i18n";
import { AppShell, ClientPortalShell, isActivePath } from "./shells";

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
});

describe("ClientPortalShell", () => {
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
