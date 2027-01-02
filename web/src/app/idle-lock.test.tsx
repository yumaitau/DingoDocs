import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ACTION_HEADER,
  identityHeaders,
  pinPageIdentity,
  resetPageIdentity,
} from "@/lib/api";
import { markSigningOut, sessionQueryKey } from "@/lib/session";
import { useIdleLock } from "./guards";

// Node 26 ships an experimental global localStorage that shadows jsdom's
// (undefined without --localstorage-file); provide an in-memory Storage.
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

function LocationEcho() {
  const loc = useLocation();
  return <p data-testid="loc">{`${loc.pathname}${loc.search}`}</p>;
}

function IdleHarness({
  idleSeconds,
  active = true,
  sessionStartedAt,
}: {
  idleSeconds: number;
  active?: boolean;
  sessionStartedAt?: string;
}) {
  useIdleLock(idleSeconds, active, sessionStartedAt);
  return (
    <div data-testid="scroller">
      <p>Active workspace</p>
      <input aria-label="Notes" />
    </div>
  );
}

beforeEach(() => {
  const storage = new MemoryStorage();
  vi.stubGlobal("localStorage", storage);
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: storage,
  });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  resetPageIdentity();
});

describe("useIdleLock", () => {
  it("redirects to /sign-in?reason=idle after idleSeconds without human input and resets on human events", () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify({ success: true })));
    vi.stubGlobal("fetch", fetchMock);
    const client = new QueryClient();
    client.setQueryData(sessionQueryKey, { user: { id: "u1" } });
    pinPageIdentity({ userId: "u1", organisationId: "org-1" });

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/dashboard"]}>
          <Routes>
            <Route
              path="/dashboard"
              element={<IdleHarness idleSeconds={900} />}
            />
            <Route path="/sign-in" element={<LocationEcho />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(screen.getByText("Active workspace")).toBeVisible();

    // Advance 10 minutes (< 15m), then emit human activity -> timer resets.
    act(() => {
      vi.advanceTimersByTime(10 * 60 * 1000);
      window.dispatchEvent(new Event("pointerdown"));
    });
    expect(screen.getByText("Active workspace")).toBeVisible();

    // Advance another 10 minutes -> keydown resets.
    act(() => {
      vi.advanceTimersByTime(10 * 60 * 1000);
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "a" }));
    });
    expect(screen.getByText("Active workspace")).toBeVisible();

    // Advance another 10 minutes -> non-bubbling scroll on a nested container resets (capture: true).
    act(() => {
      vi.advanceTimersByTime(10 * 60 * 1000);
      screen
        .getByTestId("scroller")
        .dispatchEvent(new Event("scroll", { bubbles: false }));
    });
    expect(screen.getByText("Active workspace")).toBeVisible();

    // Advance another 10 minutes -> input event resets.
    act(() => {
      vi.advanceTimersByTime(10 * 60 * 1000);
      screen
        .getByLabelText("Notes")
        .dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(screen.getByText("Active workspace")).toBeVisible();

    // Advance another 10 minutes -> wheel event resets.
    act(() => {
      vi.advanceTimersByTime(10 * 60 * 1000);
      window.dispatchEvent(new Event("wheel"));
    });
    expect(screen.getByText("Active workspace")).toBeVisible();

    // Now stay idle for the full 15 minutes -> signs out on server, clears identity/cache, broadcasts lock, redirects.
    act(() => {
      vi.advanceTimersByTime(15 * 60 * 1000 + 100);
    });
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    // The activity above also extended the server session; one sign-out.
    expect(
      fetchMock.mock.calls.filter(([url]) => url === "/api/auth/sign-out"),
    ).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/auth/sign-out",
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        keepalive: true,
        body: JSON.stringify({ disableRedirect: true }),
        headers: expect.objectContaining({
          "content-type": "application/json",
          [ACTION_HEADER]: "1",
          "X-DingoDocs-User": "u1",
          "X-DingoDocs-Organisation": "org-1",
        }),
      }),
    );
    expect(identityHeaders()).toEqual({});
    expect(client.getQueryData(sessionQueryKey)).toBeNull();
    expect(window.localStorage.getItem("dingodocs.idleLockedAt")).toBeTruthy();
    expect(
      window.localStorage.getItem("dingodocs.lastHumanActivityAt"),
    ).toBeNull();
  });

  it("locks other tabs immediately on cross-tab idleLockedAt storage event without duplicate sign-out", () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const client = new QueryClient();
    client.setQueryData(sessionQueryKey, { user: { id: "u2" } });
    pinPageIdentity({ userId: "u2", organisationId: "org-2" });

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/dashboard"]}>
          <Routes>
            <Route
              path="/dashboard"
              element={<IdleHarness idleSeconds={900} />}
            />
            <Route path="/sign-in" element={<LocationEcho />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    act(() => {
      window.dispatchEvent(
        new StorageEvent("storage", {
          key: "dingodocs.idleLockedAt",
          newValue: String(Date.now()),
        }),
      );
    });

    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    expect(fetchMock).not.toHaveBeenCalled();
    expect(identityHeaders()).toEqual({});
    expect(client.getQueryData(sessionQueryKey)).toBeNull();
  });

  it("does not fire idle sign-out when another sign-out is already in progress", () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const client = new QueryClient();

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/dashboard"]}>
          <Routes>
            <Route
              path="/dashboard"
              element={<IdleHarness idleSeconds={60} />}
            />
            <Route path="/sign-in" element={<LocationEcho />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    markSigningOut(client, true);
    act(() => {
      vi.advanceTimersByTime(60 * 1000 + 100);
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText("Active workspace")).toBeVisible();
  });

  it("preserves existing localStorage lastHumanActivityAt when idleSeconds changes across re-renders", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2027-01-02T10:10:00.000Z"));
    const fiveMinutesAgo = Date.now() - 5 * 60 * 1000;
    window.localStorage.setItem(
      "dingodocs.lastHumanActivityAt",
      String(fiveMinutesAgo),
    );
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}"));
    vi.stubGlobal("fetch", fetchMock);
    const client = new QueryClient();

    const { rerender } = render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/dashboard"]}>
          <Routes>
            <Route
              path="/dashboard"
              element={
                <IdleHarness
                  idleSeconds={28800}
                  sessionStartedAt="2027-01-02T10:00:00.000Z"
                />
              }
            />
            <Route path="/sign-in" element={<LocationEcho />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // Mount must NOT overwrite existing valid timestamp.
    expect(window.localStorage.getItem("dingodocs.lastHumanActivityAt")).toBe(
      String(fiveMinutesAgo),
    );

    // Tightening idleSeconds to 600s (10m) must preserve the 5-minute-old timestamp
    // and lock after only the remaining 5 minutes, not a fresh 10 minutes.
    rerender(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/dashboard"]}>
          <Routes>
            <Route
              path="/dashboard"
              element={
                <IdleHarness
                  idleSeconds={600}
                  sessionStartedAt="2027-01-02T10:00:00.000Z"
                />
              }
            />
            <Route path="/sign-in" element={<LocationEcho />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(window.localStorage.getItem("dingodocs.lastHumanActivityAt")).toBe(
      String(fiveMinutesAgo),
    );
    act(() => {
      vi.advanceTimersByTime(5 * 60 * 1000 + 100);
    });
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
  });
});
