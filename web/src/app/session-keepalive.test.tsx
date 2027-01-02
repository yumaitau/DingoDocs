import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { type ReactNode, useState } from "react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EvidenceUploadZone } from "@/domains/findings/evidence-section";
import {
  action,
  api,
  browserNavigation,
  redirectOnAuthError,
  resetPageIdentity,
} from "@/lib/api";
import { announceSignOut } from "@/lib/session-activity";
import { useUnsavedChangesWarning } from "@/lib/use-unsaved-changes";
import { GroupGuard, idleWarningTime, useIdleLock } from "./guards";

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const IDLE = 15 * MINUTE;
const START = Date.parse("2027-01-02T10:00:00.000Z");

/** In-memory Storage, see idle-lock.test.tsx. */
function memoryStorage(): Storage {
  const items = new Map<string, string>();
  return {
    get length() {
      return items.size;
    },
    clear: () => items.clear(),
    getItem: (key) => items.get(key) ?? null,
    key: (index) => [...items.keys()][index] ?? null,
    removeItem: (key) => void items.delete(key),
    setItem: (key, value) => void items.set(key, String(value)),
  };
}

/**
 * The server's rules (internal/auth/session/store.go): a request extends the
 * session when the last extension is at least idle/5 ago, unless it carries
 * the background header; both limits end it. `skew` is how far the server's
 * clock is ahead of the browser's.
 */
function fakeServer({
  absolute = 12 * 60 * MINUTE,
  skew = 0,
  idle = IDLE,
} = {}) {
  const createdAt = Date.now();
  const endsAt = createdAt + absolute;
  const server = {
    expiresAt: Math.min(createdAt + idle, endsAt),
    pings: [] as number[],
    /** Looks at the session that don't extend it. */
    looks: [] as number[],
    user: "u1",
    createdAt,
    revoked: false,
    idle,
    signOuts: 0,
    offline: false,
    /** The body of the last sign-out. */
    signOutBody: undefined as unknown,
    /** Holds answers about the session back until the test lets them go. */
    hold: undefined as Promise<void> | undefined,
    /** Requests that stay open until the test answers them. */
    pending: [] as Array<(response: Response) => void>,
    alive: () => Date.now() < server.expiresAt,
    /** What lowering the limits does to a session that exists. */
    lower: (to: number) => {
      server.idle = to;
      server.expiresAt = Math.min(server.expiresAt, Date.now() + to);
    },
  };
  const fetchMock = vi.fn((input: unknown, init?: RequestInit) => {
    const url = String(input);
    const now = Date.now();
    if (server.offline) return Promise.reject(new TypeError("Failed to fetch"));
    if (url === "/api/auth/sign-out") {
      server.signOuts += 1;
      server.signOutBody = JSON.parse(String(init?.body ?? "null"));
      server.expiresAt = 0;
      return Promise.resolve(Response.json({ success: true }));
    }
    const background =
      new Headers(init?.headers).get("X-DingoDocs-Background") === "1";
    if (url === "/api/app/session")
      (background ? server.looks : server.pings).push(now);
    if (now >= server.expiresAt)
      return Promise.resolve(
        Response.json(
          { error: { code: "unauthenticated", message: "Sign in" } },
          { status: 401 },
        ),
      );
    if (!background && server.expiresAt - server.idle + server.idle / 5 <= now)
      server.expiresAt = Math.min(now + server.idle, endsAt);
    if (url.includes("/upload") || url.endsWith("/evidence"))
      return new Promise<Response>((resolve) => server.pending.push(resolve));
    if (url !== "/api/app/session")
      return Promise.resolve(Response.json({ ok: true }));
    const answer = Response.json({
      user: { id: server.user, name: "Sam", email: "sam@example.com" },
      revoked: server.revoked || undefined,
      session: {
        id: "s1",
        createdAt: new Date(server.createdAt + skew).toISOString(),
        expiresAt: new Date(server.expiresAt + skew).toISOString(),
        expiresInSeconds: Math.floor((server.expiresAt - now) / SECOND),
        absoluteExpiresInSeconds: Math.floor((endsAt - now) / SECOND),
      },
      organisation: null,
      isClient: false,
      mfa: { inScope: false, satisfied: true, blocked: false },
      sessionLimits: {
        idleSeconds: server.idle / SECOND,
        absoluteSeconds: absolute / SECOND,
        source: "configured",
      },
    });
    return server.hold
      ? server.hold.then(() => answer)
      : Promise.resolve(answer);
  });
  vi.stubGlobal("fetch", fetchMock);
  return server;
}

function LocationEcho() {
  const loc = useLocation();
  return <p data-testid="loc">{`${loc.pathname}${loc.search}`}</p>;
}

function Workspace({ children }: { children?: ReactNode }) {
  useIdleLock(
    IDLE / SECOND,
    true,
    new Date(START).toISOString(),
    undefined,
    "u1",
  );
  return (
    <div>
      <p>Active workspace</p>
      {children}
    </div>
  );
}

function renderTab(element: ReactNode = <Workspace />) {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={["/dashboard?tab=notes"]}>
        <Routes>
          <Route path="/dashboard" element={element} />
          <Route path="/sign-in" element={<LocationEcho />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const pass = (ms: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
const type = () =>
  act(async () => {
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "a" }));
  });
/** The clock moves on but no timer runs, like a computer that sleeps. */
const sleep = (ms: number) => vi.setSystemTime(Date.now() + ms);

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(START);
  const storage = memoryStorage();
  vi.stubGlobal("localStorage", storage);
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: storage,
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetPageIdentity();
});

describe("session keepalive", () => {
  it("keeps the server session alive during 40 minutes of typing", async () => {
    const server = fakeServer();
    renderTab();
    for (let second = 0; second < 40 * 60; second += 5) {
      await type();
      await pass(5 * SECOND);
      expect(server.alive()).toBe(true);
    }
    expect(screen.getByText("Active workspace")).toBeVisible();
    expect(server.signOuts).toBe(0);
    // Every idle/5 at most, and not before the first one is due.
    expect(server.pings[0]! - START).toBeGreaterThanOrEqual(IDLE / 5);
    for (const [index, at] of server.pings.slice(1).entries())
      expect(at - server.pings[index]!).toBeGreaterThanOrEqual(IDLE / 5);
    expect(server.pings.length).toBeGreaterThanOrEqual(10);
  });

  it("tells the server about the last input, so that both limits end together", async () => {
    const server = fakeServer();
    renderTab();
    await pass(2 * MINUTE + 50 * SECOND);
    await type();
    // Away for less than the limit, but longer than since the last request.
    await pass(14 * MINUTE + 50 * SECOND);
    expect(server.pings).toHaveLength(1);
    expect(server.alive()).toBe(true);
    expect(screen.getByText("Active workspace")).toBeVisible();
    await pass(11 * SECOND);
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
  });

  it("only looks without activity, locks at the limit and signs out once", async () => {
    const server = fakeServer();
    renderTab();
    await pass(IDLE - SECOND);
    expect(screen.getByText("Active workspace")).toBeVisible();
    await pass(2 * SECOND);
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    await pass(30 * MINUTE);
    expect(server.pings).toHaveLength(0);
    expect(server.signOuts).toBe(1);
  });

  it("counts a save or upload that runs for 40 minutes as activity", async () => {
    const server = fakeServer();
    renderTab();
    await type();
    const upload = action("/api/app/upload", new FormData());
    for (let minute = 0; minute < 40; minute += 1) {
      await pass(MINUTE);
      expect(server.alive()).toBe(true);
    }
    expect(screen.getByText("Active workspace")).toBeVisible();
    server.pending[0]!(Response.json({ ok: true }));
    await act(async () => void (await upload));
    await pass(IDLE - MINUTE);
    expect(screen.getByText("Active workspace")).toBeVisible();
    await pass(MINUTE + SECOND);
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    expect(server.signOuts).toBe(1);
  });

  it("uploads every queued evidence file when each takes 20 minutes", async () => {
    const server = fakeServer();
    renderTab(
      <Workspace>
        <EvidenceUploadZone engagementId="e1" assets={[]} />
      </Workspace>,
    );
    const input = document.querySelector<HTMLInputElement>("[type=file]")!;
    fireEvent.change(input, {
      target: {
        files: ["a.png", "b.png"].map((name) => new File(["x"], name)),
      },
    });
    await act(async () => void fireEvent.submit(input.closest("form")!));
    for (const filename of ["a.png", "b.png"]) {
      await pass(20 * MINUTE);
      expect(server.alive()).toBe(true);
      const answer = server.pending.shift()!;
      await act(async () =>
        answer(Response.json({ results: [{ ok: true, filename }] })),
      );
    }
    expect(screen.getByText("Active workspace")).toBeVisible();
    expect(server.pending).toHaveLength(0);
  });

  it("sends one request for two tabs and locks neither", async () => {
    const server = fakeServer();
    renderTab();
    renderTab();
    for (let minute = 0; minute < 40; minute += 1) {
      await type();
      await pass(MINUTE);
      expect(server.alive()).toBe(true);
    }
    expect(screen.getAllByText("Active workspace")).toHaveLength(2);
    for (const [index, at] of server.pings.slice(1).entries())
      expect(at - server.pings[index]!).toBeGreaterThanOrEqual(IDLE / 5);
    // Nobody is there any more: both lock, one signs out.
    await pass(IDLE + SECOND);
    expect(screen.getAllByTestId("loc")).toHaveLength(2);
    expect(server.signOuts).toBe(1);
  });

  it("speaks up for another tab that saw the input and was closed", async () => {
    const server = fakeServer();
    renderTab();
    await pass(2 * MINUTE);
    window.localStorage.setItem(
      "dingodocs.lastHumanActivityAt",
      String(Date.now()),
    );
    await pass(IDLE - SECOND);
    expect(server.pings).toHaveLength(1);
    expect(server.alive()).toBe(true);
    expect(screen.getByText("Active workspace")).toBeVisible();
  });

  it.each([
    ["the page gets the focus", () => window.dispatchEvent(new Event("focus"))],
    [
      "a key is pressed",
      () => window.dispatchEvent(new KeyboardEvent("keydown", { key: "a" })),
    ],
  ])("locks at once after sleeping past the limit when %s", async (_, wake) => {
    const server = fakeServer();
    renderTab();
    await type();
    await pass(MINUTE);
    sleep(60 * MINUTE);
    await act(async () => void wake());
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    expect(server.pings).toHaveLength(0);
    expect(server.signOuts).toBe(1);
  });

  it("locks after sleep even with an upload that was running", async () => {
    const server = fakeServer();
    renderTab();
    await type();
    void action("/api/app/upload", new FormData()).catch(() => {});
    await pass(MINUTE);
    sleep(60 * MINUTE);
    await pass(15 * SECOND);
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    expect(server.pings).toHaveLength(0);
    server.pending[0]!(Response.json({ ok: true }));
    await pass(0);
  });

  it("does not lock because it is offline, and asks again when back", async () => {
    const server = fakeServer();
    renderTab();
    server.offline = true;
    for (let minute = 0; minute < 8; minute += 1) {
      await type();
      await pass(MINUTE);
    }
    expect(server.pings).toHaveLength(0);
    expect(screen.getByText("Active workspace")).toBeVisible();
    server.offline = false;
    await act(async () => void window.dispatchEvent(new Event("online")));
    await pass(MINUTE);
    expect(server.pings).toHaveLength(1);
    await pass(10 * MINUTE);
    expect(server.alive()).toBe(true);
    expect(screen.getByText("Active workspace")).toBeVisible();
  });

  it("goes to sign-in when the server says that the session is over", async () => {
    const server = fakeServer();
    renderTab();
    server.expiresAt = 0;
    await pass(4 * MINUTE);
    expect(screen.getByTestId("loc")).toHaveTextContent(
      "/sign-in?next=%2Fdashboard%3Ftab%3Dnotes",
    );
    expect(server.signOuts).toBe(0);
  });

  it("is not kept alive by background polling", async () => {
    const server = fakeServer();
    renderTab();
    const poll = setInterval(() => {
      void api("/api/app/reports/reports/r1", {
        headers: { "X-DingoDocs-Background": "1" },
      }).catch(() => {});
    }, 2 * SECOND);
    await pass(IDLE - 2 * SECOND);
    expect(server.pings).toHaveLength(0);
    expect(server.expiresAt).toBe(START + IDLE);
    await pass(3 * SECOND);
    clearInterval(poll);
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    expect(server.signOuts).toBe(1);
  });
});

describe("what the server says", () => {
  const LONG = 8 * 60 * MINUTE;
  const loc = () => screen.getByTestId("loc");

  it("takes over a lower limit while somebody types, in every tab", async () => {
    const server = fakeServer({ idle: LONG });
    await renderGuarded(<Notes />);
    await renderGuarded(<p>Second tab</p>);
    await pass(10 * MINUTE);
    server.lower(IDLE);
    for (let minute = 0; minute < 40; minute += 1) {
      await type();
      await pass(MINUTE);
      expect(server.alive()).toBe(true);
    }
    expect(screen.getByText("Second tab")).toBeVisible();
    await pass(IDLE + SECOND);
    expect(screen.getAllByTestId("loc")).toHaveLength(2);
    for (const tab of screen.getAllByTestId("loc"))
      expect(tab).toHaveTextContent("/sign-in?reason=idle");
  });

  it("closes a page nobody uses soon after the limit was lowered", async () => {
    const server = fakeServer({ idle: LONG });
    await renderGuarded(<p>Report</p>);
    server.lower(IDLE);
    await pass(IDLE + 2 * SECOND);
    expect(loc()).toHaveTextContent("/sign-in");
    // Only the page itself asked; looking has extended nothing.
    expect(server.pings).toHaveLength(1);
    expect(server.looks.length).toBeGreaterThan(0);
  });

  it("looks at the server at least every three minutes, without extending", async () => {
    const server = fakeServer({ idle: LONG });
    const end = server.expiresAt;
    await renderGuarded(<p>Report</p>);
    await pass(60 * MINUTE);
    expect(server.looks.length).toBeGreaterThanOrEqual(19);
    expect(server.pings).toHaveLength(1); // the page itself, at the start
    expect(server.expiresAt).toBe(end);
  });

  it("leaves the page of a revoked session, with unsaved text, in every tab", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await renderGuarded(<p>Second tab</p>);
    await typeNotes("Not for everybody");
    server.revoked = true;
    await pass(3 * MINUTE + 5 * SECOND);
    expect(screen.queryByLabelText("Notes")).toBeNull();
    expect(screen.queryByText("Second tab")).toBeNull();
    for (const tab of screen.getAllByTestId("loc"))
      expect(tab).toHaveTextContent("/sign-in?error=session_revoked");
    expect(server.signOuts).toBe(0);
  });

  it("leaves the page when the server answers for another person", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await typeNotes("First person's text");
    server.user = "u2";
    await type();
    await pass(3 * MINUTE + 5 * SECOND);
    expect(screen.queryByLabelText("Notes")).toBeNull();
    expect(loc()).toHaveTextContent("/sign-in");
    // The second person stays signed in.
    expect(server.signOuts).toBe(0);
  });

  it("leaves at once when another person signs in in another tab", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await typeNotes("First person's text");
    await pass(MINUTE);
    server.user = "u2";
    server.createdAt = Date.now();
    await renderGuarded(<p>Second person</p>);
    // A browser tells the other tabs; jsdom doesn't within one window.
    await act(
      async () =>
        void window.dispatchEvent(
          new StorageEvent("storage", {
            key: "dingodocs.sessionKeepalive",
            newValue: window.localStorage.getItem("dingodocs.sessionKeepalive"),
          }),
        ),
    );
    expect(screen.queryByLabelText("Notes")).toBeNull();
    expect(screen.getByText("Second person")).toBeVisible();
    expect(server.signOuts).toBe(0);
  });
});

describe("signing out", () => {
  it("leaves the other tabs when somebody signs out in one", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await typeNotes("Half a sentence");
    announceSignOut();
    await pass(15 * SECOND);
    expect(screen.queryByLabelText("Notes")).toBeNull();
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in");
    expect(server.signOuts).toBe(0);
  });

  it("leaves also when an earlier answer arrives after the sign-out", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await typeNotes("Half a sentence");
    let release!: () => void;
    server.hold = new Promise((resolve) => (release = resolve));
    const asked = server.pings.length + server.looks.length;
    await pass(3 * MINUTE + 5 * SECOND);
    expect(server.pings.length + server.looks.length).toBeGreaterThan(asked);
    announceSignOut();
    await act(async () => release());
    await pass(0);
    expect(screen.queryByLabelText("Notes")).toBeNull();
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in");
  });

  it("leaves also when the answer is about a session before that one", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await typeNotes("Half a sentence");
    let release!: () => void;
    server.hold = new Promise((resolve) => (release = resolve));
    await pass(3 * MINUTE + 5 * SECOND);
    // Another tab signed in again, and out.
    const key = "dingodocs.sessionKeepalive";
    window.localStorage.setItem(
      key,
      JSON.stringify({
        ...JSON.parse(window.localStorage.getItem(key)!),
        session: new Date(Date.now()).toISOString(),
      }),
    );
    announceSignOut();
    await act(async () => release());
    await pass(0);
    expect(screen.queryByLabelText("Notes")).toBeNull();
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in");
  });

  it("does not open a page again that closed while offline", async () => {
    const server = fakeServer({ idle: IDLE });
    await renderGuarded(<Notes />);
    // The server saw activity later than this browser knows, so its session
    // outlives the lock.
    server.expiresAt = Date.now() + 2 * IDLE;
    server.offline = true;
    await pass(IDLE + SECOND);
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    expect(server.alive()).toBe(true);
    cleanup();
    server.offline = false;
    await renderGuarded(<p>Report</p>);
    await pass(0);
    expect(screen.queryByText("Report")).toBeNull();
    expect(server.signOuts).toBe(1);
    expect(server.signOutBody).toMatchObject({ sessionId: "s1" });
  });

  it("opens the page of a later sign-in", async () => {
    const server = fakeServer();
    window.localStorage.setItem("dingodocs.pendingSignOut", "an-older-session");
    await renderGuarded(<p>Report</p>);
    expect(screen.getByText("Report")).toBeVisible();
    expect(server.signOuts).toBe(0);
    expect(window.localStorage.getItem("dingodocs.pendingSignOut")).toBeNull();
  });
});

describe("warning before the idle lock", () => {
  const warning = () =>
    screen.queryByText(/Nothing has happened here for a while/);

  it("warns two minutes before, and the button keeps the page", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await typeNotes("Half a sentence");
    await pass(IDLE - 2 * MINUTE - 2 * SECOND);
    expect(warning()).toBeNull();
    await pass(4 * SECOND);
    expect(warning()!.closest("[role=alert]")).toBeVisible();
    const stay = screen.getByRole("button", { name: "Stay signed in" });
    stay.focus();
    expect(stay).toHaveFocus();
    // A click without pointer or key events, as assistive technology makes it.
    await act(async () => stay.click());
    expect(warning()).toBeNull();
    await pass(IDLE - 3 * MINUTE);
    expect(server.alive()).toBe(true);
    expect(screen.getByLabelText("Notes")).toHaveValue("Half a sentence");
    expect(warning()).toBeNull();
  });

  it("goes away when somebody types, here or in another tab", async () => {
    fakeServer();
    await renderGuarded(<Notes />);
    await pass(IDLE - MINUTE);
    expect(warning()).toBeVisible();
    await type();
    expect(warning()).toBeNull();
    await pass(IDLE - MINUTE);
    expect(warning()).toBeVisible();
    window.localStorage.setItem(
      "dingodocs.lastHumanActivityAt",
      String(Date.now()),
    );
    await act(
      async () =>
        void window.dispatchEvent(
          new StorageEvent("storage", {
            key: "dingodocs.lastHumanActivityAt",
            newValue: String(Date.now()),
          }),
        ),
    );
    expect(warning()).toBeNull();
  });

  it("locks when nobody reacts", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await pass(IDLE + SECOND);
    expect(screen.getByTestId("loc")).toHaveTextContent("/sign-in?reason=idle");
    expect(server.signOuts).toBe(1);
  });

  it("leaves at least 20 seconds to react", () => {
    expect(idleWarningTime(MINUTE)).toBe(20 * SECOND);
    expect(idleWarningTime(IDLE)).toBe(2 * MINUTE);
    expect(idleWarningTime(8 * 60 * MINUTE)).toBe(2 * MINUTE);
  });
});

function Notes() {
  const [error, setError] = useState("");
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        action("/api/app/notes", {}).catch((caught) => {
          if (!redirectOnAuthError(caught)) setError("failed");
        });
      }}
    >
      <textarea aria-label="Notes" />
      <button type="submit">Save</button>
      {error}
    </form>
  );
}

async function renderGuarded(page: ReactNode) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={["/dashboard"]}>
        <Routes>
          <Route element={<GroupGuard group="bare" />}>
            <Route path="/dashboard" element={page} />
          </Route>
          <Route path="/sign-in" element={<LocationEcho />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await pass(0);
}

const typeNotes = (value: string) =>
  act(async () => {
    fireEvent.input(screen.getByLabelText("Notes"), { target: { value } });
  });

describe("session notices", () => {
  // The server's clock is ten minutes ahead, or behind.
  it.each([10 * MINUTE, -10 * MINUTE])(
    "warns five minutes before the absolute limit without taking the focus (clock difference %d ms)",
    async (skew) => {
      const server = fakeServer({ absolute: 60 * MINUTE, skew });
      await renderGuarded(<Notes />);
      screen.getByLabelText("Notes").focus();
      const text = /Your session ends within 5 minutes/;
      for (let minute = 0; minute < 54; minute += 1) {
        await type();
        await pass(MINUTE);
      }
      expect(screen.queryByText(text)).toBeNull();
      await pass(MINUTE + 15 * SECOND);
      expect(
        screen.getByText(text).closest("[aria-live=polite]"),
      ).toBeVisible();
      expect(screen.getByLabelText("Notes")).toHaveFocus();
      expect(server.alive()).toBe(true);
      fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
      expect(screen.queryByText(text)).toBeNull();
    },
  );

  it("keeps typed text when a save gets a 401, until somebody signs in again", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    const server = fakeServer();
    await renderGuarded(<Notes />);
    await typeNotes("An hour of work");
    server.expiresAt = 0;
    await act(async () => void fireEvent.click(screen.getByText("Save")));
    expect(screen.getByLabelText("Notes")).toHaveValue("An hour of work");
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Your session expired. Your edits are still on this page.",
    );
    expect(
      screen.getByRole("link", { name: "Sign in in a new tab" }),
    ).toHaveAttribute("target", "_blank");
    expect(assign).not.toHaveBeenCalled();

    // Another tab signs in; this one notices with its next request.
    server.expiresAt = Date.now() + IDLE;
    await pass(4 * MINUTE);
    await type();
    await pass(SECOND);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByLabelText("Notes")).toHaveValue("An hour of work");
  });

  it("goes to sign-in as before when nothing was typed", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    const server = fakeServer();
    await renderGuarded(<Notes />);
    server.expiresAt = 0;
    await act(async () => void fireEvent.click(screen.getByText("Save")));
    expect(assign).toHaveBeenCalledWith(
      expect.stringMatching(/^\/sign-in\?next=/),
    );
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("keeps text typed offline for longer than the session lasted", async () => {
    const server = fakeServer();
    await renderGuarded(<Notes />);
    server.offline = true;
    for (let minute = 0; minute < 20; minute += 1) {
      await typeNotes(`Minute ${minute}`);
      await pass(MINUTE);
    }
    server.offline = false;
    await act(async () => void window.dispatchEvent(new Event("online")));
    await pass(MINUTE);
    expect(server.pings.length).toBeGreaterThan(1);
    expect(screen.getByLabelText("Notes")).toHaveValue("Minute 19");
    expect(screen.getByRole("alert")).toHaveTextContent("Your session expired");
  });

  it("keeps the page of an editor that knows its unsaved changes", async () => {
    function Editor() {
      useUnsavedChangesWarning(true);
      return <p>Editor</p>;
    }
    const server = fakeServer();
    await renderGuarded(<Editor />);
    server.expiresAt = 0;
    await pass(4 * MINUTE);
    await type();
    await pass(SECOND);
    expect(screen.getByText("Editor")).toBeVisible();
    expect(screen.getByRole("alert")).toHaveTextContent("Your session expired");
  });
});
