// SecurityControls is reused by the portal security page without props
// (src/app/(portal)/portal/security/page.tsx); the MFA state then comes
// from the current session like the Next component's authClient.useSession().
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { browserNavigation } from "@/lib/api";
import { SessionProvider, type AppSession } from "@/lib/session";
import AccountSecurityPage from "./account-security-page";
import { SecurityControls } from "./index";
import { InvitationPage, OnboardingPage } from "./onboarding-invite";
import { ForgotPasswordPage } from "./password-pages";

function session(twoFactorEnabled: boolean): AppSession {
  return {
    user: {
      id: "u1",
      name: "Portal User",
      email: "portal@example.test",
      emailVerified: true,
      image: null,
      timeZone: "Australia/Sydney",
      twoFactorEnabled,
      role: "user",
    },
    session: {
      id: "s1",
      expiresAt: "2026-01-01T00:00:00.000Z",
      createdAt: "2026-01-01T00:00:00.000Z",
    },
    organisation: null,
    isClient: true,
    mfa: { inScope: false, satisfied: true, blocked: false },
  };
}

function renderWith(value: AppSession, node: React.ReactNode) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <SessionProvider value={value}>{node}</SessionProvider>
    </QueryClientProvider>,
  );
}

describe("SecurityControls", () => {
  afterEach(cleanup);

  it("falls back to the session's MFA state when no prop is given", () => {
    renderWith(session(true), <SecurityControls />);
    expect(screen.getByText("MFA enabled")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Replace recovery codes" }),
    ).toBeTruthy();
  });

  it("offers enrolment when the session user has no second factor", () => {
    renderWith(session(false), <SecurityControls />);
    expect(screen.getByRole("button", { name: "Enrol MFA" })).toBeTruthy();
    expect(screen.queryByText("MFA enabled")).toBeNull();
  });

  it("an explicit prop wins over the session", () => {
    renderWith(session(false), <SecurityControls twoFactorEnabled />);
    expect(screen.getByText("MFA enabled")).toBeTruthy();
  });

  it("surfaces API errors on ForgotPasswordPage instead of claiming success", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            message: "Too many requests. Please try again later.",
          }),
          { status: 429, statusText: "Too Many Requests" },
        ),
      ),
    );
    try {
      render(
        <MemoryRouter>
          <ForgotPasswordPage />
        </MemoryRouter>,
      );
      fireEvent.change(screen.getByLabelText("Email"), {
        target: { value: "tester@example.test" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Send reset link" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "Too many requests. Please try again later.",
      );
      expect(screen.queryByRole("status")).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("displays an alert when an invitation fails to load with a non-401 error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            error: {
              code: "not_found",
              message: "Invitation expired or revoked",
            },
            requestId: "req-1",
          }),
          {
            status: 404,
            headers: { "content-type": "application/json" },
          },
        ),
      ),
    );
    try {
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/invite/abcdefghijklmnop1234"]}>
            <Routes>
              <Route path="/invite/:token" element={<InvitationPage />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "Invitation expired or revoked",
      );
      expect(screen.queryByText(/Accept this invitation as/)).toBeNull();
      expect(
        screen.getByRole("button", { name: "Accept invitation" }),
      ).toBeDisabled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("names what is being joined, and offers no button to a member", async () => {
    let body: Record<string, unknown> = {
      email: "new@example.test",
      organisationName: "Kite Security",
      role: "client_user",
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json(body)),
    );
    const open = () =>
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/invite/abcdefghijklmnop1234"]}>
            <Routes>
              <Route path="/invite/:token" element={<InvitationPage />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
    try {
      const first = open();
      expect(
        await screen.findByText(/Join Kite Security as client user\./),
      ).toBeVisible();
      first.unmount();
      body = {
        email: "new@example.test",
        organisationName: "Kite Security",
        alreadyMember: true,
      };
      open();
      expect(
        await screen.findByText(/already a member of Kite Security/),
      ).toBeVisible();
      expect(
        screen.getByRole("link", { name: "Open DingoDocs" }),
      ).toHaveAttribute("href", "/dashboard");
      expect(
        screen.queryByRole("button", { name: "Accept invitation" }),
      ).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("lets somebody signed in as the wrong person switch accounts and come back", async () => {
    let signOutFails = true;
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        calls.push(url);
        const signOut = url.endsWith("/sign-out");
        return new Response(
          JSON.stringify(
            signOut
              ? signOutFails
                ? { message: "Unavailable" }
                : { success: true }
              : { email: "wrong@example.test" },
          ),
          {
            status: signOut && signOutFails ? 503 : 200,
            headers: { "content-type": "application/json" },
          },
        );
      }),
    );
    function Location() {
      const { pathname, search } = useLocation();
      return <p>{pathname + search}</p>;
    }
    try {
      render(
        <QueryClientProvider client={new QueryClient()}>
          <MemoryRouter initialEntries={["/invite/abcdefghijklmnop1234"]}>
            <Routes>
              <Route path="/invite/:token" element={<InvitationPage />} />
              <Route path="/sign-in" element={<Location />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
      await screen.findByText(/wrong@example\.test/);
      const change = screen.getByRole("button", {
        name: "Use a different account",
      });
      fireEvent.click(change);
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "Could not sign you out. Try again.",
      );
      signOutFails = false;
      fireEvent.click(change);
      expect(
        await screen.findByText(
          "/sign-in?next=%2Finvite%2Fabcdefghijklmnop1234",
        ),
      ).toBeInTheDocument();
      expect(calls.filter((url) => url.endsWith("/sign-out"))).toHaveLength(2);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("ignores synchronous duplicate ForgotPasswordPage submissions", async () => {
    let resolveReset!: (response: Response) => void;
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(() => {
        calls += 1;
        return new Promise<Response>((resolve) => {
          resolveReset = resolve;
        });
      }),
    );
    try {
      render(
        <MemoryRouter>
          <ForgotPasswordPage />
        </MemoryRouter>,
      );
      const emailInput = screen.getByLabelText("Email");
      fireEvent.change(emailInput, {
        target: { value: "tester@example.test" },
      });
      const form = emailInput.closest("form")!;
      fireEvent.submit(form);
      fireEvent.submit(form);
      await waitFor(() => expect(calls).toBe(1));
      resolveReset(
        new Response(JSON.stringify({ status: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
      expect(await screen.findByRole("status")).toHaveTextContent(
        "reset link has been sent",
      );
      expect(calls).toBe(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("surfaces device revocation errors on AccountSecurityPage", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/revoke-own-session")) {
          return new Response(
            JSON.stringify({
              error: {
                code: "forbidden",
                message: "Could not revoke session",
              },
            }),
            { status: 403, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            timeZone: "Australia/Sydney",
            twoFactorEnabled: false,
            devices: [
              {
                id: "sess-1",
                userAgent: "Firefox on macOS",
                ipAddress: "203.0.113.10",
                createdAt: "2026-01-01T00:00:00.000Z",
                updatedAt: "2026-01-01T00:00:00.000Z",
                expiresAt: "2026-01-02T00:00:00.000Z",
              },
              {
                id: "sess-current",
                userAgent:
                  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
                ipAddress: "203.0.113.12",
                createdAt: "2026-01-01T00:00:00.000Z",
                updatedAt: "2026-01-01T00:00:00.000Z",
                expiresAt: "2026-01-02T00:00:00.000Z",
              },
            ],
            currentSessionId: "sess-current",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    try {
      renderWith(session(false), <AccountSecurityPage />);
      const row = (await screen.findByText("Firefox on macOS")).closest("li")!;
      expect(within(row).queryByText("This device")).toBeNull();
      const currentRow = screen.getByText("Chrome on macOS").closest("li")!;
      expect(within(currentRow).getByText("This device")).toBeVisible();
      fireEvent.click(within(row).getByRole("button", { name: "Revoke" }));
      const dialog = await screen.findByRole("dialog", {
        name: "Sign out this device?",
      });
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Sign out device" }),
      );
      expect(await within(row).findByRole("alert")).toHaveTextContent(
        "Could not revoke session",
      );
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("hides device revocation controls while MFA enrolment is blocking access", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              timeZone: "Australia/Sydney",
              twoFactorEnabled: false,
              devices: [
                {
                  id: "sess-1",
                  userAgent: "Firefox on macOS",
                  ipAddress: "203.0.113.10",
                  createdAt: "2026-01-01T00:00:00.000Z",
                  updatedAt: "2026-01-01T00:00:00.000Z",
                  expiresAt: "2026-01-02T00:00:00.000Z",
                },
              ],
              currentSessionId: "sess-1",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    try {
      const blocked: AppSession = {
        ...session(false),
        mfa: { inScope: true, satisfied: false, blocked: true },
      };
      renderWith(blocked, <AccountSecurityPage />);
      expect(await screen.findByText("Firefox on macOS")).toBeVisible();
      expect(
        screen.getByText(
          "Enrol multi-factor authentication above before revoking signed-in devices.",
        ),
      ).toBeVisible();
      expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
      // People are redirected here from every page, so the page says why.
      expect(screen.getByRole("status")).toHaveTextContent(
        /requires multi-factor authentication/,
      );
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("redirects OnboardingPage to sign-in when unauthenticated", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              error: {
                code: "authentication_required",
                message: "Authentication required",
              },
            }),
            { status: 401, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    try {
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/onboarding"]}>
            <Routes>
              <Route path="/onboarding" element={<OnboardingPage />} />
              <Route path="/sign-in" element={<p>Sign-in route</p>} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
      expect(await screen.findByText("Sign-in route")).toBeVisible();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("redirects OnboardingPage to sign-in when create-organisation returns 401", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/create-organisation")) {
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
        return new Response(JSON.stringify({ redirect: null }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
    );
    try {
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/onboarding"]}>
            <OnboardingPage />
          </MemoryRouter>
        </QueryClientProvider>,
      );
      const input = await screen.findByLabelText("Organisation name");
      fireEvent.change(input, { target: { value: "Acme Security" } });
      fireEvent.submit(input.closest("form")!);
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith(
          expect.stringMatching(/^\/sign-in\?next=/),
        ),
      );
    } finally {
      assignSpy.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("hides organisation creation on OnboardingPage when restricted to platform administrators", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({ redirect: null, canCreateOrganisation: false }),
            {
              status: 200,
              headers: { "content-type": "application/json" },
            },
          ),
      ),
    );
    try {
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/onboarding"]}>
            <OnboardingPage />
          </MemoryRouter>
        </QueryClientProvider>,
      );
      expect(
        await screen.findByRole("heading", {
          name: "No active organisation membership",
        }),
      ).toBeVisible();
      expect(
        screen.getByText(/Only a platform administrator can create/i),
      ).toBeVisible();
      expect(
        screen.queryByRole("button", { name: "Create organisation" }),
      ).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Sign out" })).toBeVisible();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("redirects AccountSecurityPage device revoke on 401 and keeps inline alert on mfa_required", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/revoke-own-session")) {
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
            timeZone: "Australia/Sydney",
            twoFactorEnabled: false,
            devices: [
              {
                id: "sess-401",
                userAgent: "Safari on macOS",
                ipAddress: "203.0.113.11",
                createdAt: "2026-01-01T00:00:00.000Z",
                updatedAt: "2026-01-01T00:00:00.000Z",
                expiresAt: "2026-01-02T00:00:00.000Z",
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    try {
      renderWith(session(false), <AccountSecurityPage />);
      const row = (await screen.findByText("Safari on macOS")).closest("li")!;
      fireEvent.click(within(row).getByRole("button", { name: "Revoke" }));
      const dialog = await screen.findByRole("dialog", {
        name: "Sign out this device?",
      });
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Sign out device" }),
      );
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith(
          expect.stringMatching(/^\/sign-in\?next=/),
        ),
      );
    } finally {
      assignSpy.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("surfaces loading, error retry, and sign-out rejection recovery on restricted OnboardingPage", async () => {
    let phase: "loading" | "error" | "restricted" = "loading";
    let resolvePending!: (res: Response) => void;
    let signOutCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        const url = String(input);
        if (url.endsWith("/api/app/authcore/onboarding")) {
          if (phase === "loading") {
            return new Promise<Response>((resolve) => {
              resolvePending = resolve;
            });
          }
          if (phase === "error") {
            return Promise.resolve(
              new Response(
                JSON.stringify({ error: { message: "Temporary outage" } }),
                {
                  status: 503,
                  headers: { "content-type": "application/json" },
                },
              ),
            );
          }
          return Promise.resolve(
            new Response(
              JSON.stringify({ redirect: null, canCreateOrganisation: false }),
              {
                status: 200,
                headers: { "content-type": "application/json" },
              },
            ),
          );
        }
        if (url.endsWith("/api/auth/sign-out")) {
          signOutCalls++;
          if (signOutCalls === 1) {
            return Promise.reject(new TypeError("network down"));
          }
          return Promise.resolve(
            new Response(JSON.stringify({ success: true }), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
          );
        }
        return Promise.resolve(
          new Response(JSON.stringify({}), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }),
    );
    try {
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/onboarding"]}>
            <Routes>
              <Route path="/onboarding" element={<OnboardingPage />} />
              <Route path="/sign-in" element={<div>Sign in screen</div>} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );

      expect(
        screen.getByRole("heading", { name: "Checking your account…" }),
      ).toBeVisible();
      expect(
        screen.queryByRole("button", { name: "Create organisation" }),
      ).not.toBeInTheDocument();

      phase = "error";
      resolvePending(
        new Response(
          JSON.stringify({ error: { message: "Temporary outage" } }),
          {
            status: 503,
            headers: { "content-type": "application/json" },
          },
        ),
      );
      expect(
        await screen.findByRole("heading", {
          name: "Could not load onboarding status",
        }),
      ).toBeVisible();
      expect(
        screen.queryByRole("button", { name: "Create organisation" }),
      ).not.toBeInTheDocument();

      phase = "restricted";
      fireEvent.click(screen.getByRole("button", { name: "Try again" }));
      expect(
        await screen.findByRole("heading", {
          name: "No active organisation membership",
        }),
      ).toBeVisible();

      const signOutBtn = screen.getByRole("button", { name: "Sign out" });
      fireEvent.click(signOutBtn);
      await waitFor(() => expect(signOutCalls).toBe(1));
      await waitFor(() => expect(signOutBtn).not.toBeDisabled());
      expect(
        await screen.findByText("Could not sign you out. Try again."),
      ).toBeVisible();

      fireEvent.click(signOutBtn);
      await waitFor(() => expect(signOutCalls).toBe(2));
      expect(await screen.findByText("Sign in screen")).toBeVisible();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("lists, renames, and removes registered passkeys on AccountSecurityPage", async () => {
    let passkeys = [
      {
        id: "pk-1",
        name: "Work Laptop",
        deviceType: "multiDevice",
        backedUp: true,
        createdAt: "2026-08-01T00:00:00.000Z",
      },
    ];
    const calls: Array<{ url: string; method: string; body?: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        calls.push({ url, method, body });
        if (url.endsWith("/passkey/update-passkey")) {
          passkeys = passkeys.map((pk) =>
            pk.id === body.id ? { ...pk, name: body.name } : pk,
          );
          return new Response(JSON.stringify({ passkey: passkeys[0] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (url.endsWith("/passkey/delete-passkey")) {
          passkeys = passkeys.filter((pk) => pk.id !== body.id);
          return new Response(JSON.stringify({ status: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            timeZone: "Australia/Sydney",
            twoFactorEnabled: false,
            devices: [],
            passkeys,
            currentSessionId: "s1",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    try {
      renderWith(session(false), <AccountSecurityPage />);
      expect(await screen.findByText("Work Laptop")).toBeVisible();
      expect(screen.getByText(/Synced · added/)).toBeVisible();

      // Rename the passkey
      fireEvent.click(
        screen.getByRole("button", { name: "Rename Work Laptop" }),
      );
      const renameInput = screen.getByLabelText("Rename Work Laptop");
      fireEvent.change(renameInput, { target: { value: "YubiKey 5C" } });
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      expect(await screen.findByText("Passkey renamed.")).toBeVisible();
      expect(await screen.findByText("YubiKey 5C")).toBeVisible();
      expect(
        calls.some(
          (c) =>
            c.url.endsWith("/passkey/update-passkey") &&
            (c.body as { id: string; name: string }).name === "YubiKey 5C",
        ),
      ).toBe(true);

      // Remove the passkey via confirmation dialog
      fireEvent.click(
        screen.getByRole("button", { name: "Remove YubiKey 5C" }),
      );
      const dialog = await screen.findByRole("dialog", {
        name: "Remove passkey?",
      });
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Remove passkey" }),
      );
      expect(await screen.findByText("Passkey removed.")).toBeVisible();
      expect(
        await screen.findByText("No passkeys registered yet."),
      ).toBeVisible();
      expect(
        calls.some(
          (c) =>
            c.url.endsWith("/passkey/delete-passkey") &&
            (c.body as { id: string }).id === "pk-1",
        ),
      ).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("says when a passkey does not count as multi-factor authentication", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          timeZone: "Australia/Sydney",
          twoFactorEnabled: false,
          devices: [],
          passkeys: [
            { name: "Plain key", userVerified: false },
            { name: "Laptop", userVerified: true },
            { name: "Older key", userVerified: null },
          ].map((passkey, index) => ({
            id: `pk-${index}`,
            deviceType: null,
            backedUp: false,
            createdAt: "2027-01-01T00:00:00.000Z",
            ...passkey,
          })),
          currentSessionId: "s1",
        }),
      ),
    );
    try {
      const blocked = session(true);
      blocked.mfa = { ...blocked.mfa, blocked: true, message: "Use a PIN." };
      renderWith(blocked, <AccountSecurityPage />);
      expect(await screen.findByText("Use a PIN.")).toBeVisible();
      const hints = await screen.findAllByText(
        /Does not count as multi-factor authentication/,
      );
      expect(hints).toHaveLength(1);
      expect(hints[0].closest("li")).toHaveTextContent("Plain key");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("displays active sessionLimits on AccountSecurityPage", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              timeZone: "Australia/Sydney",
              twoFactorEnabled: false,
              devices: [],
              passkeys: [],
              currentSessionId: "s1",
              sessionLimits: {
                idleSeconds: 900,
                absoluteSeconds: 43200,
                source: "new_install_default",
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    try {
      renderWith(session(false), <AccountSecurityPage />);
      expect(
        await screen.findByText(
          /Sessions end after 15 minutes without use and after 12 hours at the latest/,
        ),
      ).toBeVisible();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
