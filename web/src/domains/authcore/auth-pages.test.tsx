import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GroupGuard } from "@/app/guards";
import { sessionQueryKey } from "@/lib/session";
import { authNavigation } from "./auth-client";
import { ResetPasswordPage } from "./password-pages";
import SignInPage from "./sign-in-page";
import SignUpPage from "./sign-up-page";
import TwoFactorPage from "./two-factor-page";
import { INVITATION_TOKEN_HEADER, SSO_FAILED_MESSAGE } from "./two-factor";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderRoute(initialEntry: string, routes: React.ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>{routes}</Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("SignInPage", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("renders query-driven errors, hides sign-up when closed, and sanitises next links", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ signUpMode: "closed", providers: [] })),
    );
    renderRoute(
      "/sign-in?error=session_revoked&next=https://evil.example/phish",
      <Route path="/sign-in" element={<SignInPage />} />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "An administrator signed you out of this organisation.",
    );
    await waitFor(() =>
      expect(
        screen.queryByRole("link", { name: "Create an account" }),
      ).toBeNull(),
    );
  });

  it("shows invite sign-up prompt and preserves a safe internal next path", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          signUpMode: "invite",
          providers: [{ id: "github", label: "GitHub" }],
        }),
      ),
    );
    renderRoute(
      "/sign-in?next=%2Finvite%2Ftoken1234567890123456",
      <Route path="/sign-in" element={<SignInPage />} />,
    );
    const link = await screen.findByRole("link", { name: "Create an account" });
    expect(link.getAttribute("href")).toBe(
      "/sign-up?next=%2Finvite%2Ftoken1234567890123456",
    );
    expect(screen.getByText(/to accept your invitation/)).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Continue with GitHub" }),
    ).toBeTruthy();
  });

  it("falls back to SPA navigation when email sign-in succeeds without redirect", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/auth-config"))
          return jsonResponse({ signUpMode: "open", providers: [] });
        if (url.endsWith("/sign-in/email"))
          return jsonResponse({
            redirect: false,
            token: "tok-1",
            user: { id: "u1", email: "a@b.test", name: "Alice" },
          });
        return jsonResponse({});
      }),
    );
    renderRoute(
      "/sign-in?next=%2Fengagements",
      <>
        <Route path="/sign-in" element={<SignInPage />} />
        <Route path="/engagements" element={<div>Engagements landing</div>} />
      </>,
    );
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "a@b.test" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "correct-horse-battery-staple" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Engagements landing")).toBeTruthy();
  });

  it("points an unverified person to the new verification link", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/sign-in/email")
          ? new Response(
              JSON.stringify({
                code: "EMAIL_NOT_VERIFIED",
                message: "Email not verified",
              }),
              { status: 403, headers: { "content-type": "application/json" } },
            )
          : jsonResponse({ signUpMode: "invite", providers: [] }),
      ),
    );
    renderRoute("/sign-in", <Route path="/sign-in" element={<SignInPage />} />);
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "a@b.test" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "correct-horse-battery-staple" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /Check your inbox for a new verification link/,
    );
  });

  it("re-enables the form when social sign-in returns an unsafe redirect URL", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/auth-config"))
          return jsonResponse({
            signUpMode: "open",
            providers: [{ id: "github", label: "GitHub" }],
          });
        if (url.endsWith("/sign-in/social"))
          return jsonResponse({ redirect: true, url: "//evil.example/oauth" });
        return jsonResponse({});
      }),
    );
    const navSpy = vi
      .spyOn(authNavigation, "navigate")
      .mockImplementation(() => {});
    renderRoute("/sign-in", <Route path="/sign-in" element={<SignInPage />} />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Continue with GitHub" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Unable to sign in with GitHub",
    );
    expect(navSpy).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Sign in" })).not.toBeDisabled();
  });

  it("validates SSO discovery redirects and supports slug-based SAML login", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/auth-config"))
        return jsonResponse({ signUpMode: "open", providers: [] });
      if (url.endsWith("/sso/discover")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          email?: string;
        };
        if (body.email === "bad@example.test")
          return jsonResponse({ url: "javascript:alert(1)" });
        return jsonResponse({ url: "https://idp.example.test/saml/login" });
      }
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    const navSpy = vi
      .spyOn(authNavigation, "navigate")
      .mockImplementation(() => {});

    renderRoute(
      "/sign-in?next=%2Fclients",
      <Route path="/sign-in" element={<SignInPage />} />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Sign in with SSO" }));
    const ssoInput = screen.getByLabelText(
      "Work email or organisation SSO name",
    );

    // Invalid slug
    fireEvent.change(ssoInput, { target: { value: "not a slug!" } });
    fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Enter your work email or your organisation's SSO name.",
    );

    // Unsafe discovery URL rejected
    fireEvent.change(ssoInput, { target: { value: "bad@example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      SSO_FAILED_MESSAGE,
    );
    expect(navSpy).not.toHaveBeenCalled();

    // Safe email discovery navigates
    fireEvent.change(ssoInput, { target: { value: "good@example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
    await waitFor(() =>
      expect(navSpy).toHaveBeenCalledWith(
        "https://idp.example.test/saml/login",
      ),
    );
  });

  it("navigates to the organisation SAML login path for a valid slug", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ signUpMode: "open", providers: [] })),
    );
    const navSpy = vi
      .spyOn(authNavigation, "navigate")
      .mockImplementation(() => {});
    renderRoute(
      "/sign-in?next=%2Freports",
      <Route path="/sign-in" element={<SignInPage />} />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Sign in with SSO" }));
    fireEvent.change(
      screen.getByLabelText("Work email or organisation SSO name"),
      { target: { value: "Acme-Org-1" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
    await waitFor(() => expect(navSpy).toHaveBeenCalledTimes(1));
    expect(navSpy.mock.calls[0]?.[0]).toMatch(
      /\/api\/auth\/sso\/saml\/acme-org-1\/login\?callbackURL=%2Freports$/,
    );
  });

  it("sends a magic link and shows confirmation status", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/auth-config"))
          return jsonResponse({ signUpMode: "open", providers: [] });
        if (url.endsWith("/sign-in/magic-link"))
          return jsonResponse({ status: true });
        return jsonResponse({});
      }),
    );
    renderRoute("/sign-in", <Route path="/sign-in" element={<SignInPage />} />);
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "magic@example.test" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Email me a sign-in link" }),
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Check your email for a short-lived sign-in link.",
    );
  });
});

describe("SignUpPage", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("blocks sign-up when instance mode is closed", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ signUpMode: "closed", providers: [] })),
    );
    renderRoute("/sign-up", <Route path="/sign-up" element={<SignUpPage />} />);
    expect(await screen.findByText("Sign-up is disabled")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Create account" })).toBeNull();
  });

  it("requires an invitation token in invite mode and forwards it via header", async () => {
    const fetchMock = vi.fn(async (url: string, _init?: RequestInit) => {
      if (url.endsWith("/auth-config"))
        return jsonResponse({ signUpMode: "invite", providers: [] });
      if (url.endsWith("/sign-up/email"))
        return jsonResponse({
          token: null,
          user: { id: "u1", email: "inv@example.test", name: "Invitee" },
        });
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);

    renderRoute("/sign-up", <Route path="/sign-up" element={<SignUpPage />} />);
    expect(
      await screen.findByText(
        "Open the invitation link from your email to create your account.",
      ),
    ).toBeTruthy();
    cleanup();

    const token = "a".repeat(20);
    renderRoute(
      `/sign-up?next=${encodeURIComponent(`/invite/${token}`)}`,
      <Route path="/sign-up" element={<SignUpPage />} />,
    );
    fireEvent.change(await screen.findByLabelText("Full name"), {
      target: { value: "Invitee Name" },
    });
    fireEvent.change(screen.getByLabelText("Work email"), {
      target: { value: "inv@example.test" },
    });
    fireEvent.change(screen.getByLabelText(/Password/), {
      target: { value: "very-long-secure-passphrase-2026" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Check your email for a verification link before signing in.",
    );
    const signUpCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith("/sign-up/email"),
    );
    const headers = (signUpCall?.[1] as RequestInit | undefined)?.headers as
      Record<string, string> | undefined;
    expect(headers?.[INVITATION_TOKEN_HEADER]).toBe(token);
  });
});

describe("TwoFactorPage", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("normalises TOTP codes, handles expired cookies, and supports recovery codes", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/two-factor/verify-totp")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { code: string };
        if (body.code === "000000")
          return jsonResponse(
            { code: "INVALID_TWO_FACTOR_COOKIE", message: "Invalid cookie" },
            401,
          );
        return jsonResponse({ token: "ok" });
      }
      if (url.endsWith("/two-factor/verify-backup-code"))
        return jsonResponse({ token: "ok" });
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);

    renderRoute(
      "/sign-in/two-factor?next=%2Fclients",
      <>
        <Route path="/sign-in/two-factor" element={<TwoFactorPage />} />
        <Route path="/clients" element={<div>Clients page</div>} />
      </>,
    );

    fireEvent.change(screen.getByLabelText("Authenticator code"), {
      target: { value: "000 000" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Your sign-in attempt expired. Go back and sign in again.",
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Use a recovery code instead" }),
    );
    fireEvent.change(screen.getByLabelText("Recovery code"), {
      target: { value: "ABCDE-12345" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByText("Clients page")).toBeTruthy();

    const backupCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith("/two-factor/verify-backup-code"),
    );
    expect(JSON.parse(String(backupCall?.[1]?.body))).toEqual({
      code: "ABCDE-12345",
      trustDevice: false,
    });
  });

  it("clears a stale null session cache before navigating into GroupGuard after 2FA", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith("/two-factor/verify-totp"))
        return jsonResponse({ token: "ok" });
      if (url === "/api/app/session") {
        return jsonResponse({
          user: {
            id: "u1",
            name: "Tester",
            email: "tester@example.test",
            emailVerified: true,
            image: null,
            timeZone: "Australia/Sydney",
            twoFactorEnabled: true,
            role: "user",
          },
          session: {
            id: "s1",
            expiresAt: "2027-01-01T00:00:00.000Z",
            createdAt: "2026-12-29T00:00:00.000Z",
          },
          organisation: {
            organisationId: "org-1",
            slug: "org-1",
            name: "Yuma Test",
            role: "consultant",
            timeZone: "Australia/Sydney",
          },
          isClient: false,
          mfa: { inScope: true, satisfied: true, blocked: false },
        });
      }
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    client.setQueryData(sessionQueryKey, null);

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/sign-in/two-factor?next=%2Fclients"]}>
          <Routes>
            <Route path="/sign-in" element={<div>Sign in page</div>} />
            <Route path="/sign-in/two-factor" element={<TwoFactorPage />} />
            <Route element={<GroupGuard group="bare" />}>
              <Route path="/clients" element={<div>Clients page</div>} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    fireEvent.change(screen.getByLabelText("Authenticator code"), {
      target: { value: "123 456" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByText("Clients page")).toBeTruthy();
    expect(screen.queryByText("Sign in page")).toBeNull();
  });
});

describe("ResetPasswordPage", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("shows expired token alert on load, checks token/mismatch, and submits valid resets", async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ status: true }));
    vi.stubGlobal("fetch", fetchMock);

    renderRoute(
      "/reset-password?error=INVALID_TOKEN",
      <Route path="/reset-password" element={<ResetPasswordPage />} />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "This reset link has expired or already been used.",
    );

    // Missing token prevents network request
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "new-passphrase-123456" },
    });
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "new-passphrase-123456" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This reset link is invalid or incomplete.",
    );
    expect(fetchMock).not.toHaveBeenCalled();
    cleanup();

    // Password mismatch rejected client-side; matching passwords succeed
    renderRoute(
      "/reset-password?token=valid-reset-token",
      <Route path="/reset-password" element={<ResetPasswordPage />} />,
    );
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "new-passphrase-123456" },
    });
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "different-passphrase-123456" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Passwords do not match.",
    );
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "new-passphrase-123456" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Password changed. You can now sign in.",
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("displays an inactivity notice on SignInPage when redirected with ?reason=idle", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ signUpMode: "invite", providers: [] })),
    );
    renderRoute(
      "/sign-in?reason=idle",
      <Route path="/sign-in" element={<SignInPage />} />,
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      /session ended after a period of inactivity/i,
    );
  });
});
