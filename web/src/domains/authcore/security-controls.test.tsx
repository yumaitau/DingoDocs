// SecurityControls is reused by the portal security page without props
// (src/app/(portal)/portal/security/page.tsx); the MFA state then comes
// from the current session like the Next component's authClient.useSession().
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionProvider, type AppSession } from "@/lib/session";
import { SecurityControls } from "./index";
import { InvitationPage } from "./onboarding-invite";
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
      expect(
        screen.getByRole("button", { name: "Accept invitation" }),
      ).toBeDisabled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
