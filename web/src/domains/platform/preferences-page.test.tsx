import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMemoryRouter, RouterProvider } from "react-router";
import { ApiError, browserNavigation } from "@/lib/api";
import { SessionProvider, type AppSession } from "@/lib/session";
import PreferencesPage, {
  preferencesRedirect,
  TimeZoneForm,
} from "./preferences-page";
import { EngagementAuditSection } from "./workspace";

function session(blocked: boolean): AppSession {
  return {
    user: {
      id: "u1",
      name: "Owner Person",
      email: "owner@example.test",
      emailVerified: true,
      image: null,
      timeZone: "UTC",
      twoFactorEnabled: false,
      role: null,
    },
    session: { id: "s1", expiresAt: "", createdAt: "" },
    organisation: {
      organisationId: "o1",
      slug: "acme",
      name: "Acme Security",
      role: "organisation_owner",
      timeZone: "UTC",
    },
    isClient: false,
    mfa: { inScope: true, satisfied: !blocked, blocked },
  };
}

function respond(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderAt(path: string, element: React.ReactNode, value?: AppSession) {
  const router = createMemoryRouter(
    [
      {
        path: "*",
        element: value ? (
          <SessionProvider value={value}>{element}</SessionProvider>
        ) : (
          element
        ),
        errorElement: <p>Route error</p>,
      },
      { path: "/account/security", element: <h1>Account security</h1> },
    ],
    { initialEntries: [path] },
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

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("preferencesRedirect (guardOrganisationMfa parity)", () => {
  it("redirects MFA-blocked sessions and mfa_required API errors only", () => {
    expect(preferencesRedirect(session(true), null)).toBe("/account/security");
    expect(
      preferencesRedirect(
        session(false),
        new ApiError(403, { error: { code: "mfa_required" } }),
      ),
    ).toBe("/account/security");
    expect(preferencesRedirect(session(false), null)).toBeNull();
    expect(
      preferencesRedirect(
        session(false),
        new ApiError(500, { error: { code: "internal_error" } }),
      ),
    ).toBeNull();
  });
});

describe("PreferencesPage", () => {
  it("sends an MFA-blocked user to /account/security without loading data", async () => {
    const fetch = vi.fn(async () => respond(200, {}));
    vi.stubGlobal("fetch", fetch);
    const router = renderAt(
      "/account/preferences",
      <PreferencesPage />,
      session(true),
    );
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/account/security"),
    );
    expect(
      screen.getByRole("heading", { name: "Account security" }),
    ).toBeInTheDocument();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("follows a 403 mfa_required from the page data instead of erroring", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        respond(403, {
          error: {
            code: "mfa_required",
            message: "Multi-factor authentication is required",
          },
        }),
      ),
    );
    const router = renderAt(
      "/account/preferences",
      <PreferencesPage />,
      session(false),
    );
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/account/security"),
    );
    expect(screen.queryByText("Route error")).not.toBeInTheDocument();
  });

  it("ignores synchronous duplicate time zone submissions while saving", async () => {
    let resolveSave!: (response: Response) => void;
    let saveCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(() => {
        saveCalls += 1;
        return new Promise<Response>((resolve) => {
          resolveSave = resolve;
        });
      }),
    );
    renderAt(
      "/account/preferences",
      <TimeZoneForm
        timeZone="UTC"
        timeZones={["UTC", "Australia/Sydney"]}
        currentDisplay="1 Jan 2026"
      />,
    );
    const form = screen
      .getByRole("button", { name: "Save time zone" })
      .closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    await waitFor(() => expect(saveCalls).toBe(1));
    resolveSave(respond(200, { ok: true, data: { message: "Saved" } }));
    expect(await screen.findByRole("status")).toHaveTextContent("Saved");
    expect(saveCalls).toBe(1);
  });

  it("redirects TimeZoneForm on 401 and 403 mfa_required responses", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let nextResponse = respond(401, {
      error: {
        code: "authentication_required",
        message: "Authentication required",
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => nextResponse),
    );
    try {
      renderAt(
        "/account/preferences",
        <TimeZoneForm
          timeZone="UTC"
          timeZones={["UTC", "Australia/Sydney"]}
          currentDisplay="1 Jan 2026"
        />,
      );
      const form = screen
        .getByRole("button", { name: "Save time zone" })
        .closest("form")!;

      fireEvent.submit(form);
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith(
          expect.stringMatching(/^\/sign-in\?next=/),
        ),
      );
      expect(screen.queryByRole("alert")).toBeNull();

      assignSpy.mockClear();
      nextResponse = respond(403, {
        error: {
          code: "mfa_required",
          message: "Multi-factor authentication is required",
        },
      });
      fireEvent.submit(form);
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith("/account/security"),
      );
      expect(screen.queryByRole("alert")).toBeNull();
    } finally {
      assignSpy.mockRestore();
    }
  });
});

describe("EngagementAuditSection", () => {
  it("renders the Audit History heading, count and events", async () => {
    const fetch = vi.fn(async (_url: string) =>
      respond(200, {
        events: [
          {
            id: "a1",
            createdAt: "2026-09-02T00:00:00.000Z",
            action: "finding.created",
            targetType: "finding",
            actorName: "Owner Person",
            createdAtLabel: "2 Sept 2026, 12:00 am UTC",
          },
          {
            id: "a2",
            action: "portal.access_revoked",
            targetType: "engagement",
            actorName: "Owner Person",
            portalAccess: "Portal account · Sam West (sam@example.test)",
            createdAtLabel: "2 Sept 2026, 12:02 am UTC",
          },
        ],
      }),
    );
    vi.stubGlobal("fetch", fetch);
    renderAt(
      "/engagements/e1",
      <EngagementAuditSection
        engagementId="e1"
        organisationId="o1"
        userId="u1"
        timeZone="UTC"
      />,
    );
    expect(
      screen.getByRole("heading", { name: "Audit History" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { name: "finding.created" }),
    ).toBeInTheDocument();
    expect(screen.getByText("2 events")).toBeInTheDocument();
    expect(
      screen.getByText("Portal account · Sam West (sam@example.test)"),
    ).toBeInTheDocument();
    expect(screen.getByText("finding · Owner Person")).toBeInTheDocument();
    expect(fetch.mock.calls[0]?.[0]).toBe(
      "/api/app/platform/engagements/e1/audit",
    );
  });
});
