import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { buildRoutes, RouteError } from "./router";

function renderRouteError(errorToThrow: unknown, initial = "/reports/1?tab=x") {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const Bomb = () => {
    throw errorToThrow;
  };
  const router = createMemoryRouter(
    [
      {
        path: "/reports/1",
        element: <Bomb />,
        errorElement: <RouteError />,
      },
      { path: "/sign-in", element: <div>Sign-in page</div> },
      { path: "/account/security", element: <div>Account security page</div> },
    ],
    { initialEntries: [initial] },
  );
  render(<RouterProvider router={router} />);
  return router;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("RouteError", () => {
  it("redirects 401 ApiErrors to sign-in with the current path", async () => {
    const router = renderRouteError(
      new ApiError(401, { error: { code: "authentication_required" } }),
    );
    expect(await screen.findByText("Sign-in page")).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/sign-in");
    expect(router.state.location.search).toBe("?next=%2Freports%2F1%3Ftab%3Dx");
  });

  it("redirects mfa_required ApiErrors to /account/security", async () => {
    const router = renderRouteError(
      new ApiError(403, { error: { code: "mfa_required", message: "MFA" } }),
    );
    expect(
      await screen.findByText("Account security page"),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/account/security");
  });

  it("renders NotFound for 404 ApiErrors", async () => {
    renderRouteError(
      new ApiError(404, { error: { code: "not_found", message: "Missing" } }),
    );
    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();
  });

  it("renders a generic alert without leaking internal 500 messages", async () => {
    renderRouteError(
      new ApiError(500, {
        error: { code: "internal_error", message: "secret sql stack" },
      }),
    );
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Something went wrong");
    expect(alert).not.toHaveTextContent("secret sql stack");
  });
});

describe("page errors", () => {
  it("keeps the shell navigation usable when a page fails to load", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.stubGlobal("localStorage", { getItem: () => null, setItem() {} });
    const session = {
      user: { id: "u", name: "Owner Person", email: "owner@example.invalid" },
      session: { id: "s", expiresAt: "", createdAt: "" },
      organisation: { organisationId: "o", slug: "o", name: "Acme Security" },
      isClient: false,
      mfa: { inScope: false, satisfied: true, blocked: false },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.startsWith("/api/app/session")) return Response.json(session);
        if (url.startsWith("/api/notifications"))
          return Response.json({ notifications: [], unreadCount: 0 });
        if (url.startsWith("/api/app/platform/team"))
          return Response.json({ members: [] });
        return Response.json(
          { error: { code: "internal_error", message: "x" } },
          { status: 500 },
        );
      }),
    );
    const router = createMemoryRouter(buildRoutes(), {
      initialEntries: ["/clients"],
    });
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );
    // Pages load lazily, which can take seconds on a busy machine.
    const patient = { timeout: 25_000 };
    expect(await screen.findByRole("alert", {}, patient)).toHaveTextContent(
      "Something went wrong",
    );
    // The navigation is still there and leads away from the failed page.
    fireEvent.click(screen.getByRole("link", { name: "Team" }));
    expect(
      await screen.findByText("No team members.", {}, patient),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
