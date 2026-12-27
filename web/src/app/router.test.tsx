import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { RouteError } from "./router";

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
