import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { isValidElement } from "react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "@/lib/api";
import { GroupGuard } from "./guards";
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
      organisation: {
        organisationId: "o",
        slug: "o",
        name: "Acme Security",
        role: "organisation_owner",
      },
      isClient: false,
      mfa: { inScope: false, satisfied: true, blocked: false },
    };
    const fetchMock = vi.fn(async (url: string) => {
      if (url.startsWith("/api/app/session")) return Response.json(session);
      if (url.startsWith("/api/notifications"))
        return Response.json({ notifications: [], unreadCount: 0 });
      return Response.json(
        { error: { code: "internal_error", message: "x" } },
        { status: 500 },
      );
    });
    vi.stubGlobal("fetch", fetchMock);
    const BrokenPage = () => {
      useQuery({
        queryKey: ["broken-page"],
        queryFn: () => api("/api/app/engagements/clients"),
        throwOnError: true,
      });
      return null;
    };
    const TeamStub = () => <p>Team loaded</p>;
    const router = createMemoryRouter(
      buildRoutes([
        {
          path: "/clients",
          group: "app",
          lazy: async () => ({ Component: BrokenPage }),
        },
        {
          path: "/team",
          group: "app",
          lazy: async () => ({ Component: TeamStub }),
        },
      ]),
      { initialEntries: ["/clients"] },
    );
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Something went wrong",
    );
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/app/engagements/clients",
      expect.anything(),
    );
    // The navigation is still there and leads away from the failed page.
    fireEvent.click(screen.getByRole("link", { name: "Team" }));
    expect(await screen.findByText("Team loaded")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("mounts the default app and portal route tables inside guarded error boundaries", () => {
    const [root] = buildRoutes();
    const pathsForGroup = (group: "app" | "portal") =>
      (root?.children ?? [])
        .filter(
          (branch) =>
            isValidElement<{ group: string }>(branch.element) &&
            branch.element.type === GroupGuard &&
            branch.element.props.group === group,
        )
        .flatMap((branch) =>
          (branch.children ?? [])
            .filter(
              (nested) =>
                isValidElement(nested.errorElement) &&
                nested.errorElement.type === RouteError,
            )
            .flatMap((nested) => (nested.children ?? []).map((r) => r.path)),
        );
    expect(pathsForGroup("app")).toContain("/clients");
    expect(pathsForGroup("app")).toContain("/team");
    expect(pathsForGroup("portal")).toContain("/portal");
  });
});
