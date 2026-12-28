// OWNED BY FOUNDATION. Builds the browser router from the domain route
// table. Domains add pages in web/src/routes/<domain>.tsx only.
import { QueryClientContext } from "@tanstack/react-query";
import { useContext, useEffect } from "react";
import {
  createBrowserRouter,
  isRouteErrorResponse,
  Navigate,
  Outlet,
  useLocation,
  useRouteError,
  type RouteObject,
} from "react-router";
import { Button } from "@/components/ui/button";
import { Loading } from "@/components/ui/loading";
import { AuthLayout } from "@/domains/authcore/auth-layout";
import { ApiError, authRedirectForError } from "@/lib/api";
import { isSigningOut } from "@/lib/session";
import { allRoutes } from "@/routes";
import type { DomainRoute, RouteGroup } from "@/routes/types";
import { GroupGuard } from "./guards";

/** Port of src/components/radix-pointer-events-reset.tsx (see CLAUDE.md). */
function RadixPointerEventsReset() {
  const { pathname } = useLocation();
  useEffect(() => {
    if (document.body.style.pointerEvents === "none")
      document.body.style.pointerEvents = "";
  }, [pathname]);
  return null;
}

function Root() {
  return (
    <>
      <RadixPointerEventsReset />
      <Outlet />
    </>
  );
}

/** Port of src/app/not-found.tsx (same visible text). */
export function NotFound() {
  useEffect(() => {
    document.title = "DingoDocs";
  }, []);
  return (
    <main className="grid min-h-[100dvh] place-items-center bg-background px-5">
      <div className="w-full max-w-lg rounded-xl border bg-paper p-6 text-center">
        <p className="font-mono text-xs font-semibold uppercase tracking-[0.12em] text-[var(--harbour-700)]">
          404 · Not found
        </p>
        <h1 className="mt-2 text-lg font-semibold tracking-[-0.01em]">
          Page not found
        </h1>
        <p className="mt-2 text-sm text-slate-600">
          The page or record you requested does not exist or is not accessible
          in your active organisation.
        </p>
        <div className="mt-5 flex justify-center gap-2">
          <Button asChild>
            <a href="/dashboard">Go to dashboard</a>
          </Button>
          <Button asChild variant="secondary">
            <a href="/">Home</a>
          </Button>
        </div>
      </div>
    </main>
  );
}

/** Port of src/components/route-error.tsx (never renders error.message). */
export function RouteError() {
  const error = useRouteError();
  const location = useLocation();
  const queryClient = useContext(QueryClientContext);
  if (isSigningOut(queryClient)) return <Loading />;
  const authRedirect = authRedirectForError(error, location);
  if (authRedirect) return <Navigate to={authRedirect} replace />;
  if (
    (isRouteErrorResponse(error) && error.status === 404) ||
    (error instanceof ApiError && error.status === 404)
  ) {
    return <NotFound />;
  }
  const inPortal = location.pathname.startsWith("/portal");
  return (
    <div
      role="alert"
      className="mx-4 my-12 max-w-lg rounded-xl border bg-paper p-6 text-center sm:mx-auto"
    >
      <h2 className="text-lg font-semibold tracking-[-0.01em]">
        Something went wrong
      </h2>
      <p className="mt-2 text-sm text-slate-600">
        This page could not be loaded. Try again, and contact your administrator
        if the problem continues.
      </p>
      <div className="mt-5 flex justify-center gap-2">
        <Button type="button" onClick={() => window.location.reload()}>
          Try again
        </Button>
        <Button asChild variant="secondary">
          <a href={inPortal ? "/portal" : "/dashboard"}>
            {inPortal ? "Back to portal" : "Back to dashboard"}
          </a>
        </Button>
      </div>
    </div>
  );
}

function toRouteObject(route: DomainRoute): RouteObject {
  return { path: route.path, lazy: route.lazy };
}

function group(routes: readonly DomainRoute[], name: RouteGroup) {
  return routes.filter((route) => route.group === name).map(toRouteObject);
}

/** Page errors render inside the shell, so its navigation keeps working. */
function guarded(
  routes: readonly DomainRoute[],
  name: "app" | "portal",
): RouteObject {
  return {
    element: <GroupGuard group={name} />,
    children: [{ errorElement: <RouteError />, children: group(routes, name) }],
  };
}

export function buildRoutes(
  routes: readonly DomainRoute[] = allRoutes,
): RouteObject[] {
  return [
    {
      element: <Root />,
      errorElement: <RouteError />,
      hydrateFallbackElement: <Loading />,
      children: [
        ...group(routes, "public"),
        { element: <AuthLayout />, children: group(routes, "auth") },
        guarded(routes, "app"),
        guarded(routes, "portal"),
        {
          element: <GroupGuard group="bare" />,
          children: group(routes, "bare"),
        },
        { path: "*", element: <NotFound /> },
      ],
    },
  ];
}

export function createAppRouter() {
  return createBrowserRouter(buildRoutes());
}
