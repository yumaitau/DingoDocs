// platform routes. OWNED BY platform. Platform also owns the app shells
// (web/src/domains/platform/shells.tsx), which the router mounts through
// web/src/app/guards.tsx, and the landing page.
import type { DomainRoutes } from "./types";

const page =
  (load: () => Promise<{ default: React.ComponentType }>) => async () => ({
    Component: (await load()).default,
  });

export const routes: DomainRoutes = [
  {
    path: "/",
    group: "public",
    lazy: page(() => import("@/domains/platform/landing-page")),
  },
  {
    path: "/dashboard",
    group: "app",
    lazy: page(() => import("@/domains/platform/dashboard-page")),
  },
  {
    path: "/analytics",
    group: "app",
    lazy: page(() => import("@/domains/platform/analytics-page")),
  },
  {
    path: "/audit",
    group: "app",
    lazy: page(() => import("@/domains/platform/audit-page")),
  },
  {
    path: "/settings",
    group: "app",
    lazy: page(() => import("@/domains/platform/settings-page")),
  },
  {
    path: "/team",
    group: "app",
    lazy: page(() => import("@/domains/platform/team-page")),
  },
  {
    path: "/account/preferences",
    group: "bare",
    lazy: page(() => import("@/domains/platform/preferences-page")),
  },
];
