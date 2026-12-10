// platform routes. OWNED BY platform. Platform also owns the app shells
// (web/src/domains/platform/app-shell.tsx, client-portal-shell.tsx) which
// the router mounts through web/src/app/shells.tsx, and the landing page.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "platform";

export const routes: DomainRoutes = [
  {
    path: "/",
    group: "public",
    lazy: placeholder("Pentest engagement operations", owner),
  },
  { path: "/dashboard", group: "app", lazy: placeholder("Dashboard", owner) },
  { path: "/analytics", group: "app", lazy: placeholder("Analytics", owner) },
  { path: "/audit", group: "app", lazy: placeholder("Audit log", owner) },
  {
    path: "/settings",
    group: "app",
    lazy: placeholder("Security and operations", owner),
  },
  { path: "/team", group: "app", lazy: placeholder("Team", owner) },
  {
    path: "/account/preferences",
    group: "bare",
    lazy: placeholder("Personal preferences", owner),
  },
];
