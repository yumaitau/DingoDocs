// portal routes. OWNED BY portal.
import type { DomainRoutes } from "./types";

export const routes: DomainRoutes = [
  {
    path: "/portal",
    group: "portal",
    lazy: () =>
      import("@/domains/portal/portal-page").then((m) => ({
        Component: m.default,
      })),
  },
  {
    path: "/portal/engagements/:id",
    group: "portal",
    lazy: () =>
      import("@/domains/portal/engagement-page").then((m) => ({
        Component: m.default,
      })),
  },
  {
    path: "/portal/security",
    group: "portal",
    lazy: () =>
      import("@/domains/portal/security-page").then((m) => ({
        Component: m.default,
      })),
  },
];
