// imports-exchange routes. OWNED BY imports-exchange.
import type { DomainRoutes } from "./types";

export const routes: DomainRoutes = [
  {
    path: "/imports",
    group: "app",
    lazy: () =>
      import("@/domains/importsexchange/imports-page").then((m) => ({
        Component: m.default,
      })),
  },
  {
    path: "/imports/:id",
    group: "app",
    lazy: () =>
      import("@/domains/importsexchange/import-preview-page").then((m) => ({
        Component: m.default,
      })),
  },
];
