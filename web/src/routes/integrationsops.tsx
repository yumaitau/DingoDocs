// integrations-ops routes. OWNED BY integrations-ops.
import type { DomainRoutes } from "./types";

export const routes: DomainRoutes = [
  {
    path: "/integrations",
    group: "app",
    lazy: () =>
      import("@/domains/integrationsops/integrations-page").then((m) => ({
        Component: m.default,
      })),
  },
];
