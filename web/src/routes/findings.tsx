// findings routes. OWNED BY findings. The engagement workspace page belongs
// to engagements; findings/evidence/QA sections are exported from
// web/src/domains/findings/workspace.tsx (slot contract in
// web/src/domains/README.md).
import type { DomainRoutes } from "./types";

export const routes: DomainRoutes = [
  {
    path: "/findings-library",
    group: "app",
    lazy: () =>
      import("@/domains/findings/findings-library").then((m) => ({
        Component: m.default,
      })),
  },
];
