// integrations-ops routes. OWNED BY integrations-ops.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "integrations-ops";

export const routes: DomainRoutes = [
  {
    path: "/integrations",
    group: "app",
    lazy: placeholder("Integrations", owner),
  },
];
