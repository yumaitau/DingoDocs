// portal routes. OWNED BY portal.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "portal";

export const routes: DomainRoutes = [
  {
    path: "/portal",
    group: "portal",
    lazy: placeholder("Client portal", owner),
  },
  {
    path: "/portal/engagements/:id",
    group: "portal",
    lazy: placeholder("Engagement", owner),
  },
  {
    path: "/portal/security",
    group: "portal",
    lazy: placeholder("Security", owner),
  },
];
