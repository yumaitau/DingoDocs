// reports routes. OWNED BY reports.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "reports";

export const routes: DomainRoutes = [
  { path: "/reports", group: "app", lazy: placeholder("Reports", owner) },
  { path: "/reports/:id", group: "app", lazy: placeholder("Report", owner) },
  {
    path: "/reports/:id/edit",
    group: "app",
    lazy: placeholder("Edit report layout", owner),
  },
  { path: "/templates", group: "app", lazy: placeholder("Templates", owner) },
  {
    path: "/templates/new",
    group: "app",
    lazy: placeholder("New template", owner),
  },
  {
    path: "/templates/:id",
    group: "app",
    lazy: placeholder("Template", owner),
  },
];
