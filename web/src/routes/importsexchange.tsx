// imports-exchange routes. OWNED BY imports-exchange.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "imports-exchange";

export const routes: DomainRoutes = [
  {
    path: "/imports",
    group: "app",
    lazy: placeholder("Imports & Exports", owner),
  },
  { path: "/imports/:id", group: "app", lazy: placeholder("Import", owner) },
];
