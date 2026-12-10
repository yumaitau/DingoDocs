// engagements routes. OWNED BY engagements.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "engagements";

export const routes: DomainRoutes = [
  { path: "/clients", group: "app", lazy: placeholder("Clients", owner) },
  {
    path: "/clients/new",
    group: "app",
    lazy: placeholder("New client", owner),
  },
  { path: "/clients/:id", group: "app", lazy: placeholder("Client", owner) },
  {
    path: "/engagements",
    group: "app",
    lazy: placeholder("Engagements", owner),
  },
  {
    path: "/engagements/new",
    group: "app",
    lazy: placeholder("New engagement", owner),
  },
  {
    path: "/engagements/:id",
    group: "app",
    lazy: placeholder("Engagement", owner),
  },
  { path: "/schedule", group: "app", lazy: placeholder("Schedule", owner) },
  { path: "/programs", group: "app", lazy: placeholder("Programs", owner) },
  {
    path: "/opportunities",
    group: "app",
    lazy: placeholder("Opportunities", owner),
  },
  { path: "/tasks", group: "app", lazy: placeholder("Tasks", owner) },
  { path: "/runbooks", group: "app", lazy: placeholder("Runbooks", owner) },
];
