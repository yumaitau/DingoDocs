// engagements routes. OWNED BY engagements.
import type { DomainRoutes } from "./types";

const page =
  (name: string) => async (): Promise<{ Component: React.ComponentType }> => {
    const pages = await import("@/domains/engagements/pages");
    return {
      Component: pages[name as keyof typeof pages] as React.ComponentType,
    };
  };

export const routes: DomainRoutes = [
  { path: "/clients", group: "app", lazy: page("ClientsPage") },
  { path: "/clients/new", group: "app", lazy: page("NewClientPage") },
  { path: "/clients/:id", group: "app", lazy: page("ClientPage") },
  { path: "/engagements", group: "app", lazy: page("EngagementsPage") },
  { path: "/engagements/new", group: "app", lazy: page("NewEngagementPage") },
  { path: "/engagements/:id", group: "app", lazy: page("EngagementPage") },
  { path: "/schedule", group: "app", lazy: page("SchedulePage") },
  { path: "/programs", group: "app", lazy: page("ProgramsPage") },
  { path: "/opportunities", group: "app", lazy: page("OpportunitiesPage") },
  { path: "/tasks", group: "app", lazy: page("TasksPage") },
  { path: "/runbooks", group: "app", lazy: page("RunbooksPage") },
];
