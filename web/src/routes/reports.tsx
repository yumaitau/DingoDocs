// reports routes. OWNED BY reports.
import { startReportLoadHold } from "@/domains/reports/load-hold";
import type { DomainRoutes } from "./types";

// Eagerly imported by @/routes during startup, i.e. before `load`: keep
// `load` pending until /reports/:id has rendered (see load-hold.ts).
startReportLoadHold();

const reportsPages = () => import("@/domains/reports/reports-pages");
const templatesPages = () => import("@/domains/reports/templates-pages");

export const routes: DomainRoutes = [
  {
    path: "/reports",
    group: "app",
    lazy: () => reportsPages().then((m) => ({ Component: m.ReportsPage })),
  },
  {
    path: "/reports/:id",
    group: "app",
    lazy: () => reportsPages().then((m) => ({ Component: m.ReportPage })),
  },
  {
    path: "/reports/:id/edit",
    group: "app",
    lazy: () => reportsPages().then((m) => ({ Component: m.EditReportPage })),
  },
  {
    path: "/templates",
    group: "app",
    lazy: () => templatesPages().then((m) => ({ Component: m.TemplatesPage })),
  },
  {
    path: "/templates/new",
    group: "app",
    lazy: () =>
      templatesPages().then((m) => ({ Component: m.NewTemplatePage })),
  },
  {
    path: "/templates/:id",
    group: "app",
    lazy: () => templatesPages().then((m) => ({ Component: m.TemplatePage })),
  },
];
