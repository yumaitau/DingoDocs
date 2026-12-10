// reports routes. OWNED BY reports.
import type { DomainRoutes } from "./types";

// The document `load` event waits for the first page's data on every route
// (web/src/lib/load-hold.ts, started in main.tsx).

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
