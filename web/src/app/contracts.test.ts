// Foundation contract checks: cross-domain UI exports the engagements
// workspace lazily imports (ARCHITECTURE.md §9.2) and the shells/layouts
// the router mounts. Owners may change implementations, not names.
import { describe, expect, it, vi } from "vitest";

// These load every page module, which can pass the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 30_000 });

describe("cross-domain UI contracts", () => {
  it("workspace sections exist with fixed names", async () => {
    const findings = await import("@/domains/findings/workspace");
    const portal = await import("@/domains/portal/workspace");
    const reports = await import("@/domains/reports/workspace");
    const platform = await import("@/domains/platform/workspace");
    for (const fn of [
      findings.FindingsSection,
      findings.EvidenceSection,
      findings.EngagementQaSection,
      portal.RetestingSection,
      portal.ClientPortalSection,
      reports.EngagementReportsSection,
      platform.EngagementAuditSection,
    ])
      expect(typeof fn).toBe("function");
  });

  it("shells and auth layout exist", async () => {
    const shells = await import("@/domains/platform/shells");
    const auth = await import("@/domains/authcore/auth-layout");
    expect(typeof shells.AppShell).toBe("function");
    expect(typeof shells.ClientPortalShell).toBe("function");
    expect(typeof auth.AuthLayout).toBe("function");
  });

  it("every route path is unique and keeps Next paths", async () => {
    const { allRoutes } = await import("@/routes");
    const paths = allRoutes.map((route) => route.path);
    expect(new Set(paths).size).toBe(paths.length);
    for (const path of [
      "/sign-in",
      "/dashboard",
      "/engagements/:id",
      "/portal",
      "/account/preferences",
      "/invite/:token",
    ])
      expect(paths).toContain(path);
  });
});
