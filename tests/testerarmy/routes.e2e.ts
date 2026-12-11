import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { test, expect } from "e2e";
import { screens } from "./support/screens";

test("every page route belongs to browser coverage inventory", async () => {
  // Page routes are the SPA route tables (web/src/routes/<domain>.tsx),
  // which replaced the Next src/app/**/page.tsx tree path for path
  // (":param" there is "[param]" here).
  async function pages(directory: string): Promise<string[]> {
    const routes: string[] = [];
    for (const entry of await readdir(directory)) {
      if (!entry.endsWith(".tsx")) continue;
      const source = await readFile(join(directory, entry), "utf8");
      for (const match of source.matchAll(/\bpath:\s*"([^"]+)"/g))
        routes.push(match[1].replace(/:([A-Za-z]+)/g, "[$1]"));
    }
    return routes;
  }
  const normalize = (route: string) =>
    route.replace(/[a-f0-9]{8}-[a-f0-9-]{27}/g, "[id]").split("?")[0];
  const covered = new Set([
    ...screens.map(([path]) => normalize(path)),
    "/",
    "/sign-in",
    // Covered by tests/e2e/mfa.spec.ts (needs an enrolled TOTP factor).
    "/sign-in/two-factor",
    "/sign-up",
    "/forgot-password",
    "/reset-password",
    "/onboarding",
    "/invite/[token]",
    "/imports/[id]",
    "/portal",
    "/portal/security",
    "/portal/engagements/[id]",
  ]);
  const discovered = await pages("web/src/routes");
  expect(discovered.filter((route) => !covered.has(route))).toEqual([]);
  expect(discovered.length).toBeGreaterThan(30);
});
