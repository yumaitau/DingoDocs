import {
  test,
  type APIRequestContext,
  type APIResponse,
  type Page,
} from "@playwright/test";
import { approvedE2EBaseURL } from "../../../src/test/e2e-origin";
import { ipRateLimitCooldownSeconds } from "../../../src/test/e2e-rate-limit";

export const adminCredentials = {
  email: process.env.E2E_ADMIN_EMAIL ?? "admin@dingodocs.local",
  password: process.env.E2E_ADMIN_PASSWORD ?? "DingoDocs-Demo-2026!",
};

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function postSignInEmail(
  request: APIRequestContext,
  options: Parameters<APIRequestContext["post"]>[1],
): Promise<APIResponse> {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const response = await request.post("/api/auth/sign-in/email", options);
    const cooldown = ipRateLimitCooldownSeconds(
      response.status(),
      response.headers(),
    );
    // Full browser suites can exceed the real IP rate limit. Respect its
    // advertised cooldown once (or the configured 60-second window when
    // Better Auth omits Retry-After); never bypass it or retry account lockouts.
    if (attempt === 0 && cooldown !== null) {
      test.setTimeout(test.info().timeout + (cooldown + 5) * 1_000);
      await sleep((cooldown + 1) * 1_000);
      continue;
    }
    return response;
  }
  throw new Error("Sign-in request retry exhausted");
}

export async function submitSignInForm(page: Page) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const responsePromise = page.waitForResponse(
      (response) =>
        response.request().method() === "POST" &&
        response.url().endsWith("/api/auth/sign-in/email"),
    );
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    const response = await responsePromise;
    const cooldown = ipRateLimitCooldownSeconds(
      response.status(),
      response.headers(),
    );
    // Full browser suites can exceed the real IP rate limit. Respect its
    // advertised cooldown once (or the configured 60-second window when
    // Better Auth omits Retry-After); never bypass it or retry account lockouts.
    if (attempt === 0 && cooldown !== null) {
      test.setTimeout(test.info().timeout + (cooldown + 5) * 1_000);
      await page.waitForTimeout((cooldown + 1) * 1_000);
      continue;
    }
    if (!response.ok())
      throw new Error(
        `Sign-in failed with ${response.status()}: ${await response.text()}`,
      );
    return;
  }
}

export async function signIn(page: Page) {
  await page.goto("/sign-in");
  approvedE2EBaseURL(page.url());
  await page.getByLabel("Email").fill(adminCredentials.email);
  await page.getByLabel("Password").fill(adminCredentials.password);
  await submitSignInForm(page);
  await page.waitForURL(/\/dashboard/, { waitUntil: "domcontentloaded" });
}

export async function signInWithoutFormInput(page: Page, baseURL: string) {
  const approvedBaseURL = approvedE2EBaseURL(baseURL);
  if (!approvedBaseURL) throw new Error("E2E base URL is required");
  await page.goto(new URL("/sign-in", approvedBaseURL).toString(), {
    waitUntil: "domcontentloaded",
  });
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const result = await page.evaluate(async (credentials) => {
      const response = await fetch("/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(credentials),
      });
      return {
        status: response.status,
        headers: Object.fromEntries(response.headers.entries()),
        body: await response.text(),
      };
    }, adminCredentials);
    const cooldown = ipRateLimitCooldownSeconds(result.status, result.headers);
    if (attempt === 0 && cooldown !== null) {
      test.setTimeout(test.info().timeout + (cooldown + 5) * 1_000);
      await page.waitForTimeout((cooldown + 1) * 1_000);
      continue;
    }
    if (result.status < 200 || result.status >= 300)
      throw new Error(`Sign-in failed with ${result.status}: ${result.body}`);
    break;
  }
  await page.goto(new URL("/dashboard", approvedBaseURL).toString(), {
    waitUntil: "domcontentloaded",
  });
}
