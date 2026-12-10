// Renders the seeded starter report in every export format for visual QA.
//
// The Go rewrite removes src/, so this no longer imports the renderer: it
// drives a running server (bin/dingodocs serve, seeded with bin/dingodocs
// seed) over HTTP like a user would. It signs in as the demo owner, asks
// POST /api/v1/reports/{id}/export for each format (which queues rendering
// on the background job runner), polls until the export exists, then
// downloads it with the same session.
//
//   REPORT_FIXTURE_URL=http://127.0.0.1:3000 pnpm tsx scripts/render-report-fixture.ts
//
// REPORT_ID defaults to the seeded report; REPORT_FIXTURE_OUTPUT to
// tmp/report-qa. E2E_ADMIN_EMAIL / E2E_ADMIN_PASSWORD override the demo
// credentials.
import { mkdir, writeFile } from "node:fs/promises";

const baseUrl = (
  process.env.REPORT_FIXTURE_URL ?? "http://127.0.0.1:3000"
).replace(/\/+$/, "");
const reportId =
  process.env.REPORT_ID ?? "0197f30f-122c-7000-8000-000000000011";
const output = process.env.REPORT_FIXTURE_OUTPUT ?? "tmp/report-qa";
const formats = ["pdf", "docx", "html", "markdown", "json"] as const;

async function signIn() {
  const response = await fetch(`${baseUrl}/api/auth/sign-in/email`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({
      email: process.env.E2E_ADMIN_EMAIL ?? "admin@dingodocs.local",
      password: process.env.E2E_ADMIN_PASSWORD ?? "DingoDocs-Demo-2026!",
    }),
  });
  if (!response.ok)
    throw new Error(`Sign-in failed with ${response.status}`);
  const cookies = response.headers
    .getSetCookie()
    .map((cookie) => cookie.split(";")[0])
    .filter((cookie) => /session_token=/.test(cookie));
  if (!cookies.length) throw new Error("Sign-in did not return a session");
  return cookies.join("; ");
}

async function main() {
  const cookie = await signIn();
  const headers = {
    cookie,
    origin: baseUrl,
    "content-type": "application/json",
    "x-dingodocs-action": "1",
  };
  await mkdir(output, { recursive: true });
  for (const format of formats) {
    const deadline = Date.now() + 120_000;
    for (;;) {
      const response = await fetch(
        `${baseUrl}/api/v1/reports/${reportId}/export`,
        { method: "POST", headers, body: JSON.stringify({ format }) },
      );
      const body = (await response.json()) as {
        data?: { renderStatus: string };
        error?: { message: string };
      };
      if (!response.ok)
        throw new Error(
          `Export ${format} failed with ${response.status}: ${body.error?.message ?? ""}`,
        );
      if (body.data?.renderStatus !== "queued") break;
      if (Date.now() > deadline)
        throw new Error(`Export ${format} is still queued after 120 s`);
      await new Promise((resolve) => setTimeout(resolve, 1_000));
    }
    const download = await fetch(
      `${baseUrl}/api/v1/reports/${reportId}/exports/${format}`,
      { method: "POST", headers, redirect: "follow" },
    );
    if (!download.ok)
      throw new Error(`Download ${format} failed with ${download.status}`);
    const extension = format === "markdown" ? "md" : format;
    await writeFile(
      `${output}/starter-report.${extension}`,
      Buffer.from(await download.arrayBuffer()),
    );
    console.info(`wrote ${output}/starter-report.${extension}`);
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
