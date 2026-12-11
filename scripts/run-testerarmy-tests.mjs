import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";

// These tests create and change records. Never point them at a deployed tenant.
const database = process.env.TEST_DATABASE_URL;
if (!database)
  throw new Error(
    "Set TEST_DATABASE_URL to a disposable local PostgreSQL database ending in _e2e",
  );
const parsed = new URL(database);
if (
  !["127.0.0.1", "localhost", "[::1]"].includes(parsed.hostname) ||
  !parsed.pathname.endsWith("_e2e")
) {
  throw new Error(
    "Tester Army requires a loopback TEST_DATABASE_URL ending in _e2e",
  );
}
const port = process.env.TESTERARMY_PORT ?? "3107";
if (!/^\d+$/.test(port)) throw new Error("TESTERARMY_PORT must be numeric");
const url = `http://127.0.0.1:${port}`;
// TESTERARMY_EXTERNAL_APP=1: the app under test is already serving on
// TESTERARMY_PORT (scripts/container-e2e.sh runs the image there) and its
// database was migrated and seeded by that app with this TESTERARMY_PASSWORD.
// Nothing is built, migrated, seeded or started here.
const external = process.env.TESTERARMY_EXTERNAL_APP === "1";
if (external && !process.env.TESTERARMY_PASSWORD)
  throw new Error(
    "TESTERARMY_EXTERNAL_APP=1 needs the TESTERARMY_PASSWORD the app was seeded with",
  );
const env = {
  ...process.env,
  DATABASE_URL: database,
  TEST_DATABASE_URL: database,
  BETTER_AUTH_URL: url,
  APP_URL: url,
  BETTER_AUTH_SECRET: randomBytes(32).toString("hex"),
  INTEGRATION_ENCRYPTION_KEY: randomBytes(32).toString("hex"),
  TESTERARMY_PASSWORD: external
    ? process.env.TESTERARMY_PASSWORD
    : randomBytes(24).toString("base64url"),
  LOCAL_STORAGE_ROOT: ".e2e/storage",
  STORAGE_PROVIDER: "local",
  AI_ENABLED: "false",
  E2E_TELEMETRY_DISABLED: "1",
  SMTP_HOST: "",
  EMAIL_PROVIDER: "none",
  REQUIRE_EMAIL_VERIFICATION: "false",
};

async function run(executable, args) {
  const child = spawn(executable, args, { env, stdio: "inherit" });
  const forward = (signal) => child.kill(signal);
  const interrupt = () => forward("SIGINT");
  const terminate = () => forward("SIGTERM");
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", terminate);
  try {
    const code = await new Promise((resolve, reject) => {
      child.on("error", reject);
      child.on("exit", (code, signal) => resolve(code ?? (signal ? 1 : 0)));
    });
    if (code !== 0) process.exit(code);
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", terminate);
  }
}

// The Go binary (cmd/dingodocs) is the server, migrator and seeder. Build it
// (with the SPA embedded) unless --reuse-build says bin/dingodocs is current.
const args = process.argv.slice(2);
if (!external) {
  if (!args.includes("--reuse-build")) {
    await run("sh", ["scripts/build-web.sh"]);
    await run("go", ["build", "-o", "bin/dingodocs", "./cmd/dingodocs"]);
  }
  await run("bin/dingodocs", ["migrate"]);
  await run("bin/dingodocs", ["seed"]);
  await run("bin/dingodocs", ["seed-testerarmy"]);
}
await run(process.execPath, [
  "node_modules/e2e/dist/cli/bin.js",
  "run",
  ...args.filter((arg) => arg !== "--reuse-build"),
]);
