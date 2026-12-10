// Generates better-auth 1.7.25 reference values for the Go port
// (testdata/fixtures.json). Run from the repo root with the main checkout's
// node_modules: node internal/app/authfederation/testdata/fixtures.mjs <repo-root>
import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";
import { createHmac } from "node:crypto";

const root = process.argv[2];
const require = createRequire(`${root}/package.json`);
const resolve = (spec) => require.resolve(spec);
const crypto = await import(resolve("better-auth/crypto"));
const { betterAuth } = await import(resolve("better-auth"));
const { memoryAdapter } = await import(resolve("better-auth/adapters/memory"));

const secret = "fixture-secret-fixture-secret-0123456789";
const encrypted = await crypto.symmetricEncrypt({ key: secret, data: "hello {\"s\":1}" });

// derivePurposeKey is internal (not exported); import its module by path.
const { realpathSync } = await import("node:fs");
const baDir = realpathSync(`${root}/node_modules/better-auth`);
const { derivePurposeKey } = await import(`${baDir}/dist/crypto/purpose.mjs`);
const purposeKey = derivePurposeKey(secret, "oauth-link-session-token");
const purposeEncrypted = await crypto.symmetricEncrypt({ key: purposeKey, data: "session-token" });

// Account list output key order through the real adapter factory.
const db = { user: [], session: [], account: [], verification: [] };
const auth = betterAuth({
  secret,
  baseURL: "http://localhost:3000",
  database: memoryAdapter(db),
  advanced: { database: { generateId: "uuid" } },
});
const ctx = await auth.$context;
const user = await ctx.internalAdapter.createUser({ email: "a@example.com", name: "A", emailVerified: true });
await ctx.internalAdapter.createAccount({
  userId: user.id,
  providerId: "github",
  accountId: "42",
  accessToken: "tok",
  scope: "read:user,user:email",
});
const accounts = await ctx.internalAdapter.findAccounts(user.id);
const { parseAccountOutput } = await import(resolve("better-auth/db"));
const listed = accounts.map((a) => {
  const { scope, ...parsed } = parseAccountOutput(ctx.options, a);
  return { ...parsed, scopes: scope ? scope.split(",") : [] };
});

const hashedIdentifier = await (async () => {
  const data = new TextEncoder().encode("auth-state:abc");
  const hash = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data));
  return Buffer.from(hash).toString("base64url");
})();

const relaySig = createHmac("sha256", secret)
  .update("dingodocs-saml-relay:org-1:L2ZpbmRpbmdz.abc")
  .digest("base64url")
  .slice(0, 32);

writeFileSync(
  new URL("./fixtures.json", import.meta.url),
  JSON.stringify(
    {
      secret,
      encrypted,
      plaintext: "hello {\"s\":1}",
      purposeKey,
      purposeEncrypted,
      accountKeys: Object.keys(listed[0]),
      hashedIdentifier,
      relaySig,
    },
    null,
    2,
  ) + "\n",
);
console.log("ok", Object.keys(listed[0]).join(","));
