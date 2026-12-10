// Generates Go test fixtures from the real better-auth 1.7.25 / better-call
// code paths so internal/auth/session stays byte-compatible.
// Run: node tools/fixtures/better-auth-fixtures.mjs > internal/auth/session/testdata/better-auth-fixtures.json
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

// better-call and @better-auth/core are better-auth's own dependencies, so
// resolve them from better-auth's real (pnpm store) directory.
const betterAuthDir = realpathSync(
  join(process.cwd(), "node_modules/better-auth"),
);
const bauthRequire = createRequire(join(betterAuthDir, "package.json"));
const imp = (spec) => import(pathToFileURL(bauthRequire.resolve(spec)).href);

const { hashPassword, verifyPassword } = await import("better-auth/crypto");
const { serializeSignedCookie, parseCookies } = await imp("better-call");
const { getCookies, getSessionCookie } = await import("better-auth/cookies");
const { generateId } = await imp("@better-auth/core/utils/id");

const secret = "fixture-secret-0123456789abcdefghijklmnopqrstuvwxyz";
const tokens = ["Q2xhVd7Nn3k8fYp4b1sJm0uRtEo9WcZi", generateId(32), "a"];

const passwords = [
  "correct horse battery staple",
  "Pässwörd-ｆｕｌｌ-width-14+",
  "DingoDocs-Demo-2026!",
];
const passwordFixtures = [];
for (const password of passwords) {
  const hash = await hashPassword(password);
  passwordFixtures.push({
    password,
    hash,
    verifies: await verifyPassword({ hash, password }),
  });
}

const cookieFixtures = [];
for (const [secure, baseURL] of [
  [false, "http://localhost:3000"],
  [true, "https://dingodocs.example.com"],
]) {
  const cookies = getCookies({
    baseURL,
    session: { expiresIn: 60 * 60 * 8 },
    advanced: {
      cookies: {
        session_token: {
          attributes: { httpOnly: true, sameSite: "lax", secure },
        },
      },
    },
  });
  for (const token of tokens) {
    const setCookie = await serializeSignedCookie(
      cookies.sessionToken.name,
      token,
      secret,
      { ...cookies.sessionToken.attributes, maxAge: 60 * 60 * 8 },
    );
    const raw = setCookie
      .split(";")[0]
      .slice(cookies.sessionToken.name.length + 1);
    const headers = new Headers({
      cookie: `${cookies.sessionToken.name}=${raw}`,
    });
    cookieFixtures.push({
      baseURL,
      cookieName: cookies.sessionToken.name,
      dontRememberName: cookies.dontRememberToken.name,
      sessionDataName: cookies.sessionData.name,
      token,
      setCookie,
      cookieValue: raw,
      decodedValue: parseCookies(`x=${raw}`).get("x"),
      getSessionCookie: getSessionCookie(headers),
    });
  }
}

process.stdout.write(
  JSON.stringify(
    { secret, passwords: passwordFixtures, cookies: cookieFixtures },
    null,
    2,
  ) + "\n",
);
