// Renders better-auth 1.7.25's /api/auth/error HTML (api/routes/error.mjs)
// for fixed inputs so the Go port can be compared byte for byte.
// Run from the repo root: node internal/app/authcore/testdata/gen-error-page.mjs > internal/app/authcore/testdata/error-page.json
import { error } from "../../../../node_modules/better-auth/dist/api/routes/error.mjs";
const cases = [
  "/api/auth/error",
  "/api/auth/error?error=INVALID_TOKEN",
  "/api/auth/error?error=access_denied&error_description=" + encodeURIComponent("User <b>cancelled</b> & left 'quickly'"),
  "/api/auth/error?error=bad%20code%3Cx%3E",
  "/api/auth/error?error=O'Brien&error_description=" + encodeURIComponent("&amp; already &#39; &lt;"),
];
const out = [];
for (const path of cases) {
  const res = await error({ method: "GET", request: new Request("http://localhost:3000" + path), context: { options: {} }, asResponse: true });
  out.push({ path, status: res.status, contentType: res.headers.get("content-type"), body: await res.text() });
}
console.log(JSON.stringify(out));
