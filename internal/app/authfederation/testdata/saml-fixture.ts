// Generates a SAML response signed by the original TS test IdP
// (src/test/saml-idp.ts, xml-crypto) so the Go validator is checked against
// real xml-crypto output. Run from the main checkout root:
//   pnpm exec tsx <worktree>/internal/app/authfederation/testdata/saml-fixture.ts <out.json>
import { writeFileSync } from "node:fs";
import { buildSamlResponse, createTestIdp } from "../../../../src/test/saml-idp";

const out = process.argv[2];
const idp = createTestIdp();
const base = "http://localhost:3000/api/auth/sso/saml/fixture-org";
const now = new Date();
const response = buildSamlResponse(idp, {
  audience: `${base}/metadata`,
  acsUrl: `${base}/acs`,
  nameID: "fixture-subject",
  attributes: { email: "person@example.com", groups: ["Eng", "Ops"], displayName: "Fixture Person" },
  issuedAt: now,
});
const tampered = Buffer.from(
  Buffer.from(response, "base64").toString("utf8").replace("person@example.com", "admin@example.com"),
).toString("base64");
writeFileSync(
  out,
  JSON.stringify({ certificate: idp.certificate, entityId: idp.entityId, response, tampered, issuedAt: now.toISOString() }, null, 2),
);
