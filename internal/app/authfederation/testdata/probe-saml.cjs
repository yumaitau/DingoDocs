// Probe: prints node-saml's SP metadata and AuthnRequest for comparison.
// Run: node internal/app/authfederation/testdata/probe-saml.cjs <repo-root>
const root = process.argv[2];
const { SAML } = require(`${root}/node_modules/@node-saml/node-saml`);
const zlib = require("zlib");
const urls = {
  entityId: "https://app.example/api/auth/sso/saml/acme-1/metadata",
  acsUrl: "https://app.example/api/auth/sso/saml/acme-1/acs",
};
const md = new SAML({
  idpCert: "unused",
  issuer: urls.entityId,
  callbackUrl: urls.acsUrl,
  identifierFormat: null,
  wantAssertionsSigned: true,
}).generateServiceProviderMetadata(null, null);
console.log(JSON.stringify(md));
const s = new SAML({
  idpCert: "x",
  issuer: urls.entityId,
  audience: urls.entityId,
  callbackUrl: urls.acsUrl,
  entryPoint: "https://idp.example/sso?a=1",
  wantAssertionsSigned: true,
  wantAuthnResponseSigned: false,
  validateInResponseTo: "always",
  identifierFormat: null,
  disableRequestedAuthnContext: true,
  generateUniqueId: () => "_abc",
  cacheProvider: {
    saveAsync: async () => null,
    getAsync: async () => null,
    removeAsync: async () => null,
  },
});
s.getAuthorizeUrlAsync("relay.state", undefined, {}).then((u) => {
  console.log(u);
  const x = new URL(u);
  console.log(
    zlib
      .inflateRawSync(Buffer.from(x.searchParams.get("SAMLRequest"), "base64"))
      .toString(),
  );
});
