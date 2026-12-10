// Domain-owned UI for authfederation. Only the authfederation agent edits files in this directory.
//
// Federation has no pages of its own: SSO/OAuth flows are server redirects
// under /api/auth/*. The sign-in form (provider buttons, "Sign in with SSO")
// is auth-core's sign-in page; the SCIM/SAML settings sections are
// platform's settings page (its actions reach the Go SCIM services through
// app.ScimAdmin). The SAML path helpers below are the client-safe port of
// src/lib/auth/saml-paths.ts.
export * from "./saml-paths";
