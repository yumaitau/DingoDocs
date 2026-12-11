/**
 * Client-safe SAML/SSO constants and helpers: port of
 * src/lib/auth/saml-paths.ts plus the sign-in form's SSO helpers.
 * auth-core's sign-in page imports these (and the federation components in
 * ./sign-in-federation.tsx) instead of duplicating them.
 */

export const SAML_PATH_PREFIX = "/sso/saml";
export const SAML_LOGIN_PATH = "/sso/saml/:orgSlug/login";
export const SAML_ACS_PATH = "/sso/saml/:orgSlug/acs";
export const SAML_METADATA_PATH = "/sso/saml/:orgSlug/metadata";
export const SSO_DISCOVER_PATH = "/sso/discover";
export const SSO_CONTINUE_PATH = "/sso/continue";

export const SSO_FAILED_ERROR = "sso_failed";
export const SSO_ERROR_METHOD = "sso";

export const SSO_FAILED_MESSAGE =
  "Single sign-on didn't complete. Ask your administrator to check that your account can use SSO for this organisation.";
export const SSO_TWO_FACTOR_MESSAGE =
  'This account uses an authenticator app. Sign in with your password and code, or ask your administrator to enable "IdP enforces MFA" for single sign-on.';

/** second-factor-session-guard.ts (auth-core owns the guard itself). */
export const SECOND_FACTOR_REQUIRED_ERROR = "two_factor_required";
export const SECOND_FACTOR_REQUIRED_MESSAGE =
  "This account uses an authenticator app. Sign in with your password and code.";

export const ORGANISATION_SLUG_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$/;

export const AUTH_BASE = "/api/auth";

export function samlServiceProviderUrls(authBaseURL: string, slug: string) {
  const base = `${authBaseURL.replace(/\/+$/, "")}${SAML_PATH_PREFIX}/${encodeURIComponent(slug)}`;
  return {
    entityId: `${base}/metadata`,
    metadataUrl: `${base}/metadata`,
    acsUrl: `${base}/acs`,
    loginUrl: `${base}/login`,
  };
}

/**
 * The sign-in page's initial error for federation error codes (the
 * session_revoked code stays with auth-core). Returns "" when the code
 * isn't a federation one.
 */
export function federationErrorMessage(search: URLSearchParams) {
  const code = search.get("error");
  if (code === SECOND_FACTOR_REQUIRED_ERROR)
    return search.get("method") === SSO_ERROR_METHOD
      ? SSO_TWO_FACTOR_MESSAGE
      : SECOND_FACTOR_REQUIRED_MESSAGE;
  if (code === SSO_FAILED_ERROR) return SSO_FAILED_MESSAGE;
  return "";
}

/** What "Continue with SSO" does for an identifier (signInWithSso). */
export type SsoTarget =
  | { kind: "discover"; email: string }
  | { kind: "login"; url: string }
  | { kind: "invalid"; message: string };

export function ssoTarget(
  identifier: string,
  callbackURL: string,
  origin: string,
): SsoTarget {
  const value = identifier.trim().toLowerCase();
  if (value.includes("@")) return { kind: "discover", email: value };
  if (!ORGANISATION_SLUG_PATTERN.test(value))
    return {
      kind: "invalid",
      message: "Enter your work email or your organisation's SSO name.",
    };
  const url = new URL(
    `${AUTH_BASE}${SAML_PATH_PREFIX}/${encodeURIComponent(value)}/login`,
    origin,
  );
  url.searchParams.set("callbackURL", callbackURL);
  return { kind: "login", url: url.toString() };
}
