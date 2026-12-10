// Ported verbatim from src/lib/auth/two-factor.ts (client-safe helpers).
import { safeInternalPath } from "@/lib/internal-path";

export const TWO_FACTOR_PAGE_PATH = "/sign-in/two-factor";

/**
 * Extract the base32 secret from an `otpauth://totp/...` URI so users can
 * type it into an authenticator without scanning a QR code.
 */
export function totpSecretFromUri(uri: string | null | undefined) {
  if (!uri) return null;
  try {
    const url = new URL(uri);
    if (url.protocol !== "otpauth:") return null;
    const secret = url.searchParams.get("secret")?.replace(/\s+/g, "");
    if (!secret || !/^[A-Z2-7]+=*$/i.test(secret)) return null;
    return secret.toUpperCase();
  } catch {
    return null;
  }
}

/** Group a base32 secret into blocks of four for easier manual entry. */
export function formatTotpSecret(secret: string) {
  return secret.match(/.{1,4}/g)?.join(" ") ?? secret;
}

/** Strip spaces and dashes users paste with authenticator codes. */
export function normaliseOtpCode(value: string) {
  return value.replace(/[\s-]+/g, "");
}

/** Two-factor challenge URL that preserves a validated same-origin `next`. */
export function twoFactorChallengePath(next: string | null | undefined) {
  const params = new URLSearchParams({ next: safeInternalPath(next) });
  return `${TWO_FACTOR_PAGE_PATH}?${params.toString()}`;
}

// Client-safe constants from src/lib/auth/* used by the auth pages.
export const SECOND_FACTOR_REQUIRED_ERROR = "two_factor_required";
export const SECOND_FACTOR_REQUIRED_MESSAGE =
  "This account uses an authenticator app. Sign in with your password and code.";
export const INVITATION_TOKEN_HEADER = "x-dingodocs-invitation";

/** The invitation token in an internal `/invite/<token>` path, if any. */
export function invitationTokenFromPath(path: string | null | undefined) {
  const match = /^\/invite\/([A-Za-z0-9_-]{16,128})(?:[/?#]|$)/.exec(
    path ?? "",
  );
  return match?.[1];
}

// src/lib/auth/saml-paths.ts (client-safe SAML constants).
export const SAML_PATH_PREFIX = "/sso/saml";
export const SSO_DISCOVER_PATH = "/sso/discover";
export const SSO_FAILED_ERROR = "sso_failed";
export const SSO_ERROR_METHOD = "sso";
export const SSO_FAILED_MESSAGE =
  "Single sign-on didn't complete. Ask your administrator to check that your account can use SSO for this organisation.";
export const SSO_TWO_FACTOR_MESSAGE =
  'This account uses an authenticator app. Sign in with your password and code, or ask your administrator to enable "IdP enforces MFA" for single sign-on.';
export const ORGANISATION_SLUG_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$/;
