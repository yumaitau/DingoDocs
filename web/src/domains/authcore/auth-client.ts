// OWNED BY auth-core. Replaces src/lib/auth/client.ts (better-auth/react +
// magicLink/twoFactor/passkey/admin client plugins) with the small subset
// of calls the SPA uses. Every call resolves to `{ data, error }` exactly
// like better-fetch, so the ported forms keep their error handling:
//   error = { code?, message?, status, statusText }
import { identityHeaders, resetPageIdentity } from "@/lib/api";
import { twoFactorChallengePath } from "./two-factor";

export const AUTH_BASE = "/api/auth";

export type AuthError = {
  code?: string;
  message?: string;
  status: number;
  statusText: string;
};

export type AuthResult<T> =
  { data: T; error: null } | { data: null; error: AuthError };

type FetchOptions = {
  method?: "GET" | "POST";
  body?: unknown;
  query?: Record<string, string | undefined>;
  headers?: Record<string, string>;
};

const CHANGES_IDENTITY =
  /^\/(sign-in|sign-up|sign-out|reset-password|two-factor\/verify-|passkey\/verify-authentication)/;

/** better-fetch equivalent: JSON in/out, cookies, never throws on HTTP errors. */
export async function authFetch<T>(
  path: string,
  options: FetchOptions = {},
): Promise<AuthResult<T>> {
  const method =
    options.method ?? (options.body === undefined ? "GET" : "POST");
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(options.query ?? {}))
    if (value !== undefined) params.set(key, value);
  const qs = params.toString();
  const headers: Record<string, string> = { ...options.headers };
  if (method === "POST") {
    headers["content-type"] = "application/json";
    Object.assign(headers, identityHeaders());
  }
  const response = await fetch(`${AUTH_BASE}${path}${qs ? `?${qs}` : ""}`, {
    method,
    headers,
    credentials: "include",
    body: method === "POST" ? JSON.stringify(options.body ?? {}) : undefined,
  });
  // Signing in or out here is this page's own doing.
  if (method === "POST" && response.ok && CHANGES_IDENTITY.test(path))
    resetPageIdentity();
  const text = await response.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  if (!response.ok) {
    const body = (parsed && typeof parsed === "object" ? parsed : {}) as {
      code?: string;
      message?: string;
    };
    return {
      data: null,
      error: {
        code: body.code,
        message: body.message,
        status: response.status,
        statusText: response.statusText,
      },
    };
  }
  return { data: parsed as T, error: null };
}

/** Allows same-origin relative paths (never protocol-relative) and credential-free http(s) URLs. */
export function isSafeAuthRedirect(url: string) {
  if (!url || /[\u0000-\u001f\u007f\\]/.test(url)) return false;
  if (/^\/(?!\/)/.test(url)) return true;
  if (!/^https?:\/\//i.test(url)) return false;
  try {
    const parsed = new URL(url);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.hostname !== "" &&
      !parsed.username &&
      !parsed.password
    );
  } catch {
    return false;
  }
}

/** Navigation seam used by followRedirect so tests work without redefining jsdom's unforgeable window.location. */
export const authNavigation = {
  navigate(url: string) {
    window.location.href = url;
  },
};

/** better-auth redirectPlugin: follow `{ redirect: true, url }` responses. */
function followRedirect(data: unknown) {
  const value = data as { redirect?: boolean; url?: string } | null;
  if (value?.redirect && value.url && isSafeAuthRedirect(value.url))
    authNavigation.navigate(value.url);
}

/** twoFactorClient onTwoFactorRedirect from src/lib/auth/client.ts. */
function handleTwoFactorRedirect(data: unknown) {
  if (!(data as { twoFactorRedirect?: boolean } | null)?.twoFactorRedirect)
    return false;
  const next = new URLSearchParams(window.location.search).get("next");
  authNavigation.navigate(twoFactorChallengePath(next));
  return true;
}

type User = {
  id: string;
  email: string;
  name: string;
  twoFactorEnabled?: boolean;
};

export type SignInEmailData =
  | { redirect: boolean; token: string; url?: string; user: User }
  | { twoFactorRedirect: true; twoFactorMethods: string[] };

export const authClient = {
  signIn: {
    async email(body: {
      email: string;
      password: string;
      callbackURL?: string;
      rememberMe?: boolean;
    }) {
      const result = await authFetch<SignInEmailData>("/sign-in/email", {
        body,
      });
      if (result.data && !handleTwoFactorRedirect(result.data))
        followRedirect(result.data);
      return result;
    },
    magicLink(body: { email: string; callbackURL?: string }) {
      return authFetch<{ status: boolean }>("/sign-in/magic-link", { body });
    },
    async social(body: { provider: string; callbackURL?: string }) {
      const result = await authFetch<{ url?: string; redirect?: boolean }>(
        "/sign-in/social",
        { body },
      );
      if (result.data) followRedirect(result.data);
      return result;
    },
    async passkey(): Promise<AuthResult<unknown>> {
      const options = await authFetch<PublicKeyRequestJSON>(
        "/passkey/generate-authenticate-options",
      );
      if (!options.data) return options;
      const cancelError: AuthResult<unknown> = {
        data: null,
        error: {
          code: "AUTH_CANCELLED",
          message: "Auth cancelled",
          status: 400,
          statusText: "BAD_REQUEST",
        },
      };
      if (!navigator.credentials?.get) return cancelError;
      let credential: PublicKeyCredential | null;
      try {
        credential = (await navigator.credentials.get({
          publicKey: requestOptionsFromJSON(options.data),
        })) as PublicKeyCredential | null;
      } catch {
        return cancelError;
      }
      if (!credential) return cancelError;
      return authFetch("/passkey/verify-authentication", {
        body: { response: assertionToJSON(credential) },
      });
    },
  },
  signUp: {
    email(
      body: {
        name: string;
        email: string;
        password: string;
        callbackURL?: string;
      },
      headers?: Record<string, string>,
    ) {
      return authFetch<{ token: string | null; user: User }>("/sign-up/email", {
        body,
        headers,
      });
    },
  },
  /**
   * POST /sign-out. For OIDC/Entra accounts the server returns
   * `{ success, url, redirect: true }` (RP-initiated logout) and the browser
   * goes to the identity provider, like better-auth's redirectPlugin.
   */
  async signOut(
    body: {
      callbackURL?: string;
      disableRedirect?: boolean;
      state?: string;
    } = {},
  ) {
    const result = await authFetch<{
      success: boolean;
      url?: string;
      redirect?: boolean;
    }>("/sign-out", { body });
    if (result.data) followRedirect(result.data);
    return result;
  },
  requestPasswordReset(body: { email: string; redirectTo?: string }) {
    return authFetch<{ status: boolean }>("/request-password-reset", { body });
  },
  resetPassword(body: { token: string; newPassword: string }) {
    return authFetch<{ status: boolean }>("/reset-password", { body });
  },
  changePassword(body: {
    currentPassword: string;
    newPassword: string;
    revokeOtherSessions?: boolean;
  }) {
    return authFetch<{ token: string | null }>("/change-password", { body });
  },
  twoFactor: {
    enable(body: { password: string }) {
      return authFetch<{
        method: "totp" | "otp";
        totpURI: string;
        backupCodes: string[];
      }>("/two-factor/enable", { body });
    },
    disable(body: { password: string }) {
      return authFetch<{ status: boolean }>("/two-factor/disable", { body });
    },
    verifyTotp(body: { code: string; trustDevice?: boolean }) {
      return authFetch<{ token: string }>("/two-factor/verify-totp", { body });
    },
    verifyBackupCode(body: { code: string; trustDevice?: boolean }) {
      return authFetch<{ token: string }>("/two-factor/verify-backup-code", {
        body,
      });
    },
    generateBackupCodes(body: { password: string }) {
      return authFetch<{ status: boolean; backupCodes: string[] }>(
        "/two-factor/generate-backup-codes",
        { body },
      );
    },
  },
  passkey: {
    async addPasskey(
      opts: { name?: string } = {},
    ): Promise<AuthResult<unknown>> {
      const options = await authFetch<PublicKeyCreationJSON>(
        "/passkey/generate-register-options",
        { query: { name: opts.name } },
      );
      if (!options.data) return options;
      const abortedError: AuthResult<unknown> = {
        data: null,
        error: {
          code: "ERROR_CEREMONY_ABORTED",
          message: "Registration cancelled",
          status: 400,
          statusText: "BAD_REQUEST",
        },
      };
      if (!navigator.credentials?.create)
        return {
          data: null,
          error: {
            code: "PASSKEYS_NOT_SUPPORTED",
            message: "This browser does not support passkeys here.",
            status: 400,
            statusText: "BAD_REQUEST",
          },
        };
      let credential: PublicKeyCredential | null;
      try {
        credential = (await navigator.credentials.create({
          publicKey: creationOptionsFromJSON(options.data),
        })) as PublicKeyCredential | null;
      } catch (error) {
        const name = (error as { name?: string } | null)?.name;
        return {
          data: null,
          error: {
            code:
              name === "InvalidStateError"
                ? "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED"
                : "ERROR_CEREMONY_ABORTED",
            message:
              name === "InvalidStateError"
                ? "Previously registered"
                : "Registration cancelled",
            status: 400,
            statusText: "BAD_REQUEST",
          },
        };
      }
      if (!credential) return abortedError;
      return authFetch("/passkey/verify-registration", {
        body: { response: attestationToJSON(credential), name: opts.name },
      });
    },
    updatePasskey(body: { id: string; name: string }) {
      return authFetch<{ passkey: { id: string; name: string | null } }>(
        "/passkey/update-passkey",
        { body },
      );
    },
    deletePasskey(body: { id: string }) {
      return authFetch<{ status: boolean }>("/passkey/delete-passkey", {
        body,
      });
    },
  },
  /** `$fetch` for plugin endpoints the client does not wrap (SSO discovery). */
  $fetch<T>(path: string, options: FetchOptions = {}) {
    return authFetch<T>(path, options);
  },
};

export const { signIn, signUp } = authClient;
export const signOut = (...args: Parameters<typeof authClient.signOut>) =>
  authClient.signOut(...args);

// ---- WebAuthn JSON <-> binary (what @simplewebauthn/browser did) ----

type PublicKeyCreationJSON = {
  challenge: string;
  rp: { name: string; id: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { alg: number; type: "public-key" }[];
  timeout?: number;
  attestation?: AttestationConveyancePreference;
  excludeCredentials?: {
    id: string;
    type: "public-key";
    transports?: string[];
  }[];
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  extensions?: AuthenticationExtensionsClientInputs;
};

type PublicKeyRequestJSON = {
  challenge: string;
  rpId?: string;
  timeout?: number;
  userVerification?: UserVerificationRequirement;
  allowCredentials?: {
    id: string;
    type: "public-key";
    transports?: string[];
  }[];
};

export function base64urlToBuffer(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

export function bufferToBase64url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function descriptor(c: { id: string; transports?: string[] }) {
  return {
    id: base64urlToBuffer(c.id),
    type: "public-key" as const,
    transports: c.transports as AuthenticatorTransport[] | undefined,
  };
}

function creationOptionsFromJSON(
  json: PublicKeyCreationJSON,
): PublicKeyCredentialCreationOptions {
  return {
    ...json,
    challenge: base64urlToBuffer(json.challenge),
    user: { ...json.user, id: base64urlToBuffer(json.user.id) },
    excludeCredentials: json.excludeCredentials?.map(descriptor),
  };
}

function requestOptionsFromJSON(
  json: PublicKeyRequestJSON,
): PublicKeyCredentialRequestOptions {
  return {
    ...json,
    challenge: base64urlToBuffer(json.challenge),
    allowCredentials: json.allowCredentials?.map(descriptor),
  };
}

function attestationToJSON(credential: PublicKeyCredential) {
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      attestationObject: bufferToBase64url(response.attestationObject),
      transports: response.getTransports?.() ?? [],
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  };
}

function assertionToJSON(credential: PublicKeyCredential) {
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      authenticatorData: bufferToBase64url(response.authenticatorData),
      signature: bufferToBase64url(response.signature),
      userHandle: response.userHandle
        ? bufferToBase64url(response.userHandle)
        : undefined,
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  };
}
