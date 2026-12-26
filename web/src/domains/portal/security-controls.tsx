// Port of src/app/(app)/account/security/security-controls.tsx for the
// portal security page. The Next version drove Better Auth's browser client
// (authClient.*); the SPA has no Better Auth client, so this calls the same
// /api/auth/* wire endpoints directly with the same bodies:
//   POST /api/auth/change-password            {currentPassword,newPassword,revokeOtherSessions}
//   GET  /api/auth/passkey/generate-register-options?name=DingoDocs
//   POST /api/auth/passkey/verify-registration {response,name}
//   POST /api/auth/two-factor/enable          {password}
//   POST /api/auth/two-factor/verify-totp     {code}
//   POST /api/auth/two-factor/generate-backup-codes {password}
// TODO(auth-core): replace with auth-core's exported SecurityControls once
// it exists (the account security page needs the same component).
import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { api, ApiError } from "@/lib/api";
import { sessionQueryKey, useSession } from "@/lib/session";

type Enrolment = { totpURI: string; secret: string | null };
type AuthError = { code?: string; message?: string };
type AuthResult<T> = { data: T | null; error: AuthError | null };

const textField = "h-10 min-w-0 flex-1 rounded-md border px-3 text-sm";

/** Mirrors totpSecretFromUri (src/lib/auth/two-factor.ts). */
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

/** Mirrors formatTotpSecret. */
export function formatTotpSecret(secret: string) {
  return secret.match(/.{1,4}/g)?.join(" ") ?? secret;
}

/** Mirrors normaliseOtpCode. */
export function normaliseOtpCode(value: string) {
  return value.replace(/[\s-]+/g, "");
}

/**
 * Better Auth client semantics ({data, error}, never throws for HTTP
 * errors). Network failures still throw, like $fetch did.
 */
async function authCall<T>(
  path: string,
  init: {
    method?: string;
    body?: Record<string, unknown>;
    query?: Record<string, string>;
  } = {},
): Promise<AuthResult<T>> {
  try {
    const data = await api<T>(`/api/auth${path}`, {
      method: init.method ?? "POST",
      body: init.body,
      query: init.query,
    });
    return { data, error: null };
  } catch (caught) {
    if (caught instanceof ApiError)
      return {
        data: null,
        error: {
          code: caught.code === "http_error" ? undefined : caught.code,
          message: caught.message.startsWith("Request failed (")
            ? undefined
            : caught.message,
        },
      };
    throw caught;
  }
}

const b64urlToBytes = (value: string) => {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
};

const bytesToB64url = (value: ArrayBuffer | null | undefined) => {
  if (!value) return undefined;
  let binary = "";
  for (const byte of new Uint8Array(value)) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
};

type CreationOptionsJSON = {
  challenge: string;
  user: { id: string; name: string; displayName: string };
  excludeCredentials?: Array<{
    id: string;
    type: "public-key";
    transports?: string[];
  }>;
  [key: string]: unknown;
};

/**
 * navigator.credentials.create from Better Auth's register options and the
 * RegistrationResponseJSON (@simplewebauthn/browser startRegistration shape,
 * minus clientExtensionResults which Better Auth strips).
 */
async function createPasskey(options: CreationOptionsJSON) {
  if (!navigator.credentials?.create) {
    throw new Error("Passkeys are not supported in this browser or context");
  }
  const publicKey = {
    ...options,
    challenge: b64urlToBytes(options.challenge),
    user: { ...options.user, id: b64urlToBytes(options.user.id) },
    excludeCredentials: options.excludeCredentials?.map((credential) => ({
      ...credential,
      id: b64urlToBytes(credential.id),
    })),
  } as unknown as PublicKeyCredentialCreationOptions;
  const credential = (await navigator.credentials.create({
    publicKey,
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("Registration was not completed");
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: bytesToB64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      attestationObject: bytesToB64url(response.attestationObject),
      transports: response.getTransports?.() ?? [],
      publicKeyAlgorithm: response.getPublicKeyAlgorithm?.(),
      publicKey: bytesToB64url(response.getPublicKey?.() ?? null),
      authenticatorData: bytesToB64url(response.getAuthenticatorData?.()),
    },
  };
}

/** Better Auth passkey client error mapping for WebAuthn failures. */
function webAuthnError(error: unknown): AuthError {
  if (error instanceof DOMException) {
    if (error.name === "InvalidStateError")
      return {
        code: "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED",
        message: "Previously registered",
      };
    if (error.name === "NotAllowedError" || error.name === "AbortError")
      return {
        code: "ERROR_CEREMONY_ABORTED",
        message: "Registration cancelled",
      };
  }
  return {
    code: "UNKNOWN_ERROR",
    message: error instanceof Error ? error.message : undefined,
  };
}

export function SecurityControls({
  twoFactorEnabled: twoFactorEnabledProp,
}: {
  /** Server-read flag; when omitted (portal page) the session is used. */
  twoFactorEnabled?: boolean;
}) {
  const client = useQueryClient();
  const session = useSession();
  const twoFactorEnabled =
    twoFactorEnabledProp ?? Boolean(session.data?.user.twoFactorEnabled);
  const [message, setMessage] = useState("");
  const [error, setError] = useState(false);
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [enrolment, setEnrolment] = useState<Enrolment | null>(null);
  const [verificationCode, setVerificationCode] = useState("");

  function report(text: string, isError = false) {
    setMessage(text);
    setError(isError);
  }

  // router.refresh() re-read the server session; here the session query.
  const refresh = () => client.invalidateQueries({ queryKey: sessionQueryKey });

  async function addPasskey() {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    report("");
    try {
      const options = await authCall<CreationOptionsJSON>(
        "/passkey/generate-register-options",
        { method: "GET", query: { name: "DingoDocs" } },
      );
      let result: AuthResult<unknown> = options;
      if (options.data) {
        let response;
        try {
          response = await createPasskey(options.data);
        } catch (caught) {
          result = { data: null, error: webAuthnError(caught) };
        }
        if (response)
          result = await authCall("/passkey/verify-registration", {
            body: { response, name: "DingoDocs" },
          });
      }
      if (result.error)
        report(result.error.message ?? "Passkey registration failed", true);
      else report("Passkey registered successfully.");
    } catch {
      report("Passkey registration was cancelled or failed.", true);
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function enableMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current) return;
    const form = event.currentTarget;
    const formData = new FormData(form);
    inFlight.current = true;
    setPending(true);
    report("");
    try {
      const result = await authCall<{
        method?: string;
        totpURI: string;
        backupCodes: string[];
      }>("/two-factor/enable", {
        body: { password: String(formData.get("password")) },
      });
      if (result.error) {
        report(result.error.message ?? "MFA enrolment failed", true);
        return;
      }
      if (result.data?.method !== "totp") {
        report("MFA enrolment failed: no authenticator secret returned", true);
        return;
      }
      form.reset();
      setRecoveryCodes(result.data.backupCodes);
      setEnrolment({
        totpURI: result.data.totpURI,
        secret: totpSecretFromUri(result.data.totpURI),
      });
      setVerificationCode("");
      report(
        "Add the key to your authenticator app, save the recovery codes, then enter a code to finish enrolment.",
      );
    } catch {
      report(
        "Could not start MFA enrolment. Check your connection and retry.",
        true,
      );
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function verifyEnrolment(event: FormEvent) {
    event.preventDefault();
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    report("");
    try {
      const result = await authCall("/two-factor/verify-totp", {
        body: { code: normaliseOtpCode(verificationCode) },
      });
      if (result.error) {
        report(
          result.error.message ?? "That code was not accepted. Try again.",
          true,
        );
        return;
      }
      setEnrolment(null);
      setVerificationCode("");
      report("Multi-factor authentication is now enabled.");
      await refresh();
    } catch {
      report(
        "Could not verify the code. Check your connection and retry.",
        true,
      );
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function rotateRecoveryCodes(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current) return;
    const form = event.currentTarget;
    const formData = new FormData(form);
    inFlight.current = true;
    setPending(true);
    report("");
    try {
      const result = await authCall<{ backupCodes?: string[] }>(
        "/two-factor/generate-backup-codes",
        { body: { password: String(formData.get("password")) } },
      );
      if (result.data?.backupCodes) {
        form.reset();
        setRecoveryCodes(result.data.backupCodes);
        report("New recovery codes generated. Previous codes no longer work.");
      } else {
        report(
          result.error?.message ?? "Could not generate recovery codes",
          true,
        );
      }
    } catch {
      report(
        "Could not generate recovery codes. Check your connection and retry.",
        true,
      );
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function changePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const newPassword = String(data.get("newPassword"));
    if (newPassword !== String(data.get("confirmPassword"))) {
      report("The new passwords do not match.", true);
      return;
    }
    inFlight.current = true;
    setPending(true);
    report("");
    try {
      const result = await authCall("/change-password", {
        body: {
          currentPassword: String(data.get("currentPassword")),
          newPassword,
          revokeOtherSessions: data.get("revokeOtherSessions") === "on",
        },
      });
      if (result.error) {
        report(
          result.error.code === "CREDENTIAL_ACCOUNT_NOT_FOUND"
            ? "This account has no password yet. Use “Forgot password” on the sign-in page to set one."
            : (result.error.message ?? "Could not change your password."),
          true,
        );
        return;
      }
      form.reset();
      report("Password changed.");
      await refresh();
    } catch {
      report(
        "Could not change your password. Check your connection and retry.",
        true,
      );
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function copy(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value);
      report(`${label} copied.`);
    } catch {
      report(
        `Could not copy. Select the ${label.toLowerCase()} manually.`,
        true,
      );
    }
  }

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <section
        aria-labelledby="change-password-heading"
        className="rounded-xl border bg-paper p-5 md:col-span-2"
      >
        <h2 id="change-password-heading" className="font-semibold">
          Password
        </h2>
        <p className="mt-1 text-sm text-slate-500">
          At least 14 characters; known breached passwords are blocked.
        </p>
        <form
          onSubmit={changePassword}
          className="mt-4 grid gap-3 md:grid-cols-3"
        >
          <input
            name="currentPassword"
            type="password"
            autoComplete="current-password"
            required
            aria-label="Current password"
            placeholder="Current password"
            className={textField}
          />
          <input
            name="newPassword"
            type="password"
            autoComplete="new-password"
            required
            minLength={14}
            maxLength={256}
            aria-label="New password"
            placeholder="New password"
            className={textField}
          />
          <input
            name="confirmPassword"
            type="password"
            autoComplete="new-password"
            required
            minLength={14}
            maxLength={256}
            aria-label="Confirm new password"
            placeholder="Confirm new password"
            className={textField}
          />
          <label className="flex items-center gap-2 text-sm text-slate-600 md:col-span-2">
            <input type="checkbox" name="revokeOtherSessions" defaultChecked />
            Sign out my other devices
          </label>
          <Button disabled={pending} className="md:justify-self-end">
            {pending ? "Saving…" : "Change password"}
          </Button>
        </form>
      </section>
      <section className="rounded-xl border bg-paper p-5">
        <h2 className="font-semibold">Passkeys</h2>
        <p className="mt-1 text-sm text-slate-500">
          Register a platform authenticator or hardware security key.
        </p>
        <Button
          type="button"
          className="mt-4"
          onClick={() => void addPasskey()}
          disabled={pending}
        >
          Add passkey
        </Button>
      </section>
      <section className="rounded-xl border bg-paper p-5">
        <h2 className="font-semibold">Multi-factor authentication</h2>
        <p className="mt-1 text-sm text-slate-500">
          {twoFactorEnabled
            ? "An authenticator app is enrolled. You can replace your recovery codes below."
            : "Enrol an authenticator and receive one-time recovery codes."}
        </p>
        {twoFactorEnabled ? (
          <p className="mt-3 inline-flex rounded-md border border-emerald-200 bg-emerald-50 px-2 py-1 text-xs font-medium text-emerald-800">
            MFA enabled
          </p>
        ) : (
          <form onSubmit={enableMfa} className="mt-4 flex gap-2">
            <input
              name="password"
              type="password"
              autoComplete="current-password"
              required
              aria-label="Current password to enrol MFA"
              placeholder="Current password"
              className={textField}
            />
            <Button disabled={pending}>
              {enrolment ? "Restart enrolment" : "Enrol MFA"}
            </Button>
          </form>
        )}
        {twoFactorEnabled ? (
          <form onSubmit={rotateRecoveryCodes} className="mt-3 flex gap-2">
            <input
              name="password"
              type="password"
              autoComplete="current-password"
              required
              aria-label="Current password to replace recovery codes"
              placeholder="Current password"
              className={textField}
            />
            <Button variant="secondary" disabled={pending}>
              Replace recovery codes
            </Button>
          </form>
        ) : null}
      </section>
      {enrolment ? (
        <section
          aria-labelledby="mfa-setup-heading"
          className="rounded-xl border bg-paper p-5 md:col-span-2"
        >
          <h2 id="mfa-setup-heading" className="font-semibold">
            Finish authenticator setup
          </h2>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-slate-600">
            <li>
              In your authenticator app, add an account using the setup key (or
              paste the full otpauth link if your app accepts it).
            </li>
            <li>Save the recovery codes below somewhere safe.</li>
            <li>Enter the 6-digit code your app shows to confirm.</li>
          </ol>
          {enrolment.secret ? (
            <div className="mt-4">
              <label
                htmlFor="mfa-setup-key"
                className="block text-sm font-medium"
              >
                Setup key
              </label>
              <div className="mt-1 flex gap-2">
                <input
                  id="mfa-setup-key"
                  readOnly
                  value={formatTotpSecret(enrolment.secret)}
                  data-secret={enrolment.secret}
                  onFocus={(event) => event.currentTarget.select()}
                  className={`${textField} font-mono`}
                />
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => void copy(enrolment.secret ?? "", "Setup key")}
                >
                  Copy
                </Button>
              </div>
            </div>
          ) : null}
          <div className="mt-3">
            <label htmlFor="mfa-otpauth" className="block text-sm font-medium">
              otpauth link
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="mfa-otpauth"
                readOnly
                value={enrolment.totpURI}
                onFocus={(event) => event.currentTarget.select()}
                className={`${textField} font-mono text-xs`}
              />
              <Button
                type="button"
                variant="secondary"
                onClick={() => void copy(enrolment.totpURI, "otpauth link")}
              >
                Copy
              </Button>
            </div>
          </div>
          <form onSubmit={verifyEnrolment} className="mt-4 flex gap-2">
            <label htmlFor="mfa-verify-code" className="sr-only">
              Authenticator code
            </label>
            <input
              id="mfa-verify-code"
              required
              autoComplete="one-time-code"
              inputMode="numeric"
              pattern="[0-9 ]{6,7}"
              maxLength={7}
              placeholder="6-digit code"
              value={verificationCode}
              onChange={(event) => setVerificationCode(event.target.value)}
              className={`${textField} max-w-48 font-mono tracking-[0.3em]`}
            />
            <Button disabled={pending}>
              {pending ? "Verifying…" : "Verify and enable"}
            </Button>
          </form>
        </section>
      ) : null}
      {recoveryCodes.length ? (
        <section className="rounded-xl border border-amber-300 bg-amber-50 p-5 md:col-span-2">
          <h2 className="font-semibold">Save these recovery codes now</h2>
          <p className="mt-1 text-sm text-slate-600">
            Each code works once. They will not be shown again.
          </p>
          <ul
            aria-label="Recovery codes"
            className="mt-3 grid gap-1 font-mono text-sm sm:grid-cols-2"
          >
            {recoveryCodes.map((code) => (
              <li key={code}>{code}</li>
            ))}
          </ul>
        </section>
      ) : null}
      {message ? (
        <p
          role={error ? "alert" : "status"}
          className={`md:col-span-2 text-sm ${error ? "text-red-700" : "text-slate-700"}`}
        >
          {message}
        </p>
      ) : null}
    </div>
  );
}
