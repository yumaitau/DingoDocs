import { PageHeader } from "@/components/ui/page-header";
// Port of src/app/(app)/account/security/page.tsx + security-controls.tsx.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { action, api, ApiError, redirectOnAuthError } from "@/lib/api";
import { describeBrowser } from "@/lib/browser";
import { usePageTitle } from "@/lib/head";
import { qrCode } from "@/lib/qr-code";
import { sessionQueryKey, useSession, type SessionLimits } from "@/lib/session";
import { authClient } from "./auth-client";
import {
  formatTotpSecret,
  normaliseOtpCode,
  totpSecretFromUri,
} from "./two-factor";

type Device = {
  id: string;
  userAgent: string | null;
  ipAddress: string | null;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
};

export type PasskeySummary = {
  id: string;
  name: string | null;
  deviceType: string | null;
  backedUp: boolean;
  /** false: only used without a PIN or biometrics; null: not known yet. */
  userVerified?: boolean | null;
  createdAt: string;
};

type SecurityData = {
  twoFactorEnabled: boolean;
  timeZone: string;
  devices: Device[];
  passkeys?: PasskeySummary[];
  currentSessionId: string;
  sessionLimits?: SessionLimits;
};

export function formatSessionDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "15 minutes";
  if (seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return hours === 1 ? "1 hour" : `${hours} hours`;
  }
  if (seconds % 60 === 0) {
    const minutes = seconds / 60;
    return minutes === 1 ? "1 minute" : `${minutes} minutes`;
  }
  return seconds === 1 ? "1 second" : `${seconds} seconds`;
}

export const accountSecurityKey = ["authcore", "account-security"] as const;

/** Port of formatDateTime (src/lib/time-zone.ts). */
export function formatDateTime(
  value: Date | string | null | undefined,
  timeZone: string,
) {
  if (!value) return "Not set";
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return "Not set";
  try {
    return new Intl.DateTimeFormat("en-AU", {
      day: "numeric",
      month: "short",
      year: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZone,
      timeZoneName: "short",
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export default function AccountSecurityPage() {
  usePageTitle("Account security");
  const session = useSession();
  const mfaBlocked = session.data?.mfa.blocked === true;
  const query = useQuery({
    queryKey: accountSecurityKey,
    queryFn: () => api<SecurityData>("/api/app/authcore/account-security"),
  });
  if (query.isError) throw query.error;
  const data = query.data;
  const limits = data?.sessionLimits ?? session.data?.sessionLimits;
  const idleLabel = formatSessionDuration(limits?.idleSeconds ?? 900);
  const absoluteLabel = formatSessionDuration(limits?.absoluteSeconds ?? 43200);
  return (
    <>
      <PageHeader
        title="Account security"
        description="Manage your password, passkeys, multi-factor recovery, and signed-in devices."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        {mfaBlocked ? (
          <p
            role="status"
            className="rounded-md border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900"
          >
            {session.data?.organisation?.name ?? "Your organisation"} requires
            multi-factor authentication. Register a passkey, sign in with a
            registered passkey, or set up an authenticator app below (or sign in
            through your organisation&apos;s trusted identity provider). The
            other pages open once you finish.
            {session.data?.mfa.message ? (
              <span className="mt-2 block">{session.data.mfa.message}</span>
            ) : null}
          </p>
        ) : null}
        {data ? (
          <SecurityControls
            twoFactorEnabled={data.twoFactorEnabled}
            passkeys={data.passkeys}
            timeZone={data.timeZone}
          />
        ) : null}
        <section className="rounded-xl border bg-paper">
          <div className="border-b p-5">
            <h2 className="font-semibold">Signed-in devices</h2>
            <p className="mt-1 text-sm text-slate-500">
              Sessions end after {idleLabel} without use and after{" "}
              {absoluteLabel} at the latest. You can end them at any time.
            </p>
            {mfaBlocked ? (
              <p className="mt-2 text-xs text-amber-800">
                Enrol multi-factor authentication above before revoking
                signed-in devices.
              </p>
            ) : null}
          </div>
          <ul className="divide-y">
            {query.isPending ? (
              <li className="p-5 text-sm text-slate-500">
                Loading signed-in devices…
              </li>
            ) : (data?.devices ?? []).length === 0 ? (
              <li className="p-5 text-sm text-slate-500">
                No active sessions.
              </li>
            ) : (
              (data?.devices ?? []).map((device) => (
                <DeviceRow
                  key={device.id}
                  device={device}
                  timeZone={data?.timeZone ?? "Australia/Sydney"}
                  current={device.id === data?.currentSessionId}
                  canRevoke={!mfaBlocked}
                />
              ))
            )}
          </ul>
        </section>
      </div>
    </>
  );
}

function DeviceRow({
  device,
  timeZone,
  current,
  canRevoke,
}: {
  device: Device;
  timeZone: string;
  current: boolean;
  canRevoke: boolean;
}) {
  const queryClient = useQueryClient();
  const inFlight = useRef(false);
  const revoke = useMutation({
    mutationFn: () =>
      action("/api/app/authcore/revoke-own-session", { sessionId: device.id }),
    onError: (caught) => {
      redirectOnAuthError(caught);
    },
    onSettled: async () => {
      inFlight.current = false;
      await queryClient.invalidateQueries({ queryKey: accountSecurityKey });
      await queryClient.invalidateQueries({ queryKey: sessionQueryKey });
    },
  });
  return (
    <li className="flex items-center gap-4 p-5">
      <div className="min-w-0 flex-1">
        <p
          className="truncate text-sm font-medium"
          title={device.userAgent ?? undefined}
        >
          {describeBrowser(device.userAgent)}
        </p>
        {current ? (
          <p className="mt-1 text-xs font-medium text-[var(--harbour-700)]">
            This device
          </p>
        ) : null}
        <p className="mt-1 text-xs text-slate-500">
          {device.ipAddress || "Unknown network"} · expires{" "}
          {formatDateTime(device.expiresAt, timeZone)}
        </p>
      </div>
      {canRevoke ? (
        <div className="flex flex-col items-end gap-1">
          <form onSubmit={(event) => event.preventDefault()}>
            <input type="hidden" name="sessionId" value={device.id} />
            <ConfirmButton
              title="Sign out this device?"
              description="This session ends immediately. If it is the device you are using now, you will be signed out."
              confirmLabel="Sign out device"
              disabled={revoke.isPending}
              onConfirm={() => {
                if (inFlight.current || revoke.isPending) return;
                inFlight.current = true;
                revoke.mutate();
              }}
            >
              Revoke
            </ConfirmButton>
          </form>
          {revoke.isError ? (
            <p role="alert" className="text-xs text-red-700">
              {revoke.error instanceof ApiError
                ? revoke.error.message
                : "The device could not be signed out"}
            </p>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

type Enrolment = { totpURI: string; secret: string | null };

/** Drawn here, so the secret in `value` never leaves the page. */
function QrCode({ value }: { value: string }) {
  const rows = useMemo(() => qrCode(value), [value]);
  if (!rows) return null;
  const quiet = 4;
  const size = rows.length + quiet * 2;
  const path = rows
    .flatMap((row, y) =>
      row.map((dark, x) => (dark ? `M${x + quiet} ${y + quiet}h1v1h-1z` : "")),
    )
    .join("");
  return (
    <svg
      role="img"
      aria-label="QR code for your authenticator app"
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className="size-52 rounded-md border bg-white"
    >
      <path d={path} fill="#000" />
    </svg>
  );
}

const textField = "h-10 min-w-0 flex-1 rounded-md border px-3 text-sm";

type Area = "password" | "passkey" | "mfa" | "setup" | "codes";

/**
 * Change password, passkeys, authenticator-app MFA and recovery codes.
 * `twoFactorEnabled` is optional like the Next component: without it the
 * current session's user decides (the portal security page renders
 * `<SecurityControls />` with no props).
 */
export function SecurityControls({
  twoFactorEnabled: twoFactorEnabledProp,
  passkeys,
  timeZone = "Australia/Sydney",
  onPasskeysChanged,
}: {
  twoFactorEnabled?: boolean;
  passkeys?: PasskeySummary[];
  timeZone?: string;
  onPasskeysChanged?: () => Promise<unknown> | void;
} = {}) {
  const session = useSession();
  const twoFactorEnabled =
    twoFactorEnabledProp ?? session.data?.user.twoFactorEnabled === true;
  const queryClient = useQueryClient();
  const [message, setMessage] = useState("");
  const [error, setError] = useState(false);
  const [area, setArea] = useState<Area>("password");
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  const [passkeyName, setPasskeyName] = useState("");
  const [editingPasskeyId, setEditingPasskeyId] = useState<string | null>(null);
  const [editingPasskeyName, setEditingPasskeyName] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [enrolment, setEnrolment] = useState<Enrolment | null>(null);
  const [verificationCode, setVerificationCode] = useState("");

  function report(text: string, isError = false) {
    setMessage(text);
    setError(isError);
  }

  /** Starts an action whose messages belong beside the form in `next`. */
  function begin(next: Area) {
    inFlight.current = true;
    setPending(true);
    setArea(next);
    report("");
  }

  const notice = (at: Area) =>
    message && area === at ? (
      <p
        role={error ? "alert" : "status"}
        className={`mt-3 text-sm ${error ? "text-red-700" : "text-slate-700"}`}
      >
        {message}
      </p>
    ) : null;

  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: accountSecurityKey });
    await queryClient.invalidateQueries({ queryKey: sessionQueryKey });
    await onPasskeysChanged?.();
  }

  async function addPasskey(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    if (inFlight.current) return;
    const trimmed = passkeyName.trim();
    begin("passkey");
    try {
      const result = await authClient.passkey.addPasskey({
        name: trimmed || "DingoDocs",
      });
      if (result?.error) {
        report(result.error.message ?? "Passkey registration failed", true);
        return;
      }
      setPasskeyName("");
      report("Passkey registered successfully.");
      await refresh();
    } catch {
      report("Passkey registration was cancelled or failed.", true);
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function renamePasskey(event: FormEvent<HTMLFormElement>, id: string) {
    event.preventDefault();
    if (inFlight.current) return;
    const nextName = editingPasskeyName.trim();
    if (!nextName) {
      setArea("passkey");
      report("Enter a passkey name.", true);
      return;
    }
    begin("passkey");
    try {
      const result = await authClient.passkey.updatePasskey({
        id,
        name: nextName,
      });
      if (result.error) {
        report(result.error.message ?? "Could not rename passkey.", true);
        return;
      }
      setEditingPasskeyId(null);
      setEditingPasskeyName("");
      report("Passkey renamed.");
      await refresh();
    } catch {
      report(
        "Could not rename passkey. Check your connection and retry.",
        true,
      );
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function removePasskey(id: string) {
    if (inFlight.current) return;
    begin("passkey");
    try {
      const result = await authClient.passkey.deletePasskey({ id });
      if (result.error) {
        report(result.error.message ?? "Could not remove passkey.", true);
        return;
      }
      if (editingPasskeyId === id) {
        setEditingPasskeyId(null);
        setEditingPasskeyName("");
      }
      report("Passkey removed.");
      await refresh();
    } catch {
      report(
        "Could not remove passkey. Check your connection and retry.",
        true,
      );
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
    begin("mfa");
    try {
      const result = await authClient.twoFactor.enable({
        password: String(formData.get("password")),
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
      setArea("setup");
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
    begin("setup");
    try {
      const result = await authClient.twoFactor.verifyTotp({
        code: normaliseOtpCode(verificationCode),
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
      setArea("mfa");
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
    begin("mfa");
    try {
      const result = await authClient.twoFactor.generateBackupCodes({
        password: String(formData.get("password")),
      });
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
      setArea("password");
      report("The new passwords do not match.", true);
      return;
    }
    begin("password");
    try {
      const result = await authClient.changePassword({
        currentPassword: String(data.get("currentPassword")),
        newPassword,
        revokeOtherSessions: data.get("revokeOtherSessions") === "on",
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

  async function copy(value: string, label: string, at: Area) {
    setArea(at);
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
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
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
        {notice("password")}
      </section>
      <section className="rounded-xl border bg-paper p-5">
        <h2 className="font-semibold">Passkeys</h2>
        <p className="mt-1 text-sm text-slate-500">
          Register a platform authenticator or hardware security key. A passkey
          counts as multi-factor authentication when it asks for a PIN,
          fingerprint or face.
        </p>
        <form onSubmit={addPasskey} className="mt-4 flex flex-wrap gap-2">
          <input
            name="passkeyName"
            type="text"
            maxLength={100}
            aria-label="Passkey name"
            placeholder="e.g. Work laptop or YubiKey"
            value={passkeyName}
            onChange={(event) => setPasskeyName(event.target.value)}
            className={textField}
          />
          <Button type="submit" disabled={pending}>
            Add passkey
          </Button>
        </form>
        {notice("passkey")}
        {passkeys !== undefined ? (
          passkeys.length === 0 ? (
            <p className="mt-4 border-t pt-3 text-xs text-slate-500">
              No passkeys registered yet.
            </p>
          ) : (
            <ul
              aria-label="Registered passkeys"
              className="mt-4 divide-y border-t"
            >
              {passkeys.map((passkey) => {
                const label = passkey.name?.trim() || "Passkey";
                const editing = editingPasskeyId === passkey.id;
                return (
                  <li key={passkey.id} className="py-3 text-sm">
                    {editing ? (
                      <form
                        onSubmit={(event) =>
                          void renamePasskey(event, passkey.id)
                        }
                        className="flex flex-wrap items-center gap-2"
                      >
                        <input
                          type="text"
                          required
                          maxLength={100}
                          aria-label={`Rename ${label}`}
                          value={editingPasskeyName}
                          onChange={(event) =>
                            setEditingPasskeyName(event.target.value)
                          }
                          className={textField}
                        />
                        <Button type="submit" size="sm" disabled={pending}>
                          Save
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          disabled={pending}
                          onClick={() => {
                            setEditingPasskeyId(null);
                            setEditingPasskeyName("");
                          }}
                        >
                          Cancel
                        </Button>
                      </form>
                    ) : (
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <p className="truncate font-medium">{label}</p>
                          <p className="mt-0.5 text-xs text-slate-500">
                            {passkey.backedUp ? "Synced" : "Device-bound"} ·
                            added {formatDateTime(passkey.createdAt, timeZone)}
                          </p>
                          {passkey.userVerified === false ? (
                            <p className="mt-0.5 text-xs text-amber-800">
                              Does not count as multi-factor authentication. Set
                              a PIN or biometrics for it, then sign in with it.
                            </p>
                          ) : null}
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            type="button"
                            size="sm"
                            variant="secondary"
                            aria-label={`Rename ${label}`}
                            disabled={pending}
                            onClick={() => {
                              setEditingPasskeyId(passkey.id);
                              setEditingPasskeyName(label);
                            }}
                          >
                            Rename
                          </Button>
                          <ConfirmButton
                            title="Remove passkey?"
                            description={`Removing "${label}" stops it from being used to sign in. This cannot be undone.`}
                            confirmLabel="Remove passkey"
                            aria-label={`Remove ${label}`}
                            disabled={pending}
                            onConfirm={() => void removePasskey(passkey.id)}
                          >
                            Remove
                          </ConfirmButton>
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )
        ) : null}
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
        {notice("mfa")}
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
              Scan the QR code with your authenticator app, or add an account
              using the setup key.
            </li>
            <li>Save the recovery codes below somewhere safe.</li>
            <li>Enter the 6-digit code your app shows to confirm.</li>
          </ol>
          <div className="mt-4 flex flex-wrap items-center gap-4">
            <QrCode value={enrolment.totpURI} />
            <p className="max-w-[36ch] text-sm text-slate-600">
              Is the app on this device?{" "}
              <a
                href={enrolment.totpURI}
                className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline"
              >
                Open it here
              </a>
            </p>
          </div>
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
                  onClick={() =>
                    void copy(enrolment.secret ?? "", "Setup key", "setup")
                  }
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
                onClick={() =>
                  void copy(enrolment.totpURI, "otpauth link", "setup")
                }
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
              className={`${textField} max-w-48 font-mono tracking-[0.3em] placeholder:tracking-normal`}
            />
            <Button disabled={pending}>
              {pending ? "Verifying…" : "Verify and enable"}
            </Button>
          </form>
          {notice("setup")}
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
          <div className="mt-4 flex flex-wrap gap-2">
            <Button
              type="button"
              variant="secondary"
              onClick={() =>
                void copy(recoveryCodes.join("\n"), "Recovery codes", "codes")
              }
            >
              Copy all
            </Button>
            <Button asChild variant="secondary">
              <a
                download="dingodocs-recovery-codes.txt"
                href={`data:text/plain;charset=utf-8,${encodeURIComponent(
                  `DingoDocs recovery codes\nEach code works once.\n\n${recoveryCodes.join("\n")}\n`,
                )}`}
              >
                Download
              </a>
            </Button>
          </div>
          {notice("codes")}
        </section>
      ) : null}
    </div>
  );
}
