// Port of src/app/(portal)/portal/security/page.tsx.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { SecurityControls, type PasskeySummary } from "@/domains/authcore";
import { action, api, ApiError, redirectOnAuthError } from "@/lib/api";
import { describeBrowser } from "@/lib/browser";
import { usePageTitle } from "@/lib/head";
import { sessionQueryKey, useSession } from "@/lib/session";
import { formatDateTime } from "./format";
import type { Device } from "./types";

const securityKey = ["portal", "security"] as const;

export default function PortalSecurityPage() {
  usePageTitle(null);
  const session = useSession().data;
  const timeZone =
    session?.organisation?.timeZone ?? session?.user.timeZone ?? "UTC";
  const client = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const inFlight = useRef(false);
  const query = useQuery({
    queryKey: securityKey,
    queryFn: () =>
      api<{
        devices: Device[];
        passkeys?: PasskeySummary[];
        currentSessionId: string;
      }>("/api/app/portal/security"),
  });
  if (query.isError) throw query.error;

  async function revoke(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current) return;
    inFlight.current = true;
    const sessionId = String(
      new FormData(event.currentTarget).get("sessionId"),
    );
    setError(null);
    setRevokingId(sessionId);
    try {
      await action("/api/app/portal/security/revoke-session", { sessionId });
      await client.invalidateQueries({ queryKey: securityKey });
      // Revoking this device ends the session; the guard then redirects.
      if (sessionId === query.data?.currentSessionId)
        await client.invalidateQueries({ queryKey: sessionQueryKey });
    } catch (caught) {
      if (redirectOnAuthError(caught)) return;
      setError(
        caught instanceof ApiError
          ? caught.message
          : "The device could not be signed out",
      );
    } finally {
      inFlight.current = false;
      setRevokingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-semibold tracking-tight">
          Account security
        </h1>
        <p className="mt-2 text-sm text-slate-600">
          Manage your password, passkeys, multi-factor recovery, and signed-in
          devices.
        </p>
      </div>
      <SecurityControls
        passkeys={query.data?.passkeys}
        timeZone={timeZone}
        onPasskeysChanged={() =>
          client.invalidateQueries({ queryKey: securityKey })
        }
      />
      <section className="rounded-xl border bg-paper">
        <div className="border-b p-5">
          <h2 className="font-semibold">Signed-in devices</h2>
          <p className="mt-1 text-sm text-slate-500">
            Sessions can be revoked immediately.
          </p>
        </div>
        {error ? (
          <p role="alert" className="px-5 pt-4 text-sm text-red-700">
            {error}
          </p>
        ) : null}
        <ul className="divide-y">
          {query.isPending ? (
            <li className="p-5 text-sm text-slate-500">
              Loading signed-in devices…
            </li>
          ) : (query.data?.devices ?? []).length === 0 ? (
            <li className="p-5 text-sm text-slate-500">No active sessions.</li>
          ) : (
            (query.data?.devices ?? []).map((device) => (
              <li key={device.id} className="flex items-center gap-4 p-5">
                <div className="min-w-0 flex-1">
                  <p
                    className="truncate text-sm font-medium"
                    title={device.userAgent ?? undefined}
                  >
                    {describeBrowser(device.userAgent)}
                  </p>
                  {device.id === query.data?.currentSessionId ? (
                    <p className="mt-1 text-xs font-medium text-[var(--harbour-700)]">
                      This device
                    </p>
                  ) : null}
                  <p className="mt-1 text-xs text-slate-500">
                    {device.ipAddress || "Unknown network"} · expires{" "}
                    {formatDateTime(device.expiresAt, timeZone)}
                  </p>
                </div>
                <form onSubmit={revoke}>
                  <input type="hidden" name="sessionId" value={device.id} />
                  <ConfirmButton
                    disabled={revokingId !== null}
                    title="Sign out this device?"
                    description="This session ends immediately. If it is the device you are using now, you will be signed out."
                    confirmLabel="Sign out device"
                  >
                    Revoke
                  </ConfirmButton>
                </form>
              </li>
            ))
          )}
        </ul>
      </section>
    </div>
  );
}
