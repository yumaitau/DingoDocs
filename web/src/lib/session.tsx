/**
 * Auth context contract. The Go server exposes
 *   GET /api/app/session -> AppSession (200)  | 401 when signed out
 * which is the SPA equivalent of what every protected layout computed on the
 * server: Better Auth session + resolved active organisation + MFA state.
 * auth-core owns the endpoint (internal/app/authcore) and may add fields;
 * it must not remove or rename these.
 */
import {
  type QueryClient,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { createContext, useContext, type ReactNode } from "react";
import { ACTION_HEADER, api, ApiError, pinPageIdentity } from "./api";
import { forgetSignOut, pendingSignOut } from "./session-activity";

const signingOutClients = new WeakSet<QueryClient>();

/**
 * Tracks an intentional sign-out for a QueryClient so route guards and error
 * boundaries do not overwrite /sign-in with /sign-in?next=<current path> while
 * React 19 commits the deferred route transition away from a guarded shell.
 */
export function markSigningOut(client: QueryClient, active: boolean) {
  if (active) signingOutClients.add(client);
  else signingOutClients.delete(client);
}

export function isSigningOut(client: QueryClient | undefined) {
  return client ? signingOutClients.has(client) : false;
}

export type SessionUser = {
  id: string;
  name: string;
  email: string;
  emailVerified: boolean;
  image: string | null;
  timeZone: string;
  twoFactorEnabled: boolean;
  role: string | null;
};

export type ActiveOrganisation = {
  organisationId: string;
  slug: string;
  name: string;
  role: string;
  timeZone: string;
};

export type SessionLimits = {
  idleSeconds: number;
  absoluteSeconds: number;
  source: "new_install_default" | "legacy_preserved" | "configured" | string;
};

export type AppSession = {
  user: SessionUser;
  session: {
    id: string;
    expiresAt: string;
    createdAt: string;
    /** Durations at the time of the response, so clocks need not agree. */
    expiresInSeconds?: number;
    absoluteExpiresInSeconds?: number;
  };
  /** null => the user has no membership (layouts redirect to /onboarding). */
  organisation: ActiveOrganisation | null;
  /** True for client_user / client_administrator (portal users). */
  isClient: boolean;
  /** MFA enforcement for the active organisation. */
  mfa: {
    inScope: boolean;
    satisfied: boolean;
    blocked: boolean;
    /** What a blocked person with a passkey does next. */
    message?: string;
  };
  /** Active installation session timeout policy. */
  sessionLimits?: SessionLimits;
  /** Set when the active membership revoked this session. */
  revoked?: boolean;
};

export const sessionQueryKey = ["app", "session"] as const;

export function fetchSession(): Promise<AppSession | null> {
  return api<AppSession>("/api/app/session")
    .then(async (session) => {
      const pending = pendingSignOut();
      if (pending && session?.session?.id === pending) {
        // This browser closed the page while it had no connection.
        const response = await fetch("/api/auth/sign-out", {
          method: "POST",
          headers: { "content-type": "application/json", [ACTION_HEADER]: "1" },
          // Another tab may have signed in again in the meantime.
          body: JSON.stringify({ disableRedirect: true, sessionId: pending }),
        });
        if (response.ok) forgetSignOut();
        return null;
      }
      if (pending && session) forgetSignOut(); // a later sign-in
      if (session?.user)
        pinPageIdentity({
          userId: session.user.id,
          organisationId: session.organisation?.organisationId ?? null,
        });
      return session;
    })
    .catch((error: unknown) => {
      if (error instanceof ApiError && error.status === 401) return null;
      throw error;
    });
}

const SessionContext = createContext<AppSession | null | undefined>(undefined);

export function SessionProvider({
  value,
  children,
}: {
  value: AppSession | null;
  children: ReactNode;
}) {
  return (
    <SessionContext.Provider value={value}>{children}</SessionContext.Provider>
  );
}

/**
 * Current session. Inside a protected layout it is guaranteed non-null (the
 * layout redirected otherwise); elsewhere it may be null.
 */
export function useSession() {
  const fromContext = useContext(SessionContext);
  const query = useQuery({
    queryKey: sessionQueryKey,
    queryFn: fetchSession,
    staleTime: 30_000,
    enabled: fromContext === undefined,
  });
  return {
    data: fromContext !== undefined ? fromContext : (query.data ?? null),
    isPending: fromContext === undefined && query.isPending,
    error: query.error,
  };
}

/** Invalidate after sign-in/out, organisation switch or MFA changes. */
export function useRefreshSession() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: sessionQueryKey });
}

/**
 * Reads the session from context or the cache without ever asking the server.
 * The shells use this: a query of their own would refetch on reconnect, and an
 * expired session would then replace a page that holds unsaved text.
 */
export function useLoadedSession(): AppSession | null | undefined {
  const fromContext = useContext(SessionContext);
  const client = useQueryClient();
  return fromContext !== undefined
    ? fromContext
    : client.getQueryData<AppSession | null>(sessionQueryKey);
}

/** The active organisation role; undefined when no session is loaded. */
export function useOptionalSessionRole(): string | undefined {
  return useLoadedSession()?.organisation?.role;
}
