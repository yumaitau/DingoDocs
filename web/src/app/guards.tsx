/**
 * Route-group guards: the client-side equivalent of the server layouts
 * src/app/(app)/layout.tsx, (portal)/portal/layout.tsx and the per-page
 * requirePageSession() calls. The Go server already redirected cookie-less
 * requests for protected paths (src/proxy.ts parity); these guards handle
 * the rest using GET /api/app/session.
 *
 * Redirect rules (must stay identical to the Next layouts):
 *  app:    no session -> /sign-in?next=<path>; revoked -> /sign-in?error=session_revoked;
 *          no organisation -> /onboarding; MFA blocked and not
 *          /account/security -> /account/security; client role (except on
 *          /account/security, where finishing MFA enrolment must leave the new
 *          recovery codes on screen) -> /portal
 *  portal: no session -> /sign-in?next=<path>; no organisation -> /onboarding;
 *          internal role -> /dashboard; MFA blocked -> /account/security
 *  bare:   no session -> /sign-in?next=<path>
 */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Navigate, Outlet, useLocation, useNavigate } from "react-router";
import { Loading } from "@/components/ui/loading";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { AppShell, ClientPortalShell } from "@/domains/platform/shells";
import {
  ACTION_HEADER,
  api,
  ApiError,
  identityHeaders,
  resetPageIdentity,
} from "@/lib/api";
import {
  fetchSession,
  isSigningOut,
  markSigningOut,
  SessionProvider,
  sessionQueryKey,
  type AppSession,
} from "@/lib/session";
import {
  clearKeepalive,
  hasPendingWork,
  hasUnsavedInput,
  KEEPALIVE_STORAGE_KEY,
  type KeepaliveRecord,
  noteTyping,
  onSessionEnded,
  forgetSignOut,
  readKeepalive,
  rememberSignOut,
  writeKeepalive,
} from "@/lib/session-activity";
import type { RouteGroup } from "@/routes/types";

const ACCOUNT_SECURITY = "/account/security";
const IDLE_ACTIVITY_STORAGE_KEY = "dingodocs.lastHumanActivityAt";
const IDLE_LOCK_STORAGE_KEY = "dingodocs.idleLockedAt";
const HUMAN_ACTIVITY_EVENTS = [
  "pointerdown",
  "keydown",
  "touchstart",
  "input",
  "wheel",
] as const;
/** Timers can be late after sleep or a network break; these come at once. */
const WAKE_EVENTS = ["focus", "pageshow", "online"] as const;

function readStoredTime(key: string): number {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return 0;
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  } catch {
    return 0;
  }
}

const readStoredActivity = () => readStoredTime(IDLE_ACTIVITY_STORAGE_KEY);
const readStoredLock = () => readStoredTime(IDLE_LOCK_STORAGE_KEY);

function writeStoredActivity(ts: number) {
  try {
    window.localStorage.setItem(IDLE_ACTIVITY_STORAGE_KEY, String(ts));
  } catch {
    // Ignore storage errors (private browsing / restricted storage).
  }
}

function clearStoredActivity() {
  try {
    window.localStorage.removeItem(IDLE_ACTIVITY_STORAGE_KEY);
  } catch {
    // Ignore storage errors.
  }
}

function broadcastIdleLock(ts: number) {
  try {
    window.localStorage.setItem(IDLE_LOCK_STORAGE_KEY, String(ts));
  } catch {
    // Ignore storage errors.
  }
}

/** Look at the clock at least this often: timers stand still during sleep. */
const CHECK_MS = 15_000;
const MINUTE_MS = 60_000;
const ENDS_SOON_MS = 5 * MINUTE_MS;
/** A tab never goes longer than this without hearing from the server. */
const MAX_INTERVAL_MS = 3 * MINUTE_MS;
/** Lets a tab that saw the activity itself ask first. */
const OTHER_TAB_DELAY_MS = 30_000;

/**
 * How often the server is asked: every idle/5, but at least every three
 * minutes, because limits can be lowered while a page is open. Once a minute
 * is the most, unless the idle limit is so short that the session would end in
 * between.
 */
export function keepaliveInterval(idleMs: number) {
  return (
    Math.min(Math.max(idleMs / 5, MINUTE_MS), MAX_INTERVAL_MS, idleMs / 2) +
    1_000
  );
}

/** How long before the idle limit the warning appears: 20 s to 2 min. */
export function idleWarningTime(idleMs: number) {
  return Math.min(Math.max(idleMs / 3, 20_000), 2 * MINUTE_MS);
}

export type SessionNotice = {
  /** The absolute limit is near, or the session is over but the page stays. */
  session: "ends-soon" | "ended" | null;
  /** When the page locks for want of activity, once that is near. */
  locksAt: number | null;
  /** Counts as activity, also for clicks made by assistive technology. */
  stay: () => void;
};

/**
 * Signs out and redirects an authenticated browser session to
 * /sign-in?reason=idle once `idleSeconds` elapse without human input
 * (pointerdown, keydown, touchstart, input, wheel, scroll) across open tabs.
 * Background polling does not reset this timer, and locking broadcasts a
 * cross-tab signal so every open tab locks immediately.
 *
 * The server has its own idle limit and sees only requests. After human input,
 * or while work a person started is pending, one tab therefore asks for the
 * session, which extends it. Without either one tab still looks every few
 * minutes, marked as background so that it extends nothing: the limits may
 * have been lowered, the session revoked, or somebody else may have signed in.
 * What one tab learns reaches the others through the shared keepalive record.
 *
 * Returns what to tell the person.
 */
export function useIdleLock(
  idleSeconds: number | undefined,
  active: boolean,
  sessionStartedAt?: string,
  absoluteEndsAt?: number,
  userId = "",
): SessionNotice {
  const navigate = useNavigate();
  const client = useQueryClient();
  const location = useLocation();
  const pathRef = useRef("");
  pathRef.current = location.pathname + location.search;
  const lastActivityRef = useRef<number>(Date.now());
  const ownActivityRef = useRef<number>(0);
  const lastWriteRef = useRef<number>(0);
  const endedSessionRef = useRef<string | null>(null);
  const [notice, setNotice] = useState<SessionNotice["session"]>(null);
  const [locksAt, setLocksAt] = useState<number | null>(null);
  const stayRef = useRef<() => void>(() => {});

  useEffect(() => {
    if (!active || !idleSeconds || idleSeconds <= 0) return;
    const timeoutMs = idleSeconds * 1000;
    const interval = keepaliveInterval(timeoutMs);
    let timer: ReturnType<typeof setTimeout> | null = null;
    let locked = false;
    let disposed = false;
    let lastCheck = 0;

    const now = Date.now();
    const started = sessionStartedAt ?? "";
    const known = readKeepalive();
    // createdAt values come from one clock, so they can be compared. A newer
    // one means that somebody signed in again in another tab.
    const newerKnown =
      known !== null && Date.parse(known.session) > Date.parse(started);
    const sameSession =
      known !== null &&
      (known.session === started || newerKnown) &&
      (known.user === userId || newerKnown);
    const stored = readStoredActivity();
    const parsedSessionStart = Date.parse(started);
    const stalePriorSession = known
      ? !sameSession
      : Number.isFinite(parsedSessionStart) &&
        stored > 0 &&
        stored < parsedSessionStart - 60_000;
    if (stored > 0 && !stalePriorSession) {
      lastActivityRef.current = stored;
      lastWriteRef.current = stored;
    } else {
      lastActivityRef.current = now;
      writeStoredActivity(now);
      lastWriteRef.current = now;
    }
    const fresh: KeepaliveRecord = {
      session: started,
      user: userId,
      at: now,
      looked: now,
      covers: now,
    };
    if (!sameSession) writeKeepalive(fresh);
    const readRecord = () => readKeepalive() ?? fresh;

    const leave = (target: string) => {
      locked = true;
      if (timer) clearTimeout(timer);
      timer = null;
      markSigningOut(client, true);
      resetPageIdentity();
      void client.cancelQueries();
      client.setQueryData(sessionQueryKey, null);
      client.removeQueries({ predicate: (q) => q.queryKey[0] !== "app" });
      navigate(target, { replace: true });
    };

    const lockNow = (broadcast = true) => {
      if (locked || isSigningOut(client)) return;
      const signOutHeaders: Record<string, string> = {
        "content-type": "application/json",
        [ACTION_HEADER]: "1",
        ...identityHeaders(),
      };
      clearStoredActivity();
      clearKeepalive();
      if (broadcast) {
        broadcastIdleLock(Date.now());
        try {
          const sessionId = client.getQueryData<AppSession | null>(
            sessionQueryKey,
          )?.session?.id;
          rememberSignOut(sessionId);
          if (typeof globalThis.fetch === "function") {
            void Promise.resolve(
              globalThis.fetch("/api/auth/sign-out", {
                method: "POST",
                credentials: "same-origin",
                headers: signOutHeaders,
                body: JSON.stringify({ disableRedirect: true }),
                keepalive: true,
              }),
            )
              .then((response) => {
                if (response?.ok) forgetSignOut();
              })
              .catch(() => {});
          }
        } catch {
          // Best-effort server sign-out; client lock and navigation still run.
        }
      }
      leave("/sign-in?reason=idle");
    };

    /** The server session is over: nothing is left to sign out of. */
    const sessionEnded = () => {
      if (locked || isSigningOut(client)) return;
      if (readRecord().state !== "ended")
        writeKeepalive({ ...readRecord(), state: "ended" });
      if (hasUnsavedInput()) {
        endedSessionRef.current = readRecord().session;
        setNotice("ended");
        return;
      }
      leave(`/sign-in?next=${encodeURIComponent(pathRef.current)}`);
    };

    /**
     * Follows what any tab has learned from the server. Returns true when the
     * page has been left. Text typed by one person must not stay on the screen
     * of another, and a revoked session was ended on purpose: neither waits for
     * unsaved input, as a session that merely ran out does.
     */
    const followRecord = () => {
      if (locked || isSigningOut(client)) return locked;
      const record = readRecord();
      if (record.user !== undefined && record.user !== userId)
        leave("/sign-in");
      else if (record.state === "revoked")
        leave("/sign-in?error=session_revoked");
      else if (record.state === "signed-out") leave("/sign-in");
      else if (record.state === "ended") sessionEnded();
      else if (record.idleSeconds && record.idleSeconds !== idleSeconds) {
        const limit = record.idleSeconds;
        // Only the limit: taking over the whole answer could move the page.
        client.setQueryData<AppSession | null>(
          sessionQueryKey,
          (old) =>
            old?.sessionLimits
              ? {
                  ...old,
                  sessionLimits: { ...old.sessionLimits, idleSeconds: limit },
                }
              : old,
          { updatedAt: client.getQueryState(sessionQueryKey)?.dataUpdatedAt },
        );
      }
      return locked;
    };

    /** Latest human activity in any tab. */
    const latestActivity = (at: number) => {
      const latest = Math.max(lastActivityRef.current, readStoredActivity());
      // A clock that was set back must not postpone the lock.
      if (latest > at + 1_000) writeStoredActivity(at);
      lastActivityRef.current = Math.min(latest, at);
      return lastActivityRef.current;
    };

    /** Locks when the limit has passed, even if input arrives just now. */
    const lockIfIdle = (at: number) => {
      const latest = latestActivity(at);
      if (at - latest < timeoutMs) return false;
      // Another tab that already locked for this pause has signed out too.
      const lockedAt = readStoredLock();
      lockNow(!(lockedAt > latest && lockedAt <= at));
      return true;
    };

    const recordActivity = (at: number) => {
      lastActivityRef.current = at;
      ownActivityRef.current = at;
      if (at - lastWriteRef.current >= 5_000 || at < lastWriteRef.current) {
        writeStoredActivity(at);
        lastWriteRef.current = at;
      }
      setLocksAt(null);
    };

    /**
     * When the server is asked next, and whether there is activity to tell it
     * about. Looking in the background does not delay telling.
     */
    const nextRequest = (at: number) => {
      const record = readRecord();
      // Times in the future were written before the clock was set back.
      const covers = record.covers > at ? 0 : record.covers;
      if (lastActivityRef.current > covers) {
        const own = ownActivityRef.current > covers;
        const dueAt =
          record.at > at
            ? at
            : record.at + interval + (own ? 0 : OTHER_TAB_DELAY_MS);
        if (dueAt <= at) return { dueAt, background: false };
      }
      const looked = Math.max(record.at, record.looked ?? 0);
      return { dueAt: looked > at ? at : looked + interval, background: true };
    };

    const keepAlive = async (at: number) => {
      if (isSigningOut(client) || navigator.onLine === false) return;
      const { dueAt, background } = nextRequest(at);
      if (at < dueAt) return;
      // Claimed before the request, so that other tabs do not ask as well.
      writeKeepalive({
        ...readRecord(),
        looked: at,
        ...(background ? {} : { at }),
      });
      try {
        const current = await api<AppSession>("/api/app/session", {
          signal: AbortSignal.timeout(30_000),
          ...(background ? { headers: { "X-DingoDocs-Background": "1" } } : {}),
        });
        if (locked || disposed) return;
        const received = Date.now();
        const answeredFor = current?.user?.id ?? userId;
        const newSession = current?.session?.createdAt ?? readRecord().session;
        if (answeredFor !== userId || current?.revoked) {
          writeKeepalive({
            session: newSession,
            user: answeredFor,
            at: received,
            looked: received,
            covers: received,
            ...(current?.revoked ? { state: "revoked" as const } : {}),
          });
          followRecord();
          return;
        }
        // Another tab signed out while this request was on its way. Only the
        // answer for a later sign-in may replace that notice.
        const known = readRecord();
        if (
          known.state === "signed-out" &&
          !(Date.parse(newSession) > Date.parse(known.session))
        ) {
          followRecord();
          return;
        }
        const expiresIn = current?.session?.expiresInSeconds;
        const endsIn = current?.session?.absoluteExpiresInSeconds;
        const serverIdle =
          current?.sessionLimits?.idleSeconds ?? timeoutMs / 1000;
        // The server skips the extension when the last one is recent. Then
        // the latest input is not covered yet and a later request has to be.
        const extendedAt =
          expiresIn === undefined ||
          (endsIn !== undefined && expiresIn >= endsIn - 1)
            ? at
            : received - (serverIdle - expiresIn) * 1000;
        writeKeepalive({
          ...readRecord(),
          state: undefined,
          session: newSession,
          idleSeconds: current?.sessionLimits?.idleSeconds,
          ...(background
            ? {}
            : { covers: extendedAt >= at - 2_000 ? at : extendedAt }),
          ...(endsIn === undefined ? {} : { endsAt: received + endsIn * 1000 }),
        });
        endedSessionRef.current = null;
        if (!followRecord()) updateNotice(received);
      } catch (error) {
        if (locked || disposed) return;
        if (error instanceof ApiError && error.status === 401) {
          sessionEnded();
          return;
        }
        // Offline or a server problem says nothing about the session.
        const again = at - Math.max(0, interval - MINUTE_MS);
        writeKeepalive({
          ...readRecord(),
          looked: again,
          ...(background ? {} : { at: again }),
        });
      }
    };

    const updateNotice = (at: number) => {
      const { session, endsAt } = readRecord();
      // Signed in again in another tab.
      if (session !== endedSessionRef.current) endedSessionRef.current = null;
      if (endedSessionRef.current !== null) return;
      if (endsAt !== undefined && at >= endsAt + 2_000) sessionEnded();
      else
        setNotice(
          endsAt !== undefined && endsAt - at <= ENDS_SOON_MS
            ? "ends-soon"
            : null,
        );
    };

    const check = () => {
      if (locked) return;
      if (timer) clearTimeout(timer);
      timer = null;
      const at = Date.now();
      lastCheck = at;
      if (lockIfIdle(at)) return;
      if (hasPendingWork()) recordActivity(at);
      if (followRecord()) return;
      updateNotice(at);
      if (locked) return;
      void keepAlive(at);
      const dueIn = nextRequest(at).dueAt - at;
      const locksIn = timeoutMs - (at - lastActivityRef.current);
      const warnIn = locksIn - idleWarningTime(timeoutMs);
      setLocksAt(warnIn <= 0 ? at + locksIn : null);
      timer = setTimeout(
        check,
        Math.min(
          warnIn > 0 ? warnIn : locksIn,
          dueIn > 0 ? dueIn : CHECK_MS, // overdue while offline
          CHECK_MS,
        ),
      );
    };
    stayRef.current = () => {
      if (locked || lockIfIdle(Date.now())) return;
      recordActivity(Date.now());
      check();
    };

    const recordHumanActivity = (event: Event) => {
      if (locked) return;
      if (event.type === "input") noteTyping(event.target);
      const at = Date.now();
      if (at - lastActivityRef.current >= timeoutMs && lockIfIdle(at)) return;
      recordActivity(at);
      // Scrolling and typing fire many events; one look a second is enough.
      const wait = lastCheck + 1_000 - at;
      if (wait <= 0 || wait > 1_000) check();
      else {
        if (timer) clearTimeout(timer);
        timer = setTimeout(check, wait);
      }
    };

    const onStorage = (event: StorageEvent) => {
      if (event.key === IDLE_LOCK_STORAGE_KEY && event.newValue) lockNow(false);
      else if (event.key === KEEPALIVE_STORAGE_KEY && event.newValue) {
        if (!followRecord()) updateNotice(Date.now());
      } else if (event.key === IDLE_ACTIVITY_STORAGE_KEY && event.newValue)
        check();
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") check();
    };

    for (const evt of HUMAN_ACTIVITY_EVENTS) {
      window.addEventListener(evt, recordHumanActivity, { passive: true });
    }
    window.addEventListener("scroll", recordHumanActivity, {
      passive: true,
      capture: true,
    });
    for (const evt of WAKE_EVENTS) window.addEventListener(evt, check);
    window.addEventListener("storage", onStorage);
    document.addEventListener("visibilitychange", onVisibilityChange);
    const stopListening = onSessionEnded(sessionEnded);
    check();

    return () => {
      disposed = true;
      if (timer) clearTimeout(timer);
      for (const evt of HUMAN_ACTIVITY_EVENTS) {
        window.removeEventListener(evt, recordHumanActivity);
      }
      window.removeEventListener("scroll", recordHumanActivity, {
        capture: true,
      });
      for (const evt of WAKE_EVENTS) window.removeEventListener(evt, check);
      window.removeEventListener("storage", onStorage);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      stopListening();
    };
  }, [active, idleSeconds, sessionStartedAt, userId, client, navigate]);

  useEffect(() => {
    if (!active || absoluteEndsAt === undefined) return;
    const record = readKeepalive();
    if (record && record.session === (sessionStartedAt ?? ""))
      writeKeepalive({ ...record, endsAt: absoluteEndsAt });
  }, [active, absoluteEndsAt, sessionStartedAt]);

  return {
    session: active ? notice : null,
    locksAt: active ? locksAt : null,
    stay: () => stayRef.current(),
  };
}

const clock = (at: number) =>
  new Date(at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

/** Says what is about to happen to the session, without taking the focus. */
function SessionNoticeCard({ notice }: { notice: SessionNotice }) {
  const [dismissed, setDismissed] = useState<SessionNotice["session"]>(null);
  const shown = notice.session !== dismissed ? notice.session : null;
  return (
    // Always present, so that screen readers announce what appears in it. No
    // role: pages and tests look for the one status they show themselves.
    <div
      aria-live="polite"
      // An open dialog must not close because of a click here.
      onPointerDown={(event) => event.stopPropagation()}
      className="pointer-events-auto fixed bottom-4 right-4 z-[60] w-[calc(100%-2rem)] max-w-sm space-y-2"
    >
      {notice.locksAt !== null ? (
        <div
          role="alert"
          className="rounded-md border border-amber-400 bg-amber-50 px-3 py-2 text-sm text-amber-950 shadow-lg"
        >
          <p>
            Nothing has happened here for a while. This page closes at{" "}
            {clock(notice.locksAt)} and text you have not saved is lost.
          </p>
          <button
            type="button"
            className="mt-2 rounded-md border border-amber-500 bg-paper px-3 py-1.5 font-medium"
            onClick={notice.stay}
          >
            {shown === "ended" ? "Keep this page open" : "Stay signed in"}
          </button>
        </div>
      ) : null}
      {shown === "ended" ? (
        <SessionRecoveryAlert
          recovery={{ href: signInHref(), isMfa: false }}
          className="shadow-lg"
        />
      ) : shown === "ends-soon" ? (
        <div className="flex items-start gap-3 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-950 shadow-lg">
          <p>
            Your session ends within 5 minutes. Save your work, then sign in
            again.
          </p>
          <button
            type="button"
            className="font-medium underline"
            onClick={() => setDismissed("ends-soon")}
          >
            Dismiss
          </button>
        </div>
      ) : null}
    </div>
  );
}

function signInHref() {
  const { pathname, search } = window.location;
  return `/sign-in?next=${encodeURIComponent(pathname + search)}`;
}

function isAccountSecurityPath(pathname: string) {
  return (
    pathname === ACCOUNT_SECURITY || pathname.startsWith(`${ACCOUNT_SECURITY}/`)
  );
}

export function guardDecision(
  group: RouteGroup,
  session: AppSession | null,
  location: { pathname: string; search: string },
): string | null {
  if (group === "public" || group === "auth") return null;
  if (!session)
    return `/sign-in?next=${encodeURIComponent(location.pathname + location.search)}`;
  if (session.revoked) return "/sign-in?error=session_revoked";
  if (group === "bare") return null;
  if (!session.organisation) return "/onboarding";
  const onSecurity = isAccountSecurityPath(location.pathname);
  if (group === "app") {
    if (session.mfa.blocked && !onSecurity) return ACCOUNT_SECURITY;
    if (session.isClient && !onSecurity) return "/portal";
    return null;
  }
  // portal
  if (!session.isClient) return "/dashboard";
  if (session.mfa.blocked) return ACCOUNT_SECURITY;
  return null;
}

export function GroupGuard({
  group,
}: {
  group: Exclude<RouteGroup, "public" | "auth">;
}) {
  const location = useLocation();
  const client = useQueryClient();
  useEffect(() => () => markSigningOut(client, false), [client]);
  const query = useQuery({
    queryKey: sessionQueryKey,
    queryFn: fetchSession,
    // The findings workspace handles expired sessions inline on reconnect.
    // A simultaneous session redirect would unmount its unsaved editors, and
    // the same goes for any other page with unsaved input.
    refetchOnReconnect: () =>
      !hasUnsavedInput() &&
      !(
        group === "app" &&
        location.pathname.startsWith("/engagements/") &&
        new URLSearchParams(location.search).get("view") === "findings"
      ),
    staleTime: 30_000,
  });
  const session = query.data ?? null;
  const redirect =
    !isSigningOut(client) && !query.isPending && !query.isError
      ? guardDecision(group, session, location)
      : null;
  const endsIn = session?.session?.absoluteExpiresInSeconds;
  const notice = useIdleLock(
    session?.sessionLimits?.idleSeconds,
    Boolean(session && !redirect && !isSigningOut(client)),
    session?.session?.createdAt,
    endsIn === undefined ? undefined : query.dataUpdatedAt + endsIn * 1000,
    session?.user?.id,
  );
  if (isSigningOut(client)) return <Loading />;
  if (query.isPending) return <Loading />;
  if (query.isError) throw query.error;
  if (redirect) return <Navigate to={redirect} replace />;
  const content = (
    <SessionProvider value={session}>
      <Outlet />
      <SessionNoticeCard notice={notice} />
    </SessionProvider>
  );
  if (group === "bare" || !session?.organisation) return content;
  const props = {
    organisationName: session.organisation.name,
    userName: session.user.name || session.user.email,
  };
  return group === "portal" || session.isClient ? (
    <ClientPortalShell {...props}>{content}</ClientPortalShell>
  ) : (
    <AppShell {...props}>{content}</AppShell>
  );
}
