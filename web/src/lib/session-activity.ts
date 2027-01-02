/**
 * What the idle lock (app/guards.tsx) needs to know about this page: whether
 * work a person started is still running, and whether leaving would lose text.
 */

let pendingWork = 0;

/**
 * Counts as activity until the returned function is called. Only for work a
 * person started, such as an upload or a save, never for polling.
 */
export function holdSession(): () => void {
  let held = true;
  pendingWork += 1;
  return () => {
    if (held) pendingWork -= 1;
    held = false;
  };
}

export function hasPendingWork() {
  return pendingWork > 0;
}

type FormControl = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
const typedControls = new Set<FormControl>();
const unsavedEditors = new Set<object>();

/** Remembers a form control somebody changed. Filters outside forms don't count. */
export function noteTyping(target: EventTarget | null) {
  if (
    target instanceof HTMLTextAreaElement ||
    ((target instanceof HTMLInputElement ||
      target instanceof HTMLSelectElement) &&
      target.form &&
      target.type !== "search")
  )
    typedControls.add(target);
}

/** Registers an editor that knows it has unsaved changes. */
export function trackUnsavedEditor(): () => void {
  const editor = {};
  unsavedEditors.add(editor);
  return () => {
    unsavedEditors.delete(editor);
  };
}

/**
 * Whether leaving this page may lose something a person entered. Errs towards
 * yes: a form that keeps its values after saving still counts.
 */
export function hasUnsavedInput() {
  for (const control of typedControls)
    if (!control.isConnected) typedControls.delete(control);
  return (
    unsavedEditors.size > 0 ||
    [...typedControls].some((control) => control.value !== "")
  );
}

let sessionEndedNotice: (() => void) | null = null;

/** The guard of the open page registers how it says that the session ended. */
export function onSessionEnded(show: () => void): () => void {
  sessionEndedNotice = show;
  return () => {
    if (sessionEndedNotice === show) sessionEndedNotice = null;
  };
}

/**
 * Called when a request got a 401. Returns true when the page stays open with
 * a notice because it holds unsaved input; otherwise the caller goes to sign-in.
 */
export function keepPageAfterSessionEnd(): boolean {
  if (!sessionEndedNotice || !hasUnsavedInput()) return false;
  sessionEndedNotice();
  return true;
}

/**
 * What all tabs know about the server session, in this browser's clock:
 * the last keepalive request, and how long the session still lasts at most.
 */
export type KeepaliveRecord = {
  /** createdAt of the session, only compared with itself. */
  session: string;
  /** Whose session it is; a tab of another person leaves its page. */
  user?: string;
  /** When a tab last told the server about activity. */
  at: number;
  /** When a tab last asked the server anything about the session. */
  looked?: number;
  /** The server knows about human activity up to here. */
  covers: number;
  /** When the absolute limit ends the session. */
  endsAt?: number;
  /** The idle limit the server applies to this session now. */
  idleSeconds?: number;
  /** The session ran out, was ended by somebody, or the person signed out. */
  state?: "ended" | "revoked" | "signed-out";
};

export const KEEPALIVE_STORAGE_KEY = "dingodocs.sessionKeepalive";
let ownRecord: KeepaliveRecord | null = null;

export function readKeepalive(): KeepaliveRecord | null {
  try {
    const parsed = JSON.parse(
      window.localStorage.getItem(KEEPALIVE_STORAGE_KEY) ?? "null",
    ) as KeepaliveRecord | null;
    return parsed &&
      typeof parsed.session === "string" &&
      Number.isFinite(parsed.at) &&
      Number.isFinite(parsed.covers)
      ? parsed
      : null;
  } catch {
    // Storage is not available: this tab keeps its own record.
    return ownRecord;
  }
}

export function writeKeepalive(record: KeepaliveRecord) {
  ownRecord = record;
  try {
    window.localStorage.setItem(KEEPALIVE_STORAGE_KEY, JSON.stringify(record));
  } catch {
    // Ignore storage errors.
  }
}

export function clearKeepalive() {
  ownRecord = null;
  try {
    window.localStorage.removeItem(KEEPALIVE_STORAGE_KEY);
  } catch {
    // Ignore storage errors.
  }
}

const PENDING_SIGN_OUT_KEY = "dingodocs.pendingSignOut";

/**
 * Remembers which session this browser wanted to end. Without a connection the
 * server never hears of it, and reloading the page would open it again. The
 * next answer for that session ends it instead (lib/session.tsx).
 */
export function rememberSignOut(sessionId: string | undefined) {
  try {
    if (sessionId) window.localStorage.setItem(PENDING_SIGN_OUT_KEY, sessionId);
  } catch {
    // Ignore storage errors.
  }
}

export function pendingSignOut(): string | null {
  try {
    return window.localStorage.getItem(PENDING_SIGN_OUT_KEY);
  } catch {
    return null;
  }
}

export function forgetSignOut() {
  try {
    window.localStorage.removeItem(PENDING_SIGN_OUT_KEY);
  } catch {
    // Ignore storage errors.
  }
}

/** The person signed out here: the other tabs leave their pages too. */
export function announceSignOut() {
  const record = readKeepalive();
  if (record) writeKeepalive({ ...record, state: "signed-out" });
}
