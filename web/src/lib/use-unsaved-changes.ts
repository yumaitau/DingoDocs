import { useEffect, type RefObject } from "react";
import { ApiError, authRedirectForError } from "@/lib/api";
import { trackUnsavedEditor } from "@/lib/session-activity";

export type AuthRecovery = {
  href: string;
  isMfa: boolean;
};

/**
 * Returns non-destructive recovery details when a save fails because the user's
 * session expired (401) or requires MFA step-up, instead of navigating away and
 * wiping unsaved form input.
 */
export function authRecoveryForError(
  error: unknown,
  location: { pathname: string; search: string } = window.location,
): AuthRecovery | null {
  const href = authRedirectForError(error, location);
  if (!href) return null;
  const isMfa = error instanceof ApiError && error.code === "mfa_required";
  return { href, isMfa };
}

/**
 * Registers a `beforeunload` warning while `dirty` is true so accidental tab
 * close, reload, or Back navigation does not silently discard unsaved edits.
 * Pass `bypassRef` and set `bypassRef.current = true` immediately before a
 * legitimate post-save redirect.
 */
export function useUnsavedChangesWarning(
  dirty: boolean,
  bypassRef?: RefObject<boolean>,
) {
  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      if (bypassRef?.current) return;
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [dirty, bypassRef]);
  useEffect(() => (dirty ? trackUnsavedEditor() : undefined), [dirty]);
}
