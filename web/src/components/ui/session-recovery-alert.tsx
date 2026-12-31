import type { AuthRecovery } from "@/lib/use-unsaved-changes";

/**
 * Inline alert shown when saving fails with 401 or mfa_required on a form that
 * holds user-authored content. Keeps typed text intact on the page and lets
 * the user re-authenticate in a new tab before retrying Save.
 */
export function SessionRecoveryAlert({
  recovery,
  className = "",
  nextStep = "save again",
}: {
  recovery: AuthRecovery | null;
  className?: string;
  nextStep?: string;
}) {
  if (!recovery) return null;
  return (
    <p
      role="alert"
      className={`rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-950 ${className}`.trim()}
    >
      {recovery.isMfa
        ? "Multi-factor authentication is required before saving. Your edits are still on this page. "
        : "Your session expired. Your edits are still on this page. "}
      <a
        href={recovery.href}
        target="_blank"
        rel="noopener noreferrer"
        className="font-medium underline"
      >
        {recovery.isMfa ? "Complete MFA in a new tab" : "Sign in in a new tab"}
      </a>
      , then {nextStep}.
    </p>
  );
}
