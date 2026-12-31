import { authRecoveryForError } from "@/lib/use-unsaved-changes";
import { SessionRecoveryAlert } from "./session-recovery-alert";
import { Button } from "./button";

export function WorkspaceRefreshWarning({
  section,
  error,
  preserveDrafts = section === "findings",
  fetching,
  retry,
}: {
  section: "engagement" | "evidence" | "findings";
  error?: unknown;
  preserveDrafts?: boolean;
  fetching: boolean;
  retry: () => void;
}) {
  const recovery = authRecoveryForError(error);
  if (recovery)
    return (
      <SessionRecoveryAlert recovery={recovery} nextStep="return to this tab" />
    );
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-3 rounded-xl border bg-paper p-4 text-sm"
    >
      <p>
        Could not refresh {section} data. Details may be out of date. Keep this
        tab open to preserve{" "}
        {preserveDrafts ? "unsaved edits." : "queued files."}
      </p>
      <Button
        type="button"
        variant="secondary"
        disabled={fetching}
        onClick={retry}
      >
        Refresh {section}
      </Button>
    </div>
  );
}
