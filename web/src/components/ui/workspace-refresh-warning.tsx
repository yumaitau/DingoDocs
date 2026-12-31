import { Button } from "./button";

export function WorkspaceRefreshWarning({
  section,
  fetching,
  retry,
}: {
  section: "engagement" | "evidence";
  fetching: boolean;
  retry: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-3 rounded-xl border bg-paper p-4 text-sm"
    >
      <p>
        Could not refresh {section} data. Details may be out of date. Keep this
        tab open to preserve queued files.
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
