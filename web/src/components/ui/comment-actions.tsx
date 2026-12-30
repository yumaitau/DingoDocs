import { useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { action, ApiError, redirectOnAuthError } from "@/lib/api";
import {
  authRecoveryForError,
  type AuthRecovery,
} from "@/lib/use-unsaved-changes";

/** Edit and Remove for one comment, shown only when the server allows them. */
export function CommentActions({
  comment,
  onChanged,
}: {
  comment: {
    id: string;
    body: string;
    canEdit?: boolean;
    canRemove?: boolean;
  };
  /** Reloads the discussion after a change. */
  onChanged: () => unknown;
}) {
  const [editing, setEditing] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [authRecovery, setAuthRecovery] = useState<AuthRecovery | null>(null);
  const inFlight = useRef(false);
  if (!comment.canEdit && !comment.canRemove) return null;

  async function send(change: "edit" | "remove", body?: string) {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setError(null);
    setAuthRecovery(null);
    try {
      await action(
        `/api/app/portal/comments/${encodeURIComponent(comment.id)}/${change}`,
        body === undefined ? {} : { body },
      );
      await onChanged();
      setEditing(false);
    } catch (caught) {
      if (change === "edit") {
        const recovery = authRecoveryForError(caught);
        if (recovery) {
          setAuthRecovery(recovery);
          return;
        }
      }
      if (redirectOnAuthError(caught)) return;
      setError(
        caught instanceof ApiError
          ? caught.message
          : "The comment could not be changed",
      );
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const body = new FormData(event.currentTarget).get("body");
    void send("edit", String(body ?? ""));
  }

  return (
    <div className="mt-2">
      {editing ? (
        <form onSubmit={save} className="space-y-2">
          <textarea
            name="body"
            aria-label="Edit comment"
            defaultValue={comment.body}
            required
            rows={3}
            className="w-full rounded-md border bg-paper px-3 py-2 text-sm"
          />
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={pending}>
              Save comment
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={pending}
              onClick={() => {
                setEditing(false);
                setError(null);
                setAuthRecovery(null);
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : (
        <div className="-ml-2.5 flex">
          {comment.canEdit ? (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={pending}
              onClick={() => setEditing(true)}
            >
              Edit
            </Button>
          ) : null}
          {comment.canRemove ? (
            <ConfirmButton
              variant="ghost"
              title="Remove comment?"
              description="It disappears for everyone who could read it."
              confirmLabel="Remove comment"
              disabled={pending}
              onConfirm={() => void send("remove")}
            >
              Remove
            </ConfirmButton>
          ) : null}
        </div>
      )}
      {authRecovery ? (
        <div className="mt-2">
          <SessionRecoveryAlert recovery={authRecovery} />
        </div>
      ) : error ? (
        <p role="alert" className="mt-1 text-sm text-red-700">
          {error}
        </p>
      ) : null}
    </div>
  );
}
