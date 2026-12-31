import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { action, ApiError, formObject, redirectOnAuthError } from "@/lib/api";
import {
  authRecoveryForError,
  type AuthRecovery,
} from "@/lib/use-unsaved-changes";

/**
 * Form submit -> POST /api/app/portal/... (server-action replacement).
 * `extra` carries the bound action arguments. On success the listed query
 * keys are invalidated (revalidatePath) and the form is reset, like a React
 * 19 form action.
 */
export function usePortalAction(
  invalidate: readonly unknown[][],
  options?: { preserveOnAuthError?: boolean },
) {
  const client = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [authRecovery, setAuthRecovery] = useState<AuthRecovery | null>(null);
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);

  function run(
    send: (form: HTMLFormElement) => Promise<{ data?: unknown }>,
    onData?: (data: unknown) => void,
  ) {
    return async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (inFlight.current) return;
      const form = event.currentTarget;
      inFlight.current = true;
      setPending(true);
      setError(null);
      setAuthRecovery(null);
      try {
        const result = await send(form);
        onData?.(result.data);
        form.reset();
        await Promise.all(
          invalidate.map((queryKey) => client.invalidateQueries({ queryKey })),
        );
      } catch (caught) {
        if (options?.preserveOnAuthError) {
          const recovery = authRecoveryForError(caught);
          if (recovery) {
            setAuthRecovery(recovery);
            return;
          }
        } else if (redirectOnAuthError(caught)) {
          return;
        }
        if (
          caught instanceof ApiError &&
          caught.code === "upload_rate_limited" &&
          caught.retryAfter
        ) {
          setError(
            `${caught.message} Retry after ${caught.retryAfter} ${caught.retryAfter === 1 ? "second" : "seconds"}.`,
          );
        } else {
          setError(
            caught instanceof ApiError
              ? caught.message
              : "The action could not be completed",
          );
        }
      } finally {
        inFlight.current = false;
        setPending(false);
      }
    };
  }

  /** JSON body: formObject(form) plus the bound arguments. */
  function submit(
    path: string,
    extra: Record<string, string> = {},
    onData?: (data: unknown) => void,
  ) {
    return run(
      (form) => action(path, { ...formObject(form), ...extra }),
      onData,
    );
  }

  /** multipart/form-data body (file uploads) plus the bound arguments. */
  function submitMultipart(path: string, extra: Record<string, string> = {}) {
    return run((form) => {
      const data = new FormData(form);
      for (const [key, value] of Object.entries(extra)) data.set(key, value);
      return action(path, data);
    });
  }

  return { submit, submitMultipart, error, authRecovery, pending };
}
