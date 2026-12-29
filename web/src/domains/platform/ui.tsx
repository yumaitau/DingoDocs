// Small shared pieces for platform pages (local copies; the integrator may
// promote them). Action helpers wrap the /api/app/platform/* endpoints that
// replace the Next server actions.
import { useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Button } from "@/components/ui/button";
import { Loading } from "@/components/ui/loading";
import { action, ApiError, formObject, redirectOnAuthError } from "@/lib/api";

export const field =
  "h-10 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";

export type ActionState = { secret?: string; message?: string; error?: string };

export function titleCase(value: string) {
  return value
    .replaceAll("_", " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function severityTone(value: string) {
  return value === "critical"
    ? ("danger" as const)
    : value === "high" || value === "medium"
      ? ("warning" as const)
      : value === "low"
        ? ("info" as const)
        : ("neutral" as const);
}

/** Page data loader: throws to the route error boundary like a server component. */
export function usePageData<T>(key: QueryKey, path: string) {
  const query = useQuery({
    queryKey: key,
    queryFn: () => import("@/lib/api").then(({ api }) => api<T>(path)),
    placeholderData: (previous) => previous,
  });
  if (query.isError) throw query.error;
  return query;
}

function messageOf(error: unknown) {
  if (error instanceof ApiError) return error.message;
  return "The action could not be completed";
}

/**
 * A plain server-action form: POST formObject(form) and refresh the page
 * data. Failures render inline (role="alert").
 */
export function useFormAction(
  path: string,
  invalidate: QueryKey,
  options?: {
    reset?: boolean;
    alsoInvalidate?: QueryKey[];
    onSuccess?: () => void;
  },
) {
  const client = useQueryClient();
  const inFlight = useRef(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current) return;
    const form = event.currentTarget;
    inFlight.current = true;
    setPending(true);
    setError(null);
    try {
      await action(path, formObject(form));
      options?.onSuccess?.();
      const keys = [invalidate, ...(options?.alsoInvalidate ?? [])];
      await Promise.all(
        keys.map((queryKey) => client.invalidateQueries({ queryKey })),
      );
      if (options?.reset !== false) form.reset();
    } catch (err) {
      if (redirectOnAuthError(err)) return;
      setError(messageOf(err));
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }
  return { onSubmit, pending, error };
}

/** useActionState replacement: the endpoint returns the state as `data`. */
export function useStateAction(
  path: string,
  invalidate?: QueryKey,
  options?: {
    reset?: boolean;
    alsoInvalidate?: QueryKey[];
    onSuccess?: () => void;
  },
) {
  const client = useQueryClient();
  const inFlight = useRef(false);
  const [state, setState] = useState<ActionState>({});
  const [pending, setPending] = useState(false);
  async function run(body: Record<string, unknown>, form?: HTMLFormElement) {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setState({});
    try {
      const result = await action<ActionState>(path, body);
      const next = result.data ?? {};
      setState(next);
      if (!next.error) options?.onSuccess?.();
      if (options?.reset && form && !next.error) form.reset();
      const keys: QueryKey[] = [
        ...(invalidate ? [invalidate] : []),
        ...(options?.alsoInvalidate ?? []),
      ];
      if (!next.error && keys.length) {
        await Promise.all(
          keys.map((queryKey) => client.invalidateQueries({ queryKey })),
        );
      }
    } catch (err) {
      if (redirectOnAuthError(err)) return;
      setState({ error: messageOf(err) });
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    void run(formObject(form), form);
  }
  return { state, pending, onSubmit, run };
}

export function InlineError({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="mt-2 text-sm text-red-700">
      {message}
    </p>
  );
}

export function Result({ state }: { state: ActionState }) {
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "failed">(
    "idle",
  );
  useEffect(() => {
    setCopyStatus("idle");
  }, [state.secret]);
  if (!state.error && !state.message && !state.secret) return null;

  async function copySecret() {
    if (!state.secret) return;
    try {
      await navigator.clipboard.writeText(state.secret);
      setCopyStatus("copied");
    } catch {
      setCopyStatus("failed");
    }
  }

  return (
    <div
      role={state.error ? "alert" : "status"}
      className={`mt-3 rounded-md border p-3 text-sm ${state.error ? "border-red-200 bg-red-50 text-red-800" : "border-amber-200 bg-amber-50 text-slate-800"}`}
    >
      <p>{state.error ?? state.message}</p>
      {state.secret ? (
        <div className="mt-2 space-y-2">
          <textarea
            readOnly
            aria-label="One-time secret"
            className="w-full rounded border bg-white p-2 font-mono text-xs"
            rows={3}
            value={state.secret}
            onFocus={(event) => event.currentTarget.select()}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => void copySecret()}
            >
              {copyStatus === "copied" ? "Copied" : "Copy"}
            </Button>
            {copyStatus === "failed" ? (
              <span className="text-xs text-red-700">
                Could not copy automatically. Select the value above to copy
                manually.
              </span>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}

export function Filter({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-xs font-medium text-slate-600">
        {label}
      </span>
      {children}
    </label>
  );
}

export { Loading as PageLoading };
