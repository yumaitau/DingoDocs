// Shared building blocks for the engagements domain pages. PageHeader is a
// local copy of src/components/page-header.tsx (owned by platform); the
// integrator may promote it to web/src/components.
import {
  keepPreviousData,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { ChevronRight, CircleAlert } from "lucide-react";
import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link, useNavigate } from "react-router";
import { NotFound } from "@/app/router";
import {
  action,
  api,
  ApiError,
  formObject,
  redirectOnAuthError,
} from "@/lib/api";
import { isSafeInternalPath } from "@/lib/internal-path";
import { CheckboxList } from "@/components/ui/checkbox-list";
import { Button } from "@/components/ui/button";
import { Loading } from "@/components/ui/loading";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { StatusPill } from "@/components/ui/status-pill";
import {
  authRecoveryForError,
  useUnsavedChangesWarning,
  type AuthRecovery,
} from "@/lib/use-unsaved-changes";
import { countLabel } from "@/lib/utils";
import type { Pagination } from "./types";

export function PageHeader({
  title,
  description,
  actions,
  breadcrumbs,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  breadcrumbs?: Array<{ label: string; href?: string }>;
}) {
  return (
    <header className="border-b bg-paper px-4 py-5 sm:px-6 lg:px-8">
      {breadcrumbs?.length ? (
        <nav
          aria-label="Breadcrumb"
          className="mb-3 flex flex-wrap items-center gap-1 text-xs text-slate-500"
        >
          {breadcrumbs.map((crumb, index) => (
            <span
              className="flex min-w-0 items-center gap-1"
              key={`${crumb.label}-${index}`}
            >
              {index ? (
                <ChevronRight aria-hidden="true" className="size-3" />
              ) : null}
              {crumb.href ? (
                <Link
                  to={crumb.href}
                  className="-my-1 py-1 hover:text-slate-800"
                >
                  {crumb.label}
                </Link>
              ) : (
                <span aria-current="page">{crumb.label}</span>
              )}
            </span>
          ))}
        </nav>
      ) : null}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-[-0.02em] sm:text-2xl">
            {title}
          </h1>
          {description ? (
            <p className="mt-1 max-w-[70ch] wrap-anywhere text-sm leading-6 text-slate-600">
              {description}
            </p>
          ) : null}
        </div>
        {actions ? (
          <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
            {actions}
          </div>
        ) : null}
      </div>
    </header>
  );
}

/**
 * Replaces `<form action={serverAction}>`: posts formObject(form) to the
 * action endpoint, invalidates the domain's queries (revalidatePath), then
 * follows `redirect`. Errors render in an alert like Next's error boundary
 * would have surfaced them; the form is reset only on success when asked.
 */
export function ActionForm({
  path,
  children,
  className,
  reset = true,
  onDone,
  "aria-label": ariaLabel,
  preserveOnAuthError = false,
  warnUnsaved = false,
}: {
  path: string;
  children: ReactNode;
  className?: string;
  reset?: boolean;
  /** Receives whatever the action returned as data. */
  onDone?: (data?: unknown) => void;
  "aria-label"?: string;
  preserveOnAuthError?: boolean;
  warnUnsaved?: boolean;
}) {
  const client = useQueryClient();
  const navigate = useNavigate();
  const [error, setError] = useState("");
  const [authRecovery, setAuthRecovery] = useState<AuthRecovery | null>(null);
  const [dirty, setDirty] = useState(false);
  const inFlight = useRef(false);
  useUnsavedChangesWarning(Boolean(warnUnsaved && dirty));
  useEffect(() => {
    setError("");
    setAuthRecovery(null);
    setDirty(false);
  }, [path]);
  const mutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => action(path, body as never),
  });
  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || mutation.isPending) return;
    const form = event.currentTarget;
    inFlight.current = true;
    setError("");
    setAuthRecovery(null);
    try {
      const result = await mutation.mutateAsync(formObject(form));
      setDirty(false);
      await client.invalidateQueries({ queryKey: ["engagements"] });
      if (reset) form.reset();
      onDone?.(result.data);
      if (result.redirect && isSafeInternalPath(result.redirect))
        navigate(result.redirect);
    } catch (err) {
      if (preserveOnAuthError) {
        const recovery = authRecoveryForError(err);
        if (recovery) {
          setAuthRecovery(recovery);
          return;
        }
      } else if (redirectOnAuthError(err)) {
        return;
      }
      setError(
        err instanceof ApiError
          ? err.message
          : "The action could not be completed",
      );
    } finally {
      inFlight.current = false;
    }
  }
  return (
    <form
      onInput={warnUnsaved ? () => setDirty(true) : undefined}
      onSubmit={onSubmit}
      className={className}
      aria-label={ariaLabel}
      aria-busy={mutation.isPending || undefined}
    >
      {children}
      <SessionRecoveryAlert
        recovery={authRecovery}
        className="col-span-full mt-2"
      />
      {error ? (
        <p
          role="alert"
          className="col-span-full mt-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
        >
          {error}
        </p>
      ) : null}
    </form>
  );
}

export function SectionHeader({
  title,
  description,
  state,
  actions,
}: {
  title: string;
  description: string;
  state: string;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-3 rounded-xl border bg-paper p-5">
      <div>
        <h2 className="text-base font-semibold">{title}</h2>
        <p className="mt-1 text-sm text-slate-500">{description}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <StatusPill tone="info">{state}</StatusPill>
        {actions}
      </div>
    </header>
  );
}

export function Stack({ children }: { children: ReactNode }) {
  return <div className="space-y-5">{children}</div>;
}

export function ActionDetails({
  label,
  children,
  open = false,
}: {
  label: string;
  children: ReactNode;
  open?: boolean;
}) {
  return (
    <details className="rounded-xl border bg-paper" open={open}>
      <summary className="cursor-pointer px-5 py-4 text-sm font-semibold focus-visible:outline-offset-[-3px]">
        {label}
      </summary>
      <div className="border-t p-5">{children}</div>
    </details>
  );
}

export function Field({
  label,
  children,
  wide = false,
}: {
  label: string;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <label
      className={`block text-xs font-medium text-slate-600 ${wide ? "sm:col-span-2" : ""}`}
    >
      <span className="mb-1.5 block">{label}</span>
      {children}
    </label>
  );
}

export function CheckGroup({
  label,
  name,
  options,
}: {
  label: string;
  name: string;
  options: Array<{ value: string; label: string }>;
}) {
  return (
    <fieldset className="sm:col-span-2">
      <legend className="text-xs font-medium text-slate-600">{label}</legend>
      <CheckboxList
        label={label}
        name={name}
        options={options}
        listClassName="grid gap-2 sm:grid-cols-2"
        itemClassName="rounded-md border p-2"
      />
    </fieldset>
  );
}

export function RecordList({
  children,
  empty,
}: {
  children: ReactNode;
  empty: string;
}) {
  const hasChildren = Array.isArray(children)
    ? children.length > 0
    : Boolean(children);
  return (
    <section className="overflow-hidden rounded-xl border bg-paper">
      {hasChildren ? (
        children
      ) : (
        <div className="p-10 text-center">
          <CircleAlert className="mx-auto size-5 text-slate-400" />
          <p className="mt-2 text-sm text-slate-500">{empty}</p>
        </div>
      )}
    </section>
  );
}

export function Item({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd className="mt-1 whitespace-pre-wrap text-sm text-slate-700">
        {value}
      </dd>
    </div>
  );
}

export const field =
  "min-h-11 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";
export const area = `${field} py-2`;

/** Port of src/lib/time-zone.ts formatDateTime. */
export function formatDateTime(
  value: Date | string | null | undefined,
  timeZone: string,
) {
  if (!value) return "Not set";
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return "Not set";
  try {
    return new Intl.DateTimeFormat("en-AU", {
      day: "numeric",
      month: "short",
      year: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZone,
      timeZoneName: "short",
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export { Loading };

/** 404 envelope -> NotFound page (notFound()); anything else -> RouteError. */
export function LoadError({ error }: { error: unknown }) {
  if (error instanceof ApiError && error.status === 404) return <NotFound />;
  throw error;
}

/** GET page data from /api/app/engagements/... (server component data). */
export function usePageData<T>(
  path: string,
  query?: Record<string, string>,
  options?: { keepPreviousData?: boolean },
) {
  return useQuery({
    queryKey: ["engagements", path, query ?? {}],
    queryFn: () => api<T>(path, { query }),
    placeholderData: options?.keepPreviousData ? keepPreviousData : undefined,
  });
}

export function pageRange(
  { page, pageSize, total }: Pagination,
  singular: string,
  plural = `${singular}s`,
) {
  if (total <= pageSize) return countLabel(total, singular, plural);
  const first = (page - 1) * pageSize + 1;
  return `${first} to ${Math.min(first + pageSize - 1, total)} of ${total} ${plural}`;
}

export function ListPagination({
  pagination: { page, pageSize, total },
  label,
  pageHref,
}: {
  pagination: Pagination;
  label: string;
  pageHref: (target: number) => string;
}) {
  const last = Math.ceil(total / pageSize);
  if (last <= 1) return null;
  return (
    <nav
      aria-label={label}
      className="mt-4 flex items-center justify-between gap-3 text-sm"
    >
      {page > 1 ? (
        <Button asChild variant="secondary">
          <Link to={pageHref(page - 1)} preventScrollReset>
            Previous
          </Link>
        </Button>
      ) : (
        <Button variant="secondary" disabled>
          Previous
        </Button>
      )}
      <span className="text-slate-600">
        Page {page} of {last}
      </span>
      {page < last ? (
        <Button asChild variant="secondary">
          <Link to={pageHref(page + 1)} preventScrollReset>
            Next
          </Link>
        </Button>
      ) : (
        <Button variant="secondary" disabled>
          Next
        </Button>
      )}
    </nav>
  );
}
