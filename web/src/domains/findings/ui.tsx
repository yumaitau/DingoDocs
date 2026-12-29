// Shared findings-domain UI helpers (local copies; the integrator may
// promote PageHeader/time formatting to shared components).
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { action, ApiError, formObject, redirectOnAuthError } from "@/lib/api";
import {
  authRecoveryForError,
  type AuthRecovery,
} from "@/lib/use-unsaved-changes";

export const field =
  "mt-1 min-h-11 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";
export const area = `${field} min-h-24 py-2`;

export const severities = [
  "informational",
  "low",
  "medium",
  "high",
  "critical",
] as const;

export const statuses = [
  "draft",
  "in_progress",
  "ready_for_review",
  "changes_requested",
  "peer_reviewed",
  "qa_approved",
  "published",
  "remediation_in_progress",
  "ready_for_retest",
  "retested",
  "resolved",
  "risk_accepted",
  "closed",
] as const;

export const editableFindingStatuses: readonly string[] = [
  "draft",
  "in_progress",
  "changes_requested",
];

const approvalFindingStatuses = new Set<string>([
  "changes_requested",
  "peer_reviewed",
  "qa_approved",
  "published",
  "retested",
  "resolved",
  "risk_accepted",
  "closed",
]);

const findingTransitions: Record<string, readonly string[]> = {
  draft: ["in_progress", "ready_for_review"],
  in_progress: ["draft", "ready_for_review"],
  ready_for_review: ["changes_requested", "peer_reviewed"],
  changes_requested: ["in_progress", "ready_for_review"],
  peer_reviewed: ["changes_requested", "qa_approved"],
  qa_approved: ["changes_requested", "published"],
  published: [
    "remediation_in_progress",
    "ready_for_retest",
    "risk_accepted",
    "closed",
  ],
  remediation_in_progress: ["ready_for_retest", "risk_accepted"],
  ready_for_retest: ["retested"],
  retested: ["resolved", "remediation_in_progress", "risk_accepted"],
  resolved: ["closed", "ready_for_retest"],
  risk_accepted: ["closed", "ready_for_retest"],
  closed: [],
};

export function canTransitionToStatus(
  status: string,
  canAuthor: boolean,
  canApprove: boolean,
): boolean {
  return approvalFindingStatuses.has(status) ? canApprove : canAuthor;
}

export function permittedBulkStatuses(
  canAuthor: boolean,
  canApprove: boolean,
): string[] {
  return statuses.filter(
    (status) =>
      status !== "changes_requested" &&
      canTransitionToStatus(status, canAuthor, canApprove),
  );
}

export function permittedTransitions(
  currentStatus: string,
  canAuthor: boolean,
  canApprove: boolean,
  override: boolean,
): string[] {
  if (override && canApprove) {
    return statuses.filter((status) => status !== currentStatus);
  }
  return (findingTransitions[currentStatus] ?? []).filter((status) =>
    canTransitionToStatus(status, canAuthor, canApprove),
  );
}

export function severityTone(severity: string) {
  if (severity === "critical") return "danger" as const;
  if (severity === "high" || severity === "medium") return "warning" as const;
  return "info" as const;
}

/** Port of src/components/page-header.tsx (platform-owned; local copy). */
export function PageHeader({
  title,
  description,
}: {
  title: string;
  description?: string;
}) {
  return (
    <header className="border-b bg-paper px-4 py-5 sm:px-6 lg:px-8">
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
      </div>
    </header>
  );
}

/** Port of formatDateTime (src/lib/time-zone.ts). */
export function formatDateTime(
  value: string | null | undefined,
  timeZone: string,
) {
  if (!value) return "Not set";
  const date = new Date(value);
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

export function formatBytes(bytes: number) {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1_024) return `${bytes} B`;
  if (bytes < 1_048_576) return `${(bytes / 1_024).toFixed(1)} KB`;
  return `${(bytes / 1_048_576).toFixed(1)} MB`;
}

/**
 * Query keys refreshed after a findings action. revalidatePath(
 * `/engagements/${id}`) re-rendered the whole engagement page, so the
 * engagements domain's queries (header counts, other sections) are
 * refreshed too, not just this domain's.
 */
export const refreshKeys = [["findings"], ["engagements"]] as const;

export async function refreshEngagementQueries(
  queryClient: ReturnType<typeof useQueryClient>,
) {
  await Promise.all(
    refreshKeys.map((queryKey) =>
      queryClient.invalidateQueries({ queryKey: [...queryKey] }),
    ),
  );
}

/**
 * Workspace sections were server components: a failed query reached the
 * route's error.tsx. Throwing the query error during render does the same
 * here (the route errorElement renders RouteError), instead of showing an
 * empty tab.
 */
export const sectionQueryOptions = { throwOnError: true } as const;

export function errorText(error: unknown) {
  if (error instanceof ApiError) return error.message;
  return "The action could not be completed";
}

/**
 * Server-action replacement for a <form>: posts formObject(form) (plus
 * `extra`, the bound arguments) and invalidates findings queries, which is
 * what revalidatePath did.
 */
export function useFormAction(
  path: string,
  extra?: Record<string, string>,
  options?: {
    reset?: boolean;
    onSuccess?: () => void;
    preserveOnAuthError?: boolean;
  },
) {
  const queryClient = useQueryClient();
  const inFlight = useRef(false);
  const [error, setError] = useState<string | null>(null);
  const [authRecovery, setAuthRecovery] = useState<AuthRecovery | null>(null);
  const mutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => action(path, body),
    onSuccess: async () => {
      setError(null);
      setAuthRecovery(null);
      options?.onSuccess?.();
      await refreshEngagementQueries(queryClient);
    },
    onError: (e) => {
      if (options?.preserveOnAuthError) {
        const recovery = authRecoveryForError(e);
        if (recovery) {
          setError(null);
          setAuthRecovery(recovery);
          return;
        }
      } else if (redirectOnAuthError(e)) {
        return;
      }
      setAuthRecovery(null);
      setError(errorText(e));
    },
  });
  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || mutation.isPending) return;
    const form = event.currentTarget;
    inFlight.current = true;
    setAuthRecovery(null);
    try {
      await mutation.mutateAsync({
        ...formObject(new FormData(form)),
        ...extra,
      } as Record<string, unknown>);
      // React 19 resets an uncontrolled <form action> after it succeeds; edit
      // forms opt out so saved values do not snap back to stale defaults.
      if (options?.reset !== false) form.reset();
    } catch {
      // Error state is handled by mutation.onError.
    } finally {
      inFlight.current = false;
    }
  }
  return {
    onSubmit,
    pending: mutation.isPending,
    error,
    authRecovery,
    mutation,
  };
}

export function ActionError({
  error,
  authRecovery,
}: {
  error: string | null;
  authRecovery?: AuthRecovery | null;
}) {
  if (authRecovery) return <SessionRecoveryAlert recovery={authRecovery} />;
  return error ? (
    <p role="alert" className="text-sm text-red-700">
      {error}
    </p>
  ) : null;
}

export function Field({
  label,
  wide,
  children,
}: {
  label: string;
  wide?: boolean;
  children: ReactNode;
}) {
  return (
    <label className={`text-sm font-medium ${wide ? "sm:col-span-2" : ""}`}>
      {label}
      {children}
    </label>
  );
}

export function Area({
  label,
  name,
  value,
  hint,
  required,
}: {
  label: string;
  name: string;
  value?: string | null;
  hint?: string;
  required?: boolean;
}) {
  return (
    <Field label={label}>
      {hint ? (
        <span className="block text-xs font-normal text-slate-500">{hint}</span>
      ) : null}
      <textarea
        className={area}
        name={name}
        defaultValue={value ?? ""}
        required={required}
      />
    </Field>
  );
}

export type Mapping = { framework: string; reference: string; title?: string };

export function mappingText(mappings: Mapping[]) {
  return mappings
    .map((mapping) =>
      [mapping.framework, mapping.reference, mapping.title]
        .filter(Boolean)
        .join(" | "),
    )
    .join("\n");
}
