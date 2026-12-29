// OWNED BY portal. Engagement workspace sections exported to the engagements
// page (ARCHITECTURE.md §9.2). Ports RetestingSection and
// ClientPortalAdministrationSection from
// src/features/engagements/workspace-sections.tsx.
import { useQuery } from "@tanstack/react-query";
import { CircleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { Loading } from "@/components/ui/loading";
import { StatusPill } from "@/components/ui/status-pill";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { api } from "@/lib/api";
import type { AuthRecovery } from "@/lib/use-unsaved-changes";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import { countLabel } from "@/lib/utils";
import { formatDateTime, humanise } from "./format";
import type { EngagementRetests, PortalAdministration } from "./types";
import { usePortalAction } from "./use-action";

const field =
  "min-h-11 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";
const area = `${field} py-2`;

const retestsKey = (id: string) => ["portal", "retests", id] as const;
const adminKey = (id: string) => ["portal", "administration", id] as const;

function formatDateTimeLocalInput(
  value: string | null | undefined,
  timeZone: string,
) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  try {
    const parts = new Intl.DateTimeFormat("en-CA", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    }).formatToParts(date);
    const get = (type: string) =>
      parts.find((part) => part.type === type)?.value ?? "";
    const year = get("year");
    const month = get("month");
    const day = get("day");
    const rawHour = get("hour");
    const hour = rawHour === "24" ? "00" : rawHour;
    const minute = get("minute");
    if (year && month && day && hour && minute) {
      return `${year}-${month}-${day}T${hour}:${minute}`;
    }
  } catch {
    // Fall back to UTC slice when timeZone is unsupported.
  }
  return date.toISOString().slice(0, 16);
}

export function RetestingSection({
  engagementId,
  timeZone,
}: WorkspaceSectionProps) {
  const query = useQuery({
    queryKey: retestsKey(engagementId),
    queryFn: () =>
      api<EngagementRetests>(
        `/api/app/portal/engagements/${encodeURIComponent(engagementId)}/retests`,
      ),
  });
  if (query.isError) throw query.error;
  if (!query.data) return <Loading />;
  const retests = query.data;
  return (
    <Stack>
      <SectionHeader
        title="Retesting"
        description="Schedule client requests, preserve evidence and notes, compare results, and generate a new report revision."
        state={countLabel(retests.attempts.length, "attempt")}
      />
      <RecordList empty="No retest requests have been submitted.">
        {retests.attempts.map(({ attempt, finding }) => (
          <RetestAttempt
            key={attempt.id}
            attempt={attempt}
            finding={finding}
            retests={retests}
            engagementId={engagementId}
            timeZone={timeZone}
          />
        ))}
      </RecordList>
    </Stack>
  );
}

function RetestAttempt({
  attempt,
  finding,
  retests,
  engagementId,
  timeZone,
}: EngagementRetests["attempts"][number] & {
  retests: EngagementRetests;
  engagementId: string;
  timeZone: string;
}) {
  const keys = [[...retestsKey(engagementId)]];
  const schedule = usePortalAction(keys);
  const note = usePortalAction(keys, { preserveOnAuthError: true });
  const attach = usePortalAction(keys);
  const complete = usePortalAction(
    [
      [...retestsKey(engagementId)],
      [...adminKey(engagementId)],
      ["findings", "engagement", engagementId],
      ["reports"],
      ["engagements"],
    ],
    { preserveOnAuthError: true },
  );
  const cancel = usePortalAction([
    [...retestsKey(engagementId)],
    ["engagements"],
  ]);
  const unfinished = ["requested", "scheduled"].includes(attempt.status);
  const findingClosed = finding.status === "closed";
  const canRecord = unfinished && !findingClosed;
  const scheduledForDefault = formatDateTimeLocalInput(
    attempt.scheduledFor,
    timeZone,
  );
  const notes = retests.notes.filter(
    (item) => item.retestAttemptId === attempt.id,
  );
  const attachments = retests.attachments.filter(
    (item) => item.retestAttemptId === attempt.id,
  );
  const hidden = { attemptId: attempt.id, engagementId };
  return (
    <article className="border-b p-5 last:border-b-0">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            {finding.identifier} · original version{" "}
            {attempt.originalFindingVersion}
          </p>
          <h3 className="mt-1 font-semibold">{finding.title}</h3>
          <p className="mt-1 text-xs text-slate-500">
            Requested {formatDateTime(attempt.requestedAt, timeZone)}
            {attempt.scheduledFor
              ? ` · scheduled ${formatDateTime(attempt.scheduledFor, timeZone)}`
              : ""}
          </p>
        </div>
        <StatusPill
          tone={
            attempt.status === "completed"
              ? "success"
              : attempt.status === "cancelled"
                ? "neutral"
                : "info"
          }
        >
          {attempt.outcome ? humanise(attempt.outcome) : attempt.status}
        </StatusPill>
      </div>
      {attempt.notes ? (
        <p className="mt-3 text-sm text-slate-600">{attempt.notes}</p>
      ) : null}
      {(retests.canManageRetests ?? true) && attempt.status !== "cancelled" ? (
        <details className="mt-4 rounded-lg border p-4" open={unfinished}>
          <summary className="cursor-pointer text-sm font-semibold">
            Retest controls
          </summary>
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            {unfinished && findingClosed ? (
              <p className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900 lg:col-span-2">
                This finding is closed, so retests can no longer be scheduled or
                completed. You can still cancel the open request.
              </p>
            ) : null}
            {canRecord ? (
              <form
                onSubmit={schedule.submit(
                  "/api/app/portal/schedule-retest",
                  hidden,
                )}
                className="space-y-3 rounded-lg bg-muted p-4"
              >
                <h4 className="text-sm font-semibold">Schedule and assign</h4>
                <Field label="Assignee">
                  <select
                    key={attempt.assignedTo ?? ""}
                    className={field}
                    name="assignedTo"
                    required
                    defaultValue={attempt.assignedTo ?? ""}
                  >
                    <option value="">Select tester</option>
                    {retests.members.map((member) => (
                      <option key={member.userId} value={member.userId}>
                        {member.name}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Scheduled for">
                  <input
                    key={scheduledForDefault}
                    className={field}
                    type="datetime-local"
                    name="scheduledFor"
                    defaultValue={scheduledForDefault}
                    required
                  />
                </Field>
                <ActionError error={schedule.error} />
                <Button
                  type="submit"
                  variant="secondary"
                  disabled={schedule.pending}
                >
                  Save schedule
                </Button>
              </form>
            ) : null}
            <form
              onSubmit={note.submit("/api/app/portal/add-retest-note", hidden)}
              className="space-y-3 rounded-lg bg-muted p-4"
            >
              <h4 className="text-sm font-semibold">Add note</h4>
              <Field label="Visibility">
                <select
                  className={field}
                  name="visibility"
                  defaultValue="internal"
                >
                  <option value="internal">Internal only</option>
                  <option value="client">Shared with client</option>
                </select>
              </Field>
              <Field label="Note">
                <textarea className={area} name="body" required rows={3} />
              </Field>
              <ActionError
                error={note.error}
                authRecovery={note.authRecovery}
              />
              <Button type="submit" variant="secondary" disabled={note.pending}>
                Add note
              </Button>
            </form>
            <form
              onSubmit={attach.submit(
                "/api/app/portal/attach-retest-evidence",
                hidden,
              )}
              className="space-y-3 rounded-lg bg-muted p-4"
            >
              <h4 className="text-sm font-semibold">Attach evidence</h4>
              <Field label="Evidence">
                <select className={field} name="evidenceId" required>
                  <option value="">Select evidence</option>
                  {retests.availableEvidence.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.filename}
                    </option>
                  ))}
                </select>
              </Field>
              <ActionError error={attach.error} />
              <Button
                type="submit"
                variant="secondary"
                disabled={attach.pending}
              >
                Attach
              </Button>
            </form>
            {canRecord ? (
              <form
                onSubmit={complete.submit(
                  "/api/app/portal/complete-retest",
                  hidden,
                )}
                className="space-y-3 rounded-lg bg-muted p-4"
              >
                <h4 className="text-sm font-semibold">Complete retest</h4>
                <Field label="Outcome">
                  <select className={field} name="outcome" required>
                    <option value="fixed">Fixed</option>
                    <option value="partially_remediated">
                      Partially remediated
                    </option>
                    <option value="not_remediated">Not remediated</option>
                    <option value="risk_accepted">Risk accepted</option>
                    <option value="unable_to_verify">Unable to verify</option>
                  </select>
                </Field>
                <Field label="Comparison with original finding">
                  <textarea
                    className={area}
                    name="comparison"
                    required
                    rows={3}
                  />
                </Field>
                <Field label="Outcome notes">
                  <textarea className={area} name="notes" rows={2} />
                </Field>
                <ActionError
                  error={complete.error}
                  authRecovery={complete.authRecovery}
                />
                <Button type="submit" disabled={complete.pending}>
                  Complete and create report revision
                </Button>
              </form>
            ) : null}
            {unfinished ? (
              <form
                onSubmit={cancel.submit(
                  "/api/app/portal/cancel-retest",
                  hidden,
                )}
                className="space-y-3 rounded-lg bg-muted p-4"
              >
                <h4 className="text-sm font-semibold">Cancel retest</h4>
                <Field label="Reason for the client (optional)">
                  <textarea
                    className={area}
                    name="reason"
                    rows={2}
                    maxLength={5000}
                  />
                </Field>
                <ActionError error={cancel.error} />
                <ConfirmButton
                  title="Cancel this retest?"
                  description="The finding keeps its status, the client is told, and a new retest can be requested."
                  confirmLabel="Cancel retest"
                  disabled={cancel.pending}
                >
                  Cancel retest
                </ConfirmButton>
              </form>
            ) : null}
          </div>
        </details>
      ) : null}
      {attachments.length || notes.length ? (
        <div className="mt-4 grid gap-4 text-xs text-slate-600 sm:grid-cols-2">
          <div>
            <h4 className="font-semibold text-slate-800">Evidence</h4>
            <ul className="mt-1 space-y-1">
              {attachments.map((item) => (
                <li key={item.evidenceId}>
                  {item.filename} · {item.classification}
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h4 className="font-semibold text-slate-800">Notes</h4>
            <ul className="mt-1 space-y-1">
              {notes.map((item) => (
                <li key={item.id}>
                  <span className="font-medium">{item.visibility}</span> ·{" "}
                  {item.body}
                </li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}
    </article>
  );
}

export function ClientPortalSection({ engagementId }: WorkspaceSectionProps) {
  const query = useQuery({
    queryKey: adminKey(engagementId),
    queryFn: () =>
      api<PortalAdministration>(
        `/api/app/portal/engagements/${encodeURIComponent(engagementId)}/administration`,
      ),
  });
  const accessKeys = [[...adminKey(engagementId)], ["engagements"]];
  const grant = usePortalAction(accessKeys);
  const revoke = usePortalAction(accessKeys);
  const shareFinding = usePortalAction([
    [...adminKey(engagementId)],
    ["findings", "engagement", engagementId],
    ["engagements"],
  ]);
  const shareReport = usePortalAction([
    [...adminKey(engagementId)],
    ["reports"],
    ["engagements"],
  ]);
  if (query.isError) throw query.error;
  if (!query.data) return <Loading />;
  const portal = query.data;
  const canManageAccess = portal.canManageAccess ?? true;
  const canManageVisibility = portal.canManageVisibility ?? true;
  const base = `/api/app/portal/engagements/${encodeURIComponent(engagementId)}`;
  return (
    <Stack>
      <SectionHeader
        title="Client portal"
        description="Grant named contacts access, then explicitly share only published findings and permitted report versions."
        state={countLabel(portal.grants.length, "contact")}
      />
      <div
        className={
          canManageAccess
            ? "grid grid-cols-1 gap-4 xl:grid-cols-2"
            : "grid grid-cols-1 gap-4"
        }
      >
        {canManageAccess ? (
          <ActionDetails label="Grant contact access" open>
            <form
              onSubmit={grant.submit(`${base}/grant-access`)}
              className="grid gap-3 sm:grid-cols-2"
            >
              <Field label="Client contact">
                <select className={field} name="contactId" required>
                  <option value="">Select linked user</option>
                  {portal.contacts.map((contact) => (
                    <option key={contact.id} value={contact.id}>
                      {contact.name} ({contact.email})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Access level">
                <select
                  className={field}
                  name="accessLevel"
                  defaultValue="standard"
                >
                  <option value="standard">Standard</option>
                  <option value="administrator">Administrator</option>
                  <option value="read_only">Read only</option>
                </select>
              </Field>
              <Button
                type="submit"
                disabled={grant.pending || !portal.contacts.length}
              >
                Grant access
              </Button>
              {portal.clientId ? (
                <div className="flex items-center sm:justify-end">
                  <Link
                    to={`/clients/${encodeURIComponent(portal.clientId)}`}
                    className="text-xs font-medium text-[var(--harbour-700)] hover:underline"
                  >
                    Manage client contacts
                  </Link>
                </div>
              ) : null}
              {!portal.contacts.length ? (
                <p className="text-xs text-slate-600 sm:col-span-2">
                  No linked portal contacts for this client yet. Add a contact
                  on the client record and link an active client portal account
                  before granting access.
                </p>
              ) : null}
              <ActionError error={grant.error} />
            </form>
          </ActionDetails>
        ) : null}
        <div className="rounded-xl border bg-paper">
          <div className="border-b p-4">
            <h3 className="font-semibold">Authorised contacts</h3>
          </div>
          <ActionError error={revoke.error} />
          {portal.grants.length ? (
            <ul className="divide-y">
              {portal.grants.map((item) => (
                <li
                  key={item.id}
                  className="flex items-center justify-between gap-3 p-4"
                >
                  <div>
                    <p className="text-sm font-medium">{item.name}</p>
                    <p className="text-xs text-slate-500">
                      {item.email} · {item.accessLevel}
                    </p>
                  </div>
                  {canManageAccess ? (
                    <form
                      onSubmit={revoke.submit(`${base}/revoke-access`, {
                        grantId: item.id,
                      })}
                    >
                      <ConfirmButton
                        disabled={revoke.pending}
                        title="Revoke portal access?"
                        description={`${item.name} (${item.email}) will no longer see this engagement in the client portal.`}
                        confirmLabel="Revoke access"
                      >
                        Revoke
                      </ConfirmButton>
                    </form>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="p-4 text-sm text-slate-500">
              No contacts can access this engagement.
            </p>
          )}
        </div>
      </div>
      <ActionError error={shareFinding.error ?? shareReport.error} />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-xl border bg-paper">
          <div className="border-b p-4">
            <h3 className="font-semibold">Finding publication</h3>
            <p className="mt-1 text-xs text-slate-500">
              Draft and unpublished findings cannot be shared.
            </p>
          </div>
          {portal.findings.length ? (
            <ul className="divide-y">
              {portal.findings.map((finding) => {
                const blocked = !finding.publishedAt && !finding.clientVisible;
                return (
                  <li
                    key={finding.id}
                    className="flex items-center justify-between gap-3 p-4"
                  >
                    <div>
                      <p className="text-sm font-medium">
                        {finding.identifier} · {finding.title}
                      </p>
                      <p className="text-xs capitalize text-slate-500">
                        {humanise(finding.status)}
                      </p>
                    </div>
                    {canManageVisibility ? (
                      <form
                        onSubmit={shareFinding.submit(
                          `${base}/set-finding-visibility`,
                          {
                            findingId: finding.id,
                          },
                        )}
                      >
                        <input
                          type="hidden"
                          name="visible"
                          value={finding.clientVisible ? "false" : "true"}
                        />
                        <Button
                          type="submit"
                          size="sm"
                          variant={
                            finding.clientVisible ? "secondary" : "primary"
                          }
                          disabled={shareFinding.pending || blocked}
                          title={
                            blocked
                              ? "Publish this finding before sharing it with the client"
                              : undefined
                          }
                        >
                          {finding.clientVisible ? "Hide" : "Share"}
                        </Button>
                      </form>
                    ) : (
                      <StatusPill
                        tone={finding.clientVisible ? "success" : "neutral"}
                      >
                        {finding.clientVisible ? "Shared" : "Internal"}
                      </StatusPill>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="p-4 text-sm text-slate-500">
              No findings on this engagement yet.
            </p>
          )}
        </div>
        <div className="rounded-xl border bg-paper">
          <div className="border-b p-4">
            <h3 className="font-semibold">Report publication</h3>
            <p className="mt-1 text-xs text-slate-500">
              Only client review, approved, or published versions can be shared.
            </p>
          </div>
          {portal.reports.length ? (
            <ul className="divide-y">
              {portal.reports.map((report) => {
                const archived = report.reportStatus === "archived";
                const shareable =
                  !archived &&
                  [
                    "client_review",
                    "approved",
                    "published",
                    "superseded",
                  ].includes(report.versionStatus);
                const blocked = !shareable && !report.clientVisible;
                return (
                  <li
                    key={report.versionId}
                    className="flex items-center justify-between gap-3 p-4"
                  >
                    <div>
                      <p className="text-sm font-medium">
                        {report.title} · v{report.version}
                      </p>
                      <p className="text-xs capitalize text-slate-500">
                        {humanise(report.versionStatus)}
                        {archived ? " · report archived" : ""}
                      </p>
                    </div>
                    {canManageVisibility ? (
                      <form
                        onSubmit={shareReport.submit(
                          `${base}/set-report-visibility`,
                          {
                            reportVersionId: report.versionId,
                          },
                        )}
                      >
                        <input
                          type="hidden"
                          name="visible"
                          value={report.clientVisible ? "false" : "true"}
                        />
                        <Button
                          type="submit"
                          size="sm"
                          variant={
                            report.clientVisible ? "secondary" : "primary"
                          }
                          disabled={shareReport.pending || blocked}
                          title={
                            blocked
                              ? archived
                                ? "Archived reports cannot be shared"
                                : "Move this report to client review, approved, or published before sharing"
                              : undefined
                          }
                        >
                          {report.clientVisible ? "Hide" : "Share"}
                        </Button>
                      </form>
                    ) : (
                      <StatusPill
                        tone={report.clientVisible ? "success" : "neutral"}
                      >
                        {report.clientVisible ? "Shared" : "Internal"}
                      </StatusPill>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="p-4 text-sm text-slate-500">
              No reports on this engagement yet.
            </p>
          )}
        </div>
      </div>
      {!portal.availableMemberCount ? (
        <p className="text-xs text-slate-500">
          Client contacts are managed from the client record and must be linked
          to a user account before access can be granted.
        </p>
      ) : null}
    </Stack>
  );
}

function ActionError({
  error,
  authRecovery,
}: {
  error: string | null;
  authRecovery?: AuthRecovery | null;
}) {
  if (authRecovery) return <SessionRecoveryAlert recovery={authRecovery} />;
  if (!error) return null;
  return (
    <p role="alert" className="text-xs text-red-700">
      {error}
    </p>
  );
}

function SectionHeader({
  title,
  description,
  state,
}: {
  title: string;
  description: string;
  state: string;
}) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-3 rounded-xl border bg-paper p-5">
      <div>
        <h2 className="text-base font-semibold">{title}</h2>
        <p className="mt-1 text-sm text-slate-500">{description}</p>
      </div>
      <StatusPill tone="info">{state}</StatusPill>
    </header>
  );
}

function Stack({ children }: { children: ReactNode }) {
  return <div className="space-y-5">{children}</div>;
}

function ActionDetails({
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

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block text-xs font-medium text-slate-600">
      <span className="mb-1.5 block">{label}</span>
      {children}
    </label>
  );
}

function RecordList({
  children,
  empty,
}: {
  children: ReactNode[];
  empty: string;
}) {
  return (
    <section className="overflow-hidden rounded-xl border bg-paper">
      {children.length ? (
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
