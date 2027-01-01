// Cleanup: what the test left in the client's systems and whether it has
// been removed. A record only; nothing here touches a system.
import { useState } from "react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { CheckboxList } from "@/components/ui/checkbox-list";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { StatusPill } from "@/components/ui/status-pill";
import { countLabel } from "@/lib/utils";
import type { WorkspaceSectionProps } from "@/lib/workspace";
import {
  ActionDetails,
  ActionForm,
  area,
  Field,
  field,
  formatDateTime,
  Item,
  Loading,
  LoadError,
  RecordList,
  SectionHeader,
  Stack,
  usePageData,
} from "./ui";

const kinds = {
  file: "File",
  account: "Account",
  persistence: "Persistence",
  configuration_change: "Configuration change",
  other: "Other",
} as const;

const statuses = {
  left_in_place: "Left in place",
  removed: "Removed",
  verified_removed: "Verified removed",
} as const;

type Status = keyof typeof statuses;

export type CleanupItem = {
  id: string;
  kind: keyof typeof kinds;
  host: string;
  description: string;
  placedAt: string;
  status: Status;
  removedBy: string | null;
  removedAt: string | null;
  verifiedBy: string | null;
  verifiedAt: string | null;
  timelineEventId: string | null;
  clientVisible: boolean;
  createdBy: string | null;
  createdByName: string | null;
  version: number;
  evidence: Array<{ id: string; filename: string }>;
  unavailableEvidence?: number;
};

export type CleanupPage = {
  items: CleanupItem[];
  evidence: Array<{ id: string; filename: string }>;
  timeline: Array<{
    id: string;
    occurredAt: string;
    phase: string;
    description: string;
  }>;
  userName: string;
  canWrite: boolean;
  canEditAll: boolean;
  canRelease: boolean;
};

/** An instant as a datetime-local value in the person's time zone. */
function localValue(iso: string | null, timeZone: string) {
  if (!iso) return "";
  return new Intl.DateTimeFormat("sv-SE", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  })
    .format(new Date(iso))
    .replace(" ", "T");
}

const nameOf = (item: CleanupItem) => `${kinds[item.kind]} on ${item.host}`;

/** Says what is known. With nothing recorded it must not sound clean. */
function summary(items: CleanupItem[]) {
  const inPlace = items.filter((item) => item.status === "left_in_place");
  const unverified = items.filter((item) => item.status === "removed");
  if (!items.length) return "No cleanup items recorded";
  const first = inPlace.length
    ? `${inPlace.length} of ${countLabel(items.length, "recorded item")} still in place.`
    : `No recorded item is marked as still in place (${items.length} recorded).`;
  return unverified.length
    ? `${first} ${unverified.length} removed but not verified.`
    : first;
}

export function CleanupSection({
  engagementId,
  userId,
  timeZone,
}: WorkspaceSectionProps) {
  const base = `/api/app/engagements/engagements/${encodeURIComponent(engagementId)}`;
  const data = usePageData<CleanupPage>(`${base}/cleanup`);
  const [status, setStatus] = useState<"" | Status>("");
  const [host, setHost] = useState("");
  const [open, setOpen] = useState<{
    id: string;
    form: "edit" | "status";
  } | null>(null);
  const [added, setAdded] = useState(0);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const page = data.data;
  const { items } = page;
  const needle = host.trim().toLowerCase();
  const filtered = Boolean(status || needle);
  const shown = items.filter(
    (item) =>
      item.id === open?.id ||
      ((!status || item.status === status) &&
        item.host.toLowerCase().includes(needle)),
  );
  const count = (value: Status) =>
    items.filter((item) => item.status === value).length;
  const inPlace = count("left_in_place");

  /** Closes a form and returns focus to the button that opened it. */
  const close = (item: CleanupItem, form: "edit" | "status") => {
    setOpen(null);
    document.getElementById(`cleanup-${form}-${item.id}`)?.focus();
  };

  return (
    <Stack>
      <SectionHeader
        title="Cleanup"
        description="What the test left in the client's systems and whether it has been removed. This is a record: DingoDocs does not check or change any system."
        state={items.length ? `${inPlace} still in place` : "Nothing recorded"}
      />
      {items.length ? (
        <p
          role="status"
          className={`rounded-xl border px-4 py-3 text-sm font-medium ${
            inPlace
              ? "border-amber-200 bg-amber-50 text-amber-900"
              : "bg-paper text-slate-700"
          }`}
        >
          {summary(items)}
        </p>
      ) : null}
      {page.canWrite ? (
        <ActionDetails label="Record a cleanup item" open={!items.length}>
          <ActionForm
            key={added}
            path={`${base}/create-cleanup-item`}
            reset={false}
            onDone={() => setAdded((n) => n + 1)}
            preserveOnAuthError
            warnUnsaved
            aria-label="Record a cleanup item"
            className="grid grid-cols-1 gap-3 sm:grid-cols-2"
          >
            <ItemFields page={page} timeZone={timeZone} />
            <StatusFields userName={page.userName} timeZone={timeZone} />
            <Button type="submit" className="sm:w-fit">
              Record item
            </Button>
          </ActionForm>
        </ActionDetails>
      ) : null}
      {items.length ? (
        <section
          aria-label="Cleanup filters"
          className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
        >
          <div className="w-full sm:w-56">
            <Field label="Status">
              <select
                className={field}
                value={status}
                onChange={(event) =>
                  setStatus(event.target.value as "" | Status)
                }
              >
                <option value="">All statuses ({items.length})</option>
                {Object.entries(statuses).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label} ({count(value as Status)})
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <div className="min-w-0 flex-1 basis-52">
            <Field label="Host">
              <input
                className={field}
                type="search"
                value={host}
                onChange={(event) => setHost(event.target.value)}
                placeholder="Part of a host name"
              />
            </Field>
          </div>
          {filtered ? (
            <>
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setStatus("");
                  setHost("");
                }}
              >
                Reset
              </Button>
              <p role="status" className="w-full text-xs text-slate-600">
                Showing {shown.length} of {countLabel(items.length, "item")}
              </p>
            </>
          ) : null}
        </section>
      ) : null}
      {items.length ? (
        <RecordList empty="No cleanup items match the filters.">
          {shown.map((item) => (
            <ItemCard
              key={item.id}
              item={item}
              page={page}
              base={base}
              engagementId={engagementId}
              timeZone={timeZone}
              canChange={
                page.canWrite &&
                (page.canEditAll ||
                  Boolean(item.createdBy && item.createdBy === userId)) &&
                (!item.clientVisible || page.canRelease)
              }
              open={open?.id === item.id ? open.form : null}
              onToggle={(form) =>
                setOpen(
                  open?.id === item.id && open.form === form
                    ? null
                    : { id: item.id, form },
                )
              }
              onDone={(form) => close(item, form)}
            />
          ))}
        </RecordList>
      ) : (
        <section className="rounded-xl border bg-paper p-8 text-center">
          <h3 className="text-sm font-semibold">No cleanup items recorded</h3>
          <p className="mx-auto mt-2 max-w-prose text-sm text-slate-600">
            This does not mean that nothing was left behind. Record every file,
            account, persistence mechanism and configuration change as you put
            it in place, then mark it when it has been removed.
          </p>
        </section>
      )}
    </Stack>
  );
}

function ItemCard({
  item,
  page,
  base,
  engagementId,
  timeZone,
  canChange,
  open,
  onToggle,
  onDone,
}: {
  item: CleanupItem;
  page: CleanupPage;
  base: string;
  engagementId: string;
  timeZone: string;
  canChange: boolean;
  open: "edit" | "status" | null;
  onToggle: (form: "edit" | "status") => void;
  onDone: (form: "edit" | "status") => void;
}) {
  const name = nameOf(item);
  const event = page.timeline.find(
    (entry) => entry.id === item.timelineEventId,
  );
  const engagement = `/engagements/${encodeURIComponent(engagementId)}`;
  const record = (at: string | null, by: string | null) =>
    [at ? formatDateTime(at, timeZone) : "Date not recorded", by]
      .filter(Boolean)
      .join(" · ");
  const linkClass =
    "wrap-anywhere text-sm font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline";
  return (
    <article className="border-b p-4 last:border-b-0">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="wrap-anywhere font-medium">{name}</h3>
          <div className="mt-2 flex flex-wrap gap-2">
            <StatusPill
              tone={
                item.status === "left_in_place"
                  ? "warning"
                  : item.status === "removed"
                    ? "info"
                    : "success"
              }
            >
              {statuses[item.status]}
            </StatusPill>
            {item.clientVisible ? (
              <StatusPill tone="info">Client visible</StatusPill>
            ) : null}
          </div>
        </div>
        {canChange ? (
          <div className="flex flex-wrap gap-2">
            <Button
              id={`cleanup-status-${item.id}`}
              type="button"
              size="sm"
              variant="secondary"
              aria-label={`Change status of ${name}`}
              aria-expanded={open === "status"}
              onClick={() => onToggle("status")}
            >
              {open === "status" ? "Close" : "Change status"}
            </Button>
            <Button
              id={`cleanup-edit-${item.id}`}
              type="button"
              size="sm"
              variant="secondary"
              aria-label={`Edit ${name}`}
              aria-expanded={open === "edit"}
              onClick={() => onToggle("edit")}
            >
              {open === "edit" ? "Close" : "Edit"}
            </Button>
            <ActionForm path={`${base}/delete-cleanup-item`} reset={false}>
              <input type="hidden" name="itemId" value={item.id} />
              <input
                type="hidden"
                name="expectedVersion"
                value={item.version}
              />
              <ConfirmButton
                title="Delete cleanup record?"
                description={`This deletes the record of "${name}" from DingoDocs. It does not remove anything from the client's system. If the item has been removed there, change its status instead.`}
                confirmLabel="Delete record"
                aria-label={`Delete record of ${name}`}
              >
                Delete
              </ConfirmButton>
            </ActionForm>
          </div>
        ) : null}
      </div>
      <p className="wrap-anywhere mt-3 whitespace-pre-wrap text-sm text-slate-700">
        {item.description}
      </p>
      <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <Item
          label="Put in place"
          value={formatDateTime(item.placedAt, timeZone)}
        />
        {item.status !== "left_in_place" ? (
          <Item
            label="Removed"
            value={
              item.removedAt || item.removedBy
                ? record(item.removedAt, item.removedBy)
                : "Who and when not recorded"
            }
          />
        ) : null}
        {item.status === "verified_removed" ? (
          <Item
            label="Verified"
            value={record(item.verifiedAt, item.verifiedBy)}
          />
        ) : null}
        <Item label="Recorded by" value={item.createdByName ?? "Not known"} />
      </dl>
      {event || item.evidence.length || item.unavailableEvidence ? (
        <ul
          aria-label={`Links of ${name}`}
          className="mt-3 flex flex-wrap gap-x-4 gap-y-1"
        >
          {event ? (
            <li>
              <Link to={`${engagement}?view=timeline`} className={linkClass}>
                Operation log: {event.phase},{" "}
                {formatDateTime(event.occurredAt, timeZone)}
              </Link>
            </li>
          ) : null}
          {item.evidence.map((file) => (
            <li key={file.id}>
              <Link to={`${engagement}?view=evidence`} className={linkClass}>
                Evidence: {file.filename}
              </Link>
            </li>
          ))}
          {item.unavailableEvidence ? (
            <li className="text-sm text-slate-600">
              {countLabel(item.unavailableEvidence, "linked file")} not
              available to you
            </li>
          ) : null}
        </ul>
      ) : null}
      {canChange && open ? (
        <ChangeForm
          key={open}
          form={open}
          current={item}
          page={page}
          base={base}
          timeZone={timeZone}
          onDone={() => onDone(open)}
        />
      ) : null}
    </article>
  );
}

function ChangeForm({
  form,
  current,
  page,
  base,
  timeZone,
  onDone,
}: {
  form: "edit" | "status";
  current: CleanupItem;
  page: CleanupPage;
  base: string;
  timeZone: string;
  onDone: () => void;
}) {
  // The version that was opened, so a background refresh cannot make this
  // form overwrite a colleague's change unnoticed.
  const [item] = useState(current);
  const status = form === "status";
  return (
    <ActionForm
      path={`${base}/${status ? "set-cleanup-status" : "update-cleanup-item"}`}
      reset={false}
      preserveOnAuthError
      warnUnsaved
      onDone={onDone}
      aria-label={`${status ? "Change status of" : "Edit"} ${nameOf(item)}`}
      className="mt-4 grid grid-cols-1 gap-3 rounded-lg border bg-[var(--mist)] p-4 sm:grid-cols-2"
    >
      <input type="hidden" name="itemId" value={item.id} />
      <input type="hidden" name="expectedVersion" value={item.version} />
      {status ? (
        <StatusFields
          item={item}
          userName={page.userName}
          timeZone={timeZone}
        />
      ) : (
        <ItemFields item={item} page={page} timeZone={timeZone} />
      )}
      <Button type="submit" size="sm" className="sm:w-fit">
        {status ? "Save status" : "Save changes"}
      </Button>
    </ActionForm>
  );
}

function ItemFields({
  item,
  page,
  timeZone,
}: {
  item?: CleanupItem;
  page: CleanupPage;
  timeZone: string;
}) {
  const linked = new Set(item?.evidence.map((file) => file.id));
  return (
    <>
      <Field label="Type">
        <select className={field} name="kind" defaultValue={item?.kind}>
          {Object.entries(kinds).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </Field>
      <Field label="Host">
        <input
          className={field}
          name="host"
          maxLength={240}
          placeholder="web01.example.test"
          defaultValue={item?.host}
          required
        />
      </Field>
      <Field label="What was left" wide>
        <textarea
          className={area}
          name="description"
          rows={3}
          maxLength={10000}
          placeholder="Path, account name, task name or setting, so that somebody else can find it"
          defaultValue={item?.description}
          required
        />
      </Field>
      <Field label={`Put in place at (${timeZone})`}>
        <input
          className={field}
          name="placedAt"
          type="datetime-local"
          defaultValue={localValue(item?.placedAt ?? null, timeZone)}
          required
        />
      </Field>
      <Field label="Operation log entry (optional)">
        <select
          className={field}
          name="timelineEventId"
          defaultValue={item?.timelineEventId ?? ""}
        >
          <option value="">None</option>
          {page.timeline.map((entry) => (
            <option key={entry.id} value={entry.id}>
              {formatDateTime(entry.occurredAt, timeZone)} · {entry.phase} ·{" "}
              {entry.description.slice(0, 60)}
            </option>
          ))}
        </select>
      </Field>
      {page.evidence.length ? (
        <fieldset className="min-w-0 sm:col-span-2">
          <legend className="text-xs font-medium text-slate-600">
            Evidence (optional)
          </legend>
          <CheckboxList
            label="Evidence"
            name="evidenceIds"
            options={page.evidence.map((file) => ({
              value: file.id,
              label: file.filename,
              checked: linked.has(file.id),
            }))}
            listClassName="grid grid-cols-1 gap-2 sm:grid-cols-2"
            itemClassName="rounded-md border p-2"
          />
        </fieldset>
      ) : null}
      {page.canRelease ? (
        <div className="sm:col-span-2">
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              name="clientVisible"
              defaultChecked={item?.clientVisible}
              aria-describedby={`cleanup-visible-${item?.id ?? "new"}`}
            />
            Client visible
          </label>
          <p
            id={`cleanup-visible-${item?.id ?? "new"}`}
            className="mt-1 text-xs text-slate-600"
          >
            The client sees the type, host, description, status, dates and names
            in the portal and in reports with a cleanup section. Evidence and
            operation log links stay internal.
          </p>
        </div>
      ) : null}
    </>
  );
}

function StatusFields({
  item,
  userName,
  timeZone,
}: {
  item?: CleanupItem;
  userName: string;
  timeZone: string;
}) {
  const [status, setStatus] = useState<Status>(item?.status ?? "left_in_place");
  const [removedBy, setRemovedBy] = useState(item?.removedBy ?? "");
  const [verifiedBy, setVerifiedBy] = useState(item?.verifiedBy ?? "");
  const [removedAt, setRemovedAt] = useState(
    localValue(item?.removedAt ?? null, timeZone),
  );
  const [verifiedAt, setVerifiedAt] = useState(
    localValue(item?.verifiedAt ?? null, timeZone),
  );
  return (
    <>
      <Field label="Status" wide>
        <select
          className={field}
          name="status"
          value={status}
          onChange={(event) => {
            const next = event.target.value as Status;
            setStatus(next);
            // A suggestion for the step being recorded, free to change.
            if (next === "removed" && !removedBy) setRemovedBy(userName);
            if (next === "verified_removed" && !verifiedBy)
              setVerifiedBy(userName);
          }}
        >
          {Object.entries(statuses).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </Field>
      {status !== "left_in_place" ? (
        <>
          <Field label="Removed by (leave empty if not known)">
            <input
              className={field}
              name="removedBy"
              maxLength={160}
              value={removedBy}
              onChange={(event) => setRemovedBy(event.target.value)}
            />
          </Field>
          <Field label={`Removed at (${timeZone}, leave empty if not known)`}>
            <input
              className={field}
              name="removedAt"
              type="datetime-local"
              value={removedAt}
              onChange={(event) => setRemovedAt(event.target.value)}
            />
          </Field>
        </>
      ) : item && item.status !== "left_in_place" ? (
        <p className="text-sm text-slate-700 sm:col-span-2">
          This clears who removed and verified the item, and when. The audit
          history keeps the earlier details.
        </p>
      ) : null}
      {status === "verified_removed" ? (
        <>
          <Field label="Verified by">
            <input
              className={field}
              name="verifiedBy"
              maxLength={160}
              value={verifiedBy}
              onChange={(event) => setVerifiedBy(event.target.value)}
              required
            />
          </Field>
          <Field label={`Verified at (${timeZone})`}>
            <input
              className={field}
              name="verifiedAt"
              type="datetime-local"
              value={verifiedAt}
              onChange={(event) => setVerifiedAt(event.target.value)}
              required
            />
          </Field>
        </>
      ) : null}
    </>
  );
}
