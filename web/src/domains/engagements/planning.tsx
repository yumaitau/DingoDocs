// Ports of src/app/(app)/{tasks,schedule,programs,opportunities,runbooks}/page.tsx.
import {
  BriefcaseBusiness,
  CalendarDays,
  CheckSquare,
  ClipboardList,
  FolderKanban,
  LayoutGrid,
  List,
  Plus,
  Search,
  X,
} from "lucide-react";
import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { StatusPill } from "@/components/ui/status-pill";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { cn, formatDate } from "@/lib/utils";
import {
  isOverdue,
  OverdueLabel,
  TaskBoard,
  TaskStatusSelect,
} from "./task-board";
import type { Pagination, RunbookTemplate, Task } from "./types";
import {
  ActionForm,
  formatDateTime,
  ListPagination,
  Loading,
  LoadError,
  PageHeader,
  pageRange,
  usePageData,
} from "./ui";
import {
  capacityWeeks,
  coversDay,
  eachDay,
  endOfMonth,
  endOfWeek,
  isoDate,
  isoMonth,
  monthHeading,
  parseMonth,
  shiftMonth,
  startOfMonth,
  startOfWeek,
  toQuery,
} from "./planning-utils";

const P = "/api/app/engagements";

// ---- Tasks ---------------------------------------------------------------

const OPEN_TASK_STATUSES = [
  "backlog",
  "todo",
  "in_progress",
  "blocked",
] as const;

const DEFAULT_TASK_PRIORITIES = ["low", "normal", "high", "urgent"] as const;

type TasksData = {
  board: boolean;
  rows: Array<Task & { assigneeName?: string | null }>;
  views: Array<{ id: string; name: string; filters: Record<string, unknown> }>;
  newTaskHref: string;
  statuses: string[];
  priorities?: string[];
  pagination?: Pagination;
  columnCounts?: Record<string, number>;
  timeZone: string;
};

const taskField =
  "h-9 rounded-md border bg-paper px-2.5 text-sm outline-none focus:border-[var(--harbour-500)]";

function tasksHref({
  board,
  q,
  priority,
  status,
  mine,
  page,
}: {
  board: boolean;
  q: string;
  priority: string;
  status: string;
  mine: boolean;
  page?: number;
}) {
  const params = new URLSearchParams();
  if (board) params.set("view", "board");
  if (q) params.set("q", q);
  if (priority) params.set("priority", priority);
  if (!board && status) params.set("status", status);
  if (mine) params.set("filter", "mine");
  if (!board && page && page > 1) params.set("page", String(page));
  const suffix = params.toString();
  return suffix ? `/tasks?${suffix}` : "/tasks";
}

export function TasksPage() {
  usePageTitle(null);
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const board = params.get("view") === "board";
  const q = (params.get("q") ?? "").trim();
  const rawPriority = (params.get("priority") ?? "").trim();
  const priority = (DEFAULT_TASK_PRIORITIES as readonly string[]).includes(
    rawPriority,
  )
    ? rawPriority
    : "";
  const rawStatus = (params.get("status") ?? "").trim();
  const status =
    !board && (OPEN_TASK_STATUSES as readonly string[]).includes(rawStatus)
      ? rawStatus
      : "";
  const page = !board ? (params.get("page") ?? "").trim() : "";

  const mine = params.get("filter") === "mine";
  const requestQuery: Record<string, string> = {};
  if (board) requestQuery.view = "board";
  if (q) requestQuery.q = q;
  if (priority) requestQuery.priority = priority;
  if (status) requestQuery.status = status;
  if (mine) requestQuery.filter = "mine";
  if (page) requestQuery.page = page;

  const data = usePageData<TasksData>(`${P}/tasks`, requestQuery, {
    keepPreviousData: true,
  });
  const listRef = useRef<HTMLDivElement>(null);
  const shownPage = useRef(page);
  useEffect(() => {
    if (shownPage.current === page) return;
    shownPage.current = page;
    listRef.current?.scrollIntoView?.({ block: "start" });
  }, [page]);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const { rows, views, newTaskHref, statuses, timeZone, columnCounts } =
    data.data;
  const priorities = data.data.priorities ?? [...DEFAULT_TASK_PRIORITIES];
  const pagination = data.data.pagination ?? {
    page: 1,
    pageSize: Math.max(rows.length, 25),
    total: rows.length,
  };
  const hasFilters = Boolean(q || priority || status || mine);
  const filterSnapshot: Record<string, string> = {};
  if (board) filterSnapshot.view = "board";
  if (q) filterSnapshot.q = q;
  if (priority) filterSnapshot.priority = priority;
  if (status) filterSnapshot.status = status;
  if (mine) filterSnapshot.filter = "mine";

  function onFilterSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formData = new FormData(event.currentTarget);
    const nextQ = String(formData.get("q") ?? "").trim();
    const nextPriority = String(formData.get("priority") ?? "").trim();
    const nextStatus = board ? "" : String(formData.get("status") ?? "").trim();
    navigate(
      tasksHref({
        board,
        q: nextQ,
        priority: nextPriority,
        status: nextStatus,
        mine,
      }),
    );
  }

  return (
    <>
      <PageHeader
        title="Tasks"
        description="Personal, delivery, QA, retesting, and client action items."
        actions={
          <div className="flex flex-wrap gap-2">
            <Button
              asChild
              variant="secondary"
              className={
                !board
                  ? "border-primary bg-primary-soft text-primary-hover"
                  : undefined
              }
            >
              <Link
                aria-current={!board ? "page" : undefined}
                to={tasksHref({ board: false, q, priority, status: "", mine })}
              >
                <List className="size-4" />
                List
              </Link>
            </Button>
            <Button
              asChild
              variant="secondary"
              className={
                board
                  ? "border-primary bg-primary-soft text-primary-hover"
                  : undefined
              }
            >
              <Link
                aria-current={board ? "page" : undefined}
                to={tasksHref({ board: true, q, priority, status: "", mine })}
              >
                <LayoutGrid className="size-4" />
                Board
              </Link>
            </Button>
            {newTaskHref ? (
              <Button asChild>
                <Link to={safeInternalPath(newTaskHref, "/engagements")}>
                  <Plus className="size-4" />
                  New task
                </Link>
              </Button>
            ) : null}
          </div>
        }
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        <section className="rounded-xl border bg-paper p-4">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">Saved views</h2>
              <p className="mt-1 text-xs text-slate-500">
                Persist the current list or board query.
              </p>
            </div>
            <ActionForm
              path={`${P}/save-view`}
              reset
              className="flex flex-wrap gap-2"
            >
              <input type="hidden" name="resource" value="tasks" />
              <input
                type="hidden"
                name="filtersJson"
                value={JSON.stringify(filterSnapshot)}
              />
              <label className="block">
                <span className="sr-only">Saved view name</span>
                <input
                  className={taskField}
                  name="name"
                  placeholder="View name"
                  required
                  maxLength={120}
                />
              </label>
              <Button type="submit" variant="secondary">
                Save view
              </Button>
            </ActionForm>
          </div>
          {views.length ? (
            <ul className="mt-3 flex flex-wrap gap-2">
              {views.map((saved) => {
                const query = toQuery(saved.filters);
                return (
                  <li
                    key={saved.id}
                    className="inline-flex items-stretch overflow-hidden rounded-md border"
                  >
                    <Link
                      className="inline-flex items-center px-2.5 py-1.5 text-xs font-medium hover:bg-[var(--harbour-50)]"
                      to={query ? `/tasks?${query}` : "/tasks"}
                    >
                      {saved.name}
                    </Link>
                    <ActionForm
                      path={`${P}/delete-view`}
                      reset={false}
                      className="inline-flex"
                    >
                      <input type="hidden" name="viewId" value={saved.id} />
                      <button
                        type="submit"
                        aria-label={`Remove view ${saved.name}`}
                        title={`Remove view ${saved.name}`}
                        className="inline-flex items-center border-l px-1.5 text-slate-400 hover:bg-red-50 hover:text-red-700"
                      >
                        <X className="size-3.5" aria-hidden="true" />
                      </button>
                    </ActionForm>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="mt-3 text-xs text-slate-500">No saved views yet.</p>
          )}
        </section>

        <form
          action="/tasks"
          method="get"
          onSubmit={onFilterSubmit}
          key={`${board ? "board" : "list"}:${q}:${priority}:${status}`}
          className="flex flex-wrap items-center gap-2"
        >
          {board ? <input type="hidden" name="view" value="board" /> : null}
          <label className="relative block basis-full sm:max-w-sm sm:basis-auto sm:flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-400" />
            <span className="sr-only">Search tasks</span>
            <input
              name="q"
              type="search"
              maxLength={200}
              defaultValue={q}
              placeholder="Search tasks"
              className="h-9 w-full rounded-md border bg-paper pl-9 pr-3 text-sm"
            />
          </label>
          <label className="block">
            <span className="sr-only">Priority</span>
            <select
              name="priority"
              defaultValue={priority}
              className={taskField}
            >
              <option value="">All priorities</option>
              {priorities.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </label>
          {!board ? (
            <label className="block">
              <span className="sr-only">Task status</span>
              <select name="status" defaultValue={status} className={taskField}>
                <option value="">All open statuses</option>
                {OPEN_TASK_STATUSES.map((option) => (
                  <option key={option} value={option}>
                    {option.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
          <Button type="submit" variant="secondary">
            Filter
          </Button>
          {hasFilters ? (
            <Link
              to={board ? "/tasks?view=board" : "/tasks"}
              className="px-2 text-xs font-medium text-[var(--harbour-700)] hover:underline"
            >
              Reset
            </Link>
          ) : null}
          <Link
            to={tasksHref({ board, q, priority, status, mine: !mine })}
            aria-current={mine ? "true" : undefined}
            className={cn(
              "inline-flex min-h-10 items-center rounded-md border border-control px-3 text-xs font-medium sm:ml-auto",
              mine
                ? "border-[var(--harbour-500)] bg-[var(--harbour-50)] text-[var(--harbour-700)]"
                : "bg-paper hover:bg-muted",
            )}
          >
            My tasks
          </Link>
        </form>

        {board ? (
          <div
            aria-busy={data.isPlaceholderData}
            className={cn(data.isPlaceholderData && "opacity-60")}
          >
            <TaskBoard
              columnCounts={columnCounts}
              tasks={rows.map((task) => ({
                id: task.id,
                title: task.title,
                description: task.description,
                status: task.status,
                priority: task.priority,
                engagementName: task.engagementName,
                canEdit: task.canEdit,
                assigneeName: task.assigneeName,
                overdue: isOverdue(task),
                dueLabel: task.dueAt
                  ? formatDateTime(task.dueAt, timeZone)
                  : "No due date",
              }))}
            />
          </div>
        ) : (
          <div ref={listRef}>
            {rows.length ? (
              <p className="mb-3 text-sm text-slate-600" role="status">
                {pageRange(pagination, "task")}
              </p>
            ) : null}
            <div
              aria-busy={data.isPlaceholderData}
              className={cn(
                "overflow-hidden rounded-xl border bg-paper",
                data.isPlaceholderData && "opacity-60",
              )}
            >
              {rows.length ? (
                <ul className="divide-y">
                  {rows.map((task) => (
                    <li
                      key={task.id}
                      className="grid gap-3 p-4 sm:grid-cols-[minmax(0,1fr)_130px_160px_150px] sm:items-center"
                    >
                      <div className="flex gap-3">
                        <CheckSquare className="mt-0.5 size-4 shrink-0 text-slate-400" />
                        <div className="min-w-0">
                          <p className="text-sm font-medium">{task.title}</p>
                          <p className="mt-1 text-xs text-slate-500">
                            {task.description ?? "No description"}
                          </p>
                          <p className="mt-1 text-xs text-slate-600">
                            {task.assigneeName
                              ? `Assigned to ${task.assigneeName}`
                              : "Unassigned"}
                          </p>
                          {task.engagementId && task.engagementName ? (
                            <Link
                              to={`/engagements/${encodeURIComponent(task.engagementId)}?view=tasks`}
                              className="mt-1 inline-block text-xs font-medium text-[var(--harbour-700)] hover:underline"
                            >
                              {task.engagementName}
                            </Link>
                          ) : null}
                        </div>
                      </div>
                      <StatusPill
                        tone={
                          task.priority === "urgent"
                            ? "danger"
                            : task.priority === "high"
                              ? "warning"
                              : "neutral"
                        }
                      >
                        {task.priority}
                      </StatusPill>
                      <TaskStatusSelect
                        taskId={task.id}
                        status={task.status}
                        statuses={statuses}
                        disabled={task.canEdit === false}
                      />
                      <div className="text-xs text-slate-500">
                        {isOverdue(task) ? (
                          <p>
                            <OverdueLabel />
                          </p>
                        ) : null}
                        <span>
                          {task.dueAt
                            ? formatDateTime(task.dueAt, timeZone)
                            : "No due date"}
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="p-14 text-center text-sm text-slate-500">
                  {hasFilters
                    ? "No tasks match the active filter."
                    : "No open tasks."}
                </div>
              )}
            </div>
            <ListPagination
              pagination={pagination}
              label="Task pages"
              pageHref={(target) =>
                tasksHref({
                  board: false,
                  q,
                  priority,
                  status,
                  mine,
                  page: target,
                })
              }
            />
          </div>
        )}
      </div>
    </>
  );
}

// ---- Schedule ------------------------------------------------------------

type ScheduleRow = {
  id: string;
  name: string;
  status: string;
  startDate: string | null;
  endDate: string | null;
  recurrence: string | null;
  clientName: string;
  archived?: boolean;
  canEdit?: boolean;
};

const scheduleField =
  "h-9 w-full rounded-md border bg-paper px-2.5 text-sm outline-none focus:border-[var(--harbour-500)]";

export function SchedulePage() {
  usePageTitle(null);
  const [params] = useSearchParams();
  const data = usePageData<{
    rows: ScheduleRow[];
    canCreateOccurrence?: boolean;
  }>(`${P}/schedule`);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const rows = data.data.rows;
  const canCreateOccurrence = data.data.canCreateOccurrence ?? true;
  const anchor =
    parseMonth(params.get("month") ?? undefined) ?? startOfMonth(new Date());
  const monthStart = startOfMonth(anchor);
  const monthEnd = endOfMonth(anchor);
  const days = eachDay(startOfWeek(monthStart), endOfWeek(monthEnd));
  const capacity = capacityWeeks(days, rows);
  const prev = shiftMonth(monthStart, -1);
  const next = shiftMonth(monthStart, 1);
  return (
    <>
      <PageHeader
        title="Schedule"
        description="Month view of engagements, weekly capacity, and recurrence."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <CalendarDays className="size-4 text-slate-500" />
            <h2 className="text-base font-semibold">
              {monthHeading(monthStart)}
            </h2>
          </div>
          <div className="flex gap-2">
            <Button asChild variant="secondary">
              <Link to={`/schedule?month=${isoMonth(prev)}`}>Previous</Link>
            </Button>
            <Button asChild variant="secondary">
              <Link to="/schedule">Today</Link>
            </Button>
            <Button asChild variant="secondary">
              <Link to={`/schedule?month=${isoMonth(next)}`}>Next</Link>
            </Button>
          </div>
        </div>

        <section className="rounded-xl border bg-paper p-4">
          <h3 className="text-sm font-semibold">Weekly capacity</h3>
          <ul className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
            {capacity.map((week) => (
              <li
                key={week.label}
                className="rounded-lg border bg-[var(--mist)] px-3 py-2 text-sm"
              >
                <span className="block text-xs text-slate-600">
                  {week.label}
                </span>
                <span className="mt-1 block font-semibold tabular-nums">
                  {week.count} overlapping
                </span>
              </li>
            ))}
          </ul>
        </section>

        <div className="overflow-x-auto rounded-xl border bg-paper">
          <div className="grid min-w-[720px] grid-cols-7 border-b bg-[var(--mist)] text-center text-xs font-medium text-slate-600">
            {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((day) => (
              <div key={day} className="px-2 py-2">
                {day}
              </div>
            ))}
          </div>
          <div className="grid min-w-[720px] grid-cols-7">
            {days.map((day) => {
              const inMonth = day.getUTCMonth() === monthStart.getUTCMonth();
              const dayKey = isoDate(day);
              const dayRows = rows.filter((row) =>
                coversDay(row.startDate, row.endDate, dayKey),
              );
              return (
                <div
                  key={dayKey}
                  className={`min-h-28 border-b border-r p-2 ${inMonth ? "bg-paper" : "bg-[var(--mist)]/60"}`}
                >
                  <div
                    className={`text-xs tabular-nums ${inMonth ? "text-slate-700" : "text-slate-600"}`}
                  >
                    {day.getUTCDate()}
                  </div>
                  <ul className="mt-1 space-y-1">
                    {dayRows.slice(0, 3).map((row) => (
                      <li key={row.id}>
                        <Link
                          to={`/engagements/${encodeURIComponent(row.id)}`}
                          className="block truncate rounded border bg-[var(--harbour-50)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--harbour-700)] hover:underline"
                        >
                          {row.name}
                        </Link>
                      </li>
                    ))}
                    {dayRows.length > 3 ? (
                      <li className="text-[10px] text-slate-500">
                        +{dayRows.length - 3} more
                      </li>
                    ) : null}
                  </ul>
                </div>
              );
            })}
          </div>
        </div>

        <section className="rounded-xl border bg-paper">
          <div className="border-b px-4 py-3">
            <h3 className="text-sm font-semibold">Recurrence</h3>
            <p className="mt-1 text-xs text-slate-500">
              Set weekly, monthly, quarterly, or yearly cadence. Create the next
              occurrence as a proposed engagement with shifted dates. It starts
              with the current assets, team, and scope, which needs approval
              again.
            </p>
          </div>
          <ul className="divide-y">
            {rows.map((row) => {
              const readOnly =
                Boolean(row.archived) ||
                row.status === "archived" ||
                row.status === "cancelled";
              const editDisabled = readOnly || row.canEdit === false;
              const missingDates = !row.startDate || !row.endDate;
              const canCreateNext = Boolean(row.recurrence) && !missingDates;
              return (
                <li
                  key={row.id}
                  className={cn(
                    "grid gap-3 p-4 lg:items-end",
                    canCreateOccurrence
                      ? "lg:grid-cols-[minmax(0,1.4fr)_1fr_auto]"
                      : "lg:grid-cols-[minmax(0,1.4fr)_1fr]",
                  )}
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        to={`/engagements/${encodeURIComponent(row.id)}`}
                        className="text-sm font-medium hover:underline"
                      >
                        {row.name}
                      </Link>
                      {readOnly ? (
                        <StatusPill tone="neutral">
                          {row.status === "cancelled"
                            ? "cancelled"
                            : "archived"}
                        </StatusPill>
                      ) : null}
                    </div>
                    <p className="mt-1 text-xs text-slate-500">
                      {row.clientName} · {formatDate(row.startDate)} →{" "}
                      {formatDate(row.endDate)} ·{" "}
                      {row.status.replaceAll("_", " ")}
                    </p>
                    {row.recurrence && missingDates ? (
                      <p className="mt-1 text-xs text-amber-700">
                        Set start and end dates on the engagement to create the
                        next occurrence.
                      </p>
                    ) : null}
                  </div>
                  <ActionForm
                    key={`${row.id}-${row.recurrence ?? ""}`}
                    path={`${P}/set-engagement-recurrence`}
                    reset={false}
                    className="flex flex-wrap items-end gap-2"
                  >
                    <input type="hidden" name="engagementId" value={row.id} />
                    <label className="min-w-[160px] flex-1">
                      <span className="mb-1 block text-xs text-slate-600">
                        Recurrence
                      </span>
                      <select
                        className={scheduleField}
                        name="recurrence"
                        defaultValue={row.recurrence ?? ""}
                        disabled={editDisabled}
                      >
                        <option value="">None</option>
                        <option value="weekly">Weekly</option>
                        <option value="monthly">Monthly</option>
                        <option value="quarterly">Quarterly</option>
                        <option value="yearly">Yearly</option>
                      </select>
                    </label>
                    <Button
                      type="submit"
                      variant="secondary"
                      disabled={editDisabled}
                    >
                      Save
                    </Button>
                  </ActionForm>
                  {canCreateOccurrence ? (
                    <ActionForm
                      path={`${P}/create-next-occurrence`}
                      className="flex flex-wrap items-center gap-3"
                    >
                      <input type="hidden" name="engagementId" value={row.id} />
                      <label className="flex items-center gap-1.5 text-xs text-slate-600">
                        <input
                          type="checkbox"
                          name="carryOverFindings"
                          disabled={!canCreateNext}
                        />
                        Carry over open findings
                      </label>
                      <Button
                        type="submit"
                        variant="secondary"
                        disabled={!canCreateNext}
                        title={
                          !row.recurrence
                            ? "Set a recurrence cadence first"
                            : missingDates
                              ? "Set start and end dates on the engagement first"
                              : undefined
                        }
                      >
                        Create next
                      </Button>
                    </ActionForm>
                  ) : null}
                </li>
              );
            })}
          </ul>
          {!rows.length ? (
            <p className="px-4 py-10 text-center text-sm text-slate-500">
              No engagements to schedule.
            </p>
          ) : null}
        </section>
      </div>
    </>
  );
}

// ---- Programs ------------------------------------------------------------

type ProgramsData = {
  programs: Array<{
    id: string;
    name: string;
    year: number | null;
    clientId?: string;
    clientName: string;
    engagementCount: number;
    findingCount: number;
  }>;
  clients: Array<{ id: string; name: string }>;
  engagements: Array<{
    id: string;
    name: string;
    programId: string | null;
    clientId?: string;
    clientName: string;
    archived?: boolean;
    canEdit?: boolean;
  }>;
  canManage?: boolean;
};

const wideField =
  "h-10 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";

function SmallLabel({
  text,
  children,
  className,
}: {
  text: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={className ?? "block"}>
      <span className="mb-1.5 block text-xs font-medium text-slate-600">
        {text}
      </span>
      {children}
    </label>
  );
}

export function ProgramsPage() {
  usePageTitle(null);
  const [query, setQuery] = useState("");
  const [clientFilter, setClientFilter] = useState("");
  const [editingProgramId, setEditingProgramId] = useState<string | null>(null);
  const data = usePageData<ProgramsData>(`${P}/programs`);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const { programs, clients, engagements } = data.data;
  const canManage = data.data.canManage ?? true;
  const programNames = new Map(
    programs.map((program) => [program.id, program.name]),
  );
  const needle = query.trim().toLowerCase();
  const hasFilter = Boolean(needle || clientFilter);
  const filteredPrograms = hasFilter
    ? programs.filter((program) => {
        if (clientFilter && program.clientId !== clientFilter) return false;
        if (!needle) return true;
        return `${program.name} ${program.clientName} ${program.year ?? ""}`
          .toLowerCase()
          .includes(needle);
      })
    : programs;
  const filteredEngagements = hasFilter
    ? engagements.filter((engagement) => {
        if (clientFilter && engagement.clientId !== clientFilter) return false;
        if (!needle) return true;
        const assignedProgram = engagement.programId
          ? (programNames.get(engagement.programId) ?? "")
          : "";
        return `${engagement.name} ${engagement.clientName} ${assignedProgram}`
          .toLowerCase()
          .includes(needle);
      })
    : engagements;
  return (
    <>
      <PageHeader
        title="Programs"
        description="Group engagements by client and year, then roll up finding volume."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        {canManage ? (
          <details
            className="rounded-xl border bg-paper"
            open={!programs.length}
          >
            <summary className="flex cursor-pointer list-none items-center gap-2 p-5 font-semibold">
              <Plus className="size-4" /> Create program
            </summary>
            <ActionForm
              path={`${P}/create-program`}
              reset
              className="grid gap-4 border-t p-5 md:grid-cols-3"
            >
              <SmallLabel text="Client">
                <select className={wideField} name="clientId" required>
                  <option value="">Select client</option>
                  {clients.map((client) => (
                    <option key={client.id} value={client.id}>
                      {client.name}
                    </option>
                  ))}
                </select>
              </SmallLabel>
              <SmallLabel text="Name">
                <input
                  className={wideField}
                  name="name"
                  required
                  maxLength={160}
                />
              </SmallLabel>
              <SmallLabel text="Year">
                <input
                  className={wideField}
                  name="year"
                  type="number"
                  min={2000}
                  max={2100}
                  placeholder={String(new Date().getFullYear())}
                />
              </SmallLabel>
              <div className="md:col-span-3">
                <Button type="submit">Create program</Button>
              </div>
            </ActionForm>
          </details>
        ) : null}

        {programs.length || engagements.length ? (
          <section
            aria-label="Portfolio filters"
            className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
          >
            <div className="min-w-52 flex-1">
              <label
                htmlFor="portfolio-search-filter"
                className="mb-1.5 block text-xs font-medium text-slate-600"
              >
                Search portfolio
              </label>
              <input
                id="portfolio-search-filter"
                type="search"
                className={wideField}
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Program, engagement, or client"
              />
            </div>
            {clients.length ? (
              <div className="w-full sm:w-56">
                <label
                  htmlFor="portfolio-account-filter"
                  className="mb-1.5 block text-xs font-medium text-slate-600"
                >
                  Account filter
                </label>
                <select
                  id="portfolio-account-filter"
                  className={wideField}
                  value={clientFilter}
                  onChange={(event) => setClientFilter(event.target.value)}
                >
                  <option value="">All accounts</option>
                  {clients.map((client) => (
                    <option key={client.id} value={client.id}>
                      {client.name}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
            {hasFilter ? (
              <>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setQuery("");
                    setClientFilter("");
                  }}
                >
                  Reset
                </Button>
                <p className="w-full text-xs text-slate-500" role="status">
                  Showing {filteredPrograms.length} of {programs.length}{" "}
                  programs and {filteredEngagements.length} of{" "}
                  {engagements.length} engagements
                </p>
              </>
            ) : null}
          </section>
        ) : null}

        <div className="overflow-hidden rounded-xl border bg-paper">
          {filteredPrograms.length ? (
            <ul className="divide-y">
              {filteredPrograms.map((program) => (
                <li key={program.id} className="p-4">
                  {canManage && editingProgramId === program.id ? (
                    <ActionForm
                      path={`${P}/update-program`}
                      reset={false}
                      onDone={() => setEditingProgramId(null)}
                      className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_140px_auto] sm:items-end"
                    >
                      <input
                        type="hidden"
                        name="programId"
                        value={program.id}
                      />
                      <SmallLabel text="Program name">
                        <input
                          className={wideField}
                          name="name"
                          required
                          minLength={2}
                          maxLength={160}
                          defaultValue={program.name}
                        />
                      </SmallLabel>
                      <SmallLabel text="Program year">
                        <input
                          className={wideField}
                          name="year"
                          type="number"
                          min={2000}
                          max={2100}
                          defaultValue={program.year ?? ""}
                        />
                      </SmallLabel>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button type="submit" size="sm">
                          Save program
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          onClick={() => setEditingProgramId(null)}
                        >
                          Cancel
                        </Button>
                      </div>
                    </ActionForm>
                  ) : (
                    <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_120px_120px_auto] sm:items-center">
                      <div className="flex min-w-0 gap-3">
                        <span className="grid size-9 shrink-0 place-items-center rounded-md bg-muted text-slate-500">
                          <FolderKanban className="size-4" />
                        </span>
                        <div className="min-w-0">
                          <p className="truncate text-sm font-medium">
                            {program.name}
                          </p>
                          <p className="mt-1 text-xs text-slate-500">
                            {program.clientName}
                            {program.year ? ` · ${program.year}` : ""}
                          </p>
                        </div>
                      </div>
                      <span className="text-sm tabular-nums text-slate-600">
                        {program.engagementCount} engagements
                      </span>
                      <span className="text-sm tabular-nums text-slate-600">
                        {program.findingCount} findings
                      </span>
                      {canManage ? (
                        <div className="flex flex-wrap items-center gap-2 sm:justify-end">
                          <Button
                            type="button"
                            size="sm"
                            variant="secondary"
                            aria-label={`Edit ${program.name}`}
                            onClick={() => setEditingProgramId(program.id)}
                          >
                            Edit
                          </Button>
                          <ActionForm
                            path={`${P}/delete-program`}
                            reset={false}
                          >
                            <input
                              type="hidden"
                              name="programId"
                              value={program.id}
                            />
                            <ConfirmButton
                              title="Remove program?"
                              description={`Removing ${program.name} unassigns any active engagements currently linked to it. Engagements and findings are not deleted.`}
                              confirmLabel="Remove program"
                              aria-label={`Remove ${program.name}`}
                            >
                              Remove
                            </ConfirmButton>
                          </ActionForm>
                        </div>
                      ) : null}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <div className="px-5 py-16 text-center">
              <FolderKanban className="mx-auto size-7 text-slate-400" />
              <h2 className="mt-3 text-sm font-semibold">
                {hasFilter ? "No matching programs" : "No programs yet"}
              </h2>
              <p className="mx-auto mt-1 max-w-md text-sm text-slate-500">
                {hasFilter
                  ? "Adjust or reset the active filter to see other programs."
                  : "Create a program to group recurring or related engagements."}
              </p>
            </div>
          )}
        </div>

        <section className="rounded-xl border bg-paper">
          <div className="border-b px-4 py-3">
            <h2 className="text-sm font-semibold">Assign engagement</h2>
            <p className="mt-1 text-xs text-slate-500">
              Link an engagement to a program for roll-up analytics.
            </p>
          </div>
          <ul className="divide-y">
            {filteredEngagements.map((engagement) => {
              const eligiblePrograms = engagement.clientId
                ? programs.filter(
                    (program) =>
                      !program.clientId ||
                      program.clientId === engagement.clientId ||
                      program.id === engagement.programId,
                  )
                : programs;
              const disabled =
                Boolean(engagement.archived) ||
                engagement.canEdit === false ||
                (!eligiblePrograms.length && !engagement.programId);
              return (
                <li
                  key={engagement.id}
                  className="grid gap-3 p-4 md:grid-cols-[minmax(0,1fr)_220px_auto] md:items-end"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        to={`/engagements/${encodeURIComponent(engagement.id)}`}
                        className="text-sm font-medium hover:underline"
                      >
                        {engagement.name}
                      </Link>
                      {engagement.archived ? (
                        <StatusPill tone="neutral">archived</StatusPill>
                      ) : null}
                    </div>
                    <p className="mt-1 text-xs text-slate-500">
                      {engagement.clientName}
                    </p>
                  </div>
                  <ActionForm
                    key={`${engagement.id}-${engagement.programId ?? ""}`}
                    path={`${P}/assign-engagement-program`}
                    reset={false}
                    className="contents"
                  >
                    <input
                      type="hidden"
                      name="engagementId"
                      value={engagement.id}
                    />
                    <label className="block">
                      <span className="mb-1 block text-xs text-slate-600">
                        Program
                      </span>
                      <select
                        className={wideField}
                        name="programId"
                        defaultValue={engagement.programId ?? ""}
                        disabled={disabled}
                      >
                        <option value="">
                          {!eligiblePrograms.length && !engagement.programId
                            ? "No programs for this client"
                            : "Unassigned"}
                        </option>
                        {eligiblePrograms.map((program) => (
                          <option key={program.id} value={program.id}>
                            {program.name}
                            {program.year ? ` (${program.year})` : ""}
                          </option>
                        ))}
                      </select>
                    </label>
                    <Button
                      type="submit"
                      variant="secondary"
                      disabled={disabled}
                    >
                      Save
                    </Button>
                  </ActionForm>
                </li>
              );
            })}
          </ul>
          {!filteredEngagements.length ? (
            <p className="px-4 py-10 text-center text-sm text-slate-500">
              {hasFilter
                ? "No engagements match the active filter."
                : "No engagements available."}
            </p>
          ) : null}
        </section>
      </div>
    </>
  );
}

// ---- Opportunities -------------------------------------------------------

const stages = ["lead", "scoped", "proposal", "won", "lost"] as const;

function stageTone(stage: string) {
  if (stage === "won") return "success" as const;
  if (stage === "lost") return "danger" as const;
  if (stage === "proposal" || stage === "scoped") return "info" as const;
  return "neutral" as const;
}

type OpportunitiesData = {
  rows: Array<{
    id: string;
    name: string;
    stage: string;
    value: string | null;
    sowTemplate: string | null;
    clientId?: string | null;
    clientName: string | null;
  }>;
  clients: Array<{ id: string; name: string }>;
  canManage?: boolean;
};

function convertOpportunityHref(row: OpportunitiesData["rows"][number]) {
  const params = new URLSearchParams();
  if (row.clientId) params.set("clientId", row.clientId);
  if (row.name.trim()) params.set("name", row.name.trim());
  const suffix = params.toString();
  return suffix ? `/engagements/new?${suffix}` : "/engagements/new";
}

export function OpportunitiesPage() {
  usePageTitle(null);
  const [query, setQuery] = useState("");
  const [stageFilter, setStageFilter] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const data = usePageData<OpportunitiesData>(`${P}/opportunities`);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const { rows, clients, canManage = true } = data.data;
  const normalisedQuery = query.trim().toLowerCase();
  const filteredRows = rows.filter((row) => {
    if (row.id === editingId) return true;
    if (stageFilter && row.stage !== stageFilter) return false;
    if (!normalisedQuery) return true;
    return `${row.name} ${row.clientName ?? ""} ${row.value ?? ""} ${row.sowTemplate ?? ""}`
      .toLowerCase()
      .includes(normalisedQuery);
  });
  const hasFilter = normalisedQuery !== "" || stageFilter !== "";

  return (
    <>
      <PageHeader
        title="Opportunities"
        description="Pre-sales pipeline and statement-of-work drafts."
      />
      <div className="space-y-6 px-4 py-6 sm:px-6">
        {canManage ? (
          <details className="rounded-xl border bg-paper" open={!rows.length}>
            <summary className="flex cursor-pointer list-none items-center gap-2 p-5 font-semibold">
              <Plus className="size-4" /> Create opportunity
            </summary>
            <ActionForm
              path={`${P}/create-opportunity`}
              reset
              className="grid gap-4 border-t p-5 md:grid-cols-2"
            >
              <SmallLabel text="Name">
                <input
                  className={wideField}
                  name="name"
                  required
                  maxLength={160}
                />
              </SmallLabel>
              <SmallLabel text="Client">
                <select className={wideField} name="clientId">
                  <option value="">No client yet</option>
                  {clients.map((client) => (
                    <option key={client.id} value={client.id}>
                      {client.name}
                    </option>
                  ))}
                </select>
              </SmallLabel>
              <SmallLabel text="Stage">
                <select className={wideField} name="stage" defaultValue="lead">
                  {stages.map((stage) => (
                    <option key={stage} value={stage}>
                      {stage}
                    </option>
                  ))}
                </select>
              </SmallLabel>
              <SmallLabel text="Value">
                <input
                  className={wideField}
                  name="value"
                  placeholder="e.g. 45000"
                  maxLength={80}
                />
              </SmallLabel>
              <SmallLabel text="SoW template" className="block md:col-span-2">
                <textarea
                  className={`${wideField} min-h-24 py-2`}
                  name="sowTemplate"
                  rows={6}
                  placeholder="Paste or draft the statement of work"
                />
              </SmallLabel>
              <div className="md:col-span-2">
                <Button type="submit">Create opportunity</Button>
              </div>
            </ActionForm>
          </details>
        ) : null}

        {rows.length ? (
          <section
            aria-label="Filter opportunities"
            className="flex flex-wrap items-end gap-3 rounded-xl border bg-paper p-4"
          >
            <SmallLabel
              text="Search opportunities"
              className="block min-w-52 flex-1"
            >
              <input
                type="search"
                className={wideField}
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Name, client, or SoW"
              />
            </SmallLabel>
            <SmallLabel text="Filter stage" className="block w-full sm:w-44">
              <select
                className={wideField}
                value={stageFilter}
                onChange={(event) => setStageFilter(event.target.value)}
              >
                <option value="">All stages</option>
                {stages.map((stage) => (
                  <option key={stage} value={stage}>
                    {stage}
                  </option>
                ))}
              </select>
            </SmallLabel>
            {hasFilter ? (
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setQuery("");
                  setStageFilter("");
                }}
              >
                Reset
              </Button>
            ) : null}
            <p
              role="status"
              className="ml-auto self-center text-xs text-slate-500"
            >
              {hasFilter
                ? `Showing ${filteredRows.length} of ${rows.length} opportunities`
                : `${rows.length} ${rows.length === 1 ? "opportunity" : "opportunities"}`}
            </p>
          </section>
        ) : null}

        <div className="overflow-hidden rounded-xl border bg-paper">
          {filteredRows.length ? (
            <ul className="divide-y">
              {filteredRows.map((row) => (
                <li
                  key={row.id}
                  className="grid gap-3 p-4 lg:grid-cols-[minmax(0,1fr)_100px_110px_auto] lg:items-start"
                >
                  <div className="flex gap-3">
                    <span className="grid size-9 shrink-0 place-items-center rounded-md bg-muted text-slate-500">
                      <BriefcaseBusiness className="size-4" />
                    </span>
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{row.name}</p>
                      <p className="mt-1 text-xs text-slate-500">
                        {row.clientName ?? "No client"}
                      </p>
                      {row.sowTemplate ? (
                        <p className="mt-2 line-clamp-3 whitespace-pre-wrap text-xs text-slate-600">
                          {row.sowTemplate}
                        </p>
                      ) : null}
                    </div>
                  </div>
                  <StatusPill tone={stageTone(row.stage)}>
                    {row.stage}
                  </StatusPill>
                  <span className="text-sm tabular-nums text-slate-600">
                    {row.value ?? "Not set"}
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    {canManage && row.stage === "won" ? (
                      <Button asChild size="sm" variant="secondary">
                        <Link to={convertOpportunityHref(row)}>
                          <Plus className="size-3.5" aria-hidden="true" />
                          Create engagement
                        </Link>
                      </Button>
                    ) : null}
                    {canManage ? (
                      <>
                        <ActionForm
                          key={`${row.id}-${row.stage}`}
                          path={`${P}/update-opportunity-stage`}
                          reset={false}
                          className="flex items-center gap-2"
                        >
                          <input
                            type="hidden"
                            name="opportunityId"
                            value={row.id}
                          />
                          <select
                            aria-label={`Stage for ${row.name}`}
                            className={taskField}
                            name="stage"
                            defaultValue={row.stage}
                          >
                            {stages.map((stage) => (
                              <option key={stage} value={stage}>
                                {stage}
                              </option>
                            ))}
                          </select>
                          <Button type="submit" size="sm" variant="secondary">
                            Update
                          </Button>
                        </ActionForm>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          aria-label={`Edit ${row.name}`}
                          aria-expanded={editingId === row.id}
                          onClick={() =>
                            setEditingId(editingId === row.id ? null : row.id)
                          }
                        >
                          {editingId === row.id ? "Close" : "Edit"}
                        </Button>
                        <ActionForm
                          path={`${P}/delete-opportunity`}
                          reset={false}
                        >
                          <input
                            type="hidden"
                            name="opportunityId"
                            value={row.id}
                          />
                          <ConfirmButton
                            title="Remove opportunity?"
                            description={`Removing "${row.name}" archives it from the pre-sales pipeline.`}
                            confirmLabel="Remove opportunity"
                            aria-label={`Remove ${row.name}`}
                          >
                            Remove
                          </ConfirmButton>
                        </ActionForm>
                      </>
                    ) : null}
                  </div>
                  {canManage && editingId === row.id ? (
                    <ActionForm
                      path={`${P}/update-opportunity`}
                      reset={false}
                      onDone={() => setEditingId(null)}
                      aria-label={`Edit ${row.name}`}
                      className="grid gap-3 rounded-lg border bg-[var(--mist)] p-4 sm:grid-cols-3 lg:col-span-4"
                    >
                      <input
                        type="hidden"
                        name="opportunityId"
                        value={row.id}
                      />
                      <label className="text-xs font-medium text-slate-600">
                        Name
                        <input
                          className={`${wideField} mt-1`}
                          name="name"
                          minLength={2}
                          maxLength={160}
                          defaultValue={row.name}
                          required
                        />
                      </label>
                      <label className="text-xs font-medium text-slate-600">
                        Client
                        <select
                          className={`${wideField} mt-1`}
                          name="clientId"
                          defaultValue={row.clientId ?? ""}
                        >
                          <option value="">No client</option>
                          {row.clientId &&
                          !clients.some((item) => item.id === row.clientId) ? (
                            <option value={row.clientId}>
                              {row.clientName ?? "Current client"}
                            </option>
                          ) : null}
                          {clients.map((item) => (
                            <option key={item.id} value={item.id}>
                              {item.name}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="text-xs font-medium text-slate-600">
                        Value
                        <input
                          className={`${wideField} mt-1`}
                          name="value"
                          maxLength={80}
                          defaultValue={row.value ?? ""}
                        />
                      </label>
                      <label className="text-xs font-medium text-slate-600 sm:col-span-3">
                        Statement of work
                        <textarea
                          className="mt-1 w-full rounded-md border bg-paper p-3 text-sm"
                          name="sowTemplate"
                          rows={8}
                          maxLength={20000}
                          defaultValue={row.sowTemplate ?? ""}
                        />
                      </label>
                      <Button type="submit" size="sm" className="sm:w-fit">
                        Save changes
                      </Button>
                    </ActionForm>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : rows.length ? (
            <div className="px-5 py-12 text-center text-sm text-slate-500">
              No opportunities match the active filter.
            </div>
          ) : (
            <div className="px-5 py-16 text-center">
              <BriefcaseBusiness className="mx-auto size-7 text-slate-400" />
              <h2 className="mt-3 text-sm font-semibold">No opportunities</h2>
              <p className="mx-auto mt-1 max-w-md text-sm text-slate-500">
                Capture leads and draft SoW language before scoping work.
              </p>
            </div>
          )}
        </div>
      </div>
    </>
  );
}

// ---- Runbooks ------------------------------------------------------------

const rbField =
  "min-h-11 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";
const rbArea = `${rbField} py-2`;

function RbField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="space-y-1 text-sm font-medium">
      <span>{label}</span>
      {children}
    </label>
  );
}

const MAX_RUNBOOK_STEPS = 50;

function RunbookForm({
  template,
  onDone,
}: {
  template?: RunbookTemplate;
  onDone?: () => void;
}) {
  // A key is the step's number in the template, or a later one for new steps.
  const [stepKeys, setStepKeys] = useState<number[]>(() =>
    template ? template.steps.map((_, index) => index + 1) : [1, 2, 3],
  );
  const nextStepKey = useRef(stepKeys.length + 1);
  return (
    <ActionForm
      path={`${P}/${template ? "revise" : "create"}-runbook-template`}
      reset={!template}
      onDone={onDone}
      aria-label={template ? `Edit ${template.name}` : undefined}
      className="space-y-5 border-t p-5"
    >
      {template ? (
        <input type="hidden" name="templateId" value={template.id} />
      ) : null}
      <div className="grid gap-4 lg:grid-cols-2">
        <RbField label="Name">
          <input
            className={rbField}
            name="name"
            required
            maxLength={160}
            defaultValue={template?.name}
            readOnly={template?.status === "published"}
          />
        </RbField>
        <RbField label="Assessment types">
          <input
            className={rbField}
            name="assessmentTypes"
            placeholder="Web application, API, cloud"
            defaultValue={template?.assessmentTypes.join(", ")}
          />
        </RbField>
        <RbField label="Description">
          <textarea
            className={rbArea}
            name="description"
            rows={3}
            defaultValue={template?.description ?? ""}
          />
        </RbField>
        <RbField label="Tags">
          <input
            className={rbField}
            name="tags"
            placeholder="OWASP, external, repeatable"
            defaultValue={template?.tags?.join(", ")}
          />
        </RbField>
      </div>
      <div>
        <h2 className="font-semibold">Procedure steps</h2>
        <p className="mt-1 text-sm text-slate-500">
          Blank rows are ignored. Every saved step needs a title and procedure.
        </p>
        <div className="mt-4 space-y-4">
          {stepKeys.map((stepKey, index) => {
            const position = index + 1;
            const step = template?.steps[stepKey - 1];
            return (
              <section
                key={stepKey}
                className="rounded-lg border bg-[var(--mist)] p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold">Step {position}</h3>
                  {stepKeys.length > 1 ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      aria-label={`Remove step ${position}`}
                      onClick={() =>
                        setStepKeys((prev) =>
                          prev.length > 1
                            ? prev.filter((id) => id !== stepKey)
                            : prev,
                        )
                      }
                    >
                      Remove
                    </Button>
                  ) : null}
                </div>
                <input
                  type="hidden"
                  name="stepRequired"
                  value={step?.required === false ? "false" : "true"}
                />
                <div className="mt-3 grid gap-3 lg:grid-cols-2">
                  <RbField label={`Step ${position} title`}>
                    <input
                      className={rbField}
                      name="stepTitle"
                      defaultValue={step?.title}
                      required={position === 1}
                      maxLength={160}
                    />
                  </RbField>
                  <RbField label={`Step ${position} objective`}>
                    <input
                      className={rbField}
                      name="stepObjective"
                      defaultValue={step?.objective ?? ""}
                    />
                  </RbField>
                  <RbField label={`Step ${position} procedure`}>
                    <textarea
                      className={rbArea}
                      name="stepProcedure"
                      defaultValue={step?.procedure}
                      required={position === 1}
                      rows={3}
                    />
                  </RbField>
                  <RbField label={`Step ${position} expected evidence`}>
                    <textarea
                      className={rbArea}
                      name="stepExpectedEvidence"
                      defaultValue={step?.expectedEvidence ?? ""}
                      rows={3}
                    />
                  </RbField>
                </div>
              </section>
            );
          })}
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <Button
            type="button"
            size="sm"
            variant="secondary"
            disabled={stepKeys.length >= MAX_RUNBOOK_STEPS}
            onClick={() => {
              const id = nextStepKey.current++;
              setStepKeys((prev) =>
                prev.length >= MAX_RUNBOOK_STEPS ? prev : [...prev, id],
              );
            }}
          >
            <Plus className="size-4" /> Add step
          </Button>
          <span className="text-xs text-slate-500">
            {stepKeys.length} of {MAX_RUNBOOK_STEPS} steps
          </span>
        </div>
      </div>
      <Button type="submit">
        {!template
          ? "Save draft runbook"
          : template.status === "draft"
            ? "Save changes"
            : "Save as new draft version"}
      </Button>
    </ActionForm>
  );
}

export function RunbooksPage() {
  usePageTitle(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const data = usePageData<{
    templates: RunbookTemplate[];
    canManageTemplates?: boolean;
  }>(`${P}/runbooks`);
  if (data.isPending) return <Loading />;
  if (data.isError) return <LoadError error={data.error} />;
  const templates = data.data.templates;
  const canManageTemplates = data.data.canManageTemplates ?? true;
  const draftByName = new Map(
    templates
      .filter((template) => template.status === "draft")
      .map((template) => [template.name, template] as const),
  );
  const normalisedQuery = query.trim().toLowerCase();
  const hasFilter = normalisedQuery !== "" || statusFilter !== "";
  const filteredTemplates = hasFilter
    ? templates.filter((template) => {
        if (template.id === editingId) return true;
        if (statusFilter && template.status !== statusFilter) return false;
        if (!normalisedQuery) return true;
        const searchable = [
          template.name,
          template.description ?? "",
          ...template.assessmentTypes,
          ...template.steps.map((step) => step.title),
        ]
          .join(" ")
          .toLowerCase();
        return searchable.includes(normalisedQuery);
      })
    : templates;

  return (
    <>
      <PageHeader
        title="Runbooks"
        description="Standardise repeatable assessment procedures, then snapshot them into live engagements."
        breadcrumbs={[{ label: "Runbooks" }]}
      />
      <div className="space-y-6 p-4 sm:p-6 lg:p-8">
        {canManageTemplates ? (
          <details
            className="rounded-xl border bg-paper"
            open={!templates.length}
          >
            <summary className="flex cursor-pointer list-none items-center gap-2 p-5 font-semibold">
              <Plus className="size-4" /> Create runbook template
            </summary>
            <RunbookForm />
          </details>
        ) : null}

        <section className="rounded-xl border bg-paper">
          <div className="border-b p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="font-semibold">Procedure library</h2>
                <p className="mt-1 text-sm text-slate-500">
                  Published versions are immutable snapshots when applied to an
                  engagement.
                </p>
              </div>
              {templates.length ? (
                <p role="status" className="text-xs text-slate-500">
                  {hasFilter
                    ? `Showing ${filteredTemplates.length} of ${templates.length} ${templates.length === 1 ? "runbook" : "runbooks"}`
                    : `${templates.length} ${templates.length === 1 ? "runbook" : "runbooks"}`}
                </p>
              ) : null}
            </div>
            {templates.length ? (
              <div className="mt-4 flex flex-wrap items-end gap-3">
                <SmallLabel
                  text="Search runbooks"
                  className="block min-w-52 flex-1"
                >
                  <input
                    type="search"
                    className={wideField}
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    placeholder="Name, assessment type, or step"
                  />
                </SmallLabel>
                <SmallLabel
                  text="Filter status"
                  className="block w-full sm:w-44"
                >
                  <select
                    className={wideField}
                    value={statusFilter}
                    onChange={(event) => setStatusFilter(event.target.value)}
                  >
                    <option value="">All statuses</option>
                    <option value="draft">draft</option>
                    <option value="published">published</option>
                  </select>
                </SmallLabel>
                {hasFilter ? (
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => {
                      setQuery("");
                      setStatusFilter("");
                    }}
                  >
                    Reset
                  </Button>
                ) : null}
              </div>
            ) : null}
          </div>
          {filteredTemplates.length ? (
            <div className="divide-y">
              {filteredTemplates.map((template) => {
                const existingDraft =
                  template.status === "published"
                    ? draftByName.get(template.name)
                    : undefined;
                return (
                  <article key={template.id} className="p-5">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <ClipboardList className="size-4 text-slate-400" />
                          <h3 className="font-semibold">{template.name}</h3>
                          <StatusPill
                            tone={
                              template.status === "published"
                                ? "success"
                                : "neutral"
                            }
                          >
                            {template.status}
                          </StatusPill>
                        </div>
                        <p className="mt-2 max-w-3xl text-sm text-slate-600">
                          {template.description || "No description supplied."}
                        </p>
                        <p className="mt-2 text-xs text-slate-500">
                          Version {template.version} · {template.steps.length}{" "}
                          steps
                          {template.assessmentTypes.length
                            ? ` · ${template.assessmentTypes.join(", ")}`
                            : ""}
                        </p>
                      </div>
                      {canManageTemplates ? (
                        <div className="flex flex-wrap items-center gap-2">
                          {template.status === "draft" ? (
                            <ActionForm path={`${P}/publish-runbook-template`}>
                              <input
                                type="hidden"
                                name="templateId"
                                value={template.id}
                              />
                              <Button
                                type="submit"
                                size="sm"
                                variant="secondary"
                              >
                                Publish
                              </Button>
                            </ActionForm>
                          ) : null}
                          {existingDraft ? (
                            <Button
                              type="button"
                              size="sm"
                              variant="secondary"
                              onClick={() => {
                                setStatusFilter("");
                                setEditingId(existingDraft.id);
                              }}
                            >
                              Edit draft v{existingDraft.version}
                            </Button>
                          ) : (
                            <Button
                              type="button"
                              size="sm"
                              variant="secondary"
                              aria-label={`Edit ${template.name} v${template.version}`}
                              aria-expanded={editingId === template.id}
                              onClick={() =>
                                setEditingId(
                                  editingId === template.id
                                    ? null
                                    : template.id,
                                )
                              }
                            >
                              {editingId === template.id ? "Close" : "Edit"}
                            </Button>
                          )}
                          <ActionForm
                            path={`${P}/archive-runbook-template`}
                            reset={false}
                          >
                            <input
                              type="hidden"
                              name="templateId"
                              value={template.id}
                            />
                            <ConfirmButton
                              title="Archive runbook template?"
                              description={`Archiving ${template.name} (v${template.version}) hides it from the procedure library and stops it from being applied to new engagements. Existing engagement runbooks keep their snapshot.`}
                              confirmLabel="Archive runbook"
                            >
                              Archive
                            </ConfirmButton>
                          </ActionForm>
                        </div>
                      ) : null}
                    </div>
                    {canManageTemplates && editingId === template.id ? (
                      <div className="mt-4 rounded-lg border">
                        {template.status === "published" ? (
                          <p className="px-5 pb-1 pt-5 text-sm text-slate-600">
                            Saving makes a new draft. Version {template.version}{" "}
                            stays in use until you publish that draft, which
                            then replaces it.
                          </p>
                        ) : null}
                        <RunbookForm
                          template={template}
                          onDone={() => setEditingId(null)}
                        />
                      </div>
                    ) : null}
                    <ol className="mt-4 grid gap-2 lg:grid-cols-2">
                      {template.steps.map((step) => (
                        <li
                          key={step.id}
                          className="rounded-md border p-3 text-sm"
                        >
                          <span className="font-medium">
                            {step.position}. {step.title}
                          </span>
                          <p className="mt-1 text-xs text-slate-500">
                            {step.procedure}
                          </p>
                        </li>
                      ))}
                    </ol>
                  </article>
                );
              })}
            </div>
          ) : templates.length ? (
            <p className="p-8 text-center text-sm text-slate-500">
              No runbook templates match the active filter.
            </p>
          ) : (
            <p className="p-8 text-center text-sm text-slate-500">
              No reusable runbooks yet.
            </p>
          )}
        </section>
      </div>
    </>
  );
}
