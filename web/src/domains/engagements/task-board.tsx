// Port of src/components/task-board.tsx.
import {
  DndContext,
  DragOverlay,
  KeyboardSensor,
  MouseSensor,
  TouchSensor,
  closestCorners,
  useDroppable,
  useSensor,
  useSensors,
  type DragEndEvent,
  type DragStartEvent,
} from "@dnd-kit/core";
import {
  SortableContext,
  sortableKeyboardCoordinates,
  useSortable,
  verticalListSortingStrategy,
} from "@dnd-kit/sortable";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, useTransition } from "react";
import { StatusPill } from "@/components/ui/status-pill";
import { action, redirectOnAuthError } from "@/lib/api";
import { cn } from "@/lib/utils";

const columns = ["backlog", "todo", "in_progress", "blocked", "done"] as const;
export const taskStatuses = columns;
export const allTaskStatuses = [...columns, "cancelled"] as const;
type BoardStatus = (typeof columns)[number];

export type BoardTask = {
  id: string;
  title: string;
  description: string | null;
  status: string;
  priority: string;
  dueLabel: string;
  overdue?: boolean;
  assigneeName?: string | null;
  engagementName?: string | null;
  canEdit?: boolean;
};

/** Whether an unfinished task is past its due date. */
export function isOverdue(task: { dueAt: string | null; status: string }) {
  return (
    task.dueAt !== null &&
    task.status !== "done" &&
    task.status !== "cancelled" &&
    new Date(task.dueAt).getTime() < Date.now()
  );
}

export function OverdueLabel() {
  return <span className="font-medium text-red-700">Overdue</span>;
}

function isBoardStatus(value: string): value is BoardStatus {
  return (columns as readonly string[]).includes(value);
}

export function resolveDropStatus(
  tasks: readonly BoardTask[],
  taskId: string,
  overId: string | null,
): BoardStatus | null {
  if (!overId) return null;
  const nextStatus = overId.startsWith("column:")
    ? overId.slice("column:".length)
    : tasks.find((task) => task.id === overId)?.status;
  if (!nextStatus || !isBoardStatus(nextStatus)) return null;
  const current = tasks.find((task) => task.id === taskId);
  if (!current || current.status === nextStatus) return null;
  return nextStatus;
}

export function updateTaskStatus(taskId: string, status: string) {
  return action("/api/app/engagements/update-task-status", { taskId, status });
}

export function TaskBoard({
  tasks,
  columnCounts,
}: {
  tasks: BoardTask[];
  columnCounts?: Record<string, number>;
}) {
  const client = useQueryClient();
  const [activeId, setActiveId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [pending, startTransition] = useTransition();
  const inFlight = useRef(false);
  const sensors = useSensors(
    useSensor(MouseSensor, { activationConstraint: { distance: 6 } }),
    // Press and hold to drag, so a swipe over a card still scrolls the page.
    useSensor(TouchSensor, {
      activationConstraint: { delay: 200, tolerance: 8 },
    }),
    useSensor(KeyboardSensor, {
      coordinateGetter: sortableKeyboardCoordinates,
    }),
  );
  const grouped = useMemo(() => {
    const map = Object.fromEntries(
      columns.map((status) => [status, [] as BoardTask[]]),
    ) as Record<BoardStatus, BoardTask[]>;
    for (const task of tasks)
      if (isBoardStatus(task.status)) map[task.status].push(task);
    return map;
  }, [tasks]);
  const activeTask = tasks.find((task) => task.id === activeId) ?? null;

  function onDragStart(event: DragStartEvent) {
    setActiveId(String(event.active.id));
    setError("");
  }

  function onDragEnd(event: DragEndEvent) {
    setActiveId(null);
    if (inFlight.current) return;
    const taskId = String(event.active.id);
    const overId = event.over ? String(event.over.id) : null;
    const nextStatus = resolveDropStatus(tasks, taskId, overId);
    if (!nextStatus) return;
    inFlight.current = true;
    startTransition(async () => {
      try {
        await updateTaskStatus(taskId, nextStatus);
        await client.invalidateQueries({ queryKey: ["engagements"] });
      } catch (caught) {
        if (redirectOnAuthError(caught)) return;
        setError(
          "Could not update task status. You may lack permission for this task.",
        );
      } finally {
        inFlight.current = false;
      }
    });
  }

  return (
    <DndContext
      id="task-board"
      sensors={sensors}
      collisionDetection={closestCorners}
      onDragStart={onDragStart}
      onDragCancel={() => setActiveId(null)}
      onDragEnd={onDragEnd}
    >
      {error ? (
        <p
          role="alert"
          className="mb-3 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
        >
          {error}
        </p>
      ) : null}
      <div
        className={cn(
          "grid grid-cols-1 gap-4 overflow-x-auto pb-2 md:grid-cols-2 xl:grid-cols-5",
          pending && "opacity-70",
        )}
      >
        {columns.map((status) => (
          <BoardColumn
            key={status}
            status={status}
            tasks={grouped[status]}
            totalCount={columnCounts?.[status]}
          />
        ))}
      </div>
      <DragOverlay>
        {activeTask ? <TaskCard task={activeTask} dragging /> : null}
      </DragOverlay>
    </DndContext>
  );
}

function BoardColumn({
  status,
  tasks,
  totalCount,
}: {
  status: BoardStatus;
  tasks: BoardTask[];
  totalCount?: number;
}) {
  const { setNodeRef, isOver } = useDroppable({ id: `column:${status}` });
  const total = Math.max(tasks.length, totalCount ?? tasks.length);
  const truncated = total > tasks.length;
  return (
    <section
      ref={setNodeRef}
      className={cn(
        "min-h-28 rounded-xl border bg-paper p-3 md:min-h-64",
        isOver && "border-[var(--harbour-500)] bg-[var(--harbour-50)]",
      )}
    >
      <header className="mb-3 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">{titleCase(status)}</h2>
        <span className="text-xs tabular-nums text-slate-500">
          {truncated ? `${tasks.length} of ${total}` : total}
        </span>
      </header>
      <SortableContext
        items={tasks.map((task) => task.id)}
        strategy={verticalListSortingStrategy}
      >
        <ul className="space-y-2">
          {tasks.map((task) => (
            <li key={task.id}>
              <SortableTask task={task} />
            </li>
          ))}
        </ul>
      </SortableContext>
      {truncated ? (
        <p className="mt-3 text-[11px] text-slate-500">
          Showing {tasks.length} of {total}. Filter above to narrow this column.
        </p>
      ) : null}
    </section>
  );
}

function SortableTask({ task }: { task: BoardTask }) {
  const {
    attributes,
    listeners,
    setNodeRef,
    transform,
    transition,
    isDragging,
  } = useSortable({ id: task.id, disabled: task.canEdit === false });
  const style = {
    transform: transform
      ? `translate3d(${transform.x}px, ${transform.y}px, 0)`
      : undefined,
    transition,
  };
  return (
    <div
      ref={setNodeRef}
      style={style}
      className={cn(
        "touch-manipulation select-none [-webkit-touch-callout:none]",
        isDragging && "opacity-40",
      )}
      {...listeners}
      {...attributes}
    >
      <TaskCard task={task} />
    </div>
  );
}

export function priorityTone(priority: string) {
  return priority === "urgent"
    ? ("danger" as const)
    : priority === "high"
      ? ("warning" as const)
      : ("neutral" as const);
}

function TaskCard({
  task,
  dragging = false,
}: {
  task: BoardTask;
  dragging?: boolean;
}) {
  return (
    <article
      className={cn(
        "rounded-lg border bg-[var(--mist)] p-3 text-left shadow-sm",
        dragging && "shadow-lg",
      )}
    >
      <p className="text-sm font-medium">{task.title}</p>
      {task.engagementName ? (
        <p className="mt-0.5 truncate text-[11px] text-slate-500">
          {task.engagementName}
        </p>
      ) : null}
      {task.assigneeName ? (
        <p className="mt-0.5 truncate text-[11px] text-slate-600">
          {task.assigneeName}
        </p>
      ) : null}
      <p className="mt-1 line-clamp-2 text-xs text-slate-600">
        {task.description || "No description"}
      </p>
      <div className="mt-3 flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
        <StatusPill tone={priorityTone(task.priority)}>
          {task.priority}
        </StatusPill>
        <span className="text-[11px] text-slate-600">
          {task.overdue ? (
            <>
              <OverdueLabel /> ·{" "}
            </>
          ) : null}
          <span>{task.dueLabel}</span>
        </span>
      </div>
    </article>
  );
}

export function TaskStatusSelect({
  taskId,
  status,
  statuses,
  disabled = false,
}: {
  taskId: string;
  status: string;
  statuses: readonly string[];
  disabled?: boolean;
}) {
  const client = useQueryClient();
  const [pendingStatus, setPendingStatus] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [pending, startTransition] = useTransition();
  const inFlight = useRef(false);
  useEffect(() => {
    setError("");
  }, [taskId]);
  const value = pendingStatus ?? status;
  return (
    <div className="min-w-0">
      <label className="block min-w-0">
        <span className="sr-only">Status</span>
        <select
          className="h-9 w-full rounded-md border bg-paper px-2.5 text-sm outline-none focus:border-[var(--harbour-500)] disabled:cursor-not-allowed disabled:opacity-60"
          value={value}
          disabled={pending || disabled}
          onChange={(event) => {
            if (inFlight.current) return;
            const nextStatus = event.target.value;
            inFlight.current = true;
            setPendingStatus(nextStatus);
            setError("");
            startTransition(async () => {
              try {
                await updateTaskStatus(taskId, nextStatus);
                await client.invalidateQueries({ queryKey: ["engagements"] });
              } catch (caught) {
                if (redirectOnAuthError(caught)) return;
                setError("Could not update status.");
              } finally {
                inFlight.current = false;
                setPendingStatus(null);
              }
            });
          }}
        >
          {statuses.map((option) => (
            <option key={option} value={option}>
              {option.replaceAll("_", " ")}
            </option>
          ))}
        </select>
      </label>
      {error ? (
        <p role="alert" className="mt-1 text-xs text-red-700">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export function titleCase(value: string) {
  return value
    .replaceAll("_", " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}
