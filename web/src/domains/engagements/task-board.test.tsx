// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { browserNavigation } from "@/lib/api";
import { AttackChain, groupByTechnique } from "./attack-chain";
import {
  resolveDropStatus,
  TaskBoard,
  TaskStatusSelect,
  type BoardTask,
} from "./task-board";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function sampleTasks(): BoardTask[] {
  return [
    {
      id: "task-1",
      title: "Verify scope exclusions",
      description: "Check DNS wildcard exclusions.",
      status: "todo",
      priority: "urgent",
      dueLabel: "10 Aug 2026",
    },
    {
      id: "task-2",
      title: "Review cloud IAM roles",
      description: "",
      status: "in_progress",
      priority: "high",
      dueLabel: "No due date",
    },
    {
      id: "task-3",
      title: "Publish executive report",
      description: null,
      status: "done",
      priority: "normal",
      dueLabel: "18 Aug 2026",
    },
    {
      id: "task-unknown",
      title: "Unknown status card",
      description: "Ignored cleanly",
      status: "archived_status",
      priority: "low",
      dueLabel: "No due date",
    },
  ];
}

function renderWithQuery(node: ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const rendered = render(
    <QueryClientProvider client={client}>{node}</QueryClientProvider>,
  );
  return { ...rendered, client };
}

function makeRect(left: number, top: number, width: number, height: number) {
  return {
    x: left,
    y: top,
    left,
    top,
    width,
    height,
    right: left + width,
    bottom: top + height,
    toJSON() {
      return {};
    },
  } as DOMRect;
}

/**
 * Assign deterministic bounding boxes to the five board columns and their task
 * draggables before mount so @dnd-kit KeyboardSensor + closestCorners resolves
 * cross-column moves in jsdom without mocking @dnd-kit internals.
 */
function mockBoardGeometry() {
  const headings = ["Backlog", "Todo", "In Progress", "Blocked", "Done"];
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(
    function (this: HTMLElement) {
      const section =
        this.tagName === "SECTION" ? this : this.closest("section");
      const heading = section?.querySelector("h2")?.textContent ?? "";
      const colIndex = headings.indexOf(heading);
      if (colIndex === -1) return makeRect(0, 0, 1280, 800);
      const colLeft = colIndex * 240;
      if (this.tagName === "SECTION") return makeRect(colLeft, 0, 200, 400);
      const cards = Array.from(
        section!.querySelectorAll<HTMLElement>('[role="button"]'),
      );
      const rowIndex = cards.indexOf(this);
      if (rowIndex !== -1) {
        return makeRect(colLeft + 10, 40 + rowIndex * 90, 180, 70);
      }
      return makeRect(colLeft, 0, 200, 400);
    },
  );
}

function nextTick() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

describe("TaskBoard", () => {
  it("groups tasks across the five board columns and handles empty descriptions", () => {
    renderWithQuery(<TaskBoard tasks={sampleTasks()} />);

    const columns = [
      ["Backlog", "0"],
      ["Todo", "1"],
      ["In Progress", "1"],
      ["Blocked", "0"],
      ["Done", "1"],
    ] as const;

    for (const [heading, count] of columns) {
      const section = screen
        .getByRole("heading", { name: heading })
        .closest("section")!;
      expect(within(section).getByText(count)).toBeInTheDocument();
    }

    expect(screen.getByText("Verify scope exclusions")).toBeInTheDocument();
    expect(screen.getAllByText("No description")).toHaveLength(2);
    expect(screen.queryByText("Unknown status card")).not.toBeInTheDocument();
  });

  it("resolves column and card drop targets while ignoring no-op or invalid drops", () => {
    const tasks = sampleTasks();
    expect(resolveDropStatus(tasks, "task-1", "column:blocked")).toBe(
      "blocked",
    );
    expect(resolveDropStatus(tasks, "task-2", "task-3")).toBe("done");
    expect(resolveDropStatus(tasks, "task-1", "column:todo")).toBeNull();
    expect(resolveDropStatus(tasks, "task-1", null)).toBeNull();
    expect(resolveDropStatus(tasks, "task-1", "column:invalid")).toBeNull();
    expect(resolveDropStatus(tasks, "missing", "column:done")).toBeNull();
  });

  it("clears DragOverlay on Escape cancel and updates task status via keyboard drag-and-drop", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        posts.push({
          url: String(input),
          body: JSON.parse(String(init?.body ?? "{}")) as Record<
            string,
            unknown
          >,
        });
        return jsonResponse({ ok: true });
      }),
    );

    mockBoardGeometry();
    const { client } = renderWithQuery(<TaskBoard tasks={sampleTasks()} />);
    const invalidateSpy = vi.spyOn(client, "invalidateQueries");

    const todoCard = screen
      .getByText("Verify scope exclusions")
      .closest('[role="button"]') as HTMLElement;

    // Pick up with Space -> DragOverlay duplicates card; Escape cancels cleanly.
    fireEvent.keyDown(todoCard, { key: " ", code: "Space" });
    await waitFor(() =>
      expect(screen.getAllByText("Verify scope exclusions")).toHaveLength(2),
    );
    await nextTick();
    fireEvent.keyDown(document, { key: "Escape", code: "Escape" });
    await waitFor(() =>
      expect(screen.getAllByText("Verify scope exclusions")).toHaveLength(1),
    );
    expect(posts).toHaveLength(0);

    // Pick up with Space, move right onto another column, and drop with Space.
    fireEvent.keyDown(todoCard, { key: " ", code: "Space" });
    await waitFor(() =>
      expect(screen.getAllByText("Verify scope exclusions")).toHaveLength(2),
    );
    await nextTick();
    fireEvent.keyDown(document, { key: "ArrowRight", code: "ArrowRight" });
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toMatch(
        /moved over droppable area column:done/,
      ),
    );
    fireEvent.keyDown(document, { key: " ", code: "Space" });

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: "/api/app/engagements/update-task-status",
      body: { taskId: "task-1", status: "done" },
    });
    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: ["engagements"],
      }),
    );
  });

  it("drags a card on touch after a press and hold, and leaves swipes to scrolling", async () => {
    renderWithQuery(<TaskBoard tasks={sampleTasks()} />);
    const card = screen
      .getByText("Verify scope exclusions")
      .closest('[role="button"]') as HTMLElement;
    const touch = (clientY: number) => ({
      touches: [{ identifier: 1, target: card, clientX: 20, clientY }],
    });
    const wait = (ms: number) =>
      act(() => new Promise((resolve) => setTimeout(resolve, ms)));

    fireEvent.touchStart(card, touch(20));
    fireEvent.touchMove(card, touch(80));
    await wait(300);
    expect(screen.getAllByText("Verify scope exclusions")).toHaveLength(1);
    fireEvent.touchEnd(card);

    fireEvent.touchStart(card, touch(20));
    await wait(300);
    // The drag overlay shows a second copy of the card.
    await waitFor(() =>
      expect(screen.getAllByText("Verify scope exclusions")).toHaveLength(2),
    );
    fireEvent.touchCancel(card);
  });

  it("shows an error alert on 403 drop failure, clears it on next drag, and redirects on 401", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let statusCode = 403;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          {
            error: {
              code:
                statusCode === 401
                  ? "authentication_required"
                  : "permission_denied",
              message: "Denied",
            },
          },
          statusCode,
        ),
      ),
    );

    mockBoardGeometry();
    renderWithQuery(<TaskBoard tasks={sampleTasks()} />);

    const todoCard = screen
      .getByText("Verify scope exclusions")
      .closest('[role="button"]') as HTMLElement;

    fireEvent.keyDown(todoCard, { key: " ", code: "Space" });
    await waitFor(() =>
      expect(screen.getAllByText("Verify scope exclusions")).toHaveLength(2),
    );
    await nextTick();
    fireEvent.keyDown(document, { key: "ArrowRight", code: "ArrowRight" });
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toMatch(
        /moved over droppable area column:done/,
      ),
    );
    fireEvent.keyDown(document, { key: " ", code: "Space" });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not update task status. You may lack permission for this task.",
    );

    // Starting a new drag clears the previous error alert; dropping with 401 redirects.
    statusCode = 401;
    fireEvent.keyDown(todoCard, { key: " ", code: "Space" });
    await waitFor(() =>
      expect(screen.queryByRole("alert")).not.toBeInTheDocument(),
    );
    await nextTick();
    fireEvent.keyDown(document, { key: "ArrowRight", code: "ArrowRight" });
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toMatch(
        /moved over droppable area column:done/,
      ),
    );
    fireEvent.keyDown(document, { key: " ", code: "Space" });

    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(
        expect.stringMatching(/^\/sign-in\?next=/),
      ),
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("TaskStatusSelect", () => {
  it("submits status updates, blocks concurrent updates, and clears stale errors when taskId changes", async () => {
    let release!: () => void;
    let mode: "hold" | "fail" = "hold";
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          if (mode === "fail") {
            resolve(
              jsonResponse(
                { error: { code: "permission_denied", message: "Forbidden" } },
                403,
              ),
            );
            return;
          }
          release = () => resolve(jsonResponse({ ok: true }));
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const { rerender, client } = renderWithQuery(
      <TaskStatusSelect
        taskId="task-1"
        status="todo"
        statuses={["todo", "in_progress", "done"]}
      />,
    );

    const select = screen.getByLabelText("Status") as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "in_progress" } });
    fireEvent.change(select, { target: { value: "done" } });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    release();
    await waitFor(() => expect(select).toBeEnabled());

    mode = "fail";
    fireEvent.change(select, { target: { value: "done" } });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not update status.",
    );

    rerender(
      <QueryClientProvider client={client}>
        <TaskStatusSelect
          taskId="task-2"
          status="todo"
          statuses={["todo", "in_progress", "done"]}
        />
      </QueryClientProvider>,
    );
    await waitFor(() =>
      expect(screen.queryByRole("alert")).not.toBeInTheDocument(),
    );
  });
});

describe("AttackChain", () => {
  it("deduplicates repeated technique IDs per event, trims blanks, and connects multiple techniques with arrows", () => {
    const entries = [
      {
        id: "ev-2",
        phase: "Execution",
        description: "Ran administrative script.",
        occurredAt: "2026-08-02T10:00:00Z",
        attackMappings: ["T1059", "  ", "T1059 "],
      },
      {
        id: "ev-1",
        phase: "Initial access",
        description: "Exploited public API endpoint.",
        occurredAt: "2026-08-01T09:00:00Z",
        attackMappings: ["T1190", " T1190 "],
      },
      {
        id: "ev-3",
        phase: "Lateral movement",
        description: "Reused token on internal service.",
        occurredAt: "2026-08-03T11:00:00Z",
        attackMappings: ["T1190"],
      },
    ];

    const groups = groupByTechnique(entries);
    expect(groups.map((g) => g.techniqueId)).toEqual(["T1190", "T1059"]);
    expect(groups[0]!.entries.map((e) => e.id)).toEqual(["ev-1", "ev-3"]);
    expect(groups[1]!.entries.map((e) => e.id)).toEqual(["ev-2"]);

    const { container } = render(<AttackChain timeline={entries} />);
    const svg = screen.getByRole("img", {
      name: "Attack chain by ATT&CK technique",
    });
    expect(svg.querySelectorAll("rect")).toHaveLength(2);
    expect(svg.querySelectorAll("line")).toHaveLength(1);
    expect(screen.getByText("2 events")).toBeInTheDocument();
    expect(screen.getByText("1 event")).toBeInTheDocument();
    expect(container.querySelectorAll("ol > li")).toHaveLength(2);
  });
});
