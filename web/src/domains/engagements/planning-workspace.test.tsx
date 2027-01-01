// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { EngagementPage } from "./engagement-page";
import {
  OpportunitiesPage,
  ProgramsPage,
  RunbooksPage,
  SchedulePage,
  TasksPage,
} from "./planning";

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

function renderRoutes(
  routes: Array<{ path: string; element: React.ReactNode }>,
  initialEntry: string,
) {
  const router = createMemoryRouter(routes, { initialEntries: [initialEntry] });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

describe("Planning pages", () => {
  it("renders TasksPage saved views without trailing query marks, sanitises newTaskHref, and toggles board view", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          board: false,
          rows: [
            {
              id: "task-1",
              engagementId: "eng-1",
              title: "Confirm external scope",
              description: "Verify DNS exclusions with client",
              status: "todo",
              priority: "urgent",
              assigneeId: null,
              dueAt: null,
            },
          ],
          views: [
            { id: "v-list", name: "Default list", filters: {} },
            { id: "v-board", name: "Board view", filters: { view: "board" } },
          ],
          newTaskHref: "https://evil.example/phish",
          statuses: ["todo", "in_progress", "done"],
          timeZone: "Australia/Sydney",
        }),
      ),
    );

    const router = renderRoutes(
      [{ path: "/tasks", element: <TasksPage /> }],
      "/tasks",
    );

    expect(
      await screen.findByText("Confirm external scope"),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Default list" })).toHaveAttribute(
      "href",
      "/tasks",
    );
    expect(screen.getByRole("link", { name: "Board view" })).toHaveAttribute(
      "href",
      "/tasks?view=board",
    );
    expect(screen.getByRole("link", { name: /New task/ })).toHaveAttribute(
      "href",
      "/engagements",
    );

    fireEvent.click(screen.getByRole("link", { name: "Board" }));
    await waitFor(() =>
      expect(
        router.state.location.pathname + router.state.location.search,
      ).toBe("/tasks?view=board"),
    );
  });

  it("removes a saved task view via delete-view", async () => {
    const posts: Array<{ url: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url: String(input),
            body: JSON.parse(String(init.body)),
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          board: false,
          rows: [],
          views: [
            { id: "v-1", name: "Urgent board", filters: { view: "board" } },
          ],
          newTaskHref: "/engagements",
          statuses: ["todo", "done"],
          timeZone: "UTC",
        });
      }),
    );

    renderRoutes([{ path: "/tasks", element: <TasksPage /> }], "/tasks");
    const removeBtn = await screen.findByRole("button", {
      name: "Remove view Urgent board",
    });
    fireEvent.submit(removeBtn.closest("form")!);
    await waitFor(() =>
      expect(posts).toEqual([
        {
          url: "/api/app/engagements/delete-view",
          body: { viewId: "v-1" },
        },
      ]),
    );
  });

  it("renders TasksPage empty state when no tasks exist", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          board: false,
          rows: [],
          views: [],
          newTaskHref: "/engagements/eng-1?view=tasks",
          statuses: ["todo", "done"],
          timeZone: "UTC",
        }),
      ),
    );

    renderRoutes([{ path: "/tasks", element: <TasksPage /> }], "/tasks");

    expect(await screen.findByText("No open tasks.")).toBeInTheDocument();
    expect(screen.getByText("No saved views yet.")).toBeInTheDocument();
  });

  it("filters and paginates TasksPage list view, shows engagement links, and shows board column totals", async () => {
    const requested: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        requested.push(input);
        const url = new URL(input, "http://localhost");
        const isBoard = url.searchParams.get("view") === "board";
        const page = Number(url.searchParams.get("page") || "1");
        if (isBoard) {
          return jsonResponse({
            board: true,
            rows: [
              {
                id: "task-open-1",
                engagementId: "eng-1",
                engagementName: "Northstar portal",
                title: "Verify session timeout",
                description: "Check idle expiry",
                status: "todo",
                priority: "high",
                assigneeId: null,
                dueAt: null,
              },
              {
                id: "task-done-1",
                engagementId: "eng-1",
                engagementName: "Northstar portal",
                title: "Completed kickoff",
                description: null,
                status: "done",
                priority: "normal",
                assigneeId: null,
                dueAt: null,
              },
            ],
            columnCounts: {
              backlog: 0,
              todo: 1,
              in_progress: 0,
              blocked: 0,
              done: 110,
            },
            columnLimit: 25,
            views: [],
            newTaskHref: "/engagements/eng-1?view=tasks",
            statuses: ["backlog", "todo", "in_progress", "blocked", "done"],
            priorities: ["low", "normal", "high", "urgent"],
            timeZone: "Australia/Sydney",
          });
        }
        return jsonResponse({
          board: false,
          rows: [
            {
              id: `task-p${page}`,
              engagementId: "eng-1",
              engagementName: "Northstar portal",
              title: `Retest finding page ${page}`,
              description: "Verify fix on staging",
              status: "in_progress",
              priority: "high",
              assigneeId: null,
              dueAt: null,
            },
          ],
          pagination: { page, pageSize: 25, total: 55 },
          views: [],
          newTaskHref: "/engagements/eng-1?view=tasks",
          statuses: ["backlog", "todo", "in_progress", "blocked", "done"],
          priorities: ["low", "normal", "high", "urgent"],
          timeZone: "Australia/Sydney",
        });
      }),
    );

    const router = renderRoutes(
      [{ path: "/tasks", element: <TasksPage /> }],
      "/tasks?priority=high",
    );

    expect(
      await screen.findByText("Retest finding page 1"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Northstar portal" }),
    ).toHaveAttribute("href", "/engagements/eng-1?view=tasks");
    expect(screen.getByRole("status")).toHaveTextContent("1 to 25 of 55 tasks");
    expect(screen.getByText("Page 1 of 3")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Next" }));
    expect(
      await screen.findByText("Retest finding page 2"),
    ).toBeInTheDocument();
    expect(router.state.location.pathname + router.state.location.search).toBe(
      "/tasks?priority=high&page=2",
    );

    // Switching to Board preserves active priority filter and displays truncated column totals.
    fireEvent.click(screen.getByRole("link", { name: "Board" }));
    expect(
      await screen.findByText("Verify session timeout"),
    ).toBeInTheDocument();
    expect(router.state.location.pathname + router.state.location.search).toBe(
      "/tasks?view=board&priority=high",
    );
    expect(screen.getByText("1 of 110")).toBeInTheDocument();
    expect(
      screen.getByText(
        /Showing 1 of 110\. Filter above to narrow this column\./,
      ),
    ).toBeInTheDocument();
    expect(requested.some((url) => url.includes("priority=high"))).toBe(true);
  });

  it("marks overdue tasks, names the assignee, and filters to my tasks", async () => {
    const requested: string[] = [];
    const task = {
      engagementId: null,
      description: null,
      priority: "normal",
      assigneeId: null,
      assigneeName: null,
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        requested.push(input);
        return jsonResponse({
          board: input.includes("view=board"),
          rows: [
            {
              ...task,
              id: "late",
              title: "Late task",
              status: "todo",
              assigneeId: "u1",
              assigneeName: "Priya Tester",
              dueAt: "2020-01-01T00:00:00.000Z",
            },
            {
              ...task,
              id: "finished",
              title: "Finished task",
              status: "done",
              dueAt: "2020-01-01T00:00:00.000Z",
            },
            {
              ...task,
              id: "future",
              title: "Future task",
              status: "todo",
              dueAt: "2999-01-01T00:00:00.000Z",
            },
          ],
          views: [],
          newTaskHref: "",
          statuses: ["todo", "done"],
          timeZone: "Australia/Sydney",
        });
      }),
    );
    const router = renderRoutes(
      [{ path: "/tasks", element: <TasksPage /> }],
      "/tasks?priority=normal&page=2",
    );
    const late = (await screen.findByText("Late task")).closest("li")!;
    expect(late).toHaveTextContent("Assigned to Priya Tester");
    expect(late).toHaveTextContent("Overdue");
    expect(screen.getAllByText("Overdue")).toHaveLength(1);

    fireEvent.click(screen.getByRole("link", { name: "My tasks" }));
    await waitFor(() => expect(requested.at(-1)).toMatch(/filter=mine/));
    expect(router.state.location.search).toBe("?priority=normal&filter=mine");
    fireEvent.click(await screen.findByRole("link", { name: "Board" }));
    expect(await screen.findByRole("heading", { name: "Todo" })).toBeVisible();
    expect(router.state.location.search).toBe(
      "?view=board&priority=normal&filter=mine",
    );
    expect(screen.getAllByText("Overdue")).toHaveLength(1);
    expect(screen.getByText("Priya Tester")).toBeVisible();
    fireEvent.click(screen.getByRole("link", { name: "My tasks" }));
    expect(router.state.location.search).toBe("?view=board&priority=normal");
  });

  it("renders SchedulePage month navigation, Not set date fallbacks, and recurrence buttons", async () => {
    const calls: Array<{ url: string; method: string; body?: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, method: init?.method ?? "GET", body: init?.body });
        if (init?.method === "POST") {
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          rows: [
            {
              id: "eng-1",
              name: "Quarterly API test",
              status: "scheduled",
              startDate: "2026-08-10",
              endDate: "2026-08-14",
              recurrence: "quarterly",
              clientName: "Northstar Bank",
            },
            {
              id: "eng-2",
              name: "Unscheduled scoping",
              status: "proposed",
              startDate: null,
              endDate: null,
              recurrence: null,
              clientName: "Harbour Health",
            },
            {
              id: "eng-3",
              name: "Dateless recurring test",
              status: "proposed",
              startDate: null,
              endDate: null,
              recurrence: "monthly",
              clientName: "Harbour Health",
            },
            {
              id: "eng-4",
              name: "Archived annual review",
              status: "archived",
              archived: true,
              startDate: "2026-08-01",
              endDate: "2026-08-05",
              recurrence: "quarterly",
              clientName: "Northstar Bank",
            },
          ],
        });
      }),
    );

    renderRoutes(
      [{ path: "/schedule", element: <SchedulePage /> }],
      "/schedule?month=2026-08",
    );

    expect(await screen.findByText("August 2026")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Previous" })).toHaveAttribute(
      "href",
      "/schedule?month=2026-07",
    );
    expect(screen.getByRole("link", { name: "Next" })).toHaveAttribute(
      "href",
      "/schedule?month=2026-09",
    );
    expect(
      screen.getAllByText(/Harbour Health · Not set → Not set · proposed/),
    ).toHaveLength(2);
    expect(
      screen.getByText(
        "Set start and end dates on the engagement to create the next occurrence.",
      ),
    ).toBeInTheDocument();

    const createNextButtons = screen.getAllByRole("button", {
      name: "Create next",
    });
    expect(createNextButtons[0]).toBeEnabled();
    expect(createNextButtons[1]).toBeDisabled();
    expect(createNextButtons[2]).toBeDisabled();
    expect(createNextButtons[3]).toBeEnabled();

    const recurrenceSelects = screen.getAllByLabelText("Recurrence");
    const saveButtons = screen.getAllByRole("button", { name: "Save" });
    expect(recurrenceSelects[0]).toBeEnabled();
    expect(saveButtons[0]).toBeEnabled();
    expect(recurrenceSelects[3]).toBeDisabled();
    expect(saveButtons[3]).toBeDisabled();

    const carryBoxes = screen.getAllByLabelText("Carry over open findings");
    expect(carryBoxes[0]).toBeEnabled();
    expect(carryBoxes[1]).toBeDisabled();
    fireEvent.click(carryBoxes[0]);
    fireEvent.submit(createNextButtons[0].closest("form")!);
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.endsWith("/create-next-occurrence") &&
            String(c.body ?? "").includes('"carryOverFindings":"on"'),
        ),
      ).toBe(true),
    );

    cleanup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          canCreateOccurrence: false,
          rows: [
            {
              id: "eng-ro",
              name: "Read-only scheduled engagement",
              status: "scheduled",
              startDate: "2026-08-10",
              endDate: "2026-08-14",
              recurrence: "monthly",
              clientName: "Northstar Bank",
              canEdit: false,
            },
          ],
        }),
      ),
    );
    renderRoutes(
      [{ path: "/schedule", element: <SchedulePage /> }],
      "/schedule?month=2026-08",
    );
    expect(await screen.findByText("August 2026")).toBeInTheDocument();
    expect(screen.getByLabelText("Recurrence")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Create next" })).toBeNull();
  });

  it("renders ProgramsPage roll-up counts, scopes program choices per client, disables archived rows, and submits program creation", async () => {
    const calls: Array<{ url: string; method: string; body?: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, method: init?.method ?? "GET", body: init?.body });
        if (init?.method === "POST") {
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          programs: [
            {
              id: "prog-1",
              name: "FY26 Assurance",
              year: 2026,
              clientId: "client-1",
              clientName: "Northstar Bank",
              engagementCount: 3,
              findingCount: 14,
            },
            {
              id: "prog-2",
              name: "Health Security",
              year: 2026,
              clientId: "client-2",
              clientName: "Harbour Health",
              engagementCount: 1,
              findingCount: 2,
            },
          ],
          clients: [
            { id: "client-1", name: "Northstar Bank" },
            { id: "client-2", name: "Harbour Health" },
          ],
          engagements: [
            {
              id: "eng-1",
              name: "External perimeter",
              programId: "prog-1",
              clientId: "client-1",
              clientName: "Northstar Bank",
            },
            {
              id: "eng-2",
              name: "Legacy audit",
              programId: null,
              clientId: "client-1",
              clientName: "Northstar Bank",
              archived: true,
            },
          ],
        });
      }),
    );

    renderRoutes(
      [{ path: "/programs", element: <ProgramsPage /> }],
      "/programs",
    );

    expect(await screen.findByText("FY26 Assurance")).toBeInTheDocument();
    expect(screen.getByText("3 engagements")).toBeInTheDocument();
    expect(screen.getByText("14 findings")).toBeInTheDocument();
    expect(screen.getByText("archived")).toBeInTheDocument();

    const selects = screen.getAllByLabelText("Program") as HTMLSelectElement[];
    expect(Array.from(selects[0].options).map((o) => o.textContent)).toEqual([
      "Unassigned",
      "FY26 Assurance (2026)",
    ]);
    expect(selects[1]).toBeDisabled();
    const saveButtons = screen.getAllByRole("button", { name: "Save" });
    expect(saveButtons[0]).toBeEnabled();
    expect(saveButtons[1]).toBeDisabled();

    // Filter programs and engagements by account and search without colliding with Create program labels.
    fireEvent.change(screen.getByLabelText("Account filter"), {
      target: { value: "client-2" },
    });
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 2 programs and 0 of 2 engagements",
    );
    expect(screen.queryByText("FY26 Assurance")).toBeNull();
    expect(screen.getByText("Health Security")).toBeInTheDocument();
    expect(
      screen.getByText("No engagements match the active filter."),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("FY26 Assurance")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Search portfolio"), {
      target: { value: "Legacy" },
    });
    expect(screen.getByText("No matching programs")).toBeInTheDocument();
    expect(screen.getByText("Legacy audit")).toBeInTheDocument();
    expect(screen.queryByText("External perimeter")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));

    fireEvent.change(screen.getByLabelText("Client"), {
      target: { value: "client-1" },
    });
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "FY27 Assurance" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Create program" }).closest("form")!,
    );
    await waitFor(() =>
      expect(
        calls.some(
          (c) => c.method === "POST" && c.url.endsWith("/create-program"),
        ),
      ).toBe(true),
    );
  });

  it("edits and removes programs inline and hides management controls when canManage is false", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    let canManage = true;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url,
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          canManage,
          programs: [
            {
              id: "prog-1",
              name: "FY26 Assurance",
              year: 2026,
              clientId: "client-1",
              clientName: "Northstar Bank",
              engagementCount: 2,
              findingCount: 5,
            },
          ],
          clients: [{ id: "client-1", name: "Northstar Bank" }],
          engagements: [],
        });
      }),
    );

    renderRoutes(
      [{ path: "/programs", element: <ProgramsPage /> }],
      "/programs",
    );

    expect(await screen.findByText("FY26 Assurance")).toBeInTheDocument();
    expect(screen.queryByLabelText("Program name")).toBeNull();

    fireEvent.click(
      screen.getByRole("button", { name: "Edit FY26 Assurance" }),
    );
    fireEvent.change(screen.getByLabelText("Program name"), {
      target: { value: "FY27 Assurance" },
    });
    fireEvent.change(screen.getByLabelText("Program year"), {
      target: { value: "2027" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Save program" }).closest("form")!,
    );
    await waitFor(() =>
      expect(posts).toContainEqual({
        url: "/api/app/engagements/update-program",
        body: { programId: "prog-1", name: "FY27 Assurance", year: "2027" },
      }),
    );
    await waitFor(() =>
      expect(screen.queryByLabelText("Program name")).toBeNull(),
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Remove FY26 Assurance" }),
    );
    const removeDialog = await screen.findByRole("dialog", {
      name: "Remove program?",
    });
    fireEvent.click(
      within(removeDialog).getByRole("button", { name: "Remove program" }),
    );
    await waitFor(() =>
      expect(posts).toContainEqual({
        url: "/api/app/engagements/delete-program",
        body: { programId: "prog-1" },
      }),
    );

    cleanup();
    canManage = false;
    renderRoutes(
      [{ path: "/programs", element: <ProgramsPage /> }],
      "/programs",
    );
    expect(await screen.findByText("FY26 Assurance")).toBeInTheDocument();
    expect(screen.queryByText("Create program")).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Edit FY26 Assurance" }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Remove FY26 Assurance" }),
    ).toBeNull();
  });

  it("renders OpportunitiesPage with Not set value fallback, filters, inline stage updates, and RunbooksPage publish action", async () => {
    const oppPosts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          oppPosts.push({
            url,
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true });
        }
        if (url.endsWith("/opportunities")) {
          return jsonResponse({
            rows: [
              {
                id: "opp-1",
                name: "Cloud review",
                stage: "won",
                value: null,
                sowTemplate: "Assess IAM and storage buckets",
                clientId: "c-cloud",
                clientName: null,
              },
              {
                id: "opp-2",
                name: "API pentest",
                stage: "lead",
                value: "32000",
                sowTemplate: "REST endpoints",
                clientName: "Harbour Health",
              },
            ],
            clients: [],
          });
        }
        return jsonResponse({
          templates: [
            {
              id: "rb-draft",
              name: "API auth checklist",
              description: null,
              assessmentTypes: ["API"],
              version: 1,
              status: "draft",
              steps: [
                {
                  id: "s-1",
                  position: 1,
                  title: "Verify JWT validation",
                  procedure: "Test alg none and key confusion.",
                },
              ],
            },
            {
              id: "rb-pub",
              name: "Web baseline",
              description: "Standard OWASP checks",
              assessmentTypes: ["Web application"],
              version: 2,
              status: "published",
              steps: [],
            },
          ],
        });
      }),
    );

    renderRoutes(
      [{ path: "/opportunities", element: <OpportunitiesPage /> }],
      "/opportunities",
    );

    expect(await screen.findByText("Cloud review")).toBeInTheDocument();
    expect(screen.getByText("No client")).toBeInTheDocument();
    expect(screen.getByText("Not set")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("2 opportunities");
    expect(
      screen.getByRole("link", { name: /Create engagement/ }),
    ).toHaveAttribute(
      "href",
      "/engagements/new?clientId=c-cloud&name=Cloud+review",
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Remove Cloud review" }),
    );
    const removeOppDialog = await screen.findByRole("dialog", {
      name: "Remove opportunity?",
    });
    fireEvent.click(
      within(removeOppDialog).getByRole("button", {
        name: "Remove opportunity",
      }),
    );
    await waitFor(() =>
      expect(
        oppPosts.some(
          (p) =>
            p.url.endsWith("/delete-opportunity") &&
            p.body.opportunityId === "opp-1",
        ),
      ).toBe(true),
    );

    fireEvent.change(screen.getByLabelText("Filter stage"), {
      target: { value: "lead" },
    });
    expect(screen.queryByText("Cloud review")).toBeNull();
    expect(screen.getByText("API pentest")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Stage for API pentest"), {
      target: { value: "proposal" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Update" }).closest("form")!,
    );
    await waitFor(() =>
      expect(
        oppPosts.some(
          (p) =>
            p.url.endsWith("/update-opportunity-stage") &&
            p.body.opportunityId === "opp-2" &&
            p.body.stage === "proposal",
        ),
      ).toBe(true),
    );

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("Cloud review")).toBeInTheDocument();

    cleanup();
    renderRoutes(
      [{ path: "/runbooks", element: <RunbooksPage /> }],
      "/runbooks",
    );

    expect(await screen.findByText("API auth checklist")).toBeInTheDocument();
    expect(screen.getByText("No description supplied.")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Publish" })).toHaveLength(1);
    expect(screen.getByText("3 of 50 steps")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Add step" }));
    expect(screen.getByText("4 of 50 steps")).toBeInTheDocument();
    expect(screen.getByLabelText("Step 4 title")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Remove step 4" }));
    expect(screen.getByText("3 of 50 steps")).toBeInTheDocument();
    expect(screen.queryByLabelText("Step 4 title")).toBeNull();

    fireEvent.change(screen.getByLabelText("Filter status"), {
      target: { value: "published" },
    });
    expect(screen.queryByText("API auth checklist")).toBeNull();
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 2 runbooks",
    );

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("API auth checklist")).toBeInTheDocument();

    const draftArticle = screen
      .getByText("API auth checklist")
      .closest("article")!;
    fireEvent.click(
      within(draftArticle).getByRole("button", { name: "Archive" }),
    );
    const archiveDialog = await screen.findByRole("dialog", {
      name: "Archive runbook template?",
    });
    fireEvent.click(
      within(archiveDialog).getByRole("button", { name: "Archive runbook" }),
    );
    await waitFor(() =>
      expect(
        oppPosts.some(
          (p) =>
            p.url.endsWith("/archive-runbook-template") &&
            p.body.templateId === "rb-draft",
        ),
      ).toBe(true),
    );
  });

  it("edits a runbook with its steps, and explains new versions", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    const step = (position: number, title: string, required = true) => ({
      id: `s${position}`,
      position,
      title,
      objective: null,
      procedure: `Do ${title}`,
      expectedEvidence: null,
      required,
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          templates: [
            {
              id: "rb-1",
              name: "API review",
              description: "How",
              assessmentTypes: ["API"],
              tags: ["owasp"],
              version: 3,
              status: "published",
              steps: [step(1, "One"), step(2, "Two", false), step(3, "Three")],
            },
          ],
          canManageTemplates: true,
        });
      }),
    );
    renderRoutes(
      [{ path: "/runbooks", element: <RunbooksPage /> }],
      "/runbooks",
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit API review v3" }),
    );
    expect(screen.getByText(/stays in use until you publish/)).toBeVisible();
    const form = screen.getByRole("form", { name: "Edit API review" });
    expect(within(form).getByLabelText("Name")).toHaveAttribute("readonly");
    // Removing a step keeps the others with their own text.
    fireEvent.click(
      within(form).getByRole("button", { name: "Remove step 1" }),
    );
    fireEvent.change(within(form).getByLabelText("Step 2 title"), {
      target: { value: "Three, revised" },
    });
    fireEvent.submit(form);
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]!.url).toBe("/api/app/engagements/revise-runbook-template");
    expect(posts[0]!.body).toMatchObject({
      templateId: "rb-1",
      name: "API review",
      tags: "owasp",
      stepTitle: ["Two", "Three, revised"],
      stepProcedure: ["Do Two", "Do Three"],
      stepRequired: ["false", "true"],
    });
  });

  it("hides runbook template management controls when canManageTemplates is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          canManageTemplates: false,
          templates: [
            {
              id: "rb-1",
              name: "API auth checklist",
              description: null,
              assessmentTypes: ["API"],
              version: 1,
              status: "draft",
              steps: [
                {
                  id: "s-1",
                  position: 1,
                  title: "Check tokens",
                  procedure: "Verify token validation.",
                },
              ],
            },
          ],
        }),
      ),
    );
    renderRoutes(
      [{ path: "/runbooks", element: <RunbooksPage /> }],
      "/runbooks",
    );
    expect(await screen.findByText("API auth checklist")).toBeInTheDocument();
    expect(screen.queryByText("Create runbook template")).toBeNull();
    expect(screen.queryByRole("button", { name: "Publish" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Archive" })).toBeNull();
  });
});

describe("EngagementPage", () => {
  // The Evidence tab loads on demand. On a busy machine the first load takes
  // longer than a query waits, which says nothing about the page.
  beforeAll(() => import("@/domains/findings/workspace"), 30_000);

  it("keeps the spelling of the client's name on Overview", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          engagement: {
            name: "Site check",
            health: "on_track",
            reference: "SITE",
            type: "web application",
            status: "testing",
            securityClassification: "Confidential",
            startDate: null,
            endDate: null,
            reportingDeadline: null,
          },
          clientName: "North-west co-operative",
          counts: { findings: 0, evidence: 0, tasks: 0, members: 1 },
          nextStatuses: [],
          organisationId: "org-1",
          userId: "user-1",
          timeZone: "UTC",
        }),
      ),
    );
    renderRoutes(
      [{ path: "/engagements/:id", element: <EngagementPage /> }],
      "/engagements/eng-1",
    );
    expect(
      await screen.findByText("North-west co-operative", { selector: "dd" }),
    ).not.toHaveClass("capitalize");
    expect(screen.getByText("web application", { selector: "dd" })).toHaveClass(
      "capitalize",
    );
  });

  it.each([
    ["evidence", 503],
    ["engagement", "offline"],
    ["evidence", 403],
    ["engagement", 404],
  ] as const)(
    "handles a failed %s refresh (%s) after an evidence batch",
    async (target, failure) => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      const uploaded: string[] = [];
      let failRefresh = true;
      vi.stubGlobal(
        "fetch",
        vi.fn(async (url: string, init?: RequestInit) => {
          if (init?.method === "POST") {
            const file = (init.body as FormData).get("files") as File;
            uploaded.push(file.name);
            return jsonResponse(
              { results: [{ ok: true, filename: file.name }] },
              201,
            );
          }
          const section = url.endsWith("/evidence") ? "evidence" : "engagement";
          if (section === target && uploaded.length && failRefresh) {
            failRefresh = false;
            if (failure === "offline") throw new TypeError("Failed to fetch");
            return jsonResponse({ message: "Refresh failed" }, failure);
          }
          return section === "evidence"
            ? jsonResponse({
                evidence: [],
                assets: [],
                canUploadEvidence: true,
              })
            : jsonResponse({
                engagement: {
                  name: "Site check",
                  health: "on_track",
                  reference: "SITE",
                  type: "Web",
                },
                organisationId: "org-1",
                userId: "user-1",
                timeZone: "UTC",
              });
        }),
      );
      renderRoutes(
        [{ path: "/engagements/:id", element: <EngagementPage /> }],
        "/engagements/eng-1?view=evidence",
      );
      await screen.findByText("Upload evidence");
      const files = Array.from(
        { length: 26 },
        (_, i) => new File(["x"], `site-${i}.png`),
      );
      fireEvent.change(document.querySelector("input[type=file]")!, {
        target: { files },
      });
      fireEvent.click(screen.getByRole("button", { name: "Upload 25 files" }));

      if (failure === 403 || failure === 404) {
        await screen.findByText(
          failure === 404 ? "Page not found" : "Refresh failed",
        );
        expect(screen.queryByText("Upload evidence")).toBeNull();
        return;
      }
      const retry = await screen.findByRole("button", {
        name: `Refresh ${target}`,
      });
      expect(await screen.findByText("site-25.png")).toBeVisible();
      await waitFor(() => expect(retry).toBeEnabled());
      fireEvent.click(retry);
      await waitFor(() => expect(retry).not.toBeInTheDocument());
      expect(uploaded).toEqual(files.slice(0, 25).map((file) => file.name));
      const submit = screen.getByRole("button", { name: "Upload 1 file" });
      await waitFor(() => expect(submit).toBeEnabled());
      fireEvent.click(submit);
      await screen.findByText("site-25.png uploaded");
      expect(uploaded).toEqual(files.map((file) => file.name));
    },
  );

  it("edits engagement details against the version that was opened", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    let engagement = {
      id: "eng-1",
      organisationId: "org-1",
      clientId: "client-1",
      name: "Portal review",
      reference: "ENG-2026-014",
      type: "Bespoke review",
      status: "testing",
      startDate: "2026-08-01",
      endDate: "2026-08-15",
      reportingDeadline: null,
      objectives: null,
      securityClassification: "Confidential",
      version: 3,
      health: "on_track",
      progress: 10,
      programId: null,
      recurrence: null,
      createdAt: "2026-07-01T00:00:00Z",
      updatedAt: "2026-08-02T00:00:00Z",
      archivedAt: null,
    };
    let canEditDetails = true;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          engagement,
          clientName: "Northstar Bank",
          counts: { findings: 0, evidence: 0, tasks: 0, members: 1 },
          organisationId: "org-1",
          userId: "user-1",
          timeZone: "Australia/Sydney",
          nextStatuses: ["reporting"],
          canEditDetails,
        });
      }),
    );
    const routes = [{ path: "/engagements/:id", element: <EngagementPage /> }];
    renderRoutes(routes, "/engagements/eng-1");
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit details" }),
    );
    expect(screen.getByLabelText("Assessment type")).toHaveValue(
      "Bespoke review",
    );
    fireEvent.change(screen.getByLabelText("Objectives"), {
      target: { value: "Test tenant isolation" },
    });
    fireEvent.change(screen.getByLabelText("Reporting deadline"), {
      target: { value: "2026-08-29" },
    });

    // A colleague saves, and another form on the page refreshes the data.
    engagement = { ...engagement, version: 4, name: "Renamed by a colleague" };
    fireEvent.submit(
      screen.getByRole("button", { name: "Change status" }).closest("form")!,
    );
    await screen.findByRole("heading", { name: "Renamed by a colleague" });
    expect(screen.getByLabelText("Objectives")).toHaveValue(
      "Test tenant isolation",
    );
    fireEvent.submit(
      screen.getByRole("button", { name: "Save details" }).closest("form")!,
    );
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]!.url).toBe(
      "/api/app/engagements/engagements/eng-1/update-details",
    );
    // The server compares this version and refuses to overwrite the colleague.
    expect(posts[1]!.body).toMatchObject({
      version: "3",
      name: "Portal review",
      objectives: "Test tenant isolation",
      reportingDeadline: "2026-08-29",
    });

    cleanup();
    canEditDetails = false;
    renderRoutes(routes, "/engagements/eng-1");
    await screen.findByRole("button", { name: "Change status" });
    expect(screen.queryByRole("button", { name: "Edit details" })).toBeNull();
  });

  it("renders Overview metrics, clamped progress bar, status transition form, and navigates tabs", async () => {
    const calls: Array<{ url: string; method: string; body?: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, method: init?.method ?? "GET", body: init?.body });
        if (init?.method === "POST") {
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          engagement: {
            id: "eng-1",
            organisationId: "org-1",
            clientId: "client-1",
            name: "Customer Portal Review",
            reference: "ENG-2026-01",
            type: "Web application",
            status: "testing",
            startDate: "2026-08-01",
            endDate: "2026-08-15",
            reportingDeadline: "2026-08-22",
            objectives: "Assess authentication and multi-tenant isolation.",
            securityClassification: "Confidential",
            health: "at_risk",
            progress: 140,
            programId: null,
            recurrence: null,
            createdAt: "2026-07-01T00:00:00Z",
            updatedAt: "2026-08-02T00:00:00Z",
            archivedAt: null,
          },
          clientName: "Northstar Bank",
          counts: { findings: 5, evidence: 12, tasks: 3, members: 4 },
          organisationId: "org-1",
          userId: "user-1",
          timeZone: "Australia/Sydney",
          nextStatuses: ["reporting", "complete"],
        });
      }),
    );

    const router = renderRoutes(
      [{ path: "/engagements/:id", element: <EngagementPage /> }],
      "/engagements/eng-1",
    );

    expect(
      await screen.findByRole("heading", { name: "Customer Portal Review" }),
    ).toBeInTheDocument();
    expect(screen.getByText("at risk")).toBeInTheDocument();
    expect(screen.getByText("140%")).toBeInTheDocument();
    const progressBar = document.querySelector('div[style*="width: 100%"]');
    expect(progressBar).not.toBeNull();

    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "Fieldwork complete" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Change status" }).closest("form")!,
    );
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.endsWith("/engagements/eng-1/transition-engagement"),
        ),
      ).toBe(true),
    );

    // The section row scrolls sideways; opening a section brings it into view.
    const sections = screen.getByRole("navigation", {
      name: "Engagement sections",
    });
    const scope = screen.getByRole("link", { name: "Scope" });
    const rect = (left: number, width: number) =>
      ({ left, right: left + width, width, top: 0, bottom: 40 }) as DOMRect;
    sections.getBoundingClientRect = () => rect(0, 390);
    scope.getBoundingClientRect = () => rect(900, 90);

    fireEvent.click(scope);
    await waitFor(() =>
      expect(
        router.state.location.pathname + router.state.location.search,
      ).toBe("/engagements/eng-1?view=scope"),
    );
    await waitFor(() => expect(sections.scrollLeft).toBe(750));
  });

  it("hides Delivery status and View audit trail when permissions are absent", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          engagement: {
            id: "eng-1",
            organisationId: "org-1",
            clientId: "client-1",
            name: "Customer Portal Review",
            reference: "ENG-2026-01",
            type: "Web application",
            status: "testing",
            startDate: "2026-08-01",
            endDate: "2026-08-15",
            reportingDeadline: "2026-08-22",
            objectives: "Assess authentication and multi-tenant isolation.",
            securityClassification: "Confidential",
            health: "on_track",
            progress: 50,
            programId: null,
            recurrence: null,
            createdAt: "2026-07-01T00:00:00Z",
            updatedAt: "2026-08-02T00:00:00Z",
            archivedAt: null,
          },
          clientName: "Northstar Bank",
          counts: { findings: 5, evidence: 12, tasks: 3, members: 4 },
          organisationId: "org-1",
          userId: "user-1",
          timeZone: "Australia/Sydney",
          nextStatuses: [],
          canViewAudit: false,
        }),
      ),
    );

    renderRoutes(
      [{ path: "/engagements/:id", element: <EngagementPage /> }],
      "/engagements/eng-1",
    );

    expect(
      await screen.findByRole("heading", { name: "Customer Portal Review" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Delivery status" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Change status" }),
    ).not.toBeInTheDocument();

    const trigger = screen.getByRole("button", { name: "More actions" });
    fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
    expect(
      await screen.findByRole("menuitem", { name: "Import scanner output" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("menuitem", { name: "View audit trail" }),
    ).not.toBeInTheDocument();
  });

  it("edits an opportunity, including its statement of work", async () => {
    const posts: Array<{ url: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          return jsonResponse({ ok: true });
        }
        return jsonResponse({
          rows: [
            {
              id: "opp-1",
              name: "Portal test",
              stage: "proposal",
              value: "$20,000",
              sowTemplate: "Old scope",
              clientId: "client-1",
              clientName: "Northstar Bank",
            },
          ],
          clients: [{ id: "client-1", name: "Northstar Bank" }],
          canManage: true,
        });
      }),
    );
    renderRoutes(
      [{ path: "/opportunities", element: <OpportunitiesPage /> }],
      "/opportunities",
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit Portal test" }),
    );
    const form = screen.getByRole("form", { name: "Edit Portal test" });
    fireEvent.change(within(form).getByLabelText("Statement of work"), {
      target: { value: "New scope" },
    });
    fireEvent.submit(form);
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({
      url: "/api/app/engagements/update-opportunity",
      body: {
        opportunityId: "opp-1",
        name: "Portal test",
        clientId: "client-1",
        value: "$20,000",
        sowTemplate: "New scope",
      },
    });
    await waitFor(() =>
      expect(
        screen.queryByRole("form", { name: "Edit Portal test" }),
      ).toBeNull(),
    );
  });

  it("hides Create opportunity form when canManage is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          rows: [
            {
              id: "opp-1",
              name: "FY27 Cloud Review",
              stage: "proposal",
              value: "$40,000",
              sowTemplate: null,
              clientId: "client-1",
              clientName: "Northstar Bank",
            },
          ],
          clients: [{ id: "client-1", name: "Northstar Bank" }],
          canManage: false,
        }),
      ),
    );
    renderRoutes(
      [{ path: "/opportunities", element: <OpportunitiesPage /> }],
      "/opportunities",
    );
    expect(await screen.findByText("FY27 Cloud Review")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Create opportunity" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("Create opportunity")).not.toBeInTheDocument();
  });

  it("renders LoadError when the engagement is not found", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          { error: { code: "not_found", message: "Engagement not found" } },
          404,
        ),
      ),
    );

    renderRoutes(
      [{ path: "/engagements/:id", element: <EngagementPage /> }],
      "/engagements/missing",
    );

    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/404 · Not found/)).toBeInTheDocument();
  });

  it("gates TasksPage new task link and status selects and ProgramsPage engagement assignment on canEdit", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          board: false,
          rows: [
            {
              id: "t-ro",
              engagementId: "eng-1",
              engagementName: "External perimeter",
              title: "Review scope",
              description: "Read-only task",
              status: "todo",
              priority: "normal",
              assigneeId: null,
              dueAt: null,
              canEdit: false,
            },
          ],
          views: [],
          newTaskHref: "",
          statuses: ["backlog", "todo", "in_progress", "blocked", "done"],
          timeZone: "Australia/Sydney",
        }),
      ),
    );
    renderRoutes([{ path: "/tasks", element: <TasksPage /> }], "/tasks");
    expect(await screen.findByText("Review scope")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "New task" })).toBeNull();
    expect(screen.getByLabelText("Status")).toBeDisabled();
    cleanup();

    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          programs: [
            {
              id: "prog-1",
              name: "FY26 Assurance",
              year: 2026,
              clientId: "client-1",
              clientName: "Northstar Bank",
              engagementCount: 1,
              findingCount: 0,
            },
          ],
          clients: [{ id: "client-1", name: "Northstar Bank" }],
          engagements: [
            {
              id: "eng-1",
              name: "External perimeter",
              programId: "prog-1",
              clientId: "client-1",
              clientName: "Northstar Bank",
              canEdit: false,
            },
          ],
          canManage: false,
        }),
      ),
    );
    renderRoutes(
      [{ path: "/programs", element: <ProgramsPage /> }],
      "/programs",
    );
    expect(await screen.findByText("External perimeter")).toBeInTheDocument();
    expect(screen.getByLabelText("Program")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("redirects published runbook editing to the existing draft when a draft with the same name exists", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          canManageTemplates: true,
          templates: [
            {
              id: "rb-v1",
              name: "Web App Baseline",
              description: "Published baseline",
              version: 1,
              status: "published",
              assessmentTypes: ["Web"],
              steps: [
                {
                  id: "s-1",
                  position: 1,
                  title: "Check TLS",
                  procedure: "Verify ciphers",
                  required: true,
                },
              ],
            },
            {
              id: "rb-v2",
              name: "Web App Baseline",
              description: "Draft revision",
              version: 2,
              status: "draft",
              assessmentTypes: ["Web"],
              steps: [
                {
                  id: "s-2",
                  position: 1,
                  title: "Check TLS & HSTS",
                  procedure: "Verify ciphers and HSTS",
                  required: true,
                },
              ],
            },
          ],
        }),
      ),
    );
    renderRoutes(
      [{ path: "/runbooks", element: <RunbooksPage /> }],
      "/runbooks",
    );
    const editDraftBtn = await screen.findByRole("button", {
      name: "Edit draft v2",
    });
    expect(
      screen.queryByRole("button", { name: "Edit Web App Baseline v1" }),
    ).toBeNull();

    fireEvent.click(editDraftBtn);
    expect(
      await screen.findByRole("button", { name: "Save changes" }),
    ).toBeInTheDocument();
  });
});
