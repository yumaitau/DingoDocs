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
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PortalCleanup } from "@/domains/portal/cleanup";
import { CleanupCoverageNotice } from "@/domains/reports/cleanup-coverage";
import type { CleanupItem, CleanupPage } from "./cleanup-section";
import { tabs } from "./engagement-page";
import { EngagementWorkspaceSection } from "./workspace-sections";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function item(overrides: Partial<CleanupItem> = {}): CleanupItem {
  return {
    id: "item-1",
    kind: "file",
    host: "web01",
    description: "Web shell in /uploads",
    placedAt: "2026-08-03T02:00:00.000Z",
    status: "left_in_place",
    removedBy: null,
    removedAt: null,
    verifiedBy: null,
    verifiedAt: null,
    timelineEventId: null,
    clientVisible: false,
    createdBy: "user-1",
    createdByName: "Ada Tester",
    version: 4,
    evidence: [],
    ...overrides,
  };
}

function page(overrides: Partial<CleanupPage> = {}): CleanupPage {
  return {
    items: [],
    evidence: [],
    timeline: [],
    userName: "Ada Tester",
    canWrite: true,
    canEditAll: false,
    canRelease: false,
    ...overrides,
  };
}

const three = [
  item(),
  item({
    id: "item-2",
    kind: "account",
    host: "dc01",
    status: "removed",
    createdBy: "user-2",
  }),
  item({
    id: "item-3",
    kind: "configuration_change",
    host: "fw01",
    status: "verified_removed",
    verifiedBy: "Bo",
    verifiedAt: "2026-08-05T02:00:00.000Z",
  }),
];

function mount(data: CleanupPage, reply?: { status: number; body: unknown }) {
  const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
  const state = { data };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init?: RequestInit) => {
      const post = init?.method === "POST";
      if (post)
        posts.push({
          url: String(input),
          body: JSON.parse(String(init?.body)) as Record<string, unknown>,
        });
      return new Response(
        JSON.stringify(post ? (reply?.body ?? { ok: true }) : state.data),
        {
          status: post ? (reply?.status ?? 200) : 200,
          headers: { "content-type": "application/json" },
        },
      );
    }),
  );
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <EngagementWorkspaceSection
          title="Cleanup"
          engagementId="eng-1"
          organisationId="org-1"
          userId="user-1"
          timeZone="Australia/Sydney"
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { posts, state, client };
}

describe("cleanup section", () => {
  it("has its own tab and never shows an empty record as clean", async () => {
    expect(tabs).toContain("Cleanup");
    mount(page());
    expect(
      await screen.findByRole("heading", { name: "No cleanup items recorded" }),
    ).toBeTruthy();
    expect(
      screen.getByText(/does not mean that nothing was left behind/),
    ).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/all removed/i);
  });

  it("says how many items are still in place and filters by status and host", async () => {
    mount(page({ items: three }));
    expect(
      await screen.findByText(
        "1 of 3 recorded items still in place. 1 removed but not verified.",
      ),
    ).toBeTruthy();
    const filters = within(
      screen.getByRole("region", { name: "Cleanup filters" }),
    );
    const headings = () =>
      screen
        .getAllByRole("article")
        .map((card) => within(card).getByRole("heading").textContent);
    fireEvent.change(filters.getByLabelText("Status"), {
      target: { value: "removed" },
    });
    expect(headings()).toEqual(["Account on dc01"]);
    fireEvent.click(filters.getByRole("button", { name: "Reset" }));
    fireEvent.change(filters.getByLabelText("Host"), {
      target: { value: "FW" },
    });
    expect(headings()).toEqual(["Configuration change on fw01"]);
    fireEvent.change(filters.getByLabelText("Host"), {
      target: { value: "nowhere" },
    });
    expect(
      screen.getByText("No cleanup items match the filters."),
    ).toBeTruthy();
  });

  it("does not claim everything is gone when nothing is marked in place", async () => {
    mount(page({ items: [three[1]!] }));
    expect(
      await screen.findByText(
        "No recorded item is marked as still in place (1 recorded). 1 removed but not verified.",
      ),
    ).toBeTruthy();
    expect(screen.getByText("Who and when not recorded")).toBeTruthy();
  });

  it("records a new item", async () => {
    const { posts } = mount(
      page({
        evidence: [{ id: "ev-1", filename: "shell.txt" }],
        timeline: [
          {
            id: "tl-1",
            occurredAt: "2026-08-03T02:00:00.000Z",
            phase: "Persistence",
            description: "Dropped a shell",
          },
        ],
      }),
    );
    const form = within(
      await screen.findByRole("form", { name: "Record a cleanup item" }),
    );
    expect(form.queryByLabelText("Client visible")).toBeNull();
    fireEvent.change(form.getByLabelText("Host"), {
      target: { value: "web01" },
    });
    fireEvent.change(form.getByLabelText("What was left"), {
      target: { value: "Web shell" },
    });
    fireEvent.change(
      form.getByLabelText("Put in place at (Australia/Sydney)"),
      { target: { value: "2026-08-03T12:00" } },
    );
    fireEvent.change(form.getByLabelText("Operation log entry (optional)"), {
      target: { value: "tl-1" },
    });
    fireEvent.click(form.getByLabelText("shell.txt"));
    fireEvent.submit(screen.getByRole("form"));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]!.url).toContain("/engagements/eng-1/create-cleanup-item");
    expect(posts[0]!.body).toEqual({
      kind: "file",
      host: "web01",
      description: "Web shell",
      placedAt: "2026-08-03T12:00",
      timelineEventId: "tl-1",
      evidenceIds: "ev-1",
      status: "left_in_place",
    });
  });

  it("asks who verified a removal and when, and explains going back", async () => {
    const { posts } = mount(page({ items: [item()] }));
    const button = await screen.findByRole("button", {
      name: "Change status of File on web01",
    });
    fireEvent.click(button);
    const form = within(
      screen.getByRole("form", { name: "Change status of File on web01" }),
    );
    fireEvent.change(form.getByLabelText("Status"), {
      target: { value: "verified_removed" },
    });
    const who = form.getByLabelText<HTMLInputElement>("Verified by");
    const when = form.getByLabelText<HTMLInputElement>(
      "Verified at (Australia/Sydney)",
    );
    expect([who.required, when.required, who.value]).toEqual([
      true,
      true,
      "Ada Tester",
    ]);
    // Who removed it is not guessed from who verified it.
    expect(form.getByLabelText<HTMLInputElement>(/^Removed by/).value).toBe("");
    fireEvent.change(when, { target: { value: "2026-08-05T09:30" } });
    fireEvent.submit(
      screen.getByRole("form", { name: "Change status of File on web01" }),
    );
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]!.url).toContain("/set-cleanup-status");
    expect(posts[0]!.body).toMatchObject({
      itemId: "item-1",
      expectedVersion: "4",
      status: "verified_removed",
      verifiedBy: "Ada Tester",
      verifiedAt: "2026-08-05T09:30",
    });
    await waitFor(() => expect(document.activeElement).toBe(button));
  });

  it("keeps the opened version after a background refresh and shows a conflict", async () => {
    const { posts, state, client } = mount(page({ items: [item()] }), {
      status: 409,
      body: {
        error: {
          code: "conflict",
          message:
            "This cleanup item changed in another window. Reload before saving.",
        },
      },
    });
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit File on web01" }),
    );
    state.data = page({ items: [item({ version: 5, description: "Moved" })] });
    await client.invalidateQueries();
    await screen.findByText("Moved");
    fireEvent.submit(screen.getByRole("form", { name: "Edit File on web01" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "changed in another window",
    );
    expect(posts[0]!.body).toMatchObject({
      expectedVersion: "4",
      description: "Web shell in /uploads",
    });
  });

  it("offers changes only where the server would accept them", async () => {
    mount(
      page({
        items: [three[1]!, item({ id: "item-4", clientVisible: true })],
      }),
    );
    await screen.findAllByRole("article");
    // A colleague's item, and one the client can see.
    expect(screen.queryByRole("button", { name: /^Edit/ })).toBeNull();
    cleanup();
    mount(page({ items: three, canWrite: false, canEditAll: true }));
    await screen.findAllByRole("article");
    expect(screen.queryByRole("button", { name: /^Edit/ })).toBeNull();
    expect(
      screen.queryByRole("form", { name: "Record a cleanup item" }),
    ).toBeNull();
  });
});

describe("cleanup in reports and the portal", () => {
  it("warns staff about items the report leaves out", () => {
    render(
      <MemoryRouter>
        <CleanupCoverageNotice
          coverage={{
            included: 2,
            staffOnly: 3,
            staffOnlyInPlace: 1,
            withdrawn: 1,
            outdated: true,
          }}
          engagementId="eng-1"
          canRefresh
        />
      </MemoryRouter>,
    );
    expect(screen.getByRole("status").textContent).toContain(
      "3 cleanup items on this engagement are staff only and not in the report, 1 still in place",
    );
    expect(screen.getByText(/Use Refresh findings/)).toBeTruthy();
    expect(screen.getByText(/1 listed item is no longer/)).toBeTruthy();
  });

  it("lists released items for the client without controls", () => {
    render(
      <PortalCleanup
        timeZone="Australia/Sydney"
        items={three.map((entry) => ({ ...entry }))}
      />,
    );
    expect(
      screen.getByText(/1 of 3 listed items marked as still in place/),
    ).toBeTruthy();
    expect(screen.getByText("Account on dc01")).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
  });
});
