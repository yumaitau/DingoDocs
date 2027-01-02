import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { hasPendingWork } from "@/lib/session-activity";
import { ReportPage } from "./reports-pages";

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const pass = (ms: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });

it("counts report generation as activity only for the person who started it", async () => {
  let renderStatus = "queued";
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      if (url.endsWith("/queue-generation")) {
        renderStatus = "queued";
        return Response.json({ ok: true });
      }
      const current = {
        id: "ver-1",
        version: 1,
        status: "draft",
        immutable: false,
        clientVisible: false,
        renderStatus,
        renderError: null,
        renderedAt: null,
        checksum: null,
        createdAt: "2026-12-20T00:00:00Z",
        exportFormats: {},
      };
      return Response.json({
        timeZone: "Australia/Sydney",
        report: {
          id: "rep-1",
          title: "Quarterly report",
          status: "draft",
          engagementId: "eng-1",
        },
        current,
        versions: [current],
        transitions: [],
        diff: null,
        exam: null,
        examIssues: [],
        formats: ["pdf"],
        nextStatuses: [],
        comments: [],
      });
    }),
  );
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={["/reports/rep-1"]}>
        <Routes>
          <Route path="/reports/:id" element={<ReportPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await pass(10);
  // Somebody else's generation is only polled.
  await pass(10_000);
  expect(hasPendingWork()).toBe(false);

  fireEvent.click(screen.getByRole("button", { name: "Queue generation" }));
  await pass(10_000);
  expect(hasPendingWork()).toBe(true);

  renderStatus = "completed";
  await pass(10_000);
  expect(hasPendingWork()).toBe(false);
});
