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
import { afterEach, describe, expect, it, vi } from "vitest";
import { endpoints } from "./api";
import ImportPreviewPage from "./import-preview-page";
import ImportsPage from "./imports-page";
import { newAttemptId } from "./uuid";

const engagementId = "0197f30f-122c-7000-8000-000000000004";
const runId = "0197f30f-122c-7000-8000-0000000000aa";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderAt(path: string) {
  const router = createMemoryRouter(
    [
      { path: "/imports", element: <ImportsPage /> },
      { path: "/imports/:id", element: <ImportPreviewPage /> },
    ],
    { initialEntries: [path] },
  );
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

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("imports page", () => {
  it("keeps labels, options and export buttons and redirects after preview", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/app/importsexchange/imports")
        return json({
          engagements: [
            { id: engagementId, name: "Northstar", reference: "NS-1" },
          ],
          adapters: ["nmap", "json"],
          canExport: true,
        });
      if (url === "/api/app/importsexchange/preview-scanner-import") {
        const body = init?.body as FormData;
        expect(body.get("engagementId")).toBe(engagementId);
        expect(body.get("adapter")).toBe("json");
        expect(String(body.get("attemptId"))).toMatch(/^[0-9a-f-]{36}$/);
        expect((init?.headers as Headers).get("X-DingoDocs-Action")).toBe("1");
        return json({ ok: true, redirect: `/imports/${runId}` });
      }
      if (url === `/api/app/importsexchange/imports/${runId}`)
        return json({
          run: {
            id: runId,
            adapter: "json",
            sourceFilename: "f.json",
            sourceSha256: "abc",
            status: "previewed",
            engagementId,
            summary: { total: 0, new: 0, duplicate: 0, selected: 0 },
          },
          items: [],
        });
      throw new Error(`unexpected ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    const router = renderAt("/imports");
    expect(
      await screen.findByRole("heading", { name: "Imports and exports" }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Source format")).toHaveTextContent("NMAP");
    expect(
      screen.getByRole("button", { name: "Download migration export" }),
    ).toBeInTheDocument();
    expect(
      screen
        .getByRole("button", { name: "Download data export" })
        .closest("form"),
    ).toHaveAttribute("action", "/api/exports/organisation?mode=data");
    expect(
      screen.getByRole("heading", { name: "Organisation import" }),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Engagement"), {
      target: { value: engagementId },
    });
    fireEvent.change(screen.getByLabelText("Source format"), {
      target: { value: "json" },
    });
    const file = new File(['{"findings":[{"title":"A"}]}'], "f.json", {
      type: "application/json",
    });
    fireEvent.change(screen.getByLabelText("Scanner file"), {
      target: { files: [file] },
    });
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Validate and preview" })
        .closest("form")!,
    );
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/imports/${runId}`),
    );
  });

  it("keeps the attempt id after a failed preview and rotates it after success", async () => {
    const attempts: string[] = [];
    let fail = true;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/importsexchange/imports")
          return json({
            engagements: [
              { id: engagementId, name: "Northstar", reference: "NS-1" },
            ],
            adapters: ["json"],
            canExport: false,
          });
        if (url === "/api/app/importsexchange/preview-scanner-import") {
          attempts.push(String((init?.body as FormData).get("attemptId")));
          if (fail) {
            fail = false;
            return json(
              {
                error: {
                  code: "action_failed",
                  message: "JSON record 1 has no title",
                },
                requestId: "r",
              },
              422,
            );
          }
          return json({ ok: true, redirect: `/imports/${runId}` });
        }
        return json({
          run: {
            id: runId,
            adapter: "json",
            sourceFilename: "f.json",
            sourceSha256: "abc",
            status: "previewed",
            engagementId,
            summary: { total: 0, new: 0, duplicate: 0, selected: 0 },
          },
          items: [],
        });
      }),
    );
    const router = renderAt("/imports");
    await screen.findByRole("heading", { name: "Imports and exports" });
    expect(
      screen.getByText(
        "Organisation exports require administrator or owner access.",
      ),
    ).toBeInTheDocument();
    const hidden = () =>
      (document.querySelector('input[name="attemptId"]') as HTMLInputElement)
        .value;
    const before = hidden();
    fireEvent.change(screen.getByLabelText("Engagement"), {
      target: { value: engagementId },
    });
    fireEvent.change(screen.getByLabelText("Scanner file"), {
      target: {
        files: [new File(["{}"], "f.json", { type: "application/json" })],
      },
    });
    const form = screen
      .getByRole("button", { name: "Validate and preview" })
      .closest("form")!;
    fireEvent.submit(form);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "JSON record 1 has no title",
    );
    // A failed preview keeps the form, so a retry reuses the same attempt.
    expect(hidden()).toBe(before);
    fireEvent.submit(form);
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/imports/${runId}`),
    );
    await screen.findByRole("heading", { name: "Import preview · JSON" });
    expect(attempts).toEqual([before, before]);
    await router.navigate("/imports");
    await screen.findByRole("heading", { name: "Imports and exports" });
    // After a successful preview the next form gets a new attempt id.
    expect(hidden()).not.toBe(before);
    expect(hidden()).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("hides exports and organisation import without organisation:export", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({ engagements: [], adapters: ["nmap"], canExport: false }),
      ),
    );
    renderAt("/imports");
    await screen.findByRole("heading", { name: "Imports and exports" });
    expect(
      screen.queryByRole("button", { name: "Download data export" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Organisation import" }),
    ).not.toBeInTheDocument();
  });

  it("ignores unsafe external redirect targets returned by preview", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/app/importsexchange/imports")
          return json({
            engagements: [
              { id: engagementId, name: "Northstar", reference: "NS-1" },
            ],
            adapters: ["json"],
            canExport: false,
          });
        return json({ ok: true, redirect: "//evil.example.test/phish" });
      }),
    );
    const router = renderAt("/imports");
    await screen.findByRole("heading", { name: "Imports and exports" });
    fireEvent.change(screen.getByLabelText("Engagement"), {
      target: { value: engagementId },
    });
    fireEvent.change(screen.getByLabelText("Scanner file"), {
      target: {
        files: [new File(["{}"], "f.json", { type: "application/json" })],
      },
    });
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Validate and preview" })
        .closest("form")!,
    );
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Validate and preview" }),
      ).not.toBeDisabled(),
    );
    expect(router.state.location.pathname).toBe("/imports");
  });
});

describe("import preview page", () => {
  it("offers to combine records that repeat across hosts", async () => {
    let applied: unknown = null;
    const run = {
      id: runId,
      adapter: "nessus",
      sourceFilename: "scan.nessus",
      sourceSha256: "deadbeef",
      engagementId,
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith("/apply")) {
          applied = JSON.parse(String(init?.body));
          return json({ ok: true });
        }
        return json({
          run: {
            ...run,
            status: applied ? "applied" : "previewed",
            summary: applied
              ? { total: 3, new: 3, duplicate: 0, selected: 3, findings: 2 }
              : { total: 3, new: 3, duplicate: 0, selected: 3 },
          },
          items: ["a.test", "b.test", "c.test"].map((asset, index) => ({
            id: `i${index}`,
            title: index === 2 ? "Other issue" : "Weak TLS",
            severity: "medium",
            assetIdentifier: asset,
            action: "create",
            selected: true,
          })),
        });
      }),
    );
    renderAt(`/imports/${runId}`);
    const option = await screen.findByRole("checkbox", {
      name: /^Combine records with the same title and severity/,
    });
    expect(option).toBeChecked();
    expect(screen.getByText(/3 records will become 2 findings/)).toBeVisible();
    fireEvent.click(option);
    expect(screen.getByText(/3 records will become 3 findings/)).toBeVisible();
    fireEvent.click(option);
    fireEvent.click(screen.getByRole("button", { name: "Import selected" }));
    await waitFor(() =>
      expect(applied).toEqual({ itemIds: ["i0", "i1", "i2"], combine: true }),
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Import applied: 2 draft findings created from 3 records",
    );
  });

  it("says which earlier findings new hosts will join", async () => {
    let applied: unknown = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith("/apply")) {
          applied = JSON.parse(String(init?.body));
          return json({ ok: true });
        }
        return json({
          run: {
            id: runId,
            adapter: "nessus",
            sourceFilename: "scan.nessus",
            sourceSha256: "deadbeef",
            engagementId,
            status: applied ? "applied" : "previewed",
            summary: {
              total: 1,
              new: 1,
              duplicate: 0,
              selected: 1,
              ...(applied ? { findings: 0, updated: 1 } : {}),
            },
          },
          items: [
            {
              id: "i1",
              title: "Weak TLS",
              severity: "medium",
              assetIdentifier: "new.test",
              action: "create",
              selected: true,
            },
          ],
          existing: { i1: { id: "f1", identifier: "IMP-0DE891C1E2" } },
        });
      }),
    );
    renderAt(`/imports/${runId}`);
    expect(
      await screen.findByText(
        "1 record will add affected assets to IMP-0DE891C1E2 from an earlier import.",
      ),
    ).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Import selected" }));
    await waitFor(() =>
      expect(applied).toEqual({ itemIds: ["i1"], combine: true }),
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Import applied: 1 existing finding updated",
    );
  });

  it("renders items, disables duplicates and applies only checked ids", async () => {
    let status = "previewed";
    const applied: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith("/apply")) {
          applied.push(JSON.parse(String(init?.body)));
          status = "applied";
          return json({ ok: true });
        }
        return json({
          run: {
            id: runId,
            adapter: "zap",
            sourceFilename: "zap.json",
            sourceSha256: "deadbeef",
            status,
            engagementId,
            summary: { total: 3, new: 2, duplicate: 1, selected: 2 },
          },
          items: [
            {
              id: "i1",
              title: "Keep",
              severity: "high",
              assetIdentifier: "a.test",
              action: "create",
              selected: true,
            },
            {
              id: "i2",
              title: "Drop",
              severity: "low",
              assetIdentifier: null,
              action: "create",
              selected: true,
            },
            {
              id: "i3",
              title: "Dupe",
              severity: "low",
              assetIdentifier: "a.test",
              action: "duplicate",
              selected: false,
            },
          ],
        });
      }),
    );
    renderAt(`/imports/${runId}`);
    expect(
      await screen.findByRole("heading", { name: "Import preview · ZAP" }),
    ).toBeInTheDocument();
    expect(screen.getByText("zap.json · SHA-256 deadbeef")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "3 records" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/2 new · 1 duplicates/)).toBeInTheDocument();
    expect(screen.getByText("No asset · low · create")).toBeInTheDocument();
    expect(screen.getByLabelText("Import Dupe")).toBeDisabled();
    expect(screen.getByLabelText("Import Keep")).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(screen.getByLabelText("Import Keep")).not.toBeChecked();
    expect(screen.getByLabelText("Import Drop")).not.toBeChecked();
    expect(
      screen.getByRole("button", { name: "Import selected" }),
    ).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Select all new" }));
    expect(screen.getByLabelText("Import Keep")).toBeChecked();
    expect(screen.getByLabelText("Import Drop")).toBeChecked();
    expect(screen.getByLabelText("Import Dupe")).not.toBeChecked();
    expect(
      screen.getByRole("button", { name: "Import selected" }),
    ).not.toBeDisabled();
    fireEvent.click(screen.getByLabelText("Import Drop"));
    fireEvent.click(screen.getByRole("button", { name: "Import selected" }));
    await waitFor(() => expect(applied).toEqual([{ itemIds: ["i1"] }]));
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Import selected" }),
      ).not.toBeInTheDocument(),
    );
    expect(screen.getByLabelText("Import Keep")).toBeDisabled();
    expect(screen.getByRole("status")).toHaveTextContent(
      /Import applied: 2 draft findings created/,
    );
    expect(
      screen.getByRole("link", { name: "Open engagement findings" }),
    ).toHaveAttribute("href", `/engagements/${engagementId}?view=findings`);
  });

  it("removes what an import of the wrong file created, after asking", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    let removable: string[] = ["f1", "f2"];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          removable = [];
          return json({ ok: true });
        }
        return json({
          run: {
            id: runId,
            engagementId,
            adapter: "zap",
            status: "applied",
            sourceFilename: "wrong.json",
            sourceSha256: "deadbeef",
            summary: { total: 2, new: 2, duplicate: 0, selected: 2 },
          },
          items: [],
          canManage: true,
          removable,
        });
      }),
    );
    renderAt(`/imports/${runId}`);
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Remove 2 draft findings from this import",
      }),
    );
    expect(posts).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(
      await screen.findByText(
        "The findings this import created have been removed.",
      ),
    ).toBeVisible();
    expect(posts).toEqual([
      {
        url: `/api/app/findings/engagements/${engagementId}/remove-findings`,
        body: { ids: ["f1", "f2"], reason: "Undo import of wrong.json" },
      },
    ]);
  });

  it("filters preview items by search, severity, and status while preserving hidden selections", async () => {
    const applied: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith("/apply")) {
          applied.push(JSON.parse(String(init?.body)));
          return json({ ok: true });
        }
        return json({
          run: {
            id: runId,
            adapter: "nuclei",
            sourceFilename: "nuclei.jsonl",
            sourceSha256: "cafebabe",
            status: "previewed",
            engagementId,
            summary: { total: 3, new: 2, duplicate: 1, selected: 2 },
          },
          items: [
            {
              id: "i1",
              title: "Reflected XSS",
              severity: "high",
              assetIdentifier: "app.example.test",
              action: "create",
              selected: true,
            },
            {
              id: "i2",
              title: "Verbose Server Header",
              severity: "low",
              assetIdentifier: "api.example.test",
              action: "create",
              selected: true,
            },
            {
              id: "i3",
              title: "Existing TLS Warning",
              severity: "medium",
              assetIdentifier: "app.example.test",
              action: "duplicate",
              selected: false,
            },
          ],
        });
      }),
    );

    renderAt(`/imports/${runId}`);
    expect(await screen.findByText("Reflected XSS")).toBeInTheDocument();

    // Clear all, filter to high severity, and select only matching items.
    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "high" },
    });
    expect(screen.getByText("Showing 1 of 3 records")).toBeInTheDocument();
    expect(screen.queryByText("Verbose Server Header")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Select matching" }));
    expect(screen.getByLabelText("Import Reflected XSS")).toBeChecked();

    // Narrow to duplicates only; hidden selection stays active and is submitted.
    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "" },
    });
    fireEvent.change(screen.getByLabelText("Filter status"), {
      target: { value: "duplicate" },
    });
    expect(screen.getByText("Existing TLS Warning")).toBeInTheDocument();
    expect(screen.getByText(/1 selected outside filter/)).toBeInTheDocument();

    // Search with no matches shows the empty filter state and Reset restores all rows.
    fireEvent.change(screen.getByLabelText("Filter findings"), {
      target: { value: "nonexistent-host" },
    });
    expect(
      screen.getByText("No import records match the active filter."),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("Reflected XSS")).toBeInTheDocument();
    expect(screen.getByText("Verbose Server Header")).toBeInTheDocument();

    // Filter down to api.example.test so Reflected XSS is hidden, then submit.
    fireEvent.change(screen.getByLabelText("Filter findings"), {
      target: { value: "api.example.test" },
    });
    expect(screen.queryByText("Reflected XSS")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Import selected" }));
    await waitFor(() => expect(applied).toEqual([{ itemIds: ["i1"] }]));
  });

  it("shows the not-found page for an unknown run", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json(
          { error: { code: "not_found", message: "x" }, requestId: "r" },
          404,
        ),
      ),
    );
    renderAt(`/imports/${runId}`);
    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();
  });

  it("encodes path parameters in import endpoint builders", () => {
    expect(endpoints.importPreview("../admin")).toBe(
      "/api/app/importsexchange/imports/..%2Fadmin",
    );
    expect(endpoints.applyScannerImport("a/b?c=1")).toBe(
      "/api/app/importsexchange/imports/a%2Fb%3Fc%3D1/apply",
    );
  });

  it("generates UUID v4 attempt IDs across crypto fallbacks", () => {
    const uuidV4 =
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    expect(newAttemptId()).toMatch(uuidV4);
    const originalCrypto = globalThis.crypto;
    vi.stubGlobal("crypto", {
      getRandomValues: originalCrypto.getRandomValues.bind(originalCrypto),
    });
    expect(newAttemptId()).toMatch(uuidV4);
    vi.stubGlobal("crypto", undefined);
    expect(newAttemptId()).toMatch(uuidV4);
  });

  it("ignores synchronous duplicate submissions on preview and apply forms", async () => {
    let resolvePreview!: (response: Response) => void;
    let previewCalls = 0;
    let resolveApply!: (response: Response) => void;
    let applyCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string) => {
        if (url === "/api/app/importsexchange/imports")
          return Promise.resolve(
            json({
              engagements: [
                { id: engagementId, name: "Northstar", reference: "NS-1" },
              ],
              adapters: ["json"],
              canExport: false,
            }),
          );
        if (url === "/api/app/importsexchange/preview-scanner-import") {
          previewCalls += 1;
          return new Promise<Response>((resolve) => {
            resolvePreview = resolve;
          });
        }
        if (url.endsWith("/apply")) {
          applyCalls += 1;
          return new Promise<Response>((resolve) => {
            resolveApply = resolve;
          });
        }
        return Promise.resolve(
          json({
            run: {
              id: runId,
              adapter: "json",
              sourceFilename: "f.json",
              sourceSha256: "abc",
              status: "previewed",
              engagementId,
              summary: { total: 1, new: 1, duplicate: 0, selected: 1 },
            },
            items: [
              {
                id: "i1",
                title: "Item 1",
                severity: "high",
                assetIdentifier: null,
                action: "create",
                selected: true,
              },
            ],
          }),
        );
      }),
    );

    const router = renderAt("/imports");
    await screen.findByRole("heading", { name: "Imports and exports" });
    fireEvent.change(screen.getByLabelText("Engagement"), {
      target: { value: engagementId },
    });
    fireEvent.change(screen.getByLabelText("Scanner file"), {
      target: {
        files: [new File(["{}"], "f.json", { type: "application/json" })],
      },
    });
    const previewForm = screen
      .getByRole("button", { name: "Validate and preview" })
      .closest("form")!;
    fireEvent.submit(previewForm);
    fireEvent.submit(previewForm);
    await waitFor(() => expect(previewCalls).toBe(1));
    resolvePreview(json({ ok: true, redirect: `/imports/${runId}` }));
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/imports/${runId}`),
    );
    expect(previewCalls).toBe(1);

    const applyForm = (
      await screen.findByRole("button", { name: "Import selected" })
    ).closest("form")!;
    fireEvent.submit(applyForm);
    fireEvent.submit(applyForm);
    await waitFor(() => expect(applyCalls).toBe(1));
    resolveApply(json({ ok: true }));
    await waitFor(() => expect(applyCalls).toBe(1));
  });

  it("renders organisation bundle import status and error alerts", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/app/importsexchange/imports")
          return json({ engagements: [], adapters: ["json"], canExport: true });
        if (url === "/api/app/importsexchange/import-organisation-bundle")
          return json({
            ok: true,
            data: { message: "Imported clients=1 engagements=0" },
          });
        throw new Error(`unexpected ${url}`);
      }),
    );
    renderAt("/imports");
    const fileInput = await screen.findByLabelText("Organisation export JSON");
    fireEvent.change(fileInput, {
      target: {
        files: [new File(["{}"], "bundle.json", { type: "application/json" })],
      },
    });
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Import organisation bundle" })
        .closest("form")!,
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Imported clients=1 engagements=0",
    );
  });

  it("renders recent scanner imports with review and view links", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          engagements: [
            { id: engagementId, name: "Northstar", reference: "NS-1" },
          ],
          adapters: ["nuclei", "nmap"],
          canExport: false,
          timeZone: "Australia/Sydney",
          recentRuns: [
            {
              id: runId,
              engagementId,
              engagementName: "Northstar",
              engagementReference: "NS-1",
              adapter: "nuclei",
              sourceFilename: "nuclei-prod.jsonl",
              status: "previewed",
              summary: { total: 5, new: 4, duplicate: 1, selected: 4 },
              createdAt: "2026-12-27T11:00:00.000Z",
              appliedAt: null,
            },
            {
              id: "0197f30f-122c-7000-8000-0000000000bb",
              engagementId,
              engagementName: "Northstar",
              engagementReference: "NS-1",
              adapter: "nmap",
              sourceFilename: "nmap-ext.xml",
              status: "applied",
              summary: { total: 3, new: 3, duplicate: 0, selected: 2 },
              createdAt: "2026-12-26T10:00:00.000Z",
              appliedAt: "2026-12-26T10:05:00.000Z",
            },
          ],
        }),
      ),
    );
    renderAt("/imports");
    expect(await screen.findByText("nuclei-prod.jsonl")).toBeInTheDocument();
    expect(screen.getByText("nmap-ext.xml")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review" })).toHaveAttribute(
      "href",
      `/imports/${runId}`,
    );
    expect(screen.getByRole("link", { name: "View" })).toHaveAttribute(
      "href",
      "/imports/0197f30f-122c-7000-8000-0000000000bb",
    );
    expect(
      screen.getByRole("button", { name: "Discard nuclei-prod.jsonl" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Discard nmap-ext.xml" }),
    ).toBeNull();
  });

  it("disables scanner preview when no active engagements exist", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({ engagements: [], adapters: ["json"], canExport: false }),
      ),
    );
    renderAt("/imports");
    expect(
      await screen.findByText(
        "No active engagements available for scanner imports.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Validate and preview" }),
    ).toBeDisabled();
  });

  it("filters recent scanner imports and discards staged previews with confirmation", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === `/api/app/importsexchange/imports/${runId}/discard`) {
        return json({ ok: true, redirect: "/imports" });
      }
      return json({
        engagements: [
          { id: engagementId, name: "Northstar", reference: "NS-1" },
        ],
        adapters: ["nuclei", "nmap"],
        canExport: false,
        timeZone: "Australia/Sydney",
        recentRuns: [
          {
            id: runId,
            engagementId,
            engagementName: "Northstar",
            engagementReference: "NS-1",
            adapter: "nuclei",
            sourceFilename: "nuclei-prod.jsonl",
            status: "previewed",
            summary: { total: 5, new: 4, duplicate: 1, selected: 4 },
            createdAt: "2026-12-27T11:00:00.000Z",
            appliedAt: null,
          },
          {
            id: "0197f30f-122c-7000-8000-0000000000bb",
            engagementId,
            engagementName: "Northstar",
            engagementReference: "NS-1",
            adapter: "nmap",
            sourceFilename: "nmap-ext.xml",
            status: "applied",
            summary: { total: 3, new: 3, duplicate: 0, selected: 2 },
            createdAt: "2026-12-26T10:00:00.000Z",
            appliedAt: "2026-12-26T10:05:00.000Z",
          },
        ],
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderAt("/imports");
    expect(await screen.findByText("nuclei-prod.jsonl")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("2 imports");

    fireEvent.change(screen.getByLabelText("Import status"), {
      target: { value: "applied" },
    });
    expect(screen.queryByText("nuclei-prod.jsonl")).toBeNull();
    expect(screen.getByText("nmap-ext.xml")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 2 imports",
    );

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("nuclei-prod.jsonl")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Discard nuclei-prod.jsonl" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Discard import preview?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Discard preview" }),
    );
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([url]) =>
            String(url) === `/api/app/importsexchange/imports/${runId}/discard`,
        ),
      ).toBe(true),
    );
  });

  it("discards a preview from ImportPreviewPage and returns to /imports", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === `/api/app/importsexchange/imports/${runId}`) {
        return json({
          run: {
            id: runId,
            adapter: "nuclei",
            sourceFilename: "nuclei-prod.jsonl",
            sourceSha256: "abc123",
            status: "previewed",
            engagementId,
            summary: { total: 1, new: 1, duplicate: 0, selected: 1 },
          },
          items: [
            {
              id: "0197f30f-122c-7000-8000-0000000000cc",
              title: "Open admin endpoint",
              severity: "high",
              assetIdentifier: "api.example.test",
              action: "create",
              selected: true,
            },
          ],
        });
      }
      if (url === `/api/app/importsexchange/imports/${runId}/discard`) {
        return json({ ok: true, redirect: "/imports" });
      }
      return json({
        engagements: [],
        adapters: ["nuclei"],
        canExport: false,
        recentRuns: [],
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    const router = renderAt(`/imports/${runId}`);
    expect(
      await screen.findByRole("heading", { name: "Import preview · NUCLEI" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Discard preview" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Discard import preview?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Discard preview" }),
    );
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/imports"),
    );
  });

  it("hides discard and apply actions when canManage is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/app/importsexchange/imports") {
          return json({
            engagements: [],
            adapters: ["nuclei"],
            canExport: false,
            recentRuns: [
              {
                id: runId,
                engagementId,
                engagementName: "Northstar",
                engagementReference: "NS-1",
                adapter: "nuclei",
                sourceFilename: "readonly.jsonl",
                status: "previewed",
                summary: { total: 1, new: 1, duplicate: 0, selected: 0 },
                createdAt: "2026-12-27T01:00:00Z",
                appliedAt: null,
                canManage: false,
              },
            ],
          });
        }
        return json({
          run: {
            id: runId,
            adapter: "nuclei",
            sourceFilename: "readonly.jsonl",
            sourceSha256: "abc123",
            status: "previewed",
            engagementId,
            summary: { total: 1, new: 1, duplicate: 0, selected: 1 },
          },
          items: [
            {
              id: "0197f30f-122c-7000-8000-0000000000cc",
              title: "Open admin endpoint",
              severity: "high",
              assetIdentifier: "api.example.test",
              action: "create",
              selected: true,
            },
          ],
          canManage: false,
        });
      }),
    );

    renderAt("/imports");
    expect(await screen.findByText("readonly.jsonl")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Discard/ })).toBeNull();
    cleanup();

    renderAt(`/imports/${runId}`);
    expect(
      await screen.findByRole("heading", { name: "Import preview · NUCLEI" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Import selected" }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Discard preview" }),
    ).toBeNull();
    expect(screen.getByLabelText("Import Open admin endpoint")).toBeDisabled();
  });

  it("filters informational scanner records on the import preview page", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          run: {
            id: runId,
            adapter: "nuclei",
            sourceFilename: "scan.jsonl",
            sourceSha256: "abc123",
            status: "previewed",
            engagementId,
            summary: { total: 2, new: 2, duplicate: 0, selected: 1 },
          },
          items: [
            {
              id: "i-high",
              title: "SQL injection",
              severity: "high",
              assetIdentifier: "app.example.test",
              action: "create",
              selected: true,
            },
            {
              id: "i-info",
              title: "Server banner disclosed",
              severity: "informational",
              assetIdentifier: "app.example.test",
              action: "create",
              selected: false,
            },
          ],
          canManage: true,
        }),
      ),
    );

    renderAt(`/imports/${runId}`);
    expect(await screen.findByText("SQL injection")).toBeInTheDocument();
    expect(screen.getByText("Server banner disclosed")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter severity"), {
      target: { value: "informational" },
    });

    expect(screen.queryByText("SQL injection")).toBeNull();
    expect(screen.getByText("Server banner disclosed")).toBeInTheDocument();
  });
});
