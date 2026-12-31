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
import { Component, type ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { browserNavigation } from "@/lib/api";
import { FindingAssistPanel } from "./assist-panel";
import { EvidenceUploadZone } from "./evidence-section";
import FindingsLibraryPage from "./findings-library";
import {
  formatBytes,
  formatDateTime,
  permittedBulkStatuses,
  refreshEngagementQueries,
  useFormAction,
} from "./ui";
import { EngagementQaSection, EvidenceSection } from "./workspace";

const props = {
  engagementId: "11111111-1111-4111-8111-111111111111",
  organisationId: "o",
  userId: "u",
  timeZone: "UTC",
};

class Boundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    return this.state.error ? (
      <p role="alert">boundary: {this.state.error.message}</p>
    ) : (
      this.props.children
    );
  }
}

function mount(node: ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Boundary>{node}</Boundary>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return client;
}

function respond(status: number, body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        }),
    ),
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("findings workspace sections", () => {
  it("surface a failed page-data request to the error boundary instead of rendering an empty tab", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    respond(403, {
      error: { code: "mfa_required", message: "MFA required" },
      requestId: "r",
    });
    mount(<EvidenceSection {...props} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "boundary: MFA required",
    );
  });

  it("renders QA rows with the TS text when the request succeeds", async () => {
    respond(200, {
      findings: [
        {
          id: "f1",
          identifier: "WEB-001",
          title: "Broken access",
          severity: "high",
          status: "peer_reviewed",
        },
      ],
    });
    mount(<EngagementQaSection {...props} />);
    expect(
      await screen.findByRole("link", { name: "WEB-001" }),
    ).toHaveAttribute(
      "href",
      `/engagements/${props.engagementId}?view=findings&finding=f1`,
    );
    expect(screen.getByText("1 finding")).toBeInTheDocument();
    expect(screen.getByText("peer reviewed")).toBeInTheDocument();
  });

  it("refreshes engagement queries as well as findings queries after an action", async () => {
    const client = new QueryClient();
    const spy = vi.spyOn(client, "invalidateQueries");
    await refreshEngagementQueries(client);
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(2));
    expect(spy.mock.calls.map(([filters]) => filters?.queryKey)).toEqual([
      ["findings"],
      ["engagements"],
    ]);
  });

  it("handles invalid dates, invalid time zones, and negative byte sizes safely", () => {
    expect(formatDateTime("not-a-date", "Australia/Sydney")).toBe("Not set");
    expect(formatDateTime("2026-07-01T00:00:00Z", "Invalid/Zone")).toBe(
      "2026-07-01T00:00:00.000Z",
    );
    expect(formatBytes(-5)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
  });

  it("keeps the whole selection and submits only the 25 files shown", async () => {
    respond(201, { results: [{ ok: true, filename: "sent.png" }] });
    mount(<EvidenceUploadZone engagementId={props.engagementId} assets={[]} />);
    const files = Array.from(
      { length: 400 },
      (_, i) => new File(["x"], `site-${i}.png`),
    );
    fireEvent.change(document.querySelector("input[type=file]")!, {
      target: { files },
    });
    expect(screen.getByText(/400 files queued/)).toBeVisible();
    expect(screen.queryByText("site-25.png")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Upload 25 files" }));
    expect(await screen.findByText(/375 files queued/)).toBeVisible();
    expect(fetch).toHaveBeenCalledTimes(25);
    expect(screen.getByText("site-25.png")).toBeVisible();
    // The queue updates before the upload transition finishes refreshing data.
    const remove = screen.getByRole("button", { name: "Remove site-25.png" });
    await waitFor(() => expect(remove).toBeEnabled());
    fireEvent.click(remove);
    expect(screen.queryByText("site-25.png")).toBeNull();
    expect(screen.getByText(/374 files queued/)).toBeVisible();
  });

  it.each([429, 413])(
    "pauses on %i and preserves the refused and unattempted files",
    async (status) => {
      const send = vi
        .fn()
        .mockResolvedValueOnce(
          Response.json({ results: [{ ok: true, filename: "a.png" }] }),
        )
        .mockResolvedValueOnce(
          status === 429
            ? Response.json(
                {
                  error: {
                    code: "upload_rate_limited",
                    message: "Too many uploads.",
                  },
                },
                { status, headers: { "Retry-After": "34" } },
              )
            : Response.json(
                {
                  results: [
                    {
                      ok: false,
                      filename: "b.png",
                      error: "Storage quota exceeded",
                    },
                  ],
                },
                { status },
              ),
        );
      vi.stubGlobal("fetch", send);
      mount(
        <EvidenceUploadZone engagementId={props.engagementId} assets={[]} />,
      );
      fireEvent.change(document.querySelector("input[type=file]")!, {
        target: {
          files: ["a", "b", "c"].map((n) => new File(["x"], n + ".png")),
        },
      });
      fireEvent.click(screen.getByRole("button", { name: "Upload 3 files" }));
      expect(await screen.findByText("a.png uploaded")).toBeVisible();
      expect(send).toHaveBeenCalledTimes(2);
      expect(screen.getByText("b.png")).toBeVisible();
      expect(screen.getByText("c.png")).toBeVisible();
      expect(
        screen.getByText(
          status === 429
            ? /34 seconds.*Remaining files are queued/
            : /Storage quota exceeded.*Remaining files are queued/,
        ),
      ).toBeVisible();
    },
  );

  it.each(["near", "full"])(
    "warns uploaders when storage is %s",
    async (storageWarning) => {
      respond(200, {
        assets: [],
        evidence: [],
        canUploadEvidence: true,
        uploadsPerMinute: 7,
        storageWarning,
      });
      mount(<EvidenceSection {...props} />);
      expect(await screen.findByText(/7 upload attempts/)).toBeVisible();
      expect(
        screen.getByText(
          storageWarning === "near" ? /almost full/ : /storage is full/,
        ),
      ).toBeVisible();
    },
  );

  it("retains failed files in EvidenceUploadZone after a partial batch upload", async () => {
    let call = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        call += 1;
        return call === 1
          ? new Response(
              JSON.stringify({ results: [{ ok: true, filename: "ok.txt" }] }),
              { status: 201, headers: { "content-type": "application/json" } },
            )
          : new Response(
              JSON.stringify({
                error: { code: "domain_error", message: "Unsupported file" },
              }),
              { status: 400, headers: { "content-type": "application/json" } },
            );
      }),
    );
    const { container } = render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <EvidenceUploadZone engagementId={props.engagementId} assets={[]} />
      </QueryClientProvider>,
    );
    const input = container.querySelector(
      'input[type="file"]',
    ) as HTMLInputElement;
    const good = new File(["ok"], "ok.txt", { type: "text/plain" });
    const bad = new File(["bad"], "bad.bin", {
      type: "application/octet-stream",
    });
    fireEvent.change(input, { target: { files: [good, bad] } });
    fireEvent.click(screen.getByRole("button", { name: "Upload 2 files" }));
    expect(await screen.findByText("ok.txt uploaded")).toBeInTheDocument();
    expect(screen.getByText("bad.bin: Unsupported file")).toBeInTheDocument();
    expect(
      await screen.findByRole("button", { name: "Upload 1 file" }),
    ).toBeEnabled();
  });

  it("aborts batch evidence uploads on 401 and shows session recovery without redirecting", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            error: {
              code: "authentication_required",
              message: "Authentication required",
            },
          }),
          { status: 401, headers: { "content-type": "application/json" } },
        ),
    );
    vi.stubGlobal("fetch", fetchMock);
    const { container } = render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <EvidenceUploadZone engagementId={props.engagementId} assets={[]} />
      </QueryClientProvider>,
    );
    const input = container.querySelector(
      'input[type="file"]',
    ) as HTMLInputElement;
    const first = new File(["one"], "one.txt", { type: "text/plain" });
    const second = new File(["two"], "two.txt", { type: "text/plain" });
    fireEvent.change(input, { target: { files: [first, second] } });
    fireEvent.click(screen.getByRole("button", { name: "Upload 2 files" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/session expired/i);
    expect(
      within(alert).getByRole("link", { name: /sign in in a new tab/i }),
    ).toHaveAttribute("href", expect.stringMatching(/^\/sign-in\?next=/));
    // The recovery alert can render before the upload transition finishes.
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Upload 2 files" }),
      ).toBeEnabled(),
    );
    expect(assignSpy).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("surfaces ApiError messages from intel enrichment", async () => {
    respond(409, {
      error: {
        code: "engagement_read_only",
        message: "Archived engagements cannot be modified",
      },
      requestId: "r",
    });
    mount(
      <FindingAssistPanel
        engagementId={props.engagementId}
        findingId="22222222-2222-4222-8222-222222222222"
        images={[]}
      />,
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Enrich EPSS / KEV / Exploit-DB" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Archived engagements cannot be modified",
    );
  });

  it("blocks same-tick double submits and preserves edit form values when useFormAction sets reset: false", async () => {
    let release!: () => void;
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          release = () =>
            resolve(
              new Response(JSON.stringify({ ok: true }), {
                status: 200,
                headers: { "content-type": "application/json" },
              }),
            );
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    function Harness() {
      const edit = useFormAction(
        "/api/app/findings/findings/f1/narrative",
        { engagementId: props.engagementId },
        { reset: false },
      );
      return (
        <form onSubmit={edit.onSubmit}>
          <input
            aria-label="Finding title"
            name="title"
            defaultValue="Old title"
          />
          <button type="submit" disabled={edit.pending}>
            Save
          </button>
        </form>
      );
    }

    mount(<Harness />);
    const input = screen.getByLabelText("Finding title") as HTMLInputElement;
    fireEvent.change(input, { target: { value: "Updated title" } });
    const form = input.closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    release();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Save" })).toBeEnabled(),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(input.value).toBe("Updated title");
  });

  it("blocks same-tick double submits in EvidenceUploadZone", async () => {
    let release!: () => void;
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          release = () =>
            resolve(
              new Response(
                JSON.stringify({
                  results: [{ ok: true, filename: "one.txt" }],
                }),
                {
                  status: 201,
                  headers: { "content-type": "application/json" },
                },
              ),
            );
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const { container } = render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <EvidenceUploadZone engagementId={props.engagementId} assets={[]} />
      </QueryClientProvider>,
    );
    const input = container.querySelector(
      'input[type="file"]',
    ) as HTMLInputElement;
    fireEvent.change(input, {
      target: {
        files: [new File(["data"], "one.txt", { type: "text/plain" })],
      },
    });
    const form = input.closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    release();
    expect(await screen.findByText("one.txt uploaded")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("blocks same-tick double clicks on intel enrichment", async () => {
    let release!: () => void;
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          release = () =>
            resolve(
              new Response(JSON.stringify({ ok: true, data: {} }), {
                status: 200,
                headers: { "content-type": "application/json" },
              }),
            );
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    mount(
      <FindingAssistPanel
        engagementId={props.engagementId}
        findingId="22222222-2222-4222-8222-222222222222"
        images={[]}
      />,
    );
    const button = screen.getByRole("button", {
      name: "Enrich EPSS / KEV / Exploit-DB",
    });
    fireEvent.click(button);
    fireEvent.click(button);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    release();
    await waitFor(() => expect(button).toBeEnabled());
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("omits inline image previews for pending, infected, or quarantined evidence", async () => {
    respond(200, {
      assets: [],
      evidence: [
        {
          id: "ev-clean",
          originalFilename: "clean.png",
          mediaType: "image/png",
          classification: "internal",
          malwareScanStatus: "clean",
          quarantinedAt: null,
          version: 1,
          sizeBytes: 128,
          sha256: "a".repeat(64),
        },
        {
          id: "ev-pending",
          originalFilename: "pending.png",
          mediaType: "image/png",
          classification: "internal",
          malwareScanStatus: "pending",
          quarantinedAt: null,
          version: 1,
          sizeBytes: 128,
          sha256: "b".repeat(64),
        },
        {
          id: "ev-infected",
          originalFilename: "infected.png",
          mediaType: "image/png",
          classification: "internal",
          malwareScanStatus: "infected",
          quarantinedAt: "2026-07-01T00:00:00.000Z",
          version: 1,
          sizeBytes: 128,
          sha256: "c".repeat(64),
        },
        {
          id: "ev-manual-q",
          originalFilename: "quarantined.png",
          mediaType: "image/png",
          classification: "internal",
          malwareScanStatus: "clean",
          quarantinedAt: "2026-07-01T00:00:00.000Z",
          version: 1,
          sizeBytes: 128,
          sha256: "d".repeat(64),
        },
      ],
    });
    mount(<EvidenceSection {...props} />);
    expect(await screen.findByAltText("Preview of clean.png")).toBeVisible();
    expect(screen.queryByAltText("Preview of pending.png")).toBeNull();
    expect(screen.queryByAltText("Preview of infected.png")).toBeNull();
    expect(screen.queryByAltText("Preview of quarantined.png")).toBeNull();
    expect(screen.getByText("pending.png")).toBeVisible();
    expect(screen.getByText("infected.png")).toBeVisible();
    expect(screen.getByText("quarantined.png")).toBeVisible();
  });

  it("changes who can see a file, and says what that means first", async () => {
    const posts: Array<{ url: string; body: unknown }> = [];
    let classification = "client_visible";
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({ url, body: JSON.parse(String(init.body)) });
          classification = "internal";
          return Response.json({ ok: true });
        }
        return Response.json({
          assets: [],
          evidence: [
            {
              id: "ev-1",
              originalFilename: "notes.txt",
              mediaType: "text/plain",
              classification,
              malwareScanStatus: "clean",
              version: 1,
              sizeBytes: 128,
              sha256: "a".repeat(64),
              classificationChoices:
                classification === "client_visible" ? ["internal"] : null,
            },
          ],
        });
      }),
    );
    mount(<EvidenceSection {...props} />);
    const select = await screen.findByLabelText("Classification of notes.txt");
    expect(
      Array.from((select as HTMLSelectElement).options, (o) => o.value),
    ).toEqual(["internal", "client_visible"]);
    const button = { name: "Change classification" };
    expect(screen.queryByRole("button", button)).toBeNull();
    fireEvent.change(select, { target: { value: "internal" } });
    expect(
      screen.getByText(/The client will no longer see this file/),
    ).toBeVisible();
    fireEvent.click(screen.getByRole("button", button));
    await waitFor(() =>
      expect(screen.queryByLabelText("Classification of notes.txt")).toBeNull(),
    );
    expect(posts).toEqual([
      {
        url: "/api/app/findings/evidence/ev-1/classification",
        body: {
          classification: "internal",
          engagementId: props.engagementId,
        },
      },
    ]);
  });

  it("shows loading state and surfaces query errors on FindingsLibraryPage", async () => {
    let release!: () => void;
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            release = () =>
              resolve(
                new Response(
                  JSON.stringify({
                    templates: [],
                    clients: [],
                    matrices: [],
                    timeZone: "UTC",
                    pagination: { page: 1, pageSize: 25, total: 0 },
                  }),
                  {
                    status: 200,
                    headers: { "content-type": "application/json" },
                  },
                ),
              );
          }),
      ),
    );
    mount(<FindingsLibraryPage />);
    expect(screen.getByText("Loading templates…")).toBeVisible();
    release();
    expect(
      await screen.findByText("No templates match this search."),
    ).toBeVisible();

    cleanup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    respond(403, {
      error: { code: "permission_denied", message: "Access denied" },
      requestId: "r",
    });
    mount(<FindingsLibraryPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "boundary: Access denied",
    );
  });

  it("submits template search filters via SPA navigation without blank params", async () => {
    const requestedUrls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        requestedUrls.push(String(input));
        return new Response(
          JSON.stringify({
            templates: [],
            clients: [],
            matrices: [],
            timeZone: "UTC",
            pagination: { page: 1, pageSize: 25, total: 0 },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    mount(<FindingsLibraryPage />);
    expect(
      await screen.findByText("No templates match this search."),
    ).toBeVisible();
    const searchForm = screen
      .getByRole("button", { name: "Search" })
      .closest("form")!;
    fireEvent.change(within(searchForm).getByLabelText("Search templates"), {
      target: { value: "  SQL injection  " },
    });
    fireEvent.change(within(searchForm).getByLabelText("Severity"), {
      target: { value: "high" },
    });
    fireEvent.change(within(searchForm).getByLabelText("Tag"), {
      target: { value: "   " },
    });
    fireEvent.submit(searchForm);
    await waitFor(() =>
      expect(requestedUrls).toContain(
        "/api/app/findings/library?q=SQL+injection&severity=high",
      ),
    );
  });

  it("clears the draft and shows status confirmation after accepting an AI draft", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (String(url).endsWith("/assist")) {
          return new Response(
            JSON.stringify({
              ok: true,
              data: {
                draft: "Use parameterised queries.",
                field: "remediation",
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
    );
    mount(
      <FindingAssistPanel
        engagementId={props.engagementId}
        findingId="22222222-2222-4222-8222-222222222222"
        images={[]}
      />,
    );
    fireEvent.click(screen.getByText("AI assist and intel"));
    fireEvent.change(screen.getByLabelText("Confirmation"), {
      target: {
        value: "I confirm this data may be sent to the configured AI provider",
      },
    });
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Generate untrusted draft" })
        .closest("form")!,
    );
    expect(
      await screen.findByText("Use parameterised queries."),
    ).toBeInTheDocument();
    fireEvent.submit(
      screen
        .getByRole("button", { name: "Accept into remediation" })
        .closest("form")!,
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Draft accepted into remediation.",
    );
    expect(screen.queryByText("Use parameterised queries.")).toBeNull();
  });

  it("blocks preview, download, and annotation on quarantined or pending-scan evidence and filters the register", async () => {
    respond(200, {
      assets: [],
      evidence: [
        {
          id: "ev-clean",
          originalFilename: "login-bypass.png",
          mediaType: "image/png",
          classification: "client_visible",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 2048,
          sha256: "a".repeat(64),
        },
        {
          id: "ev-quarantined",
          originalFilename: "payload.png",
          mediaType: "image/png",
          classification: "internal",
          malwareScanStatus: "infected",
          quarantinedAt: "2026-12-27T00:00:00Z",
          version: 1,
          sizeBytes: 512,
          sha256: "b".repeat(64),
        },
        {
          id: "ev-pending",
          originalFilename: "queued-capture.png",
          mediaType: "image/png",
          classification: "restricted",
          malwareScanStatus: "pending",
          version: 1,
          sizeBytes: 1024,
          sha256: "c".repeat(64),
        },
      ],
    });
    mount(<EvidenceSection {...props} />);
    expect(await screen.findByText("login-bypass.png")).toBeInTheDocument();
    expect(screen.getByText("quarantined")).toBeInTheDocument();
    expect(
      screen.getByText(
        "This file is quarantined. Preview, download, and annotation are disabled.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "This file is awaiting a malware scan. Preview, download, and annotation unlock once the scan passes.",
      ),
    ).toBeInTheDocument();
    // Only the clean image gets Preview, Download, img preview, and annotation controls.
    expect(screen.getAllByRole("link", { name: "Preview" })).toHaveLength(1);
    expect(screen.getAllByRole("button", { name: "Download" })).toHaveLength(1);
    expect(screen.getAllByText("Create annotated version")).toHaveLength(1);
    expect(screen.getByRole("status")).toHaveTextContent("3 evidence items");

    fireEvent.change(screen.getByLabelText("Filter classification"), {
      target: { value: "client_visible" },
    });
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 3 evidence items",
    );
    expect(screen.getByText("login-bypass.png")).toBeInTheDocument();
    expect(screen.queryByText("payload.png")).toBeNull();

    fireEvent.change(screen.getByLabelText("Filter evidence"), {
      target: { value: "nonexistent" },
    });
    expect(
      screen.getByText("No evidence matches the active filter."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("payload.png")).toBeInTheDocument();
    expect(screen.getByText("queued-capture.png")).toBeInTheDocument();
  });

  it("hides Upload evidence and annotation forms when canUploadEvidence is false", async () => {
    respond(200, {
      assets: [],
      canUploadEvidence: false,
      evidence: [
        {
          id: "ev-ro",
          originalFilename: "readonly-proof.png",
          mediaType: "image/png",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 1024,
          sha256: "d".repeat(64),
        },
      ],
    });
    mount(<EvidenceSection {...props} />);
    expect(await screen.findByText("readonly-proof.png")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Preview" })).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Download" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Upload evidence" }),
    ).toBeNull();
    expect(screen.queryByText("Create annotated version")).toBeNull();
  });

  it("limits EvidenceUploadZone classifications to uploadClassifications when provided", async () => {
    respond(200, {
      assets: [],
      canUploadEvidence: true,
      uploadClassifications: ["internal"],
      evidence: [],
    });
    mount(<EvidenceSection {...props} />);
    const uploadHeading = await screen.findByRole("heading", {
      name: "Upload evidence",
    });
    const uploadForm = uploadHeading.closest("form")!;
    const select = within(uploadForm).getByLabelText(
      "Classification",
    ) as HTMLSelectElement;
    expect(select).toHaveValue("internal");
    expect(Array.from(select.options).map((option) => option.value)).toEqual([
      "internal",
    ]);
  });

  it("hides AnnotationForm when canAnnotate is false on a client-visible image", async () => {
    respond(200, {
      assets: [],
      canUploadEvidence: true,
      uploadClassifications: ["internal"],
      evidence: [
        {
          id: "ev-client-img",
          originalFilename: "client-proof.png",
          mediaType: "image/png",
          classification: "client_visible",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 1024,
          sha256: "e".repeat(64),
          canAnnotate: false,
        },
      ],
    });
    mount(<EvidenceSection {...props} />);
    expect(await screen.findByText("client-proof.png")).toBeInTheDocument();
    expect(screen.queryByText("Create annotated version")).toBeNull();
    expect(
      screen.getByText(
        "Annotating client-visible evidence requires restricted-evidence permission.",
      ),
    ).toBeInTheDocument();
  });

  it("excludes changes_requested from bulk update statuses", () => {
    expect(permittedBulkStatuses(true, true)).not.toContain(
      "changes_requested",
    );
    expect(permittedBulkStatuses(false, true)).not.toContain(
      "changes_requested",
    );
    expect(permittedBulkStatuses(false, true)).toContain("peer_reviewed");
  });

  it("shows inline Preview only for safe media types and forces Download for PDF, DOCX, MP4, and ZIP evidence", async () => {
    respond(200, {
      assets: [],
      canUploadEvidence: false,
      evidence: [
        {
          id: "ev-png",
          originalFilename: "shot.png",
          mediaType: "image/png",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 512,
          sha256: "a".repeat(64),
        },
        {
          id: "ev-txt",
          originalFilename: "output.txt",
          mediaType: "text/plain",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 256,
          sha256: "b".repeat(64),
        },
        {
          id: "ev-yaml",
          originalFilename: "config.yaml",
          mediaType: "application/yaml",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 128,
          sha256: "e".repeat(64),
        },
        {
          id: "ev-pdf",
          originalFilename: "manual.pdf",
          mediaType: "application/pdf",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 4096,
          sha256: "c".repeat(64),
        },
        {
          id: "ev-docx",
          originalFilename: "notes.docx",
          mediaType:
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 4096,
          sha256: "f".repeat(64),
        },
        {
          id: "ev-mp4",
          originalFilename: "demo.mp4",
          mediaType: "video/mp4",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 8192,
          sha256: "1".repeat(64),
        },
        {
          id: "ev-zip",
          originalFilename: "capture.zip",
          mediaType: "application/zip",
          classification: "internal",
          malwareScanStatus: "clean",
          version: 1,
          sizeBytes: 2048,
          sha256: "d".repeat(64),
        },
      ],
    });
    mount(<EvidenceSection {...props} />);
    expect(await screen.findByText("shot.png")).toBeInTheDocument();
    expect(screen.getByText("config.yaml")).toBeInTheDocument();
    expect(screen.getByText("manual.pdf")).toBeInTheDocument();
    expect(screen.getByText("notes.docx")).toBeInTheDocument();
    expect(screen.getByText("demo.mp4")).toBeInTheDocument();
    expect(screen.getByText("capture.zip")).toBeInTheDocument();

    const previewLinks = screen.getAllByRole("link", { name: "Preview" });
    expect(previewLinks).toHaveLength(3);
    expect(previewLinks.map((link) => link.getAttribute("href"))).toEqual([
      "/api/v1/evidence/ev-png/preview",
      "/api/v1/evidence/ev-txt/preview",
      "/api/v1/evidence/ev-yaml/preview",
    ]);
    expect(screen.getAllByRole("button", { name: "Download" })).toHaveLength(7);
  });

  it("preserves queued files and metadata in EvidenceUploadZone on 401 session expiry", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let uploadCalls = 0;
    let expired = false;
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/v1/engagements/") && url.endsWith("/evidence")) {
          uploadCalls += 1;
          if (uploadCalls === 1) {
            return new Response(
              JSON.stringify({
                results: [{ ok: true, filename: "first.png" }],
              }),
              { status: 201, headers: { "content-type": "application/json" } },
            );
          }
          expired = true;
          return new Response(
            JSON.stringify({
              error: {
                code: "authentication_required",
                message: "Session expired",
              },
            }),
            { status: 401, headers: { "content-type": "application/json" } },
          );
        }
        if (expired) {
          return new Response(
            JSON.stringify({
              error: {
                code: "authentication_required",
                message: "Session expired",
              },
            }),
            { status: 401, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            assets: [],
            canUploadEvidence: true,
            uploadClassifications: ["internal", "client_visible"],
            evidence: [],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    );

    mount(<EvidenceSection {...props} />);
    const uploadHeading = await screen.findByRole("heading", {
      name: "Upload evidence",
    });
    const form = uploadHeading.closest("form")!;
    const fileInput = form.querySelector(
      'input[type="file"]',
    ) as HTMLInputElement;
    const reasonInput = within(form).getByLabelText(
      "Restriction reason",
    ) as HTMLInputElement;
    fireEvent.change(reasonInput, {
      target: { value: "Contains customer session token" },
    });
    fireEvent.change(fileInput, {
      target: {
        files: [
          new File(["a"], "first.png", { type: "image/png" }),
          new File(["b"], "second.png", { type: "image/png" }),
          new File(["c"], "third.png", { type: "image/png" }),
        ],
      },
    });

    fireEvent.click(
      within(form).getByRole("button", { name: "Upload 3 files" }),
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/session expired/i);
    expect(
      within(alert).getByRole("link", { name: /sign in in a new tab/i }),
    ).toHaveAttribute("target", "_blank");
    await waitFor(() =>
      expect(
        within(form).getByRole("button", { name: "Upload 2 files" }),
      ).toBeEnabled(),
    );
    expect(assignSpy).not.toHaveBeenCalled();
    // First file uploaded; second and third remain queued with metadata intact
    // without triggering an unauthenticated refetch that would unmount the form.
    expect(screen.getByText("first.png uploaded")).toBeInTheDocument();
    const queue = within(form).getByRole("list", {
      name: "Files ready to upload",
    });
    expect(within(queue).queryByText("first.png")).toBeNull();
    expect(within(queue).getByText("second.png")).toBeInTheDocument();
    expect(within(queue).getByText("third.png")).toBeInTheDocument();
    expect(reasonInput).toHaveValue("Contains customer session token");
  });
});
