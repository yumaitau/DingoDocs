import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { browserNavigation } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import IntegrationsPage, {
  type IntegrationsPageData,
} from "./integrations-page";
import { apiKeyDateBounds } from "./key-lifetime";

const page: IntegrationsPageData = {
  keys: [
    {
      id: "11111111-1111-4111-8111-111111111111",
      name: "Army credential",
      kind: "personal",
      prefix: "dd_pat_abcdefgh",
      scopes: ["clients:read"],
      expiresAt: null,
      serviceAccount: null,
    },
  ],
  hooks: [
    {
      id: "h1",
      name: "Hook",
      url: "https://x.test/h",
      events: ["*"],
      version: 2,
    },
  ],
  channels: [{ id: "c1", name: "Team", provider: "slack" }],
  ai: null,
  failures: [{ id: "f1" }],
  scopes: ["clients:read", "findings:read"],
  notificationProviders: ["in_app", "smtp"],
  aiProviders: ["ollama", "openai", "anthropic"],
  aiConfirmation:
    "I confirm this data may be sent to the configured AI provider",
  defaultApiKeyLifetimeDays: 90,
  maxApiKeyLifetimeDays: 365,
};

function renderPage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <IntegrationsPage />
    </QueryClientProvider>,
  );
}

function mockFetch(handler: (url: string, init?: RequestInit) => unknown) {
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) =>
    Response.json(handler(url, init)),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("integrations page", () => {
  it("renders the sections, lists and texts the e2e suites select", async () => {
    mockFetch(() => page);
    renderPage();
    expect(
      await screen.findByRole("heading", {
        name: "Integrations and automation",
      }),
    ).toBeInTheDocument();
    for (const name of [
      "API credentials",
      "Signed webhooks",
      "Notification channels",
      "Optional AI provider",
      "MCP server for live testing notes",
    ])
      expect(screen.getByRole("heading", { name })).toBeInTheDocument();
    expect(screen.getByPlaceholderText("Credential name")).toBeInTheDocument();
    expect(
      screen.getByPlaceholderText("Service account name (if applicable)"),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("clients:read")).toBeInTheDocument();
    expect(screen.getByText("Hook · secret v2")).toBeInTheDocument();
    expect(screen.getByText("Team · slack")).toBeInTheDocument();
    expect(
      screen.getByText("1 webhook delivery failure requires attention."),
    ).toBeInTheDocument();
    expect(screen.getByText(/Organisation:\s*disabled/)).toBeInTheDocument();
    expect(
      screen.getByText(
        "Optional. Defaults to 90 days; the maximum is 365 days.",
      ),
    ).toBeInTheDocument();
  });

  it("says so when there are no credentials, webhooks or channels", async () => {
    mockFetch(() => ({ ...page, keys: [], hooks: [], channels: [] }));
    renderPage();
    for (const text of [
      "No API credentials yet.",
      "No webhooks yet.",
      "No notification channels yet.",
    ])
      expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it("creates a credential and shows the one-time secret", async () => {
    const fetchMock = mockFetch((url) =>
      url.endsWith("/create-api-key")
        ? {
            ok: true,
            data: {
              secret: "dd_pat_secret",
              message: "Copy this API key now. It cannot be shown again.",
            },
          }
        : page,
    );
    renderPage();
    fireEvent.change(await screen.findByPlaceholderText("Credential name"), {
      target: { value: "Browser API" },
    });
    fireEvent.click(screen.getByLabelText("clients:read"));
    fireEvent.click(screen.getByRole("button", { name: "Create credential" }));
    const secret = await screen.findByLabelText(
      "One-time secret or untrusted draft",
    );
    expect(secret).toHaveValue("dd_pat_secret");
    const call = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith("/create-api-key"),
    )!;
    expect(JSON.parse(String(call[1]?.body))).toMatchObject({
      name: "Browser API",
      kind: "personal",
      scopes: "clients:read",
    });
    expect(new Headers(call[1]?.headers).get("X-DingoDocs-Action")).toBe("1");
  });

  it("revokes a key through the confirmation dialog", async () => {
    const fetchMock = mockFetch((url) =>
      url.endsWith("/revoke-api-key") ? { ok: true } : page,
    );
    renderPage();
    const row = (await screen.findByText(/Army credential/)).closest("li")!;
    fireEvent.click(within(row).getByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Revoke API key?",
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Revoke key" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([url]) =>
          String(url).endsWith("/revoke-api-key"),
        ),
      ).toBe(true),
    );
    const call = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith("/revoke-api-key"),
    )!;
    expect(JSON.parse(String(call[1]?.body))).toEqual({
      apiKeyId: page.keys[0]!.id,
    });
  });

  it("shows action errors as an alert", async () => {
    mockFetch((url) =>
      url.endsWith("/create-webhook")
        ? { ok: true, data: { error: "URL cannot target a private network" } }
        : page,
    );
    renderPage();
    fireEvent.change(await screen.findByPlaceholderText("Webhook name"), {
      target: { value: "Hook" },
    });
    fireEvent.change(
      screen.getByPlaceholderText("https://receiver.example/hooks/dingodocs"),
      { target: { value: "http://localhost/x" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Create webhook" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "URL cannot target a private network",
    );
  });

  it("surfaces API key revocation errors in an alert", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/revoke-api-key")
          ? Response.json(
              {
                error: {
                  code: "forbidden",
                  message: "Cannot revoke another member's API key",
                },
              },
              { status: 403 },
            )
          : Response.json(page),
      ),
    );
    renderPage();
    const row = (await screen.findByText(/Army credential/)).closest("li")!;
    fireEvent.click(within(row).getByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Revoke API key?",
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Revoke key" }));
    expect(await within(row).findByRole("alert")).toHaveTextContent(
      "Cannot revoke another member's API key",
    );
  });

  it("ignores duplicate synchronous submissions while a credential request is in flight", async () => {
    let resolveCreate!: (res: Response) => void;
    let createCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string) => {
        if (url.endsWith("/create-api-key")) {
          createCalls += 1;
          return new Promise<Response>((resolve) => {
            resolveCreate = resolve;
          });
        }
        return Promise.resolve(Response.json(page));
      }),
    );
    renderPage();
    const input = await screen.findByPlaceholderText("Credential name");
    fireEvent.change(input, { target: { value: "Single key" } });
    const form = input.closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    await waitFor(() => expect(createCalls).toBe(1));
    resolveCreate(
      Response.json({
        ok: true,
        data: { secret: "dd_pat_once", message: "Created" },
      }),
    );
    await waitFor(() =>
      expect(screen.getByDisplayValue("dd_pat_once")).toBeInTheDocument(),
    );
    expect(createCalls).toBe(1);
  });

  it("explains the 24-hour overlap window when rotating a webhook secret", async () => {
    mockFetch(() => page);
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: "Rotate secret" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Rotate webhook secret?",
    });
    expect(dialog).toHaveTextContent(
      "The previous secret remains valid for 24 hours",
    );
  });

  it("displays API key expiry status, webhook events, and delivery failure diagnostics", async () => {
    mockFetch(() => ({
      ...page,
      keys: [
        {
          id: "22222222-2222-4222-8222-222222222222",
          name: "Expired scanner",
          kind: "service_account",
          prefix: "dd_svc_old12345",
          scopes: ["imports:write"],
          expiresAt: "2020-01-15T00:00:00.000Z",
          serviceAccount: "nuclei-ci",
        },
        {
          id: "33333333-3333-4333-8333-333333333333",
          name: "Active key",
          kind: "personal",
          prefix: "dd_pat_act12345",
          scopes: ["findings:read"],
          expiresAt: "2099-06-15T00:00:00.000Z",
          serviceAccount: null,
        },
      ],
      hooks: [
        {
          id: "h1",
          name: "SIEM relay",
          url: "https://siem.example/hook",
          events: ["finding.published", "report.published"],
          version: 3,
        },
      ],
      failures: [
        {
          id: "f1",
          webhookId: "h1",
          eventType: "report.published",
          status: "retrying",
          attempts: 3,
          responseStatus: "503",
          lastError: "Upstream receiver timed out",
          createdAt: "2026-12-27T01:00:00.000Z",
        },
      ],
    }));
    renderPage();
    expect(await screen.findByText("expired")).toBeInTheDocument();
    expect(
      screen.getByText(`Expired ${formatDate("2020-01-15T00:00:00.000Z")}`),
    ).toBeInTheDocument();
    expect(
      screen.getByText(`Expires ${formatDate("2099-06-15T00:00:00.000Z")}`),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Events: finding.published, report.published"),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByText("View delivery failures"));
    expect(
      screen.getByText(
        "SIEM relay · report.published · retrying · 3 attempts · HTTP 503",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Upstream receiver timed out")).toBeInTheDocument();
  });

  it("pauses, resumes, and removes webhooks with confirmation", async () => {
    let hookEnabled = true;
    const fetchMock = mockFetch((url, init) => {
      if (url.endsWith("/toggle-webhook")) {
        const body = JSON.parse(String(init?.body)) as { enabled: boolean };
        hookEnabled = body.enabled;
        return { ok: true };
      }
      if (url.endsWith("/delete-webhook")) return { ok: true };
      return {
        ...page,
        hooks: [{ ...page.hooks[0]!, enabled: hookEnabled }],
      };
    });
    renderPage();
    const row = (await screen.findByText("Hook · secret v2")).closest("li")!;
    fireEvent.click(within(row).getByRole("button", { name: "Pause" }));
    await waitFor(() =>
      expect(within(row).getByText("paused")).toBeInTheDocument(),
    );
    expect(
      within(row).getByRole("button", { name: "Resume" }),
    ).toBeInTheDocument();
    const toggleCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith("/toggle-webhook"),
    )!;
    expect(JSON.parse(String(toggleCall[1]?.body))).toEqual({
      webhookId: "h1",
      enabled: false,
    });

    fireEvent.click(within(row).getByRole("button", { name: "Remove" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Remove webhook?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove webhook" }),
    );
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([url]) =>
          String(url).endsWith("/delete-webhook"),
        ),
      ).toBe(true),
    );
    const deleteCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith("/delete-webhook"),
    )!;
    expect(JSON.parse(String(deleteCall[1]?.body))).toEqual({
      webhookId: "h1",
    });
  });

  it("pauses, resumes, and removes notification channels and surfaces errors", async () => {
    let channelEnabled = false;
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/toggle-notification-channel")) {
        const body = JSON.parse(String(init?.body)) as { enabled: boolean };
        channelEnabled = body.enabled;
        return Response.json({ ok: true });
      }
      if (url.endsWith("/delete-notification-channel")) {
        return Response.json(
          {
            error: {
              code: "not_found",
              message: "Notification channel was not found",
            },
          },
          { status: 404 },
        );
      }
      return Response.json({
        ...page,
        channels: [{ ...page.channels[0]!, enabled: channelEnabled }],
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderPage();
    const row = (await screen.findByText("Team · slack")).closest("li")!;
    expect(within(row).getByText("paused")).toBeInTheDocument();
    fireEvent.click(within(row).getByRole("button", { name: "Resume" }));
    await waitFor(() =>
      expect(
        within(row).getByRole("button", { name: "Pause" }),
      ).toBeInTheDocument(),
    );
    const toggleCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith("/toggle-notification-channel"),
    )!;
    expect(JSON.parse(String(toggleCall[1]?.body))).toEqual({
      channelId: "c1",
      enabled: true,
    });

    fireEvent.click(within(row).getByRole("button", { name: "Remove" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Remove notification channel?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Remove channel" }),
    );
    expect(await within(row).findByRole("alert")).toHaveTextContent(
      "Notification channel was not found",
    );
  });

  it("copies one-time secrets, resets forms on success, preserves inputs on error, and redirects on 401 key revocation", async () => {
    const writeText = vi.fn(async () => {});
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    mockFetch((url) => {
      if (url.endsWith("/create-api-key")) {
        return {
          ok: true,
          data: {
            secret: "dd_pat_copy_me",
            message: "Copy this API key now. It cannot be shown again.",
          },
        };
      }
      if (url.endsWith("/create-webhook")) {
        return {
          ok: true,
          data: { error: "URL cannot target a private network" },
        };
      }
      return page;
    });
    renderPage();

    // Create credential -> resets input and copies one-time secret
    const nameInput = await screen.findByPlaceholderText("Credential name");
    fireEvent.change(nameInput, { target: { value: "CLI key" } });
    fireEvent.click(screen.getByLabelText("clients:read"));
    fireEvent.click(screen.getByRole("button", { name: "Create credential" }));
    expect(
      await screen.findByLabelText("One-time secret or untrusted draft"),
    ).toHaveValue("dd_pat_copy_me");
    expect(nameInput).toHaveValue("");

    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    expect(await screen.findByRole("button", { name: "Copied" })).toBeVisible();
    expect(writeText).toHaveBeenCalledWith("dd_pat_copy_me");

    // Failed webhook submission preserves typed values
    const hookName = screen.getByPlaceholderText("Webhook name");
    const hookUrl = screen.getByPlaceholderText(
      "https://receiver.example/hooks/dingodocs",
    );
    fireEvent.change(hookName, { target: { value: "Private Hook" } });
    fireEvent.change(hookUrl, { target: { value: "http://127.0.0.1/hook" } });
    fireEvent.click(screen.getByRole("button", { name: "Create webhook" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "URL cannot target a private network",
    );
    expect(hookName).toHaveValue("Private Hook");
    expect(hookUrl).toHaveValue("http://127.0.0.1/hook");

    // 401 on API key revocation redirects to sign-in
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/revoke-api-key")
          ? Response.json(
              {
                error: {
                  code: "authentication_required",
                  message: "Authentication required",
                },
              },
              { status: 401 },
            )
          : Response.json(page),
      ),
    );
    try {
      const row = (await screen.findByText(/Army credential/)).closest("li")!;
      fireEvent.click(within(row).getByRole("button", { name: "Revoke" }));
      const dialog = await screen.findByRole("dialog", {
        name: "Revoke API key?",
      });
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Revoke key" }),
      );
      await waitFor(() =>
        expect(assignSpy).toHaveBeenCalledWith(
          expect.stringMatching(/^\/sign-in\?next=/),
        ),
      );
    } finally {
      assignSpy.mockRestore();
    }
  });

  it("prefills saved AI configuration and keeps values across saves without resetting to ollama", async () => {
    const savedBodies: Array<Record<string, unknown>> = [];
    let currentPage: IntegrationsPageData = {
      ...page,
      ai: {
        provider: "openai",
        model: "gpt-4.1-mini",
        baseUrl: "https://gateway.example.test/v1",
        hasApiKey: true,
        enabled: true,
      },
    };
    mockFetch((url, init) => {
      if (url.endsWith("/configure-ai")) {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        savedBodies.push(body);
        currentPage = {
          ...currentPage,
          ai: {
            provider: String(body.provider),
            model: String(body.model),
            baseUrl: String(body.baseUrl || ""),
            hasApiKey: body.provider !== "ollama",
            enabled: body.enabled === "on",
          },
        };
        return {
          ok: true,
          data: { message: "AI provider configuration saved." },
        };
      }
      return currentPage;
    });

    renderPage();
    const modelInput = await screen.findByPlaceholderText(
      "Provider model identifier",
    );
    const baseUrlInput = screen.getByPlaceholderText(
      "Optional provider base URL",
    );
    const apiKeyInput = screen.getByPlaceholderText("Provider API key");
    const enabledBox = screen.getByLabelText("Enable for this organisation");
    const providerSelect = modelInput
      .closest("form")!
      .querySelector('select[name="provider"]') as HTMLSelectElement;

    expect(providerSelect).toHaveValue("openai");
    expect(modelInput).toHaveValue("gpt-4.1-mini");
    expect(baseUrlInput).toHaveValue("https://gateway.example.test/v1");
    expect(enabledBox).toBeChecked();
    expect(
      screen.getByText(
        "An API key is saved for this provider. Leave the API key blank to keep it.",
      ),
    ).toBeInTheDocument();

    fireEvent.change(modelInput, { target: { value: "gpt-4.1" } });
    fireEvent.change(apiKeyInput, { target: { value: "sk-rotate" } });
    fireEvent.click(
      screen.getByRole("button", { name: "Save AI configuration" }),
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "AI provider configuration saved.",
    );
    expect(savedBodies).toEqual([
      {
        provider: "openai",
        model: "gpt-4.1",
        baseUrl: "https://gateway.example.test/v1",
        apiKey: "sk-rotate",
        enabled: "on",
      },
    ]);
    // Saved settings stay populated and only the password field clears.
    expect(providerSelect).toHaveValue("openai");
    expect(modelInput).toHaveValue("gpt-4.1");
    expect(baseUrlInput).toHaveValue("https://gateway.example.test/v1");
    expect(enabledBox).toBeChecked();
    expect(apiKeyInput).toHaveValue("");

    // Switching to Ollama warns that saving will clear the stored API key.
    fireEvent.change(providerSelect, { target: { value: "ollama" } });
    expect(
      screen.getByText("Saving with Ollama clears the stored API key."),
    ).toBeInTheDocument();
  });
});

describe("api key date bounds", () => {
  it("matches key-lifetime.test.ts bounds", () => {
    const now = new Date("2026-11-04T10:00:00.000Z");
    expect(apiKeyDateBounds(now)).toEqual({
      min: "2026-11-04",
      max: "2027-11-04",
      defaultValue: "2027-02-02",
    });
  });
});
