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
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, browserNavigation } from "@/lib/api";
import { ReportLayoutEditor } from "./layout-editor";
import type { ReportTemplateDefinition } from "./lib";
import {
  NewTemplatePage,
  TemplatePage,
  TemplatesPage,
} from "./templates-pages";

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

function sampleDefinition(
  overrides: Partial<ReportTemplateDefinition> = {},
): ReportTemplateDefinition {
  return {
    sections: [
      { id: "sec-img", type: "image", title: "Login proof", content: "" },
      {
        id: "sec-prose",
        type: "prose",
        title: "Summary",
        content: "Executive overview.",
      },
    ],
    branding: {
      organisationName: "Harbour Security",
      primaryColour: "#174b6b",
      accentColour: "#d59b2d",
    },
    typography: {
      bodyFont: "Inter",
      headingFont: "Inter",
      bodySize: 11,
      pageSize: "A4",
    },
    header: { left: "Harbour Security" },
    footer: { left: "Confidential", showPageNumbers: true },
    classification: "Confidential",
    ...overrides,
  };
}

describe("TemplatesPage, NewTemplatePage, and TemplatePage", () => {
  it("lists latest and superseded templates with appropriate edit/copy links", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          templates: [
            {
              id: "tpl/latest",
              name: "Standard Pentest",
              version: 3,
              clientId: null,
              supersededAt: null,
              sections: [
                { id: "s1", type: "cover" },
                { id: "s2", type: "executive_summary" },
              ],
            },
            {
              id: "tpl-old",
              name: "Standard Pentest",
              version: 2,
              clientId: "client-1",
              supersededAt: "2026-11-01T00:00:00Z",
              sections: [{ id: "s1", type: "findings" }],
            },
          ],
        }),
      ),
    );

    renderRoutes(
      [{ path: "/templates", element: <TemplatesPage /> }],
      "/templates",
    );

    expect(await screen.findByText("v3")).toBeInTheDocument();
    expect(
      screen.getByText(/Organisation · 2 sections · Latest/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Client-specific · 1 sections · Superseded/),
    ).toBeInTheDocument();

    const editLinks = screen.getAllByRole("link", { name: "Edit layout" });
    expect(editLinks).toHaveLength(1);
    expect(editLinks[0]).toHaveAttribute("href", "/templates/tpl%2Flatest");

    const copyLinks = screen.getAllByRole("link", {
      name: "Use as starting point",
    });
    expect(copyLinks).toHaveLength(2);
    expect(copyLinks[0]).toHaveAttribute(
      "href",
      "/templates/new?copy=tpl%2Flatest",
    );
  });

  it("renders empty state when no report templates exist", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ templates: [] })),
    );

    renderRoutes(
      [{ path: "/templates", element: <TemplatesPage /> }],
      "/templates",
    );

    expect(
      await screen.findByText("No report templates yet."),
    ).toBeInTheDocument();
  });

  it("hides report template management controls when canManageTemplates is false", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          canManageTemplates: false,
          templates: [
            {
              id: "tpl-latest",
              name: "Standard Pentest",
              version: 3,
              clientId: null,
              supersededAt: null,
              sections: [{ id: "s1", type: "cover" }],
            },
          ],
        }),
      ),
    );

    renderRoutes(
      [{ path: "/templates", element: <TemplatesPage /> }],
      "/templates",
    );

    expect(await screen.findByText("Standard Pentest")).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "Open template builder" }),
    ).toBeNull();
    expect(screen.queryByRole("link", { name: "Edit layout" })).toBeNull();
    expect(
      screen.queryByRole("link", { name: "Use as starting point" }),
    ).toBeNull();
  });

  it("prefills NewTemplatePage from ?copy, switches starters, and saves with redirect", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    const baseDef = sampleDefinition();
    const blankDef = sampleDefinition({
      sections: [
        { id: "sec-blank", type: "prose", title: "Blank page", content: "" },
      ],
    });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push({
            url,
            body: JSON.parse(String(init.body)) as Record<string, unknown>,
          });
          return jsonResponse({ ok: true, redirect: "/templates/tpl-new" });
        }
        return jsonResponse({
          clients: [{ id: "client-1", name: "Northstar Bank" }],
          source: {
            id: "tpl-src",
            name: "Annual Web Report",
            version: 1,
            clientId: "client-1",
            definition: baseDef,
            customCss: "body { color: #111; }",
            supersededAt: null,
          },
          definition: baseDef,
          starters: {
            pentest: baseDef,
            blank: blankDef,
          },
        });
      }),
    );

    renderRoutes(
      [{ path: "/templates/new", element: <NewTemplatePage /> }],
      "/templates/new?copy=tpl-src",
    );

    const nameInput = await screen.findByLabelText("Template name");
    expect(nameInput).toHaveValue("Annual Web Report copy");

    fireEvent.change(screen.getByLabelText(/Start from/), {
      target: { value: "blank" },
    });
    expect(
      await screen.findByText("Starter loaded. Save to keep this layout."),
    ).toBeInTheDocument();

    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );

    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].url).toBe("/api/app/reports/create-report-template");
    expect(posts[0].body.name).toBe("Annual Web Report copy");
    expect(posts[0].body.clientId).toBe("client-1");
    expect(String(posts[0].body.definition)).toContain("Blank page");
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith("/templates/tpl-new"),
    );
  });

  it("renders superseded notice on TemplatePage when supersededAt is set", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          template: {
            id: "tpl-old",
            name: "Legacy Report",
            version: 1,
            clientId: null,
            definition: sampleDefinition(),
            customCss: null,
            supersededAt: "2026-10-01T00:00:00Z",
          },
        }),
      ),
    );

    renderRoutes(
      [{ path: "/templates/:id", element: <TemplatePage /> }],
      "/templates/tpl-old",
    );

    expect(
      await screen.findByText(/This template has a newer version/),
    ).toBeInTheDocument();
  });
});

describe("ReportLayoutEditor", () => {
  it("clears stale upload errors when switching blocks and resets the file input", async () => {
    render(
      <ReportLayoutEditor
        initialDefinition={sampleDefinition()}
        onSave={async () => undefined}
        submitLabel="Save layout"
      />,
    );

    const blocks = screen.getAllByTestId("report-block");
    expect(blocks).toHaveLength(2);

    // Select the screenshot block and upload an unsupported file type.
    fireEvent.click(blocks[0]);
    const fileInput = (await screen.findByLabelText(
      "Upload screenshot",
    )) as HTMLInputElement;
    const badFile = new File(["not-a-png"], "note.txt", { type: "text/plain" });
    fireEvent.change(fileInput, { target: { files: [badFile] } });

    expect(
      await screen.findByText("Choose a PNG or JPEG screenshot under 2 MB."),
    ).toBeInTheDocument();
    expect(fileInput.value).toBe("");

    // Switching to the prose block must clear the stale screenshot error.
    fireEvent.click(blocks[1]);
    await waitFor(() =>
      expect(
        screen.queryByText("Choose a PNG or JPEG screenshot under 2 MB."),
      ).not.toBeInTheDocument(),
    );
  });

  it("preserves edits with an inline sign-in recovery alert on 401 and guards beforeunload while dirty", async () => {
    const assign = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});

    let mode: "domain-error" | "auth-401" | "ok" = "domain-error";
    render(
      <ReportLayoutEditor
        initialDefinition={sampleDefinition()}
        onSave={async () => {
          if (mode === "domain-error") {
            throw new ApiError(400, {
              error: {
                code: "validation_error",
                message: "Template name already exists",
              },
            });
          }
          if (mode === "auth-401") {
            throw new ApiError(401, {
              error: { code: "unauthenticated", message: "Sign in again" },
            });
          }
        }}
        submitLabel="Save layout"
      />,
    );

    // Clean editor does not block beforeunload.
    const cleanUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(cleanUnload);
    expect(cleanUnload.defaultPrevented).toBe(false);

    // Edit branding field -> editor becomes dirty and guards beforeunload.
    const orgInput = screen.getByLabelText("Organisation name");
    fireEvent.change(orgInput, { target: { value: "Unsaved Org Edit" } });
    expect(screen.getByRole("status")).toHaveTextContent("Unsaved changes");
    const dirtyUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(dirtyUnload);
    expect(dirtyUnload.defaultPrevented).toBe(true);

    // Domain error surfaces cleanly and keeps typed value.
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    expect(
      await screen.findByText("Template name already exists"),
    ).toBeInTheDocument();
    expect(orgInput).toHaveValue("Unsaved Org Edit");

    // 401 session expiry must NOT navigate away; edits stay intact with a new-tab sign-in link.
    mode = "auth-401";
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Your session expired. Your edits are still on this page.",
    );
    const link = within(alert).getByRole("link", {
      name: "Sign in in a new tab",
    });
    expect(link).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/sign-in\?next=/),
    );
    expect(link).toHaveAttribute("target", "_blank");
    expect(assign).not.toHaveBeenCalled();
    expect(orgInput).toHaveValue("Unsaved Org Edit");

    // Saving successfully after re-authenticating clears the alert and beforeunload guard.
    mode = "ok";
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    expect(await screen.findByText("Saved successfully.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    const savedUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(savedUnload);
    expect(savedUnload.defaultPrevented).toBe(false);
  });

  it("keeps header.right in sync with classification across saves without clobbering custom headers", async () => {
    const saved: Array<Record<string, unknown>> = [];
    const draftDef = {
      ...sampleDefinition(),
      classification: "Confidential",
      header: { left: "Yuma Security", right: "Confidential" },
    };

    render(
      <ReportLayoutEditor
        initialDefinition={draftDef}
        onSave={async (payload) => {
          saved.push(
            JSON.parse(String(payload.definition)) as Record<string, unknown>,
          );
        }}
        submitLabel="Save draft"
      />,
    );

    const clsInput = screen.getByLabelText("Classification");
    const form = screen.getByRole("form", { name: "Report layout editor" });

    fireEvent.change(clsInput, { target: { value: "TLP:AMBER" } });
    fireEvent.submit(form);
    await waitFor(() => expect(saved).toHaveLength(1));
    expect((saved[0].header as { right?: string }).right).toBe("TLP:AMBER");

    // Second save in the same mounted editor keeps header.right aligned.
    fireEvent.change(clsInput, { target: { value: "TLP:RED" } });
    fireEvent.submit(form);
    await waitFor(() => expect(saved).toHaveLength(2));
    expect((saved[1].header as { right?: string }).right).toBe("TLP:RED");

    cleanup();

    // Template placeholders or custom headers stay untouched.
    const savedCustom: Array<Record<string, unknown>> = [];
    render(
      <ReportLayoutEditor
        initialDefinition={{
          ...sampleDefinition(),
          classification: "Confidential",
          header: { left: "Yuma Security", right: "{{report.classification}}" },
        }}
        onSave={async (payload) => {
          savedCustom.push(
            JSON.parse(String(payload.definition)) as Record<string, unknown>,
          );
        }}
        submitLabel="Save template"
      />,
    );
    fireEvent.change(screen.getByLabelText("Classification"), {
      target: { value: "TLP:GREEN" },
    });
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    await waitFor(() => expect(savedCustom).toHaveLength(1));
    expect((savedCustom[0].header as { right?: string }).right).toBe(
      "{{report.classification}}",
    );
  });

  it("preserves existing section IDs across Craft.js mounts and edits", async () => {
    const saved: Array<{ sections: Array<{ id: string; title?: string }> }> =
      [];
    render(
      <ReportLayoutEditor
        initialDefinition={sampleDefinition()}
        onSave={async (payload) => {
          saved.push(
            JSON.parse(String(payload.definition)) as {
              sections: Array<{ id: string; title?: string }>;
            },
          );
        }}
        submitLabel="Save draft"
      />,
    );

    const blocks = screen.getAllByTestId("report-block");
    fireEvent.click(blocks[1]);
    fireEvent.change(await screen.findByLabelText("Block title"), {
      target: { value: "Edited notes" },
    });
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0].sections.map((section) => section.id)).toEqual([
      "sec-img",
      "sec-prose",
    ]);
  });

  it("offers red-team, purple-team, and essential-eight starters in Start from", async () => {
    const redTeam = {
      ...sampleDefinition(),
      sections: [
        { id: "attack-path", type: "prose", title: "Attack path narrative" },
      ],
    };
    const purpleTeam = {
      ...sampleDefinition(),
      sections: [
        { id: "compliance", type: "compliance", title: "Framework mapping" },
      ],
    };
    const essentialEight = {
      ...sampleDefinition(),
      classification: "OFFICIAL: Sensitive",
      sections: [
        {
          id: "maturity-overview",
          type: "prose",
          title: "Essential Eight maturity summary",
        },
      ],
    };
    render(
      <ReportLayoutEditor
        initialDefinition={sampleDefinition()}
        starters={{
          pentest: sampleDefinition(),
          "red-team": redTeam,
          "purple-team": purpleTeam,
          "essential-eight": essentialEight,
        }}
        onSave={async () => undefined}
        submitLabel="Save template"
      />,
    );
    const select = screen.getByLabelText(/^Start from/) as HTMLSelectElement;
    const values = Array.from(select.options).map((o) => o.value);
    expect(values).toEqual(
      expect.arrayContaining(["red-team", "purple-team", "essential-eight"]),
    );
    fireEvent.change(select, { target: { value: "essential-eight" } });
    expect(
      await screen.findByText("Starter loaded. Save to keep this layout."),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Classification")).toHaveValue(
      "OFFICIAL: Sensitive",
    );
  });

  it("supports keyboard-only block selection and tab-focusable prose editing", async () => {
    render(
      <ReportLayoutEditor
        initialDefinition={sampleDefinition()}
        onSave={async () => undefined}
        submitLabel="Save report draft"
      />,
    );

    // Prose contenteditable region is in the Tab order (tabIndex=0).
    const summaryBox = screen.getByRole("textbox", {
      name: "Content for Summary",
    });
    expect(summaryBox).toHaveAttribute("tabindex", "0");

    // Focusing the prose editor selects its block and opens Block settings.
    fireEvent.focus(summaryBox);
    expect(
      await screen
        .findByRole("region", { name: "Block settings" })
        .catch(() => screen.findByLabelText("Block settings")),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Block title")).toHaveValue("Summary");

    // Selecting a non-prose (image) block via its keyboard button switches the
    // inspector and moves focus directly to Block settings so forward Tab does
    // not pass through subsequent prose blocks (Summary) and replace selection.
    const selectImgBtn = screen.getByRole("button", {
      name: "Select Login proof block",
    });
    expect(selectImgBtn).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(selectImgBtn);
    await waitFor(() =>
      expect(selectImgBtn).toHaveAttribute("aria-pressed", "true"),
    );
    const inspector = screen.getByLabelText("Block settings");
    await waitFor(() => expect(document.activeElement).toBe(inspector));
    expect(screen.getByLabelText("Block title")).toHaveValue("Login proof");
    expect(screen.getByLabelText("Upload screenshot")).toBeInTheDocument();
  });

  it("shows page size control, defaults unset templates to A4 default, and preserves explicit Letter", async () => {
    const saved: Array<{ typography: { pageSize?: string } }> = [];
    const unsetDef = sampleDefinition({
      typography: { bodyFont: "Arial", headingFont: "Arial", bodySize: 11 },
    });

    render(
      <ReportLayoutEditor
        initialDefinition={unsetDef}
        onSave={async (payload) => {
          saved.push(
            JSON.parse(String(payload.definition)) as {
              typography: { pageSize?: string };
            },
          );
        }}
        submitLabel="Save template"
      />,
    );

    const select = screen.getByLabelText("Page size") as HTMLSelectElement;
    expect(Array.from(select.options).map((option) => option.value)).toEqual([
      "",
      "A4",
      "LETTER",
    ]);
    expect(select).toHaveValue("");
    fireEvent.change(select, { target: { value: "LETTER" } });
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0].typography.pageSize).toBe("LETTER");

    fireEvent.change(select, { target: { value: "" } });
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    await waitFor(() => expect(saved).toHaveLength(2));
    expect(saved[1].typography.pageSize).toBeUndefined();
  });

  it("hides the blank default page size option when allowDefaultPageSize is false", async () => {
    const saved: Array<{ typography: { pageSize?: string } }> = [];
    const reportDef = sampleDefinition({
      typography: {
        bodyFont: "Arial",
        headingFont: "Arial",
        bodySize: 11,
        pageSize: "A4",
      },
    });

    render(
      <ReportLayoutEditor
        initialDefinition={reportDef}
        allowDefaultPageSize={false}
        onSave={async (payload) => {
          saved.push(
            JSON.parse(String(payload.definition)) as {
              typography: { pageSize?: string };
            },
          );
        }}
        submitLabel="Save report draft"
      />,
    );

    const select = screen.getByLabelText("Page size") as HTMLSelectElement;
    expect(Array.from(select.options).map((option) => option.value)).toEqual([
      "A4",
      "LETTER",
    ]);
    expect(select).toHaveValue("A4");

    fireEvent.change(select, { target: { value: "LETTER" } });
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0].typography.pageSize).toBe("LETTER");
  });
});
