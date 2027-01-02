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
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { browserNavigation } from "@/lib/api";
import { EditReportPage, ReportPage, ReportsPage } from "./reports-pages";
import { TemplatesPage } from "./templates-pages";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function renderRoutes(
  initialEntry: string,
  element: React.ReactNode,
  path = "*",
) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>
          <Route path={path} element={element} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ReportsPage, ReportPage, and TemplatesPage", () => {
  it("renders reports, submits create-report, and redirects on 401 action errors", async () => {
    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    let postStatus = 200;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST" && url.endsWith("/create-report")) {
          if (postStatus === 401) {
            return new Response(
              JSON.stringify({
                error: {
                  code: "authentication_required",
                  message: "Authentication required",
                },
              }),
              { status: 401, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({ ok: true, redirect: "/reports/rep-new" }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            timeZone: "Australia/Sydney",
            reports: [
              {
                id: "rep-1",
                title: "Q4 API Penetration Test",
                status: "published",
                currentVersion: 2,
                updatedAt: "2026-12-20T00:00:00Z",
              },
            ],
            engagements: [{ id: "eng-1", name: "API Assessment" }],
            templates: [{ id: "tpl-1", name: "Standard Pentest", version: 3 }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );

    renderRoutes("/reports", <ReportsPage />, "/reports");
    expect(
      await screen.findByText("Q4 API Penetration Test"),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open" })).toHaveAttribute(
      "href",
      "/reports/rep-1",
    );

    // Verify filter & pagination support when pagination metadata and client/engagement context are returned.
    cleanup();
    const requested: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        requested.push(input);
        const url = new URL(input, "http://localhost");
        const page = Number(url.searchParams.get("page") || "1");
        return new Response(
          JSON.stringify({
            timeZone: "Australia/Sydney",
            reports: [
              {
                id: `rep-p${page}`,
                title: `Report Page ${page}`,
                status: "published",
                currentVersion: 1,
                updatedAt: "2026-12-20T00:00:00Z",
                engagementId: "eng-1",
                engagementName: "API Assessment",
                engagementReference: "ENG-2026-001",
                clientName: "Northstar Systems",
                clientVisible: true,
              },
            ],
            engagements: [{ id: "eng-1", name: "API Assessment" }],
            templates: [{ id: "tpl-1", name: "Standard Pentest", version: 3 }],
            statuses: ["draft", "published"],
            pagination: { page, pageSize: 25, total: 55 },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    renderRoutes(
      "/reports?status=published&engagementId=eng-1",
      <ReportsPage />,
      "/reports",
    );
    expect(await screen.findByText("Report Page 1")).toBeInTheDocument();
    expect(screen.getByLabelText("Engagement")).toHaveValue("eng-1");
    expect(screen.getByText("Shared in portal")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "API Assessment" }),
    ).toHaveAttribute("href", "/engagements/eng-1?view=reports");
    expect(screen.getByRole("status")).toHaveTextContent(
      "1 to 25 of 55 reports",
    );
    fireEvent.click(screen.getByRole("link", { name: "Next" }));
    expect(await screen.findByText("Report Page 2")).toBeInTheDocument();
    expect(
      requested.some(
        (url) => url.includes("status=published") && url.includes("page=2"),
      ),
    ).toBe(true);
    cleanup();

    // Re-render original create-report flow
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST" && url.endsWith("/create-report")) {
          if (postStatus === 401) {
            return new Response(
              JSON.stringify({
                error: {
                  code: "authentication_required",
                  message: "Authentication required",
                },
              }),
              { status: 401, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({ ok: true, redirect: "/reports/rep-new" }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            timeZone: "Australia/Sydney",
            reports: [
              {
                id: "rep-1",
                title: "Q4 API Penetration Test",
                status: "published",
                currentVersion: 2,
                updatedAt: "2026-12-20T00:00:00Z",
              },
            ],
            engagements: [{ id: "eng-1", name: "API Assessment" }],
            templates: [{ id: "tpl-1", name: "Standard Pentest", version: 3 }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    renderRoutes("/reports", <ReportsPage />, "/reports");
    expect(
      await screen.findByText("Q4 API Penetration Test"),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Engagement"), {
      target: { value: "eng-1" },
    });
    fireEvent.change(screen.getByLabelText("Template"), {
      target: { value: "tpl-1" },
    });
    fireEvent.change(screen.getByLabelText("Report title"), {
      target: { value: "New Web Report" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Create report" }).closest("form")!,
    );
    await waitFor(() =>
      expect(assignSpy).toHaveBeenCalledWith("/reports/rep-new"),
    );

    postStatus = 401;
    fireEvent.change(screen.getByLabelText("Engagement"), {
      target: { value: "eng-1" },
    });
    fireEvent.change(screen.getByLabelText("Template"), {
      target: { value: "tpl-1" },
    });
    fireEvent.change(screen.getByLabelText("Report title"), {
      target: { value: "Expired Session Report" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Create report" }).closest("form")!,
    );
    await waitFor(() =>
      expect(assignSpy).toHaveBeenCalledWith(
        expect.stringMatching(/^\/sign-in\?next=/),
      ),
    );
  });

  it("renders ReportPage version diff, OSAI readiness, and immutable revision controls", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              timeZone: "Australia/Sydney",
              report: {
                id: "rep-2",
                title: "OSAI Exam Report",
                status: "published",
                engagementId: "eng-1",
              },
              current: {
                id: "ver-2",
                version: 2,
                status: "published",
                immutable: true,
                renderStatus: "completed",
                renderError: null,
                renderedAt: "2026-12-20T01:00:00Z",
                checksum: "abc123def456",
                approvedAt: "2026-12-20T00:30:00Z",
                createdAt: "2026-12-20T00:00:00Z",
                exportFormats: { pdf: "reports/rep-2/v2.pdf" },
              },
              versions: [
                {
                  id: "ver-2",
                  version: 2,
                  status: "published",
                  immutable: true,
                  renderStatus: "completed",
                  renderError: null,
                  renderedAt: "2026-12-20T01:00:00Z",
                  checksum: "abc123def456",
                  approvedAt: "2026-12-20T00:30:00Z",
                  createdAt: "2026-12-20T00:00:00Z",
                  exportFormats: { pdf: "reports/rep-2/v2.pdf" },
                },
              ],
              transitions: [
                {
                  id: "tr-1",
                  fromStatus: "qa_approved",
                  toStatus: "published",
                  comment: "Signed off",
                  createdAt: "2026-12-20T00:30:00Z",
                },
              ],
              diff: {
                added: ["FIND-003"],
                removed: [],
                changed: ["FIND-001"],
                changedSections: ["Executive summary"],
              },
              exam: {
                type: "osai",
                osid: "OS-123456",
                candidateName: "Alex Tester",
                candidateEmail: "alex@example.test",
              },
              examIssues: ["1 screenshot blocks need evidence images."],
              examStem: "OSAI-OS-123456-Exam-Report",
              guideUrl: "https://help.offsec.com/hc/en-us/articles/example",
              formats: ["pdf", "docx"],
              nextStatuses: ["superseded", "archived"],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );

    renderRoutes("/reports/rep-2", <ReportPage />, "/reports/:id");
    expect(
      await screen.findByRole("heading", { name: "OSAI Exam Report" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("1 screenshot blocks need evidence images."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Check the current OffSec guide" }),
    ).toHaveAttribute(
      "href",
      "https://help.offsec.com/hc/en-us/articles/example",
    );
    expect(screen.getByText(/Added findings: FIND-003/)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Queue generation" }),
    ).toBeDisabled();
    // A published version is locked, but can still be superseded or archived.
    const move = screen.getByLabelText("Move to");
    expect(
      within(move)
        .getAllByRole("option")
        .map((option) => option.textContent),
    ).toEqual(["superseded", "archived"]);
    expect(
      screen.getByRole("button", { name: "Apply transition" }),
    ).toBeEnabled();
    expect(
      screen.getByRole("button", { name: "Create new revision" }),
    ).toBeEnabled();
    expect(screen.getByRole("button", { name: "PDF" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "DOCX" })).toBeNull();
    expect(
      screen.getByRole("link", { name: "Manage portal sharing" }),
    ).toHaveAttribute("href", "/engagements/eng-1?view=client-portal");
  });

  it("shows inline action errors, workflow notes, portal sharing state, client approval, and report discussion without crashing", async () => {
    const commentPosts: Array<Record<string, unknown>> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST" && url.endsWith("/comments")) {
          commentPosts.push(
            JSON.parse(String(init.body ?? "{}")) as Record<string, unknown>,
          );
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (init?.method === "POST" && url.endsWith("/transition")) {
          return new Response(
            JSON.stringify({
              error: {
                code: "domain_error",
                message: "Generate final exports before publication",
              },
            }),
            { status: 422, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            timeZone: "Australia/Sydney",
            report: {
              id: "rep-3",
              title: "Portal Review Report",
              status: "approved",
              engagementId: "eng-9",
            },
            current: {
              id: "ver-2",
              version: 2,
              status: "approved",
              immutable: false,
              clientVisible: false,
              renderStatus: "not_requested",
              renderError: null,
              renderedAt: null,
              checksum: null,
              approvedAt: "2026-12-20T00:30:00Z",
              clientApprovedAt: "2026-12-20T02:00:00Z",
              createdAt: "2026-12-20T00:00:00Z",
              exportFormats: {},
            },
            versions: [
              {
                id: "ver-2",
                version: 2,
                status: "approved",
                immutable: false,
                clientVisible: false,
                renderStatus: "not_requested",
                renderError: null,
                renderedAt: null,
                checksum: null,
                approvedAt: "2026-12-20T00:30:00Z",
                clientApprovedAt: "2026-12-20T02:00:00Z",
                createdAt: "2026-12-20T00:00:00Z",
                exportFormats: {},
              },
              {
                id: "ver-1",
                version: 1,
                status: "superseded",
                immutable: true,
                clientVisible: true,
                renderStatus: "completed",
                renderError: null,
                renderedAt: "2026-12-19T00:00:00Z",
                checksum: "oldsum",
                approvedAt: "2026-12-19T00:00:00Z",
                createdAt: "2026-12-19T00:00:00Z",
                exportFormats: { pdf: "available" },
              },
            ],
            transitions: [],
            diff: null,
            exam: null,
            examIssues: [],
            examStem: "OSAI-OS-XXXXX-Exam-Report",
            guideUrl: "https://help.offsec.com/hc/en-us/articles/example",
            formats: ["pdf"],
            nextStatuses: ["published", "changes_requested"],
            workflowNotes: ["Generate exports before publishing this version."],
            comments: [
              {
                id: "c-1",
                body: "Please clarify the subnet mask in section 3.",
                visibility: "client",
                parentId: null,
                authorName: "Jordan Client",
                createdAt: "2026-12-20T01:00:00Z",
                editedAt: null,
              },
              {
                id: "c-2",
                body: "Updated to /24 in version 2.",
                visibility: "client",
                parentId: "c-1",
                authorName: "Alex Morgan",
                createdAt: "2026-12-20T01:30:00Z",
                editedAt: null,
              },
            ],
            canComment: true,
            canPostClientComment: true,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );

    renderRoutes("/reports/rep-3", <ReportPage />, "/reports/:id");
    expect(
      await screen.findByRole("heading", { name: "Portal Review Report" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Generate exports before publishing this version."),
    ).toBeInTheDocument();
    expect(screen.getByText("Shared in portal")).toBeInTheDocument();
    expect(screen.getByText("v1 shared")).toBeInTheDocument();
    expect(screen.getByText("Client approval")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Manage portal sharing" }),
    ).toHaveAttribute("href", "/engagements/eng-9?view=client-portal");
    expect(
      screen.getByText("Please clarify the subnet mask in section 3."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Updated to /24 in version 2."),
    ).toBeInTheDocument();

    const replyInput = screen.getByLabelText("Reply to comment");
    fireEvent.change(replyInput, {
      target: { value: "Confirmed with engineering." },
    });
    fireEvent.submit(replyInput.closest("form")!);
    await waitFor(() => expect(commentPosts).toHaveLength(1));
    expect(commentPosts[0]).toEqual({
      parentId: "c-1",
      body: "Confirmed with engineering.",
    });

    fireEvent.change(screen.getByLabelText("Comment visibility"), {
      target: { value: "client" },
    });
    fireEvent.change(screen.getByLabelText("Comment"), {
      target: { value: "Ready for final sign-off." },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: "Post comment" }).closest("form")!,
    );
    await waitFor(() => expect(commentPosts).toHaveLength(2));
    expect(commentPosts[1]).toEqual({
      visibility: "client",
      body: "Ready for final sign-off.",
    });

    fireEvent.submit(
      screen.getByRole("button", { name: "Apply transition" }).closest("form")!,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Generate final exports before publication",
    );
    // Page remains usable instead of crashing to the route error boundary.
    expect(
      screen.getByRole("heading", { name: "Portal Review Report" }),
    ).toBeInTheDocument();
  });

  it("asks before discarding a draft, and says what happens to it", async () => {
    const posts: string[] = [];
    let numbers = [2, 1];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          posts.push(url);
          numbers = [1];
          return Response.json({ ok: true });
        }
        const versions = numbers.map((version) => ({
          id: `ver-${version}`,
          version,
          status: "draft",
          immutable: false,
          renderStatus: "not_requested",
          createdAt: "2026-12-20T00:00:00Z",
          exportFormats: {},
        }));
        return Response.json({
          timeZone: "Australia/Sydney",
          report: {
            id: "rep-4",
            title: "Second thoughts",
            status: "draft",
            engagementId: "eng-9",
          },
          current: versions[0],
          versions,
          transitions: [],
          diff: null,
          exam: null,
          examIssues: [],
          examStem: "",
          guideUrl: "",
          formats: [],
          nextStatuses: [],
          canDiscard: true,
        });
      }),
    );
    renderRoutes("/reports/rep-4", <ReportPage />, "/reports/:id");
    fireEvent.click(
      await screen.findByRole("button", { name: "Discard version 2" }),
    );
    expect(
      screen.getByText(/the report goes back to the version before it/),
    ).toBeVisible();
    expect(posts).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Discard version" }));
    // Only the first draft is left: discarding that archives the report.
    fireEvent.click(
      await screen.findByRole("button", { name: "Discard draft" }),
    );
    expect(screen.getByText(/The report is archived\./)).toBeVisible();
    expect(posts).toEqual(["/api/app/reports/reports/rep-4/discard-draft"]);
  });

  it("saves a corrected report title with the draft", async () => {
    const saved: Array<Record<string, unknown>> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        if (init?.method === "POST") {
          saved.push(JSON.parse(String(init.body)));
          return Response.json({ ok: true });
        }
        return Response.json({
          report: { id: "rep-1", title: "Q4 API Penetraton Test" },
          versionId: "v-1",
          expectedRevision: "1",
          editable: true,
          definition: {
            sections: [],
            branding: {},
            header: {},
            footer: {},
            typography: {},
            classification: "Confidential",
          },
          customCss: "",
        });
      }),
    );
    renderRoutes(
      "/reports/rep-1/edit",
      <EditReportPage />,
      "/reports/:id/edit",
    );
    fireEvent.change(await screen.findByLabelText(/^Report title/), {
      target: { value: "Q4 API Penetration Test" },
    });
    const pageSizeSelect = screen.getByLabelText(
      "Page size",
    ) as HTMLSelectElement;
    expect(
      Array.from(pageSizeSelect.options).map((option) => option.value),
    ).toEqual(["A4", "LETTER"]);
    fireEvent.submit(
      screen.getByRole("form", { name: "Report layout editor" }),
    );
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).toMatchObject({
      title: "Q4 API Penetration Test",
      versionId: "v-1",
      expectedRevision: "1",
    });
  });

  it("explains a locked report and links back to it instead of the editor", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          report: { id: "rep-1", title: "Q4 API Penetration Test" },
          versionId: "v-1",
          expectedRevision: "1",
          editable: false,
          definition: {},
          customCss: "",
        }),
      ),
    );
    renderRoutes(
      "/reports/rep-1/edit",
      <EditReportPage />,
      "/reports/:id/edit",
    );
    expect(
      await screen.findByText(/^This version is in review or published\./),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open report" })).toHaveAttribute(
      "href",
      "/reports/rep-1",
    );
    expect(
      screen.queryByRole("button", { name: "Save report draft" }),
    ).toBeNull();
  });

  it("renders TemplatesPage latest vs superseded templates with client names and filters", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              templates: [
                {
                  id: "tpl-latest",
                  name: "Consultancy Standard",
                  version: 2,
                  clientId: null,
                  supersededAt: null,
                  sections: [
                    { id: "s1", type: "cover" },
                    { id: "s2", type: "executive_summary" },
                  ],
                },
                {
                  id: "tpl-old",
                  name: "Legacy Template",
                  version: 1,
                  clientId: "cli-1",
                  clientName: "Harbour Bank",
                  supersededAt: "2026-11-01T00:00:00Z",
                  sections: [{ id: "s1", type: "findings" }],
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
      ),
    );

    renderRoutes("/templates", <TemplatesPage />, "/templates");
    expect(await screen.findByText("Consultancy Standard")).toBeInTheDocument();
    expect(screen.getByText("Legacy Template")).toBeInTheDocument();
    expect(
      screen.getByText(/Client: Harbour Bank · 1 sections · Superseded/),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Edit layout" })).toHaveAttribute(
      "href",
      "/templates/tpl-latest",
    );
    const copyLinks = screen.getAllByRole("link", {
      name: "Use as starting point",
    });
    expect(copyLinks).toHaveLength(2);
    expect(copyLinks[1]).toHaveAttribute("href", "/templates/new?copy=tpl-old");

    fireEvent.change(screen.getByLabelText("Template version"), {
      target: { value: "latest" },
    });
    expect(screen.getByText("Consultancy Standard")).toBeInTheDocument();
    expect(screen.queryByText("Legacy Template")).toBeNull();
    expect(screen.getByRole("status")).toHaveTextContent(
      "Showing 1 of 2 templates",
    );

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("Legacy Template")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Search templates"), {
      target: { value: "Harbour" },
    });
    expect(screen.queryByText("Consultancy Standard")).toBeNull();
    expect(screen.getByText("Legacy Template")).toBeInTheDocument();
  });

  it("hides New report and write/export/revision actions when the user lacks report permissions", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          timeZone: "Australia/Sydney",
          reports: [
            {
              id: "rep-ro",
              title: "Read-only Assessment Report",
              status: "draft",
              currentVersion: 1,
              updatedAt: "2026-12-20T00:00:00Z",
            },
          ],
          engagements: [],
          templates: [{ id: "tpl-1", name: "Standard", version: 1 }],
          canCreateReport: false,
        }),
      ),
    );
    renderRoutes("/reports", <ReportsPage />, "/reports");
    expect(
      await screen.findByText("Read-only Assessment Report"),
    ).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "New report" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Create report" })).toBeNull();
    cleanup();

    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          timeZone: "Australia/Sydney",
          report: {
            id: "rep-ro",
            title: "Read-only Assessment Report",
            status: "draft",
            engagementId: "eng-1",
          },
          current: {
            id: "ver-1",
            version: 1,
            status: "draft",
            immutable: false,
            renderStatus: "completed",
            renderError: null,
            renderedAt: "2026-12-20T01:00:00Z",
            checksum: "abc",
            approvedAt: null,
            createdAt: "2026-12-20T00:00:00Z",
            exportFormats: { pdf: "available" },
          },
          versions: [
            {
              id: "ver-1",
              version: 1,
              status: "draft",
              immutable: false,
              renderStatus: "completed",
              renderError: null,
              renderedAt: "2026-12-20T01:00:00Z",
              checksum: "abc",
              approvedAt: null,
              createdAt: "2026-12-20T00:00:00Z",
              exportFormats: { pdf: "available" },
            },
          ],
          transitions: [],
          diff: null,
          exam: null,
          examIssues: [],
          examStem: "OSAI-OS-XXXXX-Exam-Report",
          guideUrl: "https://help.offsec.com/hc/en-us/articles/example",
          formats: ["pdf"],
          nextStatuses: [],
          findings: {
            included: 2,
            hidden: [
              { identifier: "WEB-2", title: "Weak TLS", status: "qa_approved" },
            ],
            added: [
              {
                identifier: "WEB-3",
                title: "Open redirect",
                status: "published",
              },
            ],
            waiting: [
              {
                identifier: "WEB-4",
                title: "Verbose errors",
                status: "ready_for_review",
              },
            ],
            scores: [
              {
                identifier: "WEB-1",
                title: "Broken access control",
                reported: "8.5",
                calculated: "9.3",
                problem: "",
              },
              {
                identifier: "WEB-5",
                title: "Old entry",
                reported: "",
                calculated: "",
                problem: "Missing required CVSS metric: VA",
              },
            ],
          },
          comments: [],
          canEdit: false,
          canExport: false,
          canQueueGeneration: false,
          canCreateRevision: false,
          canComment: false,
          canPostClientComment: false,
        }),
      ),
    );
    renderRoutes("/reports/rep-ro", <ReportPage />, "/reports/:id");
    expect(
      await screen.findByRole("heading", {
        name: "Read-only Assessment Report",
      }),
    ).toBeInTheDocument();
    const covered = screen.getByRole("region", {
      name: "Findings in this report",
    });
    expect(covered).toHaveTextContent("Version 1 includes 2 findings.");
    expect(covered).toHaveTextContent(/Hidden from the client.*WEB-2 Weak TLS/);
    expect(
      within(covered).getByRole("link", { name: "Choose what to share" }),
    ).toHaveAttribute("href", "/engagements/eng-1?view=client-portal");
    expect(covered).toHaveTextContent(
      /Check the CVSS scores.*The report then needs refreshed findings or a new revision\. *WEB-1 Broken access control: 8\.5 in the report, 9\.3 by its vector *WEB-5 Old entry: no score in the report, but its vector is not valid/,
    );
    // This person cannot refresh the draft, so the page does not suggest it.
    expect(covered).toHaveTextContent(
      /A new revision will include them\. *WEB-3 Open redirect/,
    );
    expect(covered).toHaveTextContent(
      "WEB-4 Verbose errors (ready for review)",
    );
    expect(screen.queryByRole("link", { name: "Write report" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Refresh findings" }),
    ).toBeNull();
    expect(screen.queryByRole("link", { name: "Live preview" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Queue generation" }),
    ).toBeNull();
    expect(screen.queryByRole("button", { name: "PDF" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Create new revision" }),
    ).toBeNull();
    expect(
      screen.getByText(
        "Export generation requires export permissions on an active engagement.",
      ),
    ).toBeInTheDocument();
  });

  it("explains why archived report drafts cannot generate exports and lists all export formats", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          timeZone: "Australia/Sydney",
          report: {
            id: "rep-arch",
            title: "Discarded Draft Report",
            engagementId: "eng-1",
            kind: "pentest",
            status: "archived",
          },
          current: {
            id: "ver-arch",
            version: 1,
            status: "archived",
            immutable: false,
            clientVisible: false,
            renderStatus: "not_requested",
            renderError: null,
            renderedAt: null,
            exportFormats: {},
          },
          versions: [],
          transitions: [],
          exam: null,
          examIssues: [],
          examStem: "",
          guideUrl: "",
          formats: ["pdf", "docx", "xlsx", "pptx", "html", "markdown", "json"],
          nextStatuses: [],
          workflowNotes: [],
          comments: [],
          canEdit: false,
          canExport: true,
          canQueueGeneration: false,
          canCreateRevision: false,
          canComment: false,
          canPostClientComment: false,
        }),
      ),
    );
    renderRoutes("/reports/rep-arch", <ReportPage />, "/reports/:id");
    expect(
      await screen.findByRole("heading", { name: "Discarded Draft Report" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "PDF, DOCX, XLSX, PPTX, HTML, Markdown, and JSON use the same immutable report model as live preview.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Queue generation" }),
    ).toBeNull();
    expect(
      screen.getByText("Archived report versions cannot generate exports."),
    ).toBeInTheDocument();
  });

  it("previews, applies, and undoes a draft report template switch on ReportPage", async () => {
    let switched = false;
    let undone = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        if (input.includes("/template-switch-preview?templateId=tpl-exec")) {
          return Response.json({
            currentTemplate: {
              id: "tpl-std-v1",
              name: "Standard Pentest",
              version: 1,
            },
            targetTemplate: {
              id: "tpl-exec",
              name: "Executive Brief",
              version: 1,
            },
            expectedRevision: "rev-1",
            keptSections: [
              {
                id: "exec",
                title: "Executive summary",
                type: "executive_summary",
                preservedWords: 142,
              },
            ],
            addedSections: [
              {
                id: "board",
                title: "Board Guidance",
                type: "prose",
                preservedWords: 0,
              },
            ],
            preservedCustomSections: [
              {
                id: "walkthrough",
                title: "Tester Walkthrough",
                type: "prose",
                preservedWords: 85,
              },
            ],
            removedEmptySections: [
              {
                id: "empty-app",
                title: "Unused Appendix",
                type: "appendix",
                preservedWords: 0,
              },
            ],
            styleChanges: ["Classification: CONFIDENTIAL -> RESTRICTED"],
            redactionTermsAdded: [],
            totalPreservedWords: 227,
          });
        }
        if (init?.method === "POST" && input.endsWith("/switch-template")) {
          switched = true;
          return Response.json({ ok: true, message: "Template updated." });
        }
        if (
          init?.method === "POST" &&
          input.endsWith("/undo-template-switch")
        ) {
          switched = false;
          undone = true;
          return Response.json({ ok: true, message: "Template restored." });
        }
        return Response.json({
          timeZone: "Australia/Sydney",
          report: {
            id: "rep-draft",
            title: "Coral Bank Draft Report",
            engagementId: "eng-1",
            kind: "pentest",
            status: "draft",
          },
          current: {
            id: "ver-1",
            version: 1,
            status: "draft",
            immutable: false,
            clientVisible: false,
            renderStatus: "not_requested",
            renderError: null,
            renderedAt: null,
            exportFormats: {},
          },
          currentTemplate: switched
            ? { id: "tpl-exec", name: "Executive Brief", version: 1 }
            : { id: "tpl-std-v1", name: "Standard Pentest", version: 1 },
          availableTemplates: [
            { id: "tpl-std-v2", name: "Standard Pentest", version: 2 },
            { id: "tpl-exec", name: "Executive Brief", version: 1 },
          ],
          expectedRevision: switched ? "rev-2" : "rev-1",
          templateSwitchUndo: switched
            ? {
                fromTemplate: {
                  id: "tpl-std-v1",
                  name: "Standard Pentest",
                  version: 1,
                },
                toTemplate: {
                  id: "tpl-exec",
                  name: "Executive Brief",
                  version: 1,
                },
                switchedAt: "2026-12-30T03:00:00Z",
              }
            : null,
          versions: [],
          transitions: [],
          exam: null,
          examIssues: [],
          examStem: "",
          guideUrl: "",
          formats: ["pdf", "docx", "xlsx", "pptx", "html", "markdown", "json"],
          nextStatuses: ["internal_review"],
          workflowNotes: [],
          comments: [],
          canEdit: true,
          canExport: true,
          canQueueGeneration: true,
          canCreateRevision: false,
          canComment: true,
          canPostClientComment: false,
        });
      }),
    );

    renderRoutes("/reports/rep-draft", <ReportPage />, "/reports/:id");
    expect(
      await screen.findByText(/Standard Pentest · v1/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/A newer revision of this template is available/),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Target report template"), {
      target: { value: "tpl-exec" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Preview template switch" }),
    );
    expect(await screen.findByText(/227 words/)).toBeInTheDocument();
    expect(screen.getByText(/Tester Walkthrough/)).toBeInTheDocument();
    expect(
      screen.getByText(/Classification: CONFIDENTIAL -> RESTRICTED/),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Apply template" }));
    expect(
      await screen.findByRole("button", { name: "Undo template switch" }),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Undo template switch" }),
    );
    await waitFor(() => expect(undone).toBe(true));
  });

  it("drops cached EditReportPage data after a template switch so stale sections cannot overwrite the switched draft", async () => {
    let switched = false;
    let editFetchCount = 0;
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        if (input.endsWith("/edit")) {
          editFetchCount++;
          return Response.json({
            report: {
              id: "rep-cache",
              title: "Cached Draft",
              engagementId: "eng-1",
              status: "draft",
            },
            versionId: "ver-1",
            expectedRevision: switched ? "rev-2" : "rev-1",
            editable: true,
            customCss: "",
            definition: {
              classification: switched ? "RESTRICTED" : "CONFIDENTIAL",
              branding: { primaryColour: "#0f172a", accentColour: "#1d4ed8" },
              typography: {
                bodyFont: "Inter",
                headingFont: "Inter",
                bodySize: 11,
              },
              sections: [
                {
                  id: switched ? "exec-new" : "exec-old",
                  type: "prose",
                  title: switched
                    ? "New Switched Section"
                    : "Old Stale Section",
                  content: switched ? "Fresh switched body" : "Old cached body",
                },
              ],
            },
          });
        }
        if (input.includes("/template-switch-preview?templateId=tpl-b")) {
          return Response.json({
            currentTemplate: { id: "tpl-a", name: "Template A", version: 1 },
            targetTemplate: { id: "tpl-b", name: "Template B", version: 1 },
            expectedRevision: "rev-1",
            keptSections: [],
            addedSections: [],
            preservedCustomSections: [],
            removedEmptySections: [],
            styleChanges: [],
            redactionTermsAdded: [],
            totalPreservedWords: 0,
          });
        }
        if (init?.method === "POST" && input.endsWith("/switch-template")) {
          switched = true;
          return Response.json({ ok: true });
        }
        return Response.json({
          timeZone: "Australia/Sydney",
          report: {
            id: "rep-cache",
            title: "Cached Draft",
            engagementId: "eng-1",
            kind: "pentest",
            status: "draft",
          },
          current: {
            id: "ver-1",
            version: 1,
            status: "draft",
            immutable: false,
            clientVisible: false,
            renderStatus: "not_requested",
            renderError: null,
            renderedAt: null,
            exportFormats: {},
          },
          currentTemplate: switched
            ? { id: "tpl-b", name: "Template B", version: 1 }
            : { id: "tpl-a", name: "Template A", version: 1 },
          availableTemplates: [{ id: "tpl-b", name: "Template B", version: 1 }],
          expectedRevision: switched ? "rev-2" : "rev-1",
          templateSwitchUndo: null,
          versions: [],
          transitions: [],
          exam: null,
          examIssues: [],
          examStem: "",
          guideUrl: "",
          formats: ["pdf"],
          nextStatuses: [],
          workflowNotes: [],
          comments: [],
          canEdit: true,
          canExport: true,
          canQueueGeneration: true,
          canCreateRevision: false,
          canComment: false,
          canPostClientComment: false,
        });
      }),
    );

    // Pre-populate the edit query cache as if the user opened Write report first.
    await queryClient.fetchQuery({
      queryKey: ["reports", "edit", "rep-cache"],
      queryFn: async () => {
        const res = await fetch("/api/app/reports/reports/rep-cache/edit");
        return res.json();
      },
    });
    expect(editFetchCount).toBe(1);
    expect(
      queryClient.getQueryData(["reports", "edit", "rep-cache"]),
    ).toBeDefined();

    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={["/reports/rep-cache"]}>
          <Routes>
            <Route path="/reports/:id" element={<ReportPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText(/Template A · v1/)).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Preview template switch" }),
    );
    expect(
      await screen.findByRole("region", { name: "Template switch preview" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply template" }));
    await waitFor(() => expect(switched).toBe(true));

    // Cached edit query MUST be removed so reopening Write report cannot mount stale sections.
    await waitFor(() =>
      expect(
        queryClient.getQueryData(["reports", "edit", "rep-cache"]),
      ).toBeUndefined(),
    );
  });

  it("collapses long finding coverage lists and renders reviewDiff changes since last review request", async () => {
    const hiddenFindings = Array.from({ length: 12 }, (_, idx) => ({
      identifier: `PF-${String(idx + 1).padStart(3, "0")}`,
      title: `Finding ${idx + 1}`,
      status: "qa_approved",
    }));
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          timeZone: "Australia/Sydney",
          report: {
            id: "rep-review-diff",
            title: "Pacific Freight Q4 Report",
            engagementId: "eng-pf",
            kind: "pentest",
            status: "internal_review",
          },
          current: {
            id: "ver-1",
            version: 1,
            status: "internal_review",
            immutable: false,
            clientVisible: false,
            renderStatus: "not_requested",
            renderError: null,
            renderedAt: null,
            exportFormats: {},
          },
          versions: [],
          transitions: [],
          diff: null,
          reviewDiff: {
            added: ["PF-013"],
            removed: [],
            changed: ["PF-002"],
            changedSections: ["Executive summary"],
          },
          findings: {
            included: 13,
            hidden: hiddenFindings,
            added: [],
            waiting: [],
          },
          exam: null,
          examIssues: [],
          examStem: "",
          guideUrl: "",
          formats: ["pdf"],
          nextStatuses: ["approved", "changes_requested"],
          workflowNotes: [],
          comments: [],
          canEdit: true,
          canExport: true,
          canQueueGeneration: true,
          canCreateRevision: false,
          canComment: true,
          canPostClientComment: false,
        }),
      ),
    );

    renderRoutes("/reports/rep-review-diff", <ReportPage />, "/reports/:id");

    const reviewHeading = await screen.findByRole("heading", {
      name: "Changes since last review request",
    });
    const reviewRegion = reviewHeading.closest("section")!;
    expect(
      within(reviewRegion).getByText(/Added findings: PF-013/),
    ).toBeInTheDocument();
    expect(
      within(reviewRegion).getByText(/Changed findings: PF-002/),
    ).toBeInTheDocument();
    expect(
      within(reviewRegion).getByText(/Changed sections: Executive summary/),
    ).toBeInTheDocument();

    expect(
      screen.getByRole("heading", { name: "Hidden from the client (12)" }),
    ).toBeInTheDocument();
    const summary = screen.getByText("Show 7 more findings (12 total)");
    const details = summary.closest("details")!;
    expect(details.open).toBe(false);
    expect(screen.getByText("PF-001")).toBeInTheDocument();
    expect(screen.getByText("PF-005")).toBeInTheDocument();
    expect(within(details).getByText("PF-006")).toBeInTheDocument();
    expect(within(details).getByText("PF-012")).toBeInTheDocument();
    fireEvent.click(summary);
    expect(within(details).getByText("PF-012")).toBeVisible();
  });
});
