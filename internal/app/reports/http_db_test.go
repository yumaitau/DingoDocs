package reports

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
)

// HTTP-level checks for the reports routes: status codes, envelopes,
// headers, permissions and the end-to-end template → report → generate →
// download path the acceptance suites drive through the UI.

type httpFixture struct {
	*fixture
	handler  http.Handler
	cookie   string
	rec      *events.Recorder
	deps     *app.Deps
	sessions *session.Store
}

func newHTTPFixture(t *testing.T) *httpFixture { return newHTTPFixtureWith(t, nil) }

// newHTTPFixtureWith lets a test adjust Deps (storage, Jobs port) before
// Register runs.
func newHTTPFixtureWith(t *testing.T, configure func(*app.Deps)) *httpFixture {
	f := newFixture(t)
	url := os.Getenv("TEST_DATABASE_URL")
	env := map[string]string{"NODE_ENV": "test", "BETTER_AUTH_SECRET": "reports-http-test-secret-0123456789abcdef", "LOCAL_STORAGE_ROOT": t.TempDir()}
	cfg, err := config.FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	database := db.New(pool)
	sessions := &session.Store{DB: database, Secret: cfg.AuthSecret, Names: session.Names(false)}
	checker := &authz.Checker{DB: database}
	rec := &events.Recorder{}
	deps := &app.Deps{
		Config: cfg, DB: database, Sessions: sessions, Checker: checker,
		Auth:  &authz.Resolver{DB: database, Sessions: sessions, Checker: checker},
		Audit: &audit.Logger{DB: database}, Events: rec, Services: &app.Services{},
	}
	if configure != nil {
		configure(deps)
	}
	root := chi.NewRouter()
	root.Use(httpx.RequestIDMiddleware, authz.CacheMiddleware)
	appRouter := root.With(httpx.SameOrigin([]string{cfg.AuthOrigin()}))
	if err := Register(app.Router{Root: root, App: appRouter}, deps); err != nil {
		t.Fatal(err)
	}
	// Owner of orgA: an organisation-wide role with every report permission.
	f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner')`, f.orgA, f.author)
	s, err := sessions.Create(context.Background(), f.author, "127.0.0.1", "go-test", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sessions.Delete(context.Background(), s.Token) })
	return &httpFixture{fixture: f, handler: root, rec: rec, deps: deps, sessions: sessions,
		cookie: sessions.Names.SessionToken + "=" + session.SignCookieValue(s.Token, cfg.AuthSecret) + "; " + authz.ActiveOrganisationCookie + "=" + f.orgA}
}

// cookieFor signs in another orgA user with the given organisation role.
func (h *httpFixture) cookieFor(t *testing.T, user, role string) string {
	h.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, $3)`, h.orgA, user, role)
	s, err := h.sessions.Create(context.Background(), user, "127.0.0.1", "go-test", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.sessions.Delete(context.Background(), s.Token) })
	return h.sessions.Names.SessionToken + "=" + session.SignCookieValue(s.Token, h.deps.Config.AuthSecret) + "; " + authz.ActiveOrganisationCookie + "=" + h.orgA
}

// doAs is do with another user's cookie.
func (h *httpFixture) doAs(cookie, method, path string, body any, action bool) *httptest.ResponseRecorder {
	saved := h.cookie
	h.cookie = cookie
	defer func() { h.cookie = saved }()
	return h.do(method, path, body, action)
}

func (h *httpFixture) do(method, path string, body any, action bool) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Cookie", h.cookie)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if action {
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set(httpx.ActionHeader, "1")
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %d %s: %v", w.Code, w.Body.String(), err)
	}
	return v
}

func TestReportsHTTP(t *testing.T) {
	h := newHTTPFixture(t)

	// Template builder page data carries the starters with the counts the
	// acceptance tests assert after "Start from".
	w := h.do("GET", "/api/app/reports/templates/new", nil, false)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("new template page %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	page := decode[struct {
		Starters map[string]TemplateDefinition `json:"starters"`
	}](t, w)
	for name, want := range map[string]int{"blank": 1, "osai": 46, "cve-advisory": 13, "poc-exploit": 13, "pentest": 17} {
		if got := len(page.Starters[name].Sections); got != want {
			t.Fatalf("starter %s has %d blocks, want %d", name, got, want)
		}
	}

	// CSRF: an action without the header is refused.
	if w := h.do("POST", "/api/app/reports/create-report-template", map[string]any{}, false); w.Code != 403 {
		t.Fatalf("csrf %d", w.Code)
	}

	// Validation failure keeps the zod envelope (400).
	if w := h.do("POST", "/api/app/reports/create-report-template", map[string]any{"name": "x", "definition": "{}"}, true); w.Code != 400 {
		t.Fatalf("short name %d %s", w.Code, w.Body.String())
	}

	// Domain validation from validateReportTemplate is surfaced (422).
	bad := BlankTemplate()
	bad.Branding.PrimaryColour = "red"
	w = h.do("POST", "/api/app/reports/create-report-template", map[string]any{"name": "Broken", "definition": string(mustJSON(bad))}, true)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "Brand colours must use six-digit hexadecimal values") {
		t.Fatalf("bad colour %d %s", w.Code, w.Body.String())
	}

	// Save a template with code + screenshot blocks.
	tpl := BlankTemplate()
	code := secC("cmd", "code", "Exact reproduction commands", "printf \"evidence-test\\n\"\n  echo \"<script> must remain text\"")
	img := secC("shot", "image", "Proof screenshot", "Fictional terminal evidence for export verification.")
	img.Options = map[string]any{"imageDataUri": onePixelPNG}
	tpl.Sections = append(tpl.Sections, code, img)
	w = h.do("POST", "/api/app/reports/create-report-template", map[string]any{"name": "HTTP builder", "clientId": "", "definition": string(mustJSON(tpl)), "customCss": ""}, true)
	if w.Code != 200 {
		t.Fatalf("create template %d %s", w.Code, w.Body.String())
	}
	created := decode[actionOK](t, w)
	if !strings.HasPrefix(created.Redirect, "/templates/") {
		t.Fatalf("redirect %q", created.Redirect)
	}
	templateID := strings.TrimPrefix(created.Redirect, "/templates/")

	w = h.do("GET", "/api/app/reports/templates/"+templateID, nil, false)
	stored := decode[struct {
		Template struct {
			Definition TemplateDefinition `json:"definition"`
		} `json:"template"`
	}](t, w)
	if len(stored.Template.Definition.Sections) != 3 || deref(stored.Template.Definition.Sections[2].Title) != "Proof screenshot" {
		t.Fatalf("stored template %s", w.Body.String())
	}

	// Revise → new version, old superseded.
	w = h.do("POST", "/api/app/reports/templates/"+templateID+"/revise", map[string]any{"definition": string(mustJSON(tpl)), "customCss": ""}, true)
	if w.Code != 200 {
		t.Fatalf("revise %d %s", w.Code, w.Body.String())
	}
	revisedID := strings.TrimPrefix(decode[actionOK](t, w).Redirect, "/templates/")

	// Create report via the list form.
	w = h.do("POST", "/api/app/reports/create-report", map[string]any{"engagementId": h.engagement, "templateId": revisedID, "title": "HTTP report"}, true)
	if w.Code != 200 {
		t.Fatalf("create report %d %s", w.Code, w.Body.String())
	}
	list := decode[listPage](t, h.do("GET", "/api/app/reports/reports", nil, false))
	if len(list.Reports) != 1 || list.Reports[0].Title != "HTTP report" || len(list.Engagements) != 1 || len(list.Templates) != 1 {
		t.Fatalf("list page %+v", list)
	}
	reportID := list.Reports[0].ID

	// Edit page → save draft with expectedRevision.
	edit := decode[editPage](t, h.do("GET", "/api/app/reports/reports/"+reportID+"/edit", nil, false))
	if !edit.Editable || edit.ExpectedRevision != "initial" || len(edit.Definition.Sections) != 3 {
		t.Fatalf("edit page %+v", edit)
	}
	edit.Definition.Sections[0].Content = ptr("This is report-specific content.")
	w = h.do("POST", "/api/app/reports/reports/"+reportID+"/save-draft", map[string]any{
		"versionId": edit.VersionID, "expectedRevision": edit.ExpectedRevision, "definition": string(mustJSON(edit.Definition)), "customCss": "",
	}, true)
	if w.Code != 200 {
		t.Fatalf("save draft %d %s", w.Code, w.Body.String())
	}
	w = h.do("POST", "/api/app/reports/reports/"+reportID+"/save-draft", map[string]any{
		"versionId": edit.VersionID, "expectedRevision": "initial", "definition": string(mustJSON(edit.Definition)),
	}, true)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "another window") {
		t.Fatalf("stale save %d %s", w.Code, w.Body.String())
	}

	edit = decode[editPage](t, h.do("GET", "/api/app/reports/reports/"+reportID+"/edit", nil, false))
	for title, want := range map[string]int{" ": 400, "Retitled report": 200} {
		if w = h.do("POST", "/api/app/reports/reports/"+reportID+"/save-draft", map[string]any{
			"versionId": edit.VersionID, "expectedRevision": edit.ExpectedRevision, "definition": string(mustJSON(edit.Definition)), "title": title,
		}, true); w.Code != want {
			t.Fatalf("title %q: %d %s", title, w.Code, w.Body.String())
		}
	}
	if edit = decode[editPage](t, h.do("GET", "/api/app/reports/reports/"+reportID+"/edit", nil, false)); edit.Report.Title != "Retitled report" {
		t.Fatalf("title %q", edit.Report.Title)
	}

	// Live preview: CSP + literal markup + embedded screenshot + report.previewed audit row.
	w = h.do("GET", "/api/v1/reports/"+reportID+"/preview", nil, false)
	if w.Code != 200 || w.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox" ||
		!strings.Contains(w.Body.String(), "&lt;script&gt; must remain text") || !strings.Contains(w.Body.String(), "data:image/png;base64,") ||
		!strings.Contains(w.Body.String(), "This is report-specific content.") {
		t.Fatalf("preview %d %s", w.Code, w.Header())
	}
	var previewAuditCount int
	if err := h.pool.QueryRow(h.ctx, `select count(*) from audit_events where organisation_id = $1 and action = 'report.previewed' and target_type = 'report' and target_id = $2 and actor_id = $3`,
		h.orgA, reportID, h.author).Scan(&previewAuditCount); err != nil || previewAuditCount != 1 {
		t.Fatalf("report.previewed audit count = %d, err = %v", previewAuditCount, err)
	}
	if w := h.do("GET", "/api/v1/reports/"+uuid.NewString()+"/preview", nil, false); w.Code != 404 || strings.TrimSpace(w.Body.String()) != `{"error":"Report was not found"}` {
		t.Fatalf("preview 404 %d %s", w.Code, w.Body.String())
	}

	// Queue generation (no Jobs port → inline fallback worker).
	w = h.do("POST", "/api/app/reports/reports/"+reportID+"/queue-generation", map[string]any{"formats": Formats}, true)
	if w.Code != 200 {
		t.Fatalf("queue %d %s", w.Code, w.Body.String())
	}
	var rp reportPage
	for i := 0; i < 100; i++ {
		rp = decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
		if rp.Current.RenderStatus == "completed" || rp.Current.RenderStatus == "failed" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if rp.Current.RenderStatus != "completed" || len(rp.Current.ExportKeys) != 7 {
		t.Fatalf("render %s %v", rp.Current.RenderStatus, rp.Current.RenderError)
	}
	if !slices.Equal(rp.NextStatuses, []string{"internal_review"}) {
		t.Fatalf("draft moves %v", rp.NextStatuses)
	}
	for _, format := range Formats {
		w := h.do("POST", "/api/v1/reports/"+reportID+"/exports/"+format, nil, false)
		if w.Code != 200 || w.Header().Get("Content-Type") != MediaTypes[format] ||
			w.Header().Get("Content-Disposition") != `attachment; filename="Retitled-report-v1.`+map[string]string{"markdown": "md"}[format]+orExt(format)+`"` {
			t.Fatalf("download %s %d %v", format, w.Code, w.Header())
		}
		body := w.Body.Bytes()
		switch format {
		case "pdf":
			if string(body[:4]) != "%PDF" {
				t.Fatal("pdf magic")
			}
		case "docx", "xlsx", "pptx":
			entry := map[string]string{"docx": "word/document.xml", "xlsx": "xl/workbook.xml", "pptx": "ppt/presentation.xml"}[format]
			if string(body[:2]) != "PK" || !bytes.Contains(body, []byte(entry)) {
				t.Fatalf("%s package", format)
			}
		default:
			if !bytes.Contains(body, []byte("This is report-specific content.")) {
				t.Fatalf("%s content", format)
			}
		}
	}
	if w := h.do("POST", "/api/v1/reports/"+reportID+"/exports/exe", nil, false); w.Code != 400 {
		t.Fatalf("bad format %d", w.Code)
	}

	// /api/v1 list + export metadata + transition.
	v1 := decode[listResponse](t, h.do("GET", "/api/v1/reports?pageSize=5", nil, false))
	if v1.Pagination.Total != 1 || v1.Pagination.PageSize != 5 || v1.RequestID != nil {
		t.Fatalf("v1 list %+v", v1)
	}
	if w := h.do("GET", "/api/v1/reports?pageSize=500", nil, false); w.Code != 400 {
		t.Fatalf("pageSize validation %d", w.Code)
	}
	w = h.do("POST", "/api/v1/reports/"+reportID+"/export", map[string]any{"format": "pdf"}, false)
	exp := decode[struct {
		Data exportData `json:"data"`
	}](t, w)
	if w.Code != 200 || exp.Data.MediaType == nil || *exp.Data.MediaType != "application/pdf" || exp.Data.DownloadPath != "/api/v1/reports/"+reportID+"/exports/pdf" {
		t.Fatalf("export %d %s", w.Code, w.Body.String())
	}
	w = h.do("POST", "/api/v1/reports/"+reportID+"/transition", map[string]any{"status": "internal_review"}, false)
	if w.Code != 200 || decode[struct {
		Data ReportRow `json:"data"`
	}](t, w).Data.Status != "internal_review" {
		t.Fatalf("transition %d %s", w.Code, w.Body.String())
	}
	if len(h.rec.Events) != 1 || h.rec.Events[0].EventType != "report.transitioned" || h.rec.Events[0].ActionURL != "/reports/"+reportID {
		t.Fatalf("events %+v", h.rec.Events)
	}
	// Invalid workflow move: 422 with the reason on /api/v1.
	if w := h.do("POST", "/api/v1/reports/"+reportID+"/transition", map[string]any{"status": "published"}, false); w.Code != 422 || !strings.Contains(w.Body.String(), "Report cannot transition from") {
		t.Fatalf("invalid transition %d", w.Code)
	}
	// Requesting changes needs a comment, which the API accepts and stores.
	if w := h.do("POST", "/api/v1/reports/"+reportID+"/transition", map[string]any{"status": "changes_requested", "comment": strings.Repeat("a", 4001)}, false); w.Code != 400 {
		t.Fatalf("long comment %d %s", w.Code, w.Body.String())
	}
	if w := h.do("POST", "/api/v1/reports/"+reportID+"/transition", map[string]any{"status": "changes_requested"}, false); w.Code != 422 || !strings.Contains(w.Body.String(), "Changes requested requires a comment") {
		t.Fatalf("missing comment %d %s", w.Code, w.Body.String())
	}
	if w := h.do("POST", "/api/v1/reports/"+reportID+"/transition", map[string]any{"status": "changes_requested", "comment": "Expand the summary"}, false); w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"changes_requested"`) {
		t.Fatalf("changes requested %d %s", w.Code, w.Body.String())
	}
	for _, next := range []string{"draft", "internal_review"} {
		if w := h.do("POST", "/api/v1/reports/"+reportID+"/transition", map[string]any{"status": next}, false); w.Code != 200 {
			t.Fatalf("back to %s: %d %s", next, w.Code, w.Body.String())
		}
	}
	// ...and a 422 with the message in the server-action replacement.
	w = h.do("POST", "/api/app/reports/reports/"+reportID+"/transition", map[string]any{"toStatus": "changes_requested", "comment": ""}, true)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "Changes requested requires a comment") {
		t.Fatalf("action transition %d %s", w.Code, w.Body.String())
	}
	if w := h.do("POST", "/api/v1/reports/"+uuid.NewString()+"/transition", map[string]any{"status": "draft"}, false); w.Code != 404 {
		t.Fatalf("missing report %d", w.Code)
	}

	// /api/v1 create (201, report + version + model; redactionTerms hidden).
	w = h.do("POST", "/api/v1/reports", map[string]any{"engagementId": h.engagement, "templateId": revisedID, "title": "API report", "kind": "retest"}, false)
	if w := h.do("POST", "/api/v1/reports", map[string]any{"engagementId": h.engagement, "templateId": revisedID, "title": "Bad kind", "kind": "memo"}, false); w.Code != 400 {
		t.Fatalf("unknown kind %d %s", w.Code, w.Body.String())
	}
	if w.Code != 201 || !strings.Contains(w.Body.String(), `"kind":"retest"`) || strings.Contains(w.Body.String(), "redactionTerms") {
		t.Fatalf("v1 create %d %s", w.Code, w.Body.String())
	}

	// Engagement workspace section data includes currentVersion and clientVisible.
	h.exec(`update report_versions set client_visible = true where report_id = $1`, reportID)
	es := decode[struct {
		Reports []engagementReport `json:"reports"`
	}](t, h.do("GET", "/api/app/reports/engagements/"+h.engagement+"/reports", nil, false))
	if len(es.Reports) != 2 {
		t.Fatalf("engagement reports %d", len(es.Reports))
	}
	var sawShared, sawPrivate bool
	for _, r := range es.Reports {
		if r.CurrentVersion < 1 {
			t.Fatalf("expected currentVersion >= 1 on %+v", r)
		}
		if r.ID == reportID && r.ClientVisible {
			sawShared = true
		}
		if r.ID != reportID && !r.ClientVisible {
			sawPrivate = true
		}
	}
	if !sawShared || !sawPrivate {
		t.Fatalf("expected one shared and one unshared engagement report, got %+v", es.Reports)
	}
	h.exec(`update report_versions set client_visible = false where report_id = $1`, reportID)
	// kind chooses the sections, not only the label.
	if w := h.do("POST", "/api/v1/reports", map[string]any{"engagementId": h.engagement, "templateId": revisedID, "title": "Attestation", "kind": "attestation"}, false); w.Code != 201 || !strings.Contains(w.Body.String(), "Letter of attestation") {
		t.Fatalf("attestation sections %d %s", w.Code, w.Body.String())
	}

	// Client roles must be refused at the internal-app boundary (never leak templates).
	clientCookie := h.cookieFor(t, h.outsider, "client_user")
	for _, p := range []string{"/api/app/reports/reports", "/api/app/reports/reports/" + reportID} {
		cw := h.doAs(clientCookie, "GET", p, nil, false)
		if cw.Code != 403 || !strings.Contains(cw.Body.String(), `"code":"permission_denied"`) {
			t.Fatalf("client_user %s => %d %s", p, cw.Code, cw.Body.String())
		}
	}

	// Unauthenticated requests are 401.
	req := httptest.NewRequest("GET", "/api/v1/reports", nil)
	rw := httptest.NewRecorder()
	h.handler.ServeHTTP(rw, req)
	if rw.Code != 401 {
		t.Fatalf("anon %d", rw.Code)
	}
}

func TestReportsListPageDoesNotTruncateAt100(t *testing.T) {
	h := newHTTPFixture(t)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	oldestID := uuid.NewString()
	const total = 105
	h.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status, current_version, created_by, created_at, updated_at)
values ($1, $2, $3, $4, 'Northstar Customer Portal Assessment', 'internal_review', 1, $5, $6, $6)`,
		oldestID, h.orgA, h.client, h.engagement, h.author, base)
	for i := 1; i < total; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		h.exec(`insert into reports (organisation_id, client_id, engagement_id, title, status, current_version, created_by, created_at, updated_at)
values ($1, $2, $3, $4, 'draft', 1, $5, $6, $6)`,
			h.orgA, h.client, h.engagement, "Synthetic E2E Report "+uuid.NewString()[:8], h.author, ts)
	}
	w := h.do("GET", "/api/app/reports/reports", nil, false)
	if w.Code != 200 {
		t.Fatalf("list page %d %s", w.Code, w.Body.String())
	}
	list := decode[listPage](t, w)
	if len(list.Reports) != reportsPageSize || list.Pagination.Total != total || list.Pagination.Page != 1 {
		t.Fatalf("page 1: got len=%d meta=%+v, want pageSize=%d total=%d", len(list.Reports), list.Pagination, reportsPageSize, total)
	}
	w5 := h.do("GET", "/api/app/reports/reports?page=5", nil, false)
	if w5.Code != 200 {
		t.Fatalf("list page 5 %d %s", w5.Code, w5.Body.String())
	}
	list5 := decode[listPage](t, w5)
	if len(list5.Reports) != total-4*reportsPageSize || list5.Pagination.Page != 5 {
		t.Fatalf("page 5: got len=%d meta=%+v", len(list5.Reports), list5.Pagination)
	}
	last := list5.Reports[len(list5.Reports)-1]
	if last.ID != oldestID || last.Title != "Northstar Customer Portal Assessment" {
		t.Fatalf("oldest report missing from tail of page 5: got %+v", last)
	}
	if !list.Reports[0].UpdatedAt.Time.After(last.UpdatedAt.Time) {
		t.Fatalf("expected newest-first order: first=%v last=%v", list.Reports[0].UpdatedAt, last.UpdatedAt)
	}
	wSearch := h.do("GET", "/api/app/reports/reports?q=Northstar+Customer+Portal", nil, false)
	listSearch := decode[listPage](t, wSearch)
	if len(listSearch.Reports) != 1 || listSearch.Reports[0].ID != oldestID {
		t.Fatalf("search for oldest report: got %+v", listSearch.Reports)
	}
}

func TestQueueGenerationRejectsInvalidOnlyFormatsAndListExcludesDeletedClientEngagements(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReport(t, "Format Guard Report")

	// Providing only invalid formats must fail with 422 rather than silently queuing all 7 formats.
	w := h.do("POST", "/api/app/reports/reports/"+reportID+"/queue-generation", map[string]any{"formats": []string{"exe"}}, true)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "Select at least one valid export format") {
		t.Fatalf("invalid-only formats => %d %s", w.Code, w.Body.String())
	}

	// Engagements belonging to soft-deleted clients must not appear in the new-report dropdown.
	deletedClient := uuid.NewString()
	orphanEng := uuid.NewString()
	h.exec(`insert into clients (id, organisation_id, name, deleted_at) values ($1, $2, 'Retired Client', now())`, deletedClient, h.orgA)
	h.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Orphaned Engagement', 'ORPH-001', 'Web', 'reporting')`, orphanEng, h.orgA, deletedClient)

	lw := h.do("GET", "/api/app/reports/reports", nil, false)
	if lw.Code != 200 {
		t.Fatalf("list page => %d %s", lw.Code, lw.Body.String())
	}
	list := decode[listPage](t, lw)
	for _, e := range list.Engagements {
		if e.ID == orphanEng {
			t.Fatalf("soft-deleted client's engagement leaked into reports dropdown: %+v", list.Engagements)
		}
	}

	// Reports attached to a soft-deleted client must be hidden across list, detail,
	// preview, export, transition, create, and background generation paths.
	orphanReport := uuid.NewString()
	orphanVersion := uuid.NewString()
	h.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status, current_version, created_by)
values ($1, $2, $3, $4, 'Retired Client Report', 'draft', 1, $5)`,
		orphanReport, h.orgA, deletedClient, orphanEng, h.author)
	h.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, export_keys, export_checksums, render_status, created_by)
values ($1, $2, $3, 1, 'draft', '{}'::jsonb, '{"pdf":"retired/report.pdf"}'::jsonb, '{}'::jsonb, 'completed', $4)`,
		orphanVersion, h.orgA, orphanReport, h.author)

	lw = h.do("GET", "/api/app/reports/reports", nil, false)
	if lw.Code != 200 {
		t.Fatalf("list page after orphan report => %d %s", lw.Code, lw.Body.String())
	}
	for _, r := range decode[listPage](t, lw).Reports {
		if r.ID == orphanReport {
			t.Fatalf("soft-deleted client report leaked into app list: %+v", r)
		}
	}
	v1List := decode[listResponse](t, h.do("GET", "/api/v1/reports", nil, false))
	for _, r := range v1List.Data {
		if r.ID == orphanReport {
			t.Fatalf("soft-deleted client report leaked into v1 list: %+v", r)
		}
	}
	engReports := decode[struct {
		Reports []engagementReport `json:"reports"`
	}](t, h.do("GET", "/api/app/reports/engagements/"+orphanEng+"/reports", nil, false))
	if len(engReports.Reports) != 0 {
		t.Fatalf("soft-deleted client report leaked into engagement reports: %+v", engReports.Reports)
	}
	if len(list.Templates) == 0 {
		t.Fatalf("expected template from createReport, got %+v", list.Templates)
	}
	templateID := list.Templates[0].ID
	for _, tc := range []struct {
		method, path string
		body         any
		action       bool
		want         int
	}{
		{"GET", "/api/app/reports/reports/" + orphanReport, nil, false, 404},
		{"GET", "/api/app/reports/reports/" + orphanReport + "/edit", nil, false, 404},
		{"GET", "/api/v1/reports/" + orphanReport + "/preview", nil, false, 404},
		{"POST", "/api/v1/reports/" + orphanReport + "/transition", map[string]any{"status": "internal_review"}, false, 404},
		{"POST", "/api/v1/reports/" + orphanReport + "/export", map[string]any{"format": "pdf"}, false, 404},
		{"POST", "/api/v1/reports/" + orphanReport + "/exports/pdf", nil, false, 404},
		{"POST", "/api/v1/reports", map[string]any{"engagementId": orphanEng, "templateId": templateID, "title": "Blocked Report"}, false, 404},
		{"POST", "/api/app/reports/create-report", map[string]any{"engagementId": orphanEng, "templateId": templateID, "title": "Blocked Report"}, true, 404},
	} {
		if rw := h.do(tc.method, tc.path, tc.body, tc.action); rw.Code != tc.want {
			t.Fatalf("%s %s => %d %s, want %d", tc.method, tc.path, rw.Code, rw.Body.String(), tc.want)
		}
	}
	if err := h.in(h.orgA, func(ctx context.Context) error {
		_, err := h.svc.GetExport(ctx, audit.RequestMeta{}, Actor{OrganisationID: h.orgA, UserID: h.author}, orphanVersion, "pdf")
		return err
	}); !IsScopeError(err) {
		t.Fatalf("soft-deleted client GetExport err = %v, want ScopeError", err)
	}
	if err := h.svc.GenerateJobForOrg(context.Background(), h.orgA, orphanVersion, []string{"pdf"}); err != nil {
		t.Fatalf("soft-deleted client GenerateJobForOrg err = %v, want nil skip", err)
	}
	var status string
	if err := h.deps.DB.System().QueryRow(context.Background(), `select render_status from report_versions where id = $1`, orphanVersion).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "completed" {
		t.Fatalf("soft-deleted client GenerateJobForOrg mutated render_status to %q", status)
	}
}

func TestReportActionPermissionPreBodyAndArchivedDropdownExclusion(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReport(t, "Guarded Action Report")

	// Unassigned consultant must receive 404 before form validation on transition (matching unknown report;
	// no existence oracle) and 403 before body decoding on save-draft.
	unassignedCookie := h.cookieFor(t, h.outsider, "consultant")
	if w := h.doAs(unassignedCookie, "POST", "/api/app/reports/reports/"+reportID+"/transition", map[string]any{"toStatus": "bogus"}, true); w.Code != 404 {
		t.Fatalf("unassigned transition with bogus status => %d %s, want 404", w.Code, w.Body.String())
	}
	if w := h.doAs(unassignedCookie, "POST", "/api/app/reports/reports/"+reportID+"/save-draft", map[string]any{"versionId": "not-a-uuid"}, true); w.Code != 403 {
		t.Fatalf("unassigned save-draft => %d %s, want 403", w.Code, w.Body.String())
	}

	// Assigned read_only member lacks finding:create and must receive 403 before save-draft body validation.
	readOnlyID := uuid.NewString()
	h.exec(`insert into users (id, email, name) values ($1, $2, 'Read Only Member')`, readOnlyID, "ro-"+readOnlyID[:8]+"@test.invalid")
	roCookie := h.cookieFor(t, readOnlyID, "read_only")
	h.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'read_only')`, h.orgA, h.engagement, readOnlyID)
	if w := h.doAs(roCookie, "POST", "/api/app/reports/reports/"+reportID+"/save-draft", map[string]any{"versionId": "not-a-uuid"}, true); w.Code != 403 {
		t.Fatalf("assigned read_only save-draft => %d %s, want 403", w.Code, w.Body.String())
	}

	// A report that never left draft can be discarded, which archives it.
	var templateID string
	if err := h.pool.QueryRow(context.Background(), `select template_id::text from reports where id = $1`, reportID).Scan(&templateID); err != nil {
		t.Fatal(err)
	}
	if w := h.do("POST", "/api/app/reports/create-report", map[string]any{"engagementId": h.engagement, "templateId": templateID, "title": "Started by mistake"}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var mistakeID string
	if err := h.pool.QueryRow(context.Background(), `select id::text from reports where title = 'Started by mistake' and engagement_id = $1`, h.engagement).Scan(&mistakeID); err != nil {
		t.Fatal(err)
	}
	mistake := "/api/app/reports/reports/" + mistakeID
	offered := func(cookie string) (page reportPage) {
		t.Helper()
		return decode[reportPage](t, h.doAs(cookie, "GET", mistake, nil, false))
	}
	if !decode[reportPage](t, h.do("GET", mistake, nil, false)).CanDiscard || offered(roCookie).CanDiscard {
		t.Fatal("the wrong people are offered Discard")
	}
	if w := h.doAs(roCookie, "POST", mistake+"/discard-draft", map[string]any{}, true); w.Code != 403 {
		t.Fatalf("read_only discard => %d", w.Code)
	}
	// Not while it is in review, shared or being generated.
	var mistakeVersionID string
	if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1`, mistakeID).Scan(&mistakeVersionID); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"status = 'internal_review'", "client_visible = true", "render_status = 'running'"} {
		h.exec(`update report_versions set `+state+` where report_id = $1`, mistakeID)
		if state == "render_status = 'running'" {
			h.exec(`insert into background_jobs (organisation_id, type, status, payload, attempts, max_attempts, available_at)
values ($1, 'report.generate', 'running', jsonb_build_object('reportVersionId', $2::text), 1, 3, now())`, h.orgA, mistakeVersionID)
		}
		if w := h.do("POST", mistake+"/discard-draft", map[string]any{}, true); w.Code != 422 {
			t.Fatalf("%s: %d %s", state, w.Code, w.Body.String())
		}
		h.exec(`delete from background_jobs where organisation_id = $1 and payload->>'reportVersionId' = $2`, h.orgA, mistakeVersionID)
		h.exec(`update report_versions set status = 'draft', client_visible = false, render_status = 'not_requested' where report_id = $1`, mistakeID)
	}
	if w := h.do("POST", mistake+"/discard-draft", map[string]any{}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if page := decode[reportPage](t, h.do("GET", mistake, nil, false)); page.Report.Status != "archived" || page.Current.Status != "archived" || page.CanDiscard || len(page.NextStatuses) != 0 {
		t.Fatalf("%+v", page.Report)
	}

	// Archived and cancelled engagements must not appear in the create-report engagement dropdown,
	// while existing reports on archived engagements remain listed.
	archivedEng := uuid.NewString()
	cancelledEng := uuid.NewString()
	archivedReport := uuid.NewString()
	h.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status, archived_at) values ($1, $2, $3, 'Archived Eng', 'ARC-1', 'Web', 'archived', now())`, archivedEng, h.orgA, h.client)
	h.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Cancelled Eng', 'CAN-1', 'Web', 'cancelled')`, cancelledEng, h.orgA, h.client)
	h.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status, current_version, created_by) values ($1, $2, $3, $4, 'Historical Archived Report', 'published', 1, $5)`, archivedReport, h.orgA, h.client, archivedEng, h.author)

	lw := h.do("GET", "/api/app/reports/reports", nil, false)
	if lw.Code != 200 {
		t.Fatalf("list page => %d %s", lw.Code, lw.Body.String())
	}
	list := decode[listPage](t, lw)
	for _, e := range list.Engagements {
		if e.ID == archivedEng || e.ID == cancelledEng {
			t.Fatalf("archived or cancelled engagement leaked into create-report dropdown: %+v", list.Engagements)
		}
	}
	foundArchivedReport := false
	for _, r := range list.Reports {
		if r.ID == archivedReport {
			foundArchivedReport = true
		}
	}
	if !foundArchivedReport {
		t.Fatalf("existing report on archived engagement should remain listed in Reports: %+v", list.Reports)
	}
}

func orExt(format string) string {
	if format == "markdown" {
		return ""
	}
	return format
}

func TestReportTemplateClientVisibilityChunkedActionsAndArchivedEdit(t *testing.T) {
	h := newHTTPFixture(t)

	hiddenClient := uuid.NewString()
	deletedClient := uuid.NewString()
	h.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Hidden Template Client'), ($3, $2, 'Deleted Template Client')`, hiddenClient, h.orgA, deletedClient)

	createTpl := func(name, clientID string) string {
		w := h.do("POST", "/api/app/reports/create-report-template", map[string]any{
			"name": name, "clientId": clientID, "definition": string(mustJSON(BlankTemplate())),
		}, true)
		if w.Code != 200 {
			t.Fatalf("create template %q => %d %s", name, w.Code, w.Body.String())
		}
		return strings.TrimPrefix(decode[actionOK](t, w).Redirect, "/templates/")
	}
	orgTplID := createTpl("Org Wide Template", "")
	visibleTplID := createTpl("Visible Client Template", h.client)
	hiddenTplID := createTpl("Hidden Client Template", hiddenClient)
	deletedTplID := createTpl("Deleted Client Template", deletedClient)
	h.exec(`update clients set deleted_at = now() where id = $1`, deletedClient)

	consultantCookie := h.cookieFor(t, h.qa, "consultant")
	h.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, h.orgA, h.engagement, h.qa)

	hasTemplateOption := func(rows []templateOption, id string) bool {
		for _, r := range rows {
			if r.ID == id {
				return true
			}
		}
		return false
	}
	findTemplateCard := func(rows []templateCard, id string) (templateCard, bool) {
		for _, r := range rows {
			if r.ID == id {
				return r, true
			}
		}
		return templateCard{}, false
	}
	hasTemplateCard := func(rows []templateCard, id string) bool {
		_, ok := findTemplateCard(rows, id)
		return ok
	}

	// Owner sees active org/client templates, never templates for soft-deleted clients.
	ownerReports := decode[listPage](t, h.do("GET", "/api/app/reports/reports", nil, false))
	if !hasTemplateOption(ownerReports.Templates, orgTplID) || !hasTemplateOption(ownerReports.Templates, visibleTplID) || !hasTemplateOption(ownerReports.Templates, hiddenTplID) {
		t.Fatalf("owner dropdown missing active templates: %+v", ownerReports.Templates)
	}
	if hasTemplateOption(ownerReports.Templates, deletedTplID) {
		t.Fatalf("owner dropdown leaked deleted-client template: %+v", ownerReports.Templates)
	}
	ownerTpls := decode[struct {
		Templates          []templateCard `json:"templates"`
		CanManageTemplates bool           `json:"canManageTemplates"`
	}](t, h.do("GET", "/api/app/reports/templates", nil, false))
	if !ownerTpls.CanManageTemplates {
		t.Fatal("expected owner canManageTemplates=true on /templates")
	}
	if hasTemplateCard(ownerTpls.Templates, deletedTplID) {
		t.Fatalf("owner templates page leaked deleted-client template: %+v", ownerTpls.Templates)
	}
	if card, ok := findTemplateCard(ownerTpls.Templates, orgTplID); !ok || card.ClientName != nil {
		t.Fatalf("expected org template with nil clientName, got %+v (ok=%v)", card, ok)
	}
	if card, ok := findTemplateCard(ownerTpls.Templates, hiddenTplID); !ok || card.ClientName == nil || *card.ClientName != "Hidden Template Client" {
		t.Fatalf("expected clientName on client-specific template, got %+v (ok=%v)", card, ok)
	}
	if w := h.do("GET", "/api/app/reports/templates/"+deletedTplID, nil, false); w.Code != 404 {
		t.Fatalf("owner GET deleted-client template => %d %s, want 404", w.Code, w.Body.String())
	}
	if w := h.do("GET", "/api/app/reports/templates/new?copy="+deletedTplID, nil, false); w.Code != 404 {
		t.Fatalf("owner copy deleted-client template => %d %s, want 404", w.Code, w.Body.String())
	}

	// Consultant sees only org-wide and assigned-client templates, never hidden or deleted-client templates.
	consReports := decode[listPage](t, h.doAs(consultantCookie, "GET", "/api/app/reports/reports", nil, false))
	if !hasTemplateOption(consReports.Templates, orgTplID) || !hasTemplateOption(consReports.Templates, visibleTplID) {
		t.Fatalf("consultant dropdown missing visible templates: %+v", consReports.Templates)
	}
	if hasTemplateOption(consReports.Templates, hiddenTplID) || hasTemplateOption(consReports.Templates, deletedTplID) {
		t.Fatalf("consultant dropdown leaked hidden or deleted-client template: %+v", consReports.Templates)
	}
	consTpls := decode[struct {
		Templates          []templateCard `json:"templates"`
		CanManageTemplates bool           `json:"canManageTemplates"`
	}](t, h.doAs(consultantCookie, "GET", "/api/app/reports/templates", nil, false))
	if consTpls.CanManageTemplates {
		t.Fatal("expected consultant canManageTemplates=false on /templates")
	}
	if !hasTemplateCard(consTpls.Templates, orgTplID) || !hasTemplateCard(consTpls.Templates, visibleTplID) {
		t.Fatalf("consultant templates page missing visible templates: %+v", consTpls.Templates)
	}
	if hasTemplateCard(consTpls.Templates, hiddenTplID) || hasTemplateCard(consTpls.Templates, deletedTplID) {
		t.Fatalf("consultant templates page leaked hidden or deleted-client template: %+v", consTpls.Templates)
	}

	// Edit page reflects archived engagement read-only state.
	reportID := h.createReport(t, "Chunked And Archive Report")
	activeEdit := decode[editPage](t, h.do("GET", "/api/app/reports/reports/"+reportID+"/edit", nil, false))
	if !activeEdit.Editable {
		t.Fatal("expected Editable=true on active draft engagement")
	}
	h.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, h.engagement)
	archivedEdit := decode[editPage](t, h.do("GET", "/api/app/reports/reports/"+reportID+"/edit", nil, false))
	if archivedEdit.Editable {
		t.Fatal("expected Editable=false on archived engagement")
	}
	h.exec(`update engagements set status = 'reporting', archived_at = null where id = $1`, h.engagement)

	// Empty chunked POST (ContentLength == -1) must succeed on bodyless actions, while malformed JSON still returns 400.
	postChunked := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, io.NopCloser(strings.NewReader(body)))
		req.ContentLength = -1
		req.Header.Set("Cookie", h.cookie)
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set(httpx.ActionHeader, "1")
		w := httptest.NewRecorder()
		h.handler.ServeHTTP(w, req)
		return w
	}
	if w := postChunked("/api/app/reports/reports/"+reportID+"/refresh-findings", ""); w.Code != 200 {
		t.Fatalf("empty chunked refresh-findings => %d %s, want 200", w.Code, w.Body.String())
	}
	if w := postChunked("/api/app/reports/reports/"+reportID+"/refresh-findings", "{bad"); w.Code != 400 {
		t.Fatalf("malformed chunked refresh-findings => %d %s, want 400", w.Code, w.Body.String())
	}
	h.exec(`update reports set status = 'published' where id = $1`, reportID)
	h.exec(`update report_versions set status = 'published', immutable = true where report_id = $1`, reportID)
	if w := postChunked("/api/app/reports/reports/"+reportID+"/create-revision", ""); w.Code != 200 {
		t.Fatalf("empty chunked create-revision => %d %s, want 200", w.Code, w.Body.String())
	}
	rp := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
	if rp.Current.Version != 2 {
		t.Fatalf("expected revision v2 after chunked create-revision, got %d", rp.Current.Version)
	}

	// Author in internal_review should not be offered qa_approved (SoD) and should receive a workflow note,
	// while clientVisible and clientApprovedAt are surfaced on version summaries.
	h.exec(`update reports set status = 'internal_review' where id = $1`, reportID)
	h.exec(`update report_versions set status = 'internal_review', created_by = $2, client_visible = true, client_approved_at = now() where report_id = $1 and version = 2`, reportID, h.author)
	rp = decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
	if slices.Contains(rp.NextStatuses, "qa_approved") {
		t.Fatalf("author offered SoD-blocked qa_approved in nextStatuses: %v", rp.NextStatuses)
	}
	if len(rp.WorkflowNotes) == 0 {
		t.Fatalf("expected SoD workflowNote for author in internal_review")
	}
	if !rp.Current.ClientVisible {
		t.Fatalf("expected Current.ClientVisible=true on reportPage")
	}
	if rp.Current.ClientApprovedAt == nil {
		t.Fatalf("expected Current.ClientApprovedAt to be populated on reportPage")
	}

	// /api/app/reports/reports supports pagination, status/search filters, client/engagement context, and clientVisible.
	for i := 1; i <= 29; i++ {
		rid := uuid.NewString()
		status := "draft"
		if i == 29 {
			status = "published"
		}
		h.exec(`insert into reports (id, organisation_id, client_id, engagement_id, template_id, template_version, title, kind, status, current_version, created_by)
select $1, organisation_id, client_id, engagement_id, template_id, template_version, $2, kind, $3::report_status, 1, created_by
from reports where id = $4`, rid, "Scale Report "+uuid.NewString()[:6], status, reportID)
		h.exec(`insert into report_versions (organisation_id, report_id, version, status, content, client_visible)
select organisation_id, $1, 1, $2::report_status, content, ($2 = 'published')
from report_versions where report_id = $3 and version = 1`, rid, status, reportID)
	}
	list1 := decode[listPage](t, h.do("GET", "/api/app/reports/reports", nil, false))
	if len(list1.Reports) != 25 || list1.Pagination.Total != 30 || list1.Pagination.Page != 1 {
		t.Fatalf("reports page 1 => len=%d meta=%+v", len(list1.Reports), list1.Pagination)
	}
	if list1.Reports[0].EngagementName == "" || list1.Reports[0].ClientName == "" {
		t.Fatalf("expected engagementName & clientName on listReport, got %+v", list1.Reports[0])
	}
	list2 := decode[listPage](t, h.do("GET", "/api/app/reports/reports?page=2", nil, false))
	if len(list2.Reports) != 5 || list2.Pagination.Page != 2 {
		t.Fatalf("reports page 2 => len=%d meta=%+v", len(list2.Reports), list2.Pagination)
	}
	pubList := decode[listPage](t, h.do("GET", "/api/app/reports/reports?status=published", nil, false))
	if len(pubList.Reports) != 1 || !pubList.Reports[0].ClientVisible {
		t.Fatalf("reports status=published => %+v", pubList.Reports)
	}
}

func TestReportDiscussionCommentsPermissionsAndVisibility(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReport(t, "Discussion Report")
	otherReportID := h.createReport(t, "Other Report")

	consultant := uuid.NewString()
	reviewer := uuid.NewString()
	viewer := uuid.NewString()
	clientUser := uuid.NewString()
	for _, u := range []struct{ id, name string }{
		{consultant, "Report Consultant"},
		{reviewer, "Report Reviewer"},
		{viewer, "Report ReadOnly"},
		{clientUser, "Portal Client User"},
	} {
		h.exec(`insert into users (id, email, name) values ($1, $2, $3)`, u.id, u.id+"@test.invalid", u.name)
	}
	consCookie := h.cookieFor(t, consultant, "consultant")
	revCookie := h.cookieFor(t, reviewer, "reviewer")
	viewCookie := h.cookieFor(t, viewer, "read_only")
	h.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values
($1, $2, $3, 'consultant'), ($1, $2, $4, 'reviewer'), ($1, $2, $5, 'read_only')`,
		h.orgA, h.engagement, consultant, reviewer, viewer)

	// Seed a client-visible review comment as if posted from the Client Portal, plus a comment on another report.
	clientCommentID := uuid.NewString()
	otherCommentID := uuid.NewString()
	h.exec(`insert into comments (id, organisation_id, target_type, target_id, body, visibility, author_id) values
($1, $2, 'report', $3, 'Please clarify section 3 IP range.', 'client', $4),
($5, $2, 'report', $6, 'Unrelated report comment.', 'team', $4)`,
		clientCommentID, h.orgA, reportID, clientUser, otherCommentID, otherReportID)

	// Capability flags on /reports and /reports/:id reflect engagement role permissions accurately.
	ownerList := decode[listPage](t, h.do("GET", "/api/app/reports/reports", nil, false))
	if !ownerList.CanCreateReport || len(ownerList.Engagements) == 0 {
		t.Fatalf("owner listPage => canCreate=%v engagements=%+v", ownerList.CanCreateReport, ownerList.Engagements)
	}
	consList := decode[listPage](t, h.doAs(consCookie, "GET", "/api/app/reports/reports", nil, false))
	if !consList.CanCreateReport || len(consList.Engagements) != 1 || consList.Engagements[0].ID != h.engagement {
		t.Fatalf("consultant listPage => canCreate=%v engagements=%+v", consList.CanCreateReport, consList.Engagements)
	}
	revList := decode[listPage](t, h.doAs(revCookie, "GET", "/api/app/reports/reports", nil, false))
	if revList.CanCreateReport || len(revList.Engagements) != 0 || len(revList.Reports) == 0 {
		t.Fatalf("reviewer listPage => canCreate=%v engagements=%+v reports=%d", revList.CanCreateReport, revList.Engagements, len(revList.Reports))
	}
	viewList := decode[listPage](t, h.doAs(viewCookie, "GET", "/api/app/reports/reports", nil, false))
	if viewList.CanCreateReport || len(viewList.Engagements) != 0 {
		t.Fatalf("read_only listPage => canCreate=%v engagements=%+v", viewList.CanCreateReport, viewList.Engagements)
	}

	type engReportsResp struct {
		Reports         []engagementReport `json:"reports"`
		CanCreateReport bool               `json:"canCreateReport"`
	}
	if got := decode[engReportsResp](t, h.doAs(consCookie, "GET", "/api/app/reports/engagements/"+h.engagement+"/reports", nil, false)); !got.CanCreateReport {
		t.Fatalf("consultant engagement reports canCreateReport = false, want true")
	}
	if got := decode[engReportsResp](t, h.doAs(revCookie, "GET", "/api/app/reports/engagements/"+h.engagement+"/reports", nil, false)); got.CanCreateReport {
		t.Fatalf("reviewer engagement reports canCreateReport = true, want false")
	}

	ownerPage := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
	if !ownerPage.CanEdit || !ownerPage.CanExport || !ownerPage.CanQueueGeneration || !ownerPage.CanCreateRevision {
		t.Fatalf("owner report capabilities: %+v", ownerPage)
	}
	consPage := decode[reportPage](t, h.doAs(consCookie, "GET", "/api/app/reports/reports/"+reportID, nil, false))
	if !consPage.CanEdit || consPage.CanExport || consPage.CanQueueGeneration || consPage.CanCreateRevision || !consPage.CanComment || consPage.CanPostClientComment {
		t.Fatalf("consultant capabilities: edit=%v export=%v queue=%v rev=%v comment=%v clientComment=%v",
			consPage.CanEdit, consPage.CanExport, consPage.CanQueueGeneration, consPage.CanCreateRevision, consPage.CanComment, consPage.CanPostClientComment)
	}
	if len(consPage.Comments) != 1 || consPage.Comments[0].AuthorName == nil || *consPage.Comments[0].AuthorName != "Portal Client User" {
		t.Fatalf("expected seeded client comment with authorName, got %+v", consPage.Comments)
	}
	revPage := decode[reportPage](t, h.doAs(revCookie, "GET", "/api/app/reports/reports/"+reportID, nil, false))
	if revPage.CanEdit || !revPage.CanExport || !revPage.CanQueueGeneration || revPage.CanCreateRevision || !revPage.CanComment || !revPage.CanPostClientComment {
		t.Fatalf("reviewer capabilities: edit=%v export=%v queue=%v rev=%v comment=%v clientComment=%v",
			revPage.CanEdit, revPage.CanExport, revPage.CanQueueGeneration, revPage.CanCreateRevision, revPage.CanComment, revPage.CanPostClientComment)
	}
	viewPage := decode[reportPage](t, h.doAs(viewCookie, "GET", "/api/app/reports/reports/"+reportID, nil, false))
	if viewPage.CanEdit || viewPage.CanExport || viewPage.CanQueueGeneration || viewPage.CanCreateRevision || viewPage.CanComment || viewPage.CanPostClientComment {
		t.Fatalf("viewer capabilities: edit=%v export=%v queue=%v rev=%v comment=%v clientComment=%v",
			viewPage.CanEdit, viewPage.CanExport, viewPage.CanQueueGeneration, viewPage.CanCreateRevision, viewPage.CanComment, viewPage.CanPostClientComment)
	}

	commentPath := "/api/app/reports/reports/" + reportID + "/comments"

	// Read-only member cannot comment (403).
	if w := h.doAs(viewCookie, "POST", commentPath, map[string]any{"body": "Blocked", "visibility": "team"}, true); w.Code != 403 {
		t.Fatalf("read_only comment => %d %s, want 403", w.Code, w.Body.String())
	}

	// Consultant can post team and private comments, but cannot post client comments or reply to client threads (403).
	if w := h.doAs(consCookie, "POST", commentPath, map[string]any{"body": "Private checklist note", "visibility": "private"}, true); w.Code != 200 {
		t.Fatalf("consultant private comment => %d %s, want 200", w.Code, w.Body.String())
	}
	if w := h.doAs(consCookie, "POST", commentPath, map[string]any{"body": "Draft looks ready", "visibility": "team"}, true); w.Code != 200 {
		t.Fatalf("consultant team comment => %d %s, want 200", w.Code, w.Body.String())
	}
	if w := h.doAs(consCookie, "POST", commentPath, map[string]any{"body": "Direct to client", "visibility": "client"}, true); w.Code != 403 {
		t.Fatalf("consultant client comment => %d %s, want 403", w.Code, w.Body.String())
	}
	if w := h.doAs(consCookie, "POST", commentPath, map[string]any{"body": "Unauthorised reply", "parentId": clientCommentID}, true); w.Code != 403 {
		t.Fatalf("consultant reply to client comment => %d %s, want 403", w.Code, w.Body.String())
	}

	// Reviewer can reply to client comments and post client-visible updates; private consultant note stays hidden from reviewer.
	if w := h.doAs(revCookie, "POST", commentPath, map[string]any{"body": "Updated the CIDR block in v2.", "parentId": clientCommentID}, true); w.Code != 200 {
		t.Fatalf("reviewer reply to client comment => %d %s, want 200", w.Code, w.Body.String())
	}
	// Replying to a comment belonging to another report returns 404.
	if w := h.doAs(revCookie, "POST", commentPath, map[string]any{"body": "Cross-report reply", "parentId": otherCommentID}, true); w.Code != 404 {
		t.Fatalf("cross-report parentId => %d %s, want 404", w.Code, w.Body.String())
	}

	afterRev := decode[reportPage](t, h.doAs(revCookie, "GET", "/api/app/reports/reports/"+reportID, nil, false))
	if len(afterRev.Comments) != 3 {
		t.Fatalf("reviewer expected 3 visible comments (client root, team note, client reply), got %d: %+v", len(afterRev.Comments), afterRev.Comments)
	}
	afterCons := decode[reportPage](t, h.doAs(consCookie, "GET", "/api/app/reports/reports/"+reportID, nil, false))
	if len(afterCons.Comments) != 4 {
		t.Fatalf("consultant expected 4 visible comments (including own private note), got %d", len(afterCons.Comments))
	}

	// A discarded (archived) draft report disables canQueueGeneration and canCreateRevision even for an owner on a writable engagement.
	discardID := h.createReport(t, "To Be Discarded")
	if w := h.do("POST", "/api/app/reports/reports/"+discardID+"/discard-draft", map[string]any{}, true); w.Code != 200 {
		t.Fatalf("discard draft => %d %s", w.Code, w.Body.String())
	}
	discardedPage := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+discardID, nil, false))
	if discardedPage.CanQueueGeneration || discardedPage.CanCreateRevision {
		t.Fatalf("discarded archived draft should have canQueueGeneration=false and canCreateRevision=false, got queue=%v rev=%v",
			discardedPage.CanQueueGeneration, discardedPage.CanCreateRevision)
	}

	// Archived engagement blocks mutations/transitions while preserving read-only export access for permitted roles.
	h.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, h.engagement)
	archivedPage := decode[reportPage](t, h.doAs(revCookie, "GET", "/api/app/reports/reports/"+reportID, nil, false))
	if archivedPage.CanEdit || archivedPage.CanQueueGeneration || archivedPage.CanCreateRevision || archivedPage.CanComment || archivedPage.CanPostClientComment || len(archivedPage.NextStatuses) != 0 {
		t.Fatalf("archived engagement should block mutations and transitions: %+v", archivedPage)
	}
	if !archivedPage.CanExport {
		t.Fatalf("archived engagement should still allow DataExport downloads for reviewer")
	}
	if len(archivedPage.WorkflowNotes) == 0 || !strings.Contains(archivedPage.WorkflowNotes[0], "read-only") {
		t.Fatalf("expected read-only workflow note on archived engagement, got %+v", archivedPage.WorkflowNotes)
	}
	if w := h.doAs(revCookie, "POST", commentPath, map[string]any{"body": "Too late", "visibility": "team"}, true); w.Code != 409 {
		t.Fatalf("comment on archived engagement => %d %s, want 409", w.Code, w.Body.String())
	}
}
