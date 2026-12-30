package importsexchange

// Route-level tests through chi with real sessions and API keys: status
// codes, envelopes, headers and permission checks of the ported routes
// (including src/app/api/exports/organisation/route.test.ts).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/httpx"
)

type httpFixture struct {
	*fixture
	handler http.Handler
	store   *session.Store
}

func newHTTPFixture(t *testing.T) *httpFixture {
	f := newFixture(t)
	store := &session.Store{DB: f.deps.DB, Secret: "test-secret-for-imports-exchange", Names: session.Names(false)}
	f.deps.Sessions = store
	f.deps.Auth.Sessions = store
	root := chi.NewRouter()
	root.Use(httpxRequestID)
	if err := Register(app.Router{Root: root, App: root}, f.deps); err != nil {
		t.Fatal(err)
	}
	return &httpFixture{fixture: f, handler: root, store: store}
}

func httpxRequestID(next http.Handler) http.Handler { return httpx.RequestIDMiddleware(next) }

func (h *httpFixture) cookie(userID string) string {
	h.t.Helper()
	s, err := h.store.Create(h.ctx, userID, "127.0.0.1", "test", false)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.store.Names.SessionToken + "=" + session.SignCookieValue(s.Token, h.store.Secret)
}

func (h *httpFixture) apiKey(orgID, userID string, scopes []string) string {
	h.t.Helper()
	token := "dd_pat_" + strings.ReplaceAll(newUUID(), "-", "")
	sum := sha256.Sum256([]byte(token))
	h.exec(`insert into api_keys (organisation_id, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, $2, 'test', $3, $4, $5)`, orgID, userID, token[:12], hex.EncodeToString(sum[:]), scopes)
	return token
}

func (h *httpFixture) do(method, path string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func envelopeCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
		RequestID string `json:"requestId"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("not JSON: %s", rec.Body.String())
	}
	if body.RequestID == "" {
		t.Fatal("requestId missing")
	}
	return body.Error.Code
}

func TestOrganisationExportBoundary(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("Export boundary")
	for _, role := range []string{"client_user", "client_administrator", "read_only", "consultant", "reviewer", "engagement_manager"} {
		cookie := h.cookie(h.user(org, role))
		for _, mode := range []string{"data", "migration"} {
			rec := h.do("POST", "/api/exports/organisation?mode="+mode, nil, map[string]string{"Cookie": cookie})
			if rec.Code != 403 || envelopeCode(t, rec) != "permission_denied" {
				t.Fatalf("%s/%s: %d %s", role, mode, rec.Code, rec.Body.String())
			}
		}
	}
	if n := h.scalar(`select count(*) from audit_events where organisation_id = $1 and action like 'organisation.%_exported'`, org); n.(int64) != 0 {
		t.Fatal("denied exports must not run")
	}
	for _, role := range []string{"organisation_owner", "organisation_administrator"} {
		rec := h.do("POST", "/api/exports/organisation?mode=migration", nil, map[string]string{"Cookie": h.cookie(h.user(org, role))})
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", role, rec.Code, rec.Body.String())
		}
		sum := sha256.Sum256(rec.Body.Bytes())
		for k, want := range map[string]string{
			"Content-Type":        "application/json",
			"Content-Disposition": `attachment; filename="dingodocs-migration-` + org + `.json"`,
			"Content-Length":      strconv.Itoa(rec.Body.Len()),
			"X-Content-Sha256":    hex.EncodeToString(sum[:]),
			"Cache-Control":       "private, no-store",
		} {
			if got := rec.Header().Get(k); got != want {
				t.Fatalf("%s = %q, want %q", k, got, want)
			}
		}
	}
	// Unknown mode falls back to data; unauthenticated is 401.
	rec := h.do("POST", "/api/exports/organisation?mode=x", nil, map[string]string{"Cookie": h.cookie(h.user(org, "organisation_owner"))})
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "dingodocs-data-") {
		t.Fatal(rec.Header())
	}
	if rec := h.do("POST", "/api/exports/organisation", nil, nil); rec.Code != 401 || envelopeCode(t, rec) != "authentication_required" {
		t.Fatal(rec.Code, rec.Body.String())
	}
}

func TestImportsAPI(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("API")
	owner := h.user(org, "organisation_owner")
	_, engagementID := h.engagement(org)
	key := h.apiKey(org, owner, []string{"imports:write", "findings:read"})
	readOnlyKey := h.apiKey(org, owner, []string{"findings:read"})
	auth := map[string]string{"Authorization": "Bearer " + key, "Content-Type": "application/json", "X-Request-Id": "req-1"}

	// preview mode: 201 {data:{run,items,publication},requestId}
	body := `{"adapter":"csv","filename":"scan.csv","content":"id,title,severity,host\n1,API issue,high,api.test","mode":"preview"}`
	rec := h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", strings.NewReader(body), auth)
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var preview struct {
		Data struct {
			Run         Run    `json:"run"`
			Items       []Item `json:"items"`
			Publication string `json:"publication"`
		} `json:"data"`
		RequestID string `json:"requestId"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &preview)
	if preview.Data.Publication != "draft" || len(preview.Data.Items) != 1 || preview.RequestID != "req-1" || preview.Data.Run.Status != "previewed" {
		t.Fatal(rec.Body.String())
	}
	if !strings.HasPrefix(rec.Body.String(), `{"data":{"run":{"id":`) {
		t.Fatal("key order", rec.Body.String()[:40])
	}

	// default ingest mode
	body = `{"adapter":"json","content":"{\"findings\":[{\"title\":\"Ingested\",\"severity\":\"low\",\"host\":\"i.test\"}]}"}`
	rec = h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", strings.NewReader(body), auth)
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var ingest struct {
		Data struct {
			Run         Run       `json:"run"`
			Applied     []Applied `json:"applied"`
			NoteID      string    `json:"noteId"`
			TimelineID  string    `json:"timelineId"`
			Publication string    `json:"publication"`
			Summary     struct {
				Created int `json:"created"`
			} `json:"summary"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ingest)
	if len(ingest.Data.Applied) != 1 || ingest.Data.NoteID == "" || ingest.Data.TimelineID == "" || ingest.Data.Run.SourceFilename != "scanner-output.txt" || ingest.Data.Summary.Created != 1 {
		t.Fatal(rec.Body.String())
	}

	// multipart upload
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("adapter", "csv")
	_ = mw.WriteField("mode", "preview")
	fw, _ := mw.CreateFormFile("file", "upload.csv")
	_, _ = fw.Write([]byte("title\nMultipart issue"))
	_ = mw.Close()
	rec = h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", &buf, map[string]string{"Authorization": "Bearer " + key, "Content-Type": mw.FormDataContentType()})
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"sourceFilename":"upload.csv"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}

	// GET /api/v1/imports/{id}
	rec = h.do("GET", "/api/v1/imports/"+preview.Data.Run.ID, nil, map[string]string{"Authorization": "Bearer " + readOnlyKey})
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"data":{"run":`) || !strings.Contains(rec.Body.String(), `"requestId":null`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}

	// errors
	cases := []struct {
		method, path, body string
		headers            map[string]string
		status             int
		code               string
	}{
		{"POST", "/api/v1/engagements/not-a-uuid/imports", "{}", auth, 400, "validation_error"},
		{"POST", "/api/v1/engagements/" + engagementID + "/imports", `{"adapter":"nope","content":"x"}`, auth, 400, "validation_error"},
		{"POST", "/api/v1/engagements/" + engagementID + "/imports", `{"adapter":"csv","content":""}`, auth, 400, "validation_error"},
		{"POST", "/api/v1/engagements/" + engagementID + "/imports", `not json`, auth, 400, "invalid_json"},
		{"POST", "/api/v1/engagements/" + engagementID + "/imports", `{"adapter":"csv","content":"a"}`, map[string]string{"Authorization": "Bearer " + readOnlyKey}, 403, "insufficient_scope"},
		{"POST", "/api/v1/engagements/" + engagementID + "/imports", `{"adapter":"csv","content":"a"}`, nil, 401, "authentication_required"},
		{"POST", "/api/v1/engagements/" + newUUID() + "/imports", `{"adapter":"csv","content":"title\nx","mode":"preview"}`, auth, 404, "not_found"},
		{"POST", "/api/v1/engagements/" + engagementID + "/imports", `{"adapter":"csv","content":"nope\nx","mode":"preview"}`, auth, 422, "action_failed"},
		{"GET", "/api/v1/imports/" + newUUID(), "", auth, 404, "not_found"},
		{"GET", "/api/v1/imports/x", "", auth, 400, "validation_error"},
	}
	for _, c := range cases {
		rec := h.do(c.method, c.path, strings.NewReader(c.body), c.headers)
		if rec.Code != c.status || envelopeCode(t, rec) != c.code {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, rec.Code, rec.Body.String())
		}
	}
	if rec := h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", strings.NewReader(`{"adapter":"csv","content":"a"}`), map[string]string{"Authorization": "Bearer nope"}); rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("WWW-Authenticate missing")
	}
}

func TestPageDataAndActions(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("Pages")
	owner := h.cookie(h.user(org, "organisation_owner"))
	consultantID := h.user(org, "consultant")
	consultant := h.cookie(consultantID)
	client := h.cookie(h.user(org, "client_user"))
	_, engagementID := h.engagement(org)
	_, hiddenEngagement := h.engagement(org)
	h.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, org, engagementID, consultantID)

	var page ImportsPageData
	rec := h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": owner})
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if rec.Code != 200 || len(page.Engagements) != 2 || !page.CanExport || len(page.Adapters) != 21 || page.Adapters[0] != "nmap" {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	rec = h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": consultant})
	page = ImportsPageData{}
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if len(page.Engagements) != 1 || page.Engagements[0].ID != engagementID || page.CanExport {
		t.Fatalf("consultant %s", rec.Body.String())
	}
	if rec := h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": client}); rec.Code != 403 {
		t.Fatal("client must be refused", rec.Code)
	}

	// preview action -> redirect to /imports/{id}
	upload := func(cookie, engagement, adapter, name, content string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("attemptId", newUUID())
		_ = mw.WriteField("engagementId", engagement)
		_ = mw.WriteField("adapter", adapter)
		fw, _ := mw.CreateFormFile("file", name)
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		return h.do("POST", "/api/app/importsexchange/preview-scanner-import", &buf, map[string]string{"Cookie": cookie, "Content-Type": mw.FormDataContentType()})
	}
	source := `{"findings":[{"title":"Selected","severity":"high","host":"fixture.invalid"},{"title":"Excluded","severity":"low","host":"fixture.invalid"}]}`
	rec = upload(consultant, engagementID, "json", "findings.json", source)
	var result struct {
		OK       bool   `json:"ok"`
		Redirect string `json:"redirect"`
		Data     struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	if rec.Code != 200 || !result.OK || !strings.HasPrefix(result.Redirect, "/imports/") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	runID := strings.TrimPrefix(result.Redirect, "/imports/")
	if rec := upload(consultant, hiddenEngagement, "json", "f.json", source); rec.Code != 403 {
		t.Fatalf("non-member: %d %s", rec.Code, rec.Body.String())
	}
	rec = upload(consultant, engagementID, "csv", "bad.csv", "nope\nx")
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), `"message":"CSV requires a title or name column"`) {
		t.Fatalf("parse error: %d %s", rec.Code, rec.Body.String())
	}

	// preview page data
	rec = h.do("GET", "/api/app/importsexchange/imports/"+runID, nil, map[string]string{"Cookie": consultant})
	var data importPreviewPageBody
	_ = json.Unmarshal(rec.Body.Bytes(), &data)
	if rec.Code != 200 || len(data.Items) != 2 || data.Items[0].Title != "Excluded" || data.Engagement == nil || data.Engagement.ID != engagementID {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	// Owner stages a preview on the hidden engagement; consultant's /imports recentRuns must not leak it.
	rec = upload(owner, hiddenEngagement, "json", "hidden.json", source)
	if rec.Code != 200 {
		t.Fatalf("hidden upload: %d %s", rec.Code, rec.Body.String())
	}
	page = ImportsPageData{}
	rec = h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": consultant})
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if len(page.RecentRuns) != 1 || page.RecentRuns[0].ID != runID || page.RecentRuns[0].Status != "previewed" {
		t.Fatalf("consultant recentRuns = %+v", page.RecentRuns)
	}
	page = ImportsPageData{}
	rec = h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": owner})
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if len(page.RecentRuns) != 2 {
		t.Fatalf("owner recentRuns = %+v, want 2", page.RecentRuns)
	}
	if rec := h.do("GET", "/api/app/importsexchange/imports/"+newUUID(), nil, map[string]string{"Cookie": consultant}); rec.Code != 404 {
		t.Fatal("unknown run", rec.Code)
	}

	// apply only the selected item
	var selected string
	for _, item := range data.Items {
		if item.Title == "Selected" {
			selected = item.ID
		}
	}
	rec = h.do("POST", "/api/app/importsexchange/imports/"+runID+"/apply", strings.NewReader(`{"itemIds":"`+selected+`"}`), map[string]string{"Cookie": consultant, "Content-Type": "application/json"})
	if rec.Code != 200 || rec.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	page = ImportsPageData{}
	rec = h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": consultant})
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if len(page.RecentRuns) != 1 || page.RecentRuns[0].Status != "applied" {
		t.Fatalf("consultant recentRuns after apply = %+v", page.RecentRuns)
	}
	if n := h.scalar(`select count(*) from findings where engagement_id = $1 and title in ('Selected','Excluded')`, engagementID); n.(int64) != 1 {
		t.Fatalf("findings %v", n)
	}
	// The applied import offers to remove exactly what it created, until published.
	removable := func() []string {
		t.Helper()
		var page importPreviewPageBody
		_ = json.Unmarshal(h.do("GET", "/api/app/importsexchange/imports/"+runID, nil, map[string]string{"Cookie": consultant}).Body.Bytes(), &page)
		return page.Removable
	}
	created := h.scalar(`select id::text from findings where engagement_id = $1 and title = 'Selected'`, engagementID).(string)
	if got := removable(); len(got) != 1 || got[0] != created {
		t.Fatalf("removable %v, want %s", got, created)
	}
	h.scalar(`update findings set published_at = now() where id = $1 returning 1`, created)
	if got := removable(); len(got) != 0 {
		t.Fatalf("a published finding is offered for removal: %v", got)
	}
	h.scalar(`update findings set published_at = null where id = $1 returning 1`, created)
	// Nor once another import has added records to it: removing it would take
	// that import's records too.
	other := newUUID()
	h.scalar(`insert into import_runs (id, organisation_id, engagement_id, source_evidence_id, adapter, source_filename, source_sha256, created_by, summary, status)
select $2, organisation_id, engagement_id, source_evidence_id, adapter, 'later.json', source_sha256, created_by, summary, status from import_runs where id = $1 returning 1`, runID, other)
	h.scalar(`insert into import_items (organisation_id, import_run_id, finding_id, fingerprint, title, severity, normalized, action, selected)
select organisation_id, $2, $3, fingerprint || 'later', title, severity, normalized, 'create', true from import_items where import_run_id = $1 and finding_id = $3 limit 1 returning 1`, runID, other, created)
	if got := removable(); len(got) != 0 {
		t.Fatalf("a finding a later import added to is offered: %v", got)
	}
	h.scalar(`delete from import_runs where id = $1 returning 1`, other)
	// A consultant cannot remove one that is in review, so it is not offered.
	h.scalar(`update findings set status = 'ready_for_review' where id = $1 returning 1`, created)
	if got := removable(); len(got) != 0 {
		t.Fatalf("an in-review finding is offered to someone who cannot approve: %v", got)
	}
	h.scalar(`update findings set status = 'draft' where id = $1 returning 1`, created)
	// A draft report snapshot referencing this finding must block undo so freeing
	// its identifier cannot later match a stale snapshot under a different finding.
	draftReportID := newUUID()
	findingIdent := h.scalar(`select identifier from findings where id = $1`, created).(string)
	h.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, kind, status, current_version)
select $1, organisation_id, client_id, id, 'Draft Report', 'assessment', 'draft', 1 from engagements where id = $2`, draftReportID, engagementID)
	h.exec(`insert into report_versions (organisation_id, report_id, version, status, content, immutable, client_visible)
values ($1, $2, 1, 'draft', jsonb_build_object('findings', jsonb_build_array(jsonb_build_object('identifier', $3::text))), false, false)`, org, draftReportID, findingIdent)
	if got := removable(); len(got) != 0 {
		t.Fatalf("finding in draft report snapshot was offered for undo: %v", got)
	}
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+runID+"/undo", strings.NewReader(`{}`), map[string]string{"Cookie": consultant}); rec.Code != 409 {
		t.Fatalf("undo with draft report reference: %d %s, want 409", rec.Code, rec.Body.String())
	}
	h.exec(`delete from report_versions where report_id = $1`, draftReportID)
	h.exec(`delete from reports where id = $1`, draftReportID)
	// Undoing an applied import removes its draft finding and lets the exact same
	// file be re-imported cleanly without duplicate suppression.
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+runID+"/undo", strings.NewReader(`{}`), map[string]string{"Cookie": consultant}); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"removed":1`) {
		t.Fatalf("undo applied import: %d %s", rec.Code, rec.Body.String())
	}
	if got := removable(); len(got) != 0 {
		t.Fatalf("removable after undo = %v, want empty", got)
	}
	if n := h.scalar(`select count(*) from findings where engagement_id = $1 and deleted_at is null and title = 'Selected'`, engagementID); n.(int64) != 0 {
		t.Fatalf("finding survived undo: %v", n)
	}
	// Undoing again when nothing removable remains returns 409.
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+runID+"/undo", strings.NewReader(`{}`), map[string]string{"Cookie": consultant}); rec.Code != 409 {
		t.Fatalf("second undo: %d %s, want 409", rec.Code, rec.Body.String())
	}
	// Re-uploading the exact same file brings "Selected" back as new ("create").
	reupload := upload(consultant, engagementID, "json", "sample.json", `{"findings":[{"title":"Selected","severity":"high","host":"a.invalid"},{"title":"Excluded","severity":"low","host":"b.invalid"}]}`)
	if reupload.Code != 200 {
		t.Fatalf("reupload after undo: %d %s", reupload.Code, reupload.Body.String())
	}
	var reuploadRes actionResult
	_ = json.Unmarshal(reupload.Body.Bytes(), &reuploadRes)
	reuploadRunID := strings.TrimPrefix(reuploadRes.Redirect, "/imports/")
	var reuploadPreview importPreviewPageBody
	_ = json.Unmarshal(h.do("GET", "/api/app/importsexchange/imports/"+reuploadRunID, nil, map[string]string{"Cookie": consultant}).Body.Bytes(), &reuploadPreview)
	var reuploadSummary Summary
	_ = json.Unmarshal(reuploadPreview.Run.Summary, &reuploadSummary)
	if reuploadSummary.New != 2 || reuploadSummary.Duplicate != 0 {
		t.Fatalf("reupload after undo summary = %+v, want new=2 duplicate=0", reuploadSummary)
	}
	var reSelected string
	for _, item := range reuploadPreview.Items {
		if item.Title == "Selected" {
			reSelected = item.ID
		}
	}
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+reuploadRunID+"/apply", strings.NewReader(`{"itemIds":"`+reSelected+`"}`), map[string]string{"Cookie": consultant, "Content-Type": "application/json"}); rec.Code != 200 {
		t.Fatalf("reapply after undo: %d %s", rec.Code, rec.Body.String())
	}
	if n := h.scalar(`select count(*) from findings where engagement_id = $1 and deleted_at is null and title = 'Selected'`, engagementID); n.(int64) != 1 {
		t.Fatalf("reapplied finding missing: %v", n)
	}
	// A finding manually removed as a false positive (soft-deleted keeping its
	// IMP-* identifier) must STILL stay suppressed on a later re-import.
	h.exec(`update findings set deleted_at = now() where engagement_id = $1 and title = 'Selected' and deleted_at is null`, engagementID)
	fpReupload := upload(consultant, engagementID, "json", "sample.json", `{"findings":[{"title":"Selected","severity":"high","host":"a.invalid"},{"title":"Excluded","severity":"low","host":"b.invalid"}]}`)
	if fpReupload.Code != 200 {
		t.Fatalf("reupload after manual FP removal: %d %s", fpReupload.Code, fpReupload.Body.String())
	}
	var fpRes actionResult
	_ = json.Unmarshal(fpReupload.Body.Bytes(), &fpRes)
	var fpPreview importPreviewPageBody
	_ = json.Unmarshal(h.do("GET", "/api/app/importsexchange/imports/"+strings.TrimPrefix(fpRes.Redirect, "/imports/"), nil, map[string]string{"Cookie": consultant}).Body.Bytes(), &fpPreview)
	var fpSummary Summary
	_ = json.Unmarshal(fpPreview.Run.Summary, &fpSummary)
	if fpSummary.New != 1 || fpSummary.Duplicate != 1 {
		t.Fatalf("manual false positive was not kept suppressed: %+v, want new=1 duplicate=1", fpSummary)
	}
	rec = h.do("POST", "/api/app/importsexchange/imports/"+runID+"/apply", strings.NewReader(`{}`), map[string]string{"Cookie": consultant})
	if rec.Code != 404 {
		t.Fatalf("second apply: %d %s", rec.Code, rec.Body.String())
	}

	// Discarding an applied import is refused with 409.
	rec = h.do("POST", "/api/app/importsexchange/imports/"+runID+"/discard", strings.NewReader(`{}`), map[string]string{"Cookie": consultant})
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "Applied scanner imports cannot be discarded") {
		t.Fatalf("discard applied: %d %s", rec.Code, rec.Body.String())
	}
	// Stage a fresh preview to exercise discard permissions, cascading item cleanup, evidence preservation, and audit logging.
	discardUpload := upload(consultant, engagementID, "json", "stale-preview.json", `{"findings":[{"title":"Stale Preview Finding","severity":"low","host":"stale.invalid"}]}`)
	if discardUpload.Code != 200 {
		t.Fatalf("stale upload: %d %s", discardUpload.Code, discardUpload.Body.String())
	}
	var discardRes actionResult
	_ = json.Unmarshal(discardUpload.Body.Bytes(), &discardRes)
	discardRunID := strings.TrimPrefix(discardRes.Redirect, "/imports/")
	sourceEvID := h.scalar(`select source_evidence_id::text from import_runs where id = $1`, discardRunID).(string)
	// Reviewer assigned to the engagement (without finding:create) cannot discard an import preview (403).
	reviewerID := h.user(org, "reviewer")
	h.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'reviewer')`, org, engagementID, reviewerID)
	reviewerCookie := h.cookie(reviewerID)
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+discardRunID+"/discard", strings.NewReader(`{}`), map[string]string{"Cookie": reviewerCookie}); rec.Code != 403 {
		t.Fatalf("reviewer discard: %d %s, want 403", rec.Code, rec.Body.String())
	}
	// Unassigned consultant cannot discard a preview on another engagement (404).
	unassignedID := h.user(org, "consultant")
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+discardRunID+"/discard", strings.NewReader(`{}`), map[string]string{"Cookie": h.cookie(unassignedID)}); rec.Code != 404 {
		t.Fatalf("unassigned discard: %d %s, want 404", rec.Code, rec.Body.String())
	}
	// Archived engagement blocks discard with 409.
	h.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, engagementID)
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+discardRunID+"/discard", strings.NewReader(`{}`), map[string]string{"Cookie": consultant}); rec.Code != 409 {
		t.Fatalf("archived discard: %d %s, want 409", rec.Code, rec.Body.String())
	}
	h.exec(`update engagements set status = 'testing', archived_at = null where id = $1`, engagementID)
	// Active discard succeeds, cascades import_items, preserves evidence, and audits import.discarded.
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+discardRunID+"/discard", strings.NewReader(`{}`), map[string]string{"Cookie": consultant}); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"redirect":"/imports"`) {
		t.Fatalf("discard preview: %d %s", rec.Code, rec.Body.String())
	}
	if rec := h.do("POST", "/api/app/importsexchange/imports/"+discardRunID+"/discard", strings.NewReader(`{}`), map[string]string{"Cookie": consultant}); rec.Code != 404 {
		t.Fatalf("double discard: %d %s, want 404", rec.Code, rec.Body.String())
	}
	if n := h.scalar(`select count(*) from import_items where import_run_id = $1`, discardRunID).(int64); n != 0 {
		t.Fatalf("expected cascaded import_items deleted, got %d", n)
	}
	if n := h.scalar(`select count(*) from evidence where id = $1 and deleted_at is null`, sourceEvID).(int64); n != 1 {
		t.Fatalf("expected uploaded source evidence preserved, got %d", n)
	}
	if n := h.scalar(`select count(*) from audit_events where organisation_id = $1 and action = 'import.discarded' and target_id = $2`, org, discardRunID).(int64); n != 1 {
		t.Fatalf("expected 1 import.discarded audit event, got %d", n)
	}

	// organisation bundle import returns state, never throws
	bundleUpload := func(cookie, content string) string {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "bundle.json")
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		rec := h.do("POST", "/api/app/importsexchange/import-organisation-bundle", &buf, map[string]string{"Cookie": cookie, "Content-Type": mw.FormDataContentType()})
		if rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	if got := bundleUpload(owner, `{"organisation":{"id":"`+org+`"}}`); got != `{"ok":true,"data":{"message":"Imported clients=0 engagements=0 findings=0 templates=0 runbooks=0 matrices=0 (evidence binaries skipped=0)"}}`+"\n" {
		t.Fatal(got)
	}
	if got := bundleUpload(owner, `{"organisation":{"id":"`+newUUID()+`"}}`); !strings.Contains(got, `"error":"Organisation bundle organisation id does not match the active organisation"`) {
		t.Fatal(got)
	}
	if got := bundleUpload(consultant, `{}`); !strings.Contains(got, `"error":"Permission denied for organisation:export`) {
		t.Fatal(got)
	}
	// Unauthenticated bundle import returns 401 so the SPA redirects to sign-in.
	if rec := h.do("POST", "/api/app/importsexchange/import-organisation-bundle", strings.NewReader(`{}`), nil); rec.Code != 401 {
		t.Fatalf("unauthenticated bundle import => %d %s, want 401", rec.Code, rec.Body.String())
	}

	// Archived and cancelled engagements are excluded from the scanner import engagement dropdown.
	_, archivedEng := h.engagement(org)
	_, cancelledEng := h.engagement(org)
	h.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, archivedEng)
	h.exec(`update engagements set status = 'cancelled' where id = $1`, cancelledEng)
	rec = h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": owner})
	page = ImportsPageData{}
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if rec.Code != 200 || len(page.Engagements) != 2 {
		t.Fatalf("expected archived/cancelled engagements excluded from /imports, got %d %s", rec.Code, rec.Body.String())
	}
	for _, e := range page.Engagements {
		if e.ID == archivedEng || e.ID == cancelledEng {
			t.Fatalf("archived or cancelled engagement leaked into /imports: %+v", page.Engagements)
		}
	}
	if got := bundleUpload(owner, `not json`); !strings.Contains(got, `"error":"Unexpected token`) {
		t.Fatal(got)
	}

	// Engagements whose client was soft-deleted must be excluded from the imports dropdown.
	deletedClient := newUUID()
	orphanEng := newUUID()
	h.exec(`insert into clients (id, organisation_id, name, deleted_at) values ($1, $2, 'Retired Client', now())`, deletedClient, org)
	h.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Orphan Import Eng', 'ORPH-IMP', 'Web')`, orphanEng, org, deletedClient)
	rec = h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": owner})
	if rec.Code != 200 {
		t.Fatalf("imports page: %d %s", rec.Code, rec.Body.String())
	}
	page = ImportsPageData{}
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	for _, e := range page.Engagements {
		if e.ID == orphanEng {
			t.Fatalf("soft-deleted client engagement leaked into imports dropdown: %+v", page.Engagements)
		}
	}

	// Reviewer on the engagement cannot stage, apply, or discard imports:
	// dropdown excludes it and recentRuns/preview report canManage=false.
	revID := h.user(org, "reviewer")
	h.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'reviewer')`, org, page.Engagements[0].ID, revID)
	revCookie := h.cookie(revID)
	rec = h.do("GET", "/api/app/importsexchange/imports", nil, map[string]string{"Cookie": revCookie})
	if rec.Code != 200 {
		t.Fatalf("reviewer imports page: %d %s", rec.Code, rec.Body.String())
	}
	var revPage ImportsPageData
	_ = json.Unmarshal(rec.Body.Bytes(), &revPage)
	if len(revPage.Engagements) != 0 {
		t.Fatalf("reviewer should have no writable import engagements, got %+v", revPage.Engagements)
	}
	for _, r := range revPage.RecentRuns {
		if r.CanManage {
			t.Fatalf("reviewer recentRun.CanManage = true, want false: %+v", r)
		}
	}
	if len(revPage.RecentRuns) > 0 {
		pRec := h.do("GET", "/api/app/importsexchange/imports/"+revPage.RecentRuns[0].ID, nil, map[string]string{"Cookie": revCookie})
		if pRec.Code != 200 || strings.Contains(pRec.Body.String(), `"canManage":true`) {
			t.Fatalf("reviewer import preview => %d %s, want canManage=false", pRec.Code, pRec.Body.String())
		}
	}
}

func TestOrganisationExportRejectsConcurrentRun(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("Concurrent export org")
	owner := h.cookie(h.user(org, "organisation_owner"))

	// Hold the per-organisation advisory lock on a separate DB transaction to
	// simulate an in-flight organisation export deterministically.
	tx, err := h.pool.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(h.ctx) }()
	var gotLock bool
	if err := tx.QueryRow(h.ctx, `select pg_try_advisory_xact_lock(hashtext($1))`, "org-export:"+org).Scan(&gotLock); err != nil || !gotLock {
		t.Fatalf("acquire lock: got=%v err=%v", gotLock, err)
	}

	rec := h.do("POST", "/api/exports/organisation?mode=data", nil, map[string]string{"Cookie": owner})
	if rec.Code != 429 || envelopeCode(t, rec) != "export_in_progress" || rec.Header().Get("Retry-After") != "15" {
		t.Fatalf("concurrent export => %d Retry-After=%q body=%s, want 429 export_in_progress", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}

	if err := tx.Rollback(h.ctx); err != nil {
		t.Fatal(err)
	}
	rec = h.do("POST", "/api/exports/organisation?mode=data", nil, map[string]string{"Cookie": owner})
	if rec.Code != 200 {
		t.Fatalf("export after lock release => %d %s, want 200", rec.Code, rec.Body.String())
	}
}

func TestCrossOrganisationHandoverImportPreservesDatesScopeAndAssets(t *testing.T) {
	h := newHTTPFixture(t)
	orgA := h.org("Handover Source Firm")
	ownerA := h.user(orgA, "organisation_owner")
	cookieA := h.cookie(ownerA)
	_, engA := h.engagement(orgA)
	h.exec(`update engagements set start_date = '2026-07-14', end_date = '2026-07-25', reporting_deadline = '2026-08-01' where id = $1`, engA)
	h.exec(`insert into assets (organisation_id, engagement_id, name, type, identifier, environment)
values ($1, $2, 'Customer Portal', 'web_application', 'https://portal.handover.example', 'production')`, orgA, engA)
	svA := newUUID()
	h.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, change_summary, approved_at, created_by)
values ($1, $2, $3, 1, 'approved', 'Initial agreed scope', now(), $4)`, svA, orgA, engA, ownerA)
	h.exec(`insert into scope_items (organisation_id, engagement_id, scope_version_id, name, type, value, scope_status, approved_methods)
values ($1, $2, $3, 'Portal Scope', 'web_application', 'https://portal.handover.example', 'in_scope', array['authenticated testing'])`, orgA, engA, svA)
	h.exec(`insert into findings (organisation_id, engagement_id, identifier, title, status, client_visible, published_at, severity)
values ($1, $2, 'HAND-001', 'Handover Finding', 'published', true, now(), 'high')`, orgA, engA)
	h.exec(`insert into finding_templates (organisation_id, stable_key, version, title, summary, technical_description, severity, remediation)
values ($1, 'shared-key', 1, 'Shared Template', 'Summary', 'Tech', 'high', 'Fix')`, orgA)
	runbookA := newUUID()
	runbookStepA := newUUID()
	h.exec(`insert into runbook_templates (id, organisation_id, name, version, status, created_by)
values ($1, $2, 'Shared Runbook', 1, 'published', $3)`, runbookA, orgA, ownerA)
	h.exec(`insert into runbook_template_steps (id, organisation_id, template_id, position, title, objective, procedure, expected_evidence, required)
values ($1, $2, $3, 1, 'Verify Auth', 'Confirm auth controls', 'Test login bypass vectors', 'HTTP capture', true)`, runbookStepA, orgA, runbookA)
	h.exec(`insert into risk_matrices (organisation_id, name, definition, is_default, version, created_by)
values ($1, 'Standard Matrix', '{"likelihood":[],"impact":[],"ratings":[]}'::jsonb, true, 1, $2)`, orgA, ownerA)

	expRec := h.do("POST", "/api/exports/organisation?mode=migration", nil, map[string]string{"Cookie": cookieA})
	if expRec.Code != 200 {
		t.Fatalf("export orgA => %d %s", expRec.Code, expRec.Body.String())
	}
	bundleJSON := expRec.Body.String()

	orgB := h.org("Handover Receiving Firm")
	ownerB := h.user(orgB, "organisation_owner")
	cookieB := h.cookie(ownerB)

	upload := func(cookie string, allowDiff bool) string {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "handover.json")
		_, _ = fw.Write([]byte(bundleJSON))
		if allowDiff {
			_ = mw.WriteField("allowDifferentOrganisation", "true")
		}
		_ = mw.Close()
		rec := h.do("POST", "/api/app/importsexchange/import-organisation-bundle", &buf, map[string]string{"Cookie": cookie, "Content-Type": mw.FormDataContentType()})
		if rec.Code != 200 {
			t.Fatalf("import => %d %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	// Default import still rejects a mismatched organisation ID.
	if got := upload(cookieB, false); !strings.Contains(got, `"error":"Organisation bundle organisation id does not match the active organisation"`) {
		t.Fatalf("expected mismatch rejection without opt-in, got %s", got)
	}

	// Opting in imports into Org B with fresh IDs, preserving dates, assets,
	// and scope while forcing findings and scope versions back to draft and
	// never letting a cross-org matrix hijack Org B's default matrix.
	got := upload(cookieB, true)
	if !strings.Contains(got, "clients=1 engagements=1 findings=1") || !strings.Contains(got, "assets=1 scopeVersions=1 scopeItems=1") {
		t.Fatalf("unexpected handover summary: %s", got)
	}

	var startDate, endDate, deadline string
	if err := h.pool.QueryRow(h.ctx, `select start_date::text, end_date::text, reporting_deadline::text from engagements where organisation_id = $1 limit 1`, orgB).Scan(&startDate, &endDate, &deadline); err != nil {
		t.Fatal(err)
	}
	if startDate != "2026-07-14" || endDate != "2026-07-25" || deadline != "2026-08-01" {
		t.Fatalf("dates = %q %q %q, want 2026-07-14 2026-07-25 2026-08-01", startDate, endDate, deadline)
	}
	if n := h.scalar(`select count(*) from assets where organisation_id = $1 and identifier = 'https://portal.handover.example'`, orgB).(int64); n != 1 {
		t.Fatalf("imported assets = %d, want 1", n)
	}
	// Scope versions must arrive as draft (never approved without SoD).
	if n := h.scalar(`select count(*) from scope_versions where organisation_id = $1 and status = 'draft' and approved_at is null and version = 1`, orgB).(int64); n != 1 {
		t.Fatalf("imported draft scope_versions = %d, want 1", n)
	}
	if n := h.scalar(`select count(*) from scope_versions where organisation_id = $1 and status = 'approved'`, orgB).(int64); n != 0 {
		t.Fatalf("imported approved scope_versions = %d, want 0 (must require normal approval)", n)
	}
	if n := h.scalar(`select count(*) from scope_items where organisation_id = $1 and value = 'https://portal.handover.example'`, orgB).(int64); n != 1 {
		t.Fatalf("imported scope_items = %d, want 1", n)
	}
	if n := h.scalar(`select count(*) from risk_matrices where organisation_id = $1 and is_default = true`, orgB).(int64); n != 0 {
		t.Fatalf("cross-org import must not mark imported risk matrix as default, got %d", n)
	}
	// Imported published runbook must arrive with its steps mapped to the new
	// template ID and fresh step IDs so ApplyRunbookTemplate can use it.
	var importedRunbookID, importedStepID, importedStepTitle string
	if err := h.pool.QueryRow(h.ctx, `select rt.id::text, st.id::text, st.title
from runbook_templates rt
join runbook_template_steps st on st.template_id = rt.id and st.organisation_id = rt.organisation_id
where rt.organisation_id = $1 and rt.status = 'published' and st.position = 1`, orgB).Scan(&importedRunbookID, &importedStepID, &importedStepTitle); err != nil {
		t.Fatalf("imported published runbook missing step: %v", err)
	}
	if importedRunbookID == runbookA || importedStepID == runbookStepA || importedStepTitle != "Verify Auth" {
		t.Fatalf("imported runbook step = (%s, %s, %q), want fresh IDs and title 'Verify Auth'", importedRunbookID, importedStepID, importedStepTitle)
	}
	var fStatus string
	var fVisible bool
	if err := h.pool.QueryRow(h.ctx, `select status::text, client_visible from findings where organisation_id = $1 and identifier = 'HAND-001'`, orgB).Scan(&fStatus, &fVisible); err != nil {
		t.Fatal(err)
	}
	if fStatus != "draft" || fVisible {
		t.Fatalf("handover finding status=%q client_visible=%v, want draft/false", fStatus, fVisible)
	}
	if n := h.scalar(`select count(*) from audit_events where organisation_id = $1 and action = 'organisation.imported' and (metadata->>'crossOrganisation')::boolean = true`, orgB).(int64); n != 1 {
		t.Fatalf("expected crossOrganisation audit event in orgB, got %d", n)
	}

	// Repeating the same handover import into an active organisation must not
	// fail on client name, engagement reference, template key, runbook name, or
	// risk matrix name unique indexes.
	gotAgain := upload(cookieB, true)
	if !strings.Contains(gotAgain, "clients=1 engagements=1 findings=1") {
		t.Fatalf("repeated handover import failed: %s", gotAgain)
	}

	// Same-org re-import must actually run (strip checksum after editing) and
	// must not mutate an already-approved scope version's items.
	var sameOrgBundle map[string]any
	if err := json.Unmarshal([]byte(bundleJSON), &sameOrgBundle); err != nil {
		t.Fatal(err)
	}
	delete(sameOrgBundle, "checksum")
	if items, ok := sameOrgBundle["scopeItems"].([]any); ok && len(items) > 0 {
		if item, ok := items[0].(map[string]any); ok {
			item["value"] = "https://tampered.example"
		}
	}
	sameOrgBytes, err := json.Marshal(sameOrgBundle)
	if err != nil {
		t.Fatal(err)
	}
	uploadJSON := func(cookie string, payload []byte, allowDiff bool) (string, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "bundle.json")
		_, _ = fw.Write(payload)
		if allowDiff {
			_ = mw.WriteField("allowDifferentOrganisation", "true")
		}
		_ = mw.Close()
		rec := h.do("POST", "/api/app/importsexchange/import-organisation-bundle", &buf, map[string]string{"Cookie": cookie, "Content-Type": mw.FormDataContentType()})
		if rec.Code != 200 {
			t.Fatalf("import => %d %s", rec.Code, rec.Body.String())
		}
		var env struct {
			Data struct {
				Message string `json:"message"`
				Error   string `json:"error"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode import response %s: %v", rec.Body.String(), err)
		}
		return env.Data.Message, env.Data.Error
	}
	sameMsg, sameErr := uploadJSON(cookieA, sameOrgBytes, false)
	if sameErr != "" || !strings.Contains(sameMsg, "Imported clients=1") {
		t.Fatalf("same-org re-import failed: msg=%q err=%q", sameMsg, sameErr)
	}
	if n := h.scalar(`select count(*) from scope_items where organisation_id = $1 and scope_version_id = $2 and value = 'https://portal.handover.example'`, orgA, svA).(int64); n != 1 {
		t.Fatalf("approved scope item was mutated by re-import! count=%d", n)
	}

	// Cross-organisation import must always allocate fresh IDs (never overwrite
	// existing destination records whose UUID appears in a crafted bundle),
	// keep multi-version template histories under one disambiguated stable_key,
	// and ignore scope items whose scopeVersionId belongs to another engagement.
	destClientID, destEngID := h.engagement(orgB)
	h.exec(`update clients set name = 'Protected Destination Client' where id = $1`, destClientID)
	destFindingID := newUUID()
	h.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity)
values ($1, $2, $3, 'DEST-001', 'Protected Destination Finding', 'draft', 'medium')`, destFindingID, orgB, destEngID)
	h.exec(`insert into finding_templates (organisation_id, stable_key, version, title, summary, technical_description, severity, remediation)
values ($1, 'series-key', 1, 'Destination Series v1', 'Summary', 'Tech', 'low', 'Fix')`, orgB)

	engOneID, engTwoID := newUUID(), newUUID()
	svOneID, svTwoID := newUUID(), newUUID()
	crafted := map[string]any{
		"organisation": map[string]any{"id": orgA, "name": "Handover Source Firm"},
		"clients": []any{
			map[string]any{"id": destClientID, "name": "Attacker Overwrite Client"},
		},
		"engagements": []any{
			map[string]any{"id": engOneID, "clientId": destClientID, "name": "Eng One", "reference": "CRAFT-1"},
			map[string]any{"id": engTwoID, "clientId": destClientID, "name": "Eng Two", "reference": "CRAFT-2"},
		},
		"scopeVersions": []any{
			map[string]any{"id": svOneID, "engagementId": engOneID, "version": 1, "status": "approved"},
			map[string]any{"id": svTwoID, "engagementId": engTwoID, "version": 1, "status": "approved"},
		},
		"scopeItems": []any{
			map[string]any{"id": newUUID(), "engagementId": engOneID, "scopeVersionId": svTwoID, "name": "Cross-Engagement Item", "type": "web_application", "value": "https://mismatch.example"},
			map[string]any{"id": newUUID(), "engagementId": engOneID, "scopeVersionId": svOneID, "name": "Matched Item", "type": "web_application", "value": "https://matched.example"},
		},
		"findings": []any{
			map[string]any{"id": destFindingID, "engagementId": engOneID, "identifier": "CRAFT-F1", "title": "Attacker Overwrite Finding", "severity": "high"},
		},
		"findingTemplates": []any{
			map[string]any{"id": newUUID(), "stableKey": "series-key", "version": 1, "title": "Imported Series v1", "summary": "S1", "technicalDescription": "T1", "severity": "high", "remediation": "R1"},
			map[string]any{"id": newUUID(), "stableKey": "series-key", "version": 2, "title": "Imported Series v2", "summary": "S2", "technicalDescription": "T2", "severity": "high", "remediation": "R2"},
		},
	}
	craftedBytes, err := json.Marshal(crafted)
	if err != nil {
		t.Fatal(err)
	}
	craftMsg, craftErr := uploadJSON(cookieB, craftedBytes, true)
	if craftErr != "" || !strings.Contains(craftMsg, "clients=1 engagements=2 findings=1 templates=2") || !strings.Contains(craftMsg, "scopeVersions=2 scopeItems=1") {
		t.Fatalf("crafted cross-org import unexpected result: msg=%q err=%q", craftMsg, craftErr)
	}
	if name := h.scalar(`select name from clients where id = $1`, destClientID).(string); name != "Protected Destination Client" {
		t.Fatalf("destination client overwritten by cross-org UUID collision: %q", name)
	}
	if title := h.scalar(`select title from findings where id = $1`, destFindingID).(string); title != "Protected Destination Finding" {
		t.Fatalf("destination finding overwritten by cross-org UUID collision: %q", title)
	}
	if n := h.scalar(`select count(*) from scope_items where organisation_id = $1 and value = 'https://mismatch.example'`, orgB).(int64); n != 0 {
		t.Fatalf("mismatched engagement/scopeVersion item was imported: count=%d", n)
	}
	if n := h.scalar(`select count(*) from scope_items where organisation_id = $1 and value = 'https://matched.example'`, orgB).(int64); n != 1 {
		t.Fatalf("matched scope item missing: count=%d", n)
	}
	// Destination's original 'series-key' must still have only version 1, and
	// both imported versions must share one disambiguated stable_key.
	if n := h.scalar(`select count(*) from finding_templates where organisation_id = $1 and stable_key = 'series-key'`, orgB).(int64); n != 1 {
		t.Fatalf("destination 'series-key' count = %d, want 1 (imported v2 must not graft onto it)", n)
	}
	var importedSeriesKey1, importedSeriesKey2 string
	if err := h.pool.QueryRow(h.ctx, `select stable_key from finding_templates where organisation_id = $1 and title = 'Imported Series v1'`, orgB).Scan(&importedSeriesKey1); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(h.ctx, `select stable_key from finding_templates where organisation_id = $1 and title = 'Imported Series v2'`, orgB).Scan(&importedSeriesKey2); err != nil {
		t.Fatal(err)
	}
	if importedSeriesKey1 == "series-key" || importedSeriesKey1 != importedSeriesKey2 {
		t.Fatalf("imported template history split: v1=%q v2=%q, want same non-'series-key' key", importedSeriesKey1, importedSeriesKey2)
	}

	// Same-organisation import with a partial history collision (v1 matches an
	// existing ID while v2 collides with a different existing ID) must neither
	// split the imported history nor alter the existing destination history.
	existingV1ID, existingV2ID := newUUID(), newUUID()
	h.exec(`insert into finding_templates (id, organisation_id, stable_key, version, title, summary, technical_description, severity, remediation) values
($1, $3, 'same-org-series', 1, 'Existing Same-Org v1', 'S1', 'T1', 'low', 'R1'),
($2, $3, 'same-org-series', 2, 'Existing Same-Org v2', 'S2', 'T2', 'low', 'R2')`, existingV1ID, existingV2ID, orgA)
	sameSeriesBundle, err := json.Marshal(map[string]any{
		"organisation": map[string]any{"id": orgA, "name": "Handover Source Firm"},
		"findingTemplates": []any{
			map[string]any{"id": existingV1ID, "stableKey": "same-org-series", "version": 1, "title": "Bundle Same-Org v1", "summary": "BS1", "technicalDescription": "BT1", "severity": "high", "remediation": "BR1"},
			map[string]any{"id": newUUID(), "stableKey": "same-org-series", "version": 2, "title": "Bundle Same-Org v2", "summary": "BS2", "technicalDescription": "BT2", "severity": "high", "remediation": "BR2"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sameSeriesMsg, sameSeriesErr := uploadJSON(cookieA, sameSeriesBundle, false)
	if sameSeriesErr != "" || !strings.Contains(sameSeriesMsg, "templates=2") {
		t.Fatalf("same-org partial-collision template import failed: msg=%q err=%q", sameSeriesMsg, sameSeriesErr)
	}
	if n := h.scalar(`select count(*) from finding_templates where organisation_id = $1 and stable_key = 'same-org-series' and title like 'Existing Same-Org %'`, orgA).(int64); n != 2 {
		t.Fatalf("existing same-org template history altered: count=%d, want 2", n)
	}
	var sameImpKey1, sameImpKey2 string
	if err := h.pool.QueryRow(h.ctx, `select stable_key from finding_templates where organisation_id = $1 and title = 'Bundle Same-Org v1'`, orgA).Scan(&sameImpKey1); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(h.ctx, `select stable_key from finding_templates where organisation_id = $1 and title = 'Bundle Same-Org v2'`, orgA).Scan(&sameImpKey2); err != nil {
		t.Fatal(err)
	}
	if sameImpKey1 == "same-org-series" || sameImpKey1 != sameImpKey2 {
		t.Fatalf("same-org partial-collision template history split: v1=%q v2=%q, want same non-'same-org-series' key", sameImpKey1, sameImpKey2)
	}

	// Same-organisation partial collision on a default risk matrix must clear
	// is_default on the disambiguated copy so the organisation does not end up
	// with duplicate active default matrices.
	existingMatV1, existingMatV2 := newUUID(), newUUID()
	h.exec(`update risk_matrices set is_default = false where organisation_id = $1`, orgA)
	h.exec(`insert into risk_matrices (id, organisation_id, name, definition, is_default, version, created_by) values
($1, $3, 'Default Matrix Series', '{"likelihood":[],"impact":[],"ratings":[]}'::jsonb, true, 1, $4),
($2, $3, 'Default Matrix Series', '{"likelihood":[],"impact":[],"ratings":[]}'::jsonb, false, 2, $4)`, existingMatV1, existingMatV2, orgA, ownerA)
	sameMatBundle, err := json.Marshal(map[string]any{
		"organisation": map[string]any{"id": orgA, "name": "Handover Source Firm"},
		"riskMatrices": []any{
			map[string]any{"id": existingMatV1, "name": "Default Matrix Series", "version": 1, "isDefault": true, "definition": map[string]any{"likelihood": []any{}, "impact": []any{}, "ratings": []any{}}},
			map[string]any{"id": newUUID(), "name": "Default Matrix Series", "version": 2, "isDefault": false, "definition": map[string]any{"likelihood": []any{}, "impact": []any{}, "ratings": []any{}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sameMatMsg, sameMatErr := uploadJSON(cookieA, sameMatBundle, false)
	if sameMatErr != "" || !strings.Contains(sameMatMsg, "matrices=2") {
		t.Fatalf("same-org partial-collision matrix import failed: msg=%q err=%q", sameMatMsg, sameMatErr)
	}
	if n := h.scalar(`select count(*) from risk_matrices where organisation_id = $1 and is_default = true`, orgA).(int64); n != 1 {
		t.Fatalf("same-org colliding matrix copy left %d active default matrices, want 1", n)
	}
	if isDef := h.scalar(`select is_default from risk_matrices where id = $1`, existingMatV1).(bool); !isDef {
		t.Fatalf("original default matrix %s lost is_default=true", existingMatV1)
	}
	if n := h.scalar(`select count(*) from risk_matrices where organisation_id = $1 and name like 'Default Matrix Series (%' and is_default = false`, orgA).(int64); n != 2 {
		t.Fatalf("disambiguated colliding matrix copies with is_default=false = %d, want 2", n)
	}

	// Omitted `required` on a runbook template step must default to true.
	omitReqRunbookID := newUUID()
	omitReqBundle, err := json.Marshal(map[string]any{
		"organisation": map[string]any{"id": orgA, "name": "Handover Source Firm"},
		"runbookTemplates": []any{
			map[string]any{"id": omitReqRunbookID, "name": "Omitted Required Runbook", "version": 1, "status": "published"},
		},
		"runbookTemplateSteps": []any{
			map[string]any{"templateId": omitReqRunbookID, "position": 1, "title": "Default Required Step", "procedure": "Check default"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	omitMsg, omitErr := uploadJSON(cookieA, omitReqBundle, false)
	if omitErr != "" || !strings.Contains(omitMsg, "runbooks=1") {
		t.Fatalf("omitted-required runbook import failed: msg=%q err=%q", omitMsg, omitErr)
	}
	if req := h.scalar(`select st.required from runbook_template_steps st join runbook_templates rt on rt.id = st.template_id where rt.organisation_id = $1 and rt.name = 'Omitted Required Runbook' and st.position = 1`, orgA).(bool); !req {
		t.Fatalf("runbook step with omitted required defaulted to false, want true")
	}
}
