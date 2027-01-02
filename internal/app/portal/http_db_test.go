package portal_test

// HTTP-level tests through the real server assembly (session cookie,
// SameOrigin, ownership, error envelopes, export bodies/headers).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"dingodocs/internal/app"
	"dingodocs/internal/app/portal"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/config"
	"dingodocs/internal/server"
)

type httpFixture struct {
	ids      map[string]string
	d        *app.Deps
	h        http.Handler
	cookie   map[string]string // role -> Cookie header
	fx       *portal.Fixture
	evidence *portal.FakeEvidence
	secret   string
}

func setupHTTP(t *testing.T) *httpFixture {
	return setupHTTPWithReports(t, server.Domain{Name: "reportsstub", Register: func(_ app.Router, d *app.Deps) error { d.Services.SetReports(portal.FakeReports(d)); return nil }})
}

func setupHTTPWithReports(t *testing.T, reportDomain server.Domain) *httpFixture {
	f := portal.SetupFixture(t)
	cfg, err := config.FromEnv(func(k string) string {
		return map[string]string{"BETTER_AUTH_SECRET": "portal-test-secret-0123456789abcdef"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	// Reuse the fixture's pool: a second pool would be closed (LIFO
	// t.Cleanup) before the fixture's row cleanup runs.
	deps := server.NewDeps(context.Background(), cfg, f.DB())
	deps.Events = f.Recorder
	f.UseDeps(deps)
	evidence := &portal.FakeEvidence{D: deps}
	h, err := server.New(deps, []server.Domain{
		reportDomain,
		{Name: "evidencestub", Register: func(_ app.Router, d *app.Deps) error { d.Services.SetEvidence(evidence); return nil }},
		{Name: "portal", Register: portal.Register},
	})
	if err != nil {
		t.Fatal(err)
	}
	hf := &httpFixture{ids: f.IDs, d: deps, h: h, cookie: map[string]string{}, fx: f, evidence: evidence, secret: cfg.AuthSecret}
	for role, user := range map[string]string{"client": f.IDs["clientUser"], "tester": f.IDs["tester"]} {
		hf.signIn(t, role, user)
	}
	return hf
}

// signIn creates a session for user and stores its cookie under role.
func (hf *httpFixture) signIn(t *testing.T, role, user string) string {
	t.Helper()
	s, err := hf.d.Sessions.Create(context.Background(), user, "127.0.0.1", "go-test", false)
	if err != nil {
		t.Fatal(err)
	}
	hf.cookie[role] = hf.d.Sessions.Names.SessionToken + "=" + session.SignCookieValue(s.Token, hf.secret) +
		"; dingodocs_active_organisation=" + hf.ids["orgA"]
	return s.ID
}

func (hf *httpFixture) do(role, method, path, body string, action bool) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://localhost:3000"+path, r)
	if role != "" {
		req.Header.Set("Cookie", hf.cookie[role])
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if action {
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set("X-DingoDocs-Action", "1")
	}
	rec := httptest.NewRecorder()
	hf.h.ServeHTTP(rec, req)
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	return m
}

func TestPortalHTTP(t *testing.T) {
	hf := setupHTTP(t)
	ids := hf.ids
	eng := ids["engagementA"]

	t.Run("export CSV and XLSX", func(t *testing.T) {
		rec := hf.do("client", "GET", "/api/portal/engagements/"+eng+"/findings/export?format=csv", "", false)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
			rec.Header().Get("Content-Disposition") != `attachment; filename="portal-findings-`+eng+`.csv"` ||
			rec.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "F-001,Published portal finding,high,published,,,,open,\n") {
			t.Fatal(rec.Body.String())
		}
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
			t.Fatalf("portal CSV Content-Length = %q, want %d", got, rec.Body.Len())
		}
		rec = hf.do("client", "GET", "/api/portal/engagements/"+eng+"/findings/export?format=xlsx", "", false)
		if rec.Code != 200 || rec.Body.String()[:2] != "PK" {
			t.Fatal(rec.Code)
		}
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
			t.Fatalf("portal XLSX Content-Length = %q, want %d", got, rec.Body.Len())
		}
		var findingsExportAudits int
		if err := hf.d.DB.System().QueryRow(context.Background(), `select count(*) from audit_events where organisation_id = $1 and actor_id = $2 and action = 'portal.findings.exported' and target_type = 'engagement' and target_id = $3`,
			ids["orgA"], ids["clientUser"], eng).Scan(&findingsExportAudits); err != nil || findingsExportAudits < 2 {
			t.Fatalf("portal.findings.exported count = %d, err = %v", findingsExportAudits, err)
		}
	})

	t.Run("export errors keep their shapes", func(t *testing.T) {
		rec := hf.do("client", "GET", "/api/portal/engagements/"+ids["engagementB"]+"/findings/export?format=csv", "", false)
		if rec.Code != 404 || strings.TrimSpace(rec.Body.String()) != `{"error":"Engagement was not found"}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "GET", "/api/portal/engagements/"+eng+"/findings/export?format=csv", "", false)
		if rec.Code != 404 {
			t.Fatal("internal user must get 404", rec.Code)
		}
		rec = hf.do("client", "GET", "/api/portal/engagements/"+eng+"/findings/export?format=pdf", "", false)
		if m := decodeBody(t, rec); rec.Code != 400 || m["error"].(map[string]any)["code"] != "validation_error" {
			t.Fatal(rec.Code, m)
		}
		rec = hf.do("client", "GET", "/api/portal/engagements/not-a-uuid/findings/export?format=csv", "", false)
		if rec.Code != 400 {
			t.Fatal(rec.Code)
		}
		rec = hf.do("", "GET", "/api/portal/engagements/"+eng+"/findings/export?format=csv", "", false)
		if m := decodeBody(t, rec); rec.Code != 401 || m["error"].(map[string]any)["code"] != "authentication_required" {
			t.Fatal(rec.Code, m)
		}
	})

	t.Run("report preview and export", func(t *testing.T) {
		rec := hf.do("client", "GET", "/api/portal/reports/"+ids["reportPublishedVersion"]+"/preview", "", false)
		if rec.Code != 200 || rec.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox" ||
			rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatal(rec.Code, rec.Header())
		}
		rec = hf.do("client", "GET", "/api/portal/reports/"+ids["reportPublishedVersion"]+"/export?format=pdf", "", false)
		if rec.Code != 200 || rec.Header().Get("Content-Disposition") != `attachment; filename="published-report-v1.pdf"` || rec.Header().Get("Content-Type") != "application/pdf" {
			t.Fatal(rec.Code, rec.Header())
		}
		sum := sha256.Sum256(rec.Body.Bytes())
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
			t.Fatalf("portal report Content-Length = %q, want %d", got, rec.Body.Len())
		}
		if got := rec.Header().Get("X-Content-Sha256"); got != hex.EncodeToString(sum[:]) {
			t.Fatalf("portal report X-Content-Sha256 = %q, want %x", got, sum)
		}
		rec = hf.do("client", "GET", "/api/portal/reports/"+ids["reportInternalVersion"]+"/preview", "", false)
		if rec.Code != 404 || strings.TrimSpace(rec.Body.String()) != `{"error":"Report was not found"}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		var previewAudits, downloadAudits int
		if err := hf.d.DB.System().QueryRow(context.Background(), `select count(*) from audit_events where organisation_id = $1 and actor_id = $2 and action = 'portal.report.previewed' and target_type = 'report'`,
			ids["orgA"], ids["clientUser"]).Scan(&previewAudits); err != nil || previewAudits != 1 {
			t.Fatalf("portal.report.previewed count = %d, err = %v", previewAudits, err)
		}
		if err := hf.d.DB.System().QueryRow(context.Background(), `select count(*) from audit_events where organisation_id = $1 and actor_id = $2 and action = 'portal.report.downloaded' and target_type = 'report' and metadata->>'format' = 'pdf'`,
			ids["orgA"], ids["clientUser"]).Scan(&downloadAudits); err != nil || downloadAudits != 1 {
			t.Fatalf("portal.report.downloaded count = %d, err = %v", downloadAudits, err)
		}
	})

	t.Run("page data", func(t *testing.T) {
		rec := hf.do("client", "GET", "/api/app/portal/engagements?q=Authorised", "", false)
		m := decodeBody(t, rec)
		if rec.Code != 200 || len(m["engagements"].([]any)) != 1 || len(m["results"].([]any)) == 0 {
			t.Fatal(rec.Code, m)
		}
		rec = hf.do("client", "GET", "/api/app/portal/engagements/"+eng, "", false)
		m = decodeBody(t, rec)
		if rec.Code != 200 || m["engagement"].(map[string]any)["accessLevel"] != "standard" {
			t.Fatal(rec.Code, m)
		}
		rec = hf.do("client", "GET", "/api/app/portal/engagements/"+ids["engagementB"], "", false)
		if rec.Code != 404 {
			t.Fatal(rec.Code)
		}
		rec = hf.do("tester", "GET", "/api/app/portal/engagements", "", false)
		if rec.Code != 403 {
			t.Fatal("internal user reads portal page data", rec.Code)
		}
		rec = hf.do("client", "GET", "/api/app/portal/security", "", false)
		m = decodeBody(t, rec)
		if rec.Code != 200 || len(m["devices"].([]any)) == 0 {
			t.Fatal(rec.Code, m)
		}
		// Expired sessions (idle or absolute) must not be listed as active signed-in devices.
		activeCount := len(m["devices"].([]any))
		hf.fx.Exec(t, `insert into sessions (token, user_id, expires_at, absolute_expires_at, ip_address, user_agent)
values ('portal-expired-idle', $1, now() - interval '5 minutes', now() + interval '1 hour', '127.0.0.1', 'ExpiredIdleBrowser'),
       ('portal-expired-abs', $1, now() + interval '1 hour', now() - interval '5 minutes', '127.0.0.1', 'ExpiredAbsBrowser')`, ids["clientUser"])
		rec = hf.do("client", "GET", "/api/app/portal/security", "", false)
		m = decodeBody(t, rec)
		if rec.Code != 200 || len(m["devices"].([]any)) != activeCount {
			t.Fatalf("expected expired sessions to be excluded (want %d devices), got %d: %v", activeCount, len(m["devices"].([]any)), m)
		}
		// Portal security returns only the caller's own passkey summaries.
		hf.fx.Exec(t, `insert into passkeys (user_id, name, public_key, credential_id, counter, device_type, backed_up, created_at)
values ($1, 'Client YubiKey', 'pk-c1', 'cred-c1', 0, 'singleDevice', false, now()),
       ($2, 'Tester Key', 'pk-t1', 'cred-t1', 0, 'multiDevice', true, now())`, ids["clientUser"], ids["tester"])
		rec = hf.do("client", "GET", "/api/app/portal/security", "", false)
		m = decodeBody(t, rec)
		pks, _ := m["passkeys"].([]any)
		if rec.Code != 200 || len(pks) != 1 || pks[0].(map[string]any)["name"] != "Client YubiKey" {
			t.Fatalf("expected only clientUser passkey, got %d %v", rec.Code, m)
		}
	})

	t.Run("remediation action persists and enforces CSRF", func(t *testing.T) {
		body := `{"findingId":"` + ids["findingVisible"] + `","status":"in_progress","owner":"Synthetic remediation owner","note":"Synthetic note"}`
		rec := hf.do("client", "POST", "/api/app/portal/engagements/"+eng+"/submit-remediation", body, false)
		if rec.Code != 403 {
			t.Fatal("missing CSRF header accepted", rec.Code)
		}
		rec = hf.do("client", "POST", "/api/app/portal/engagements/"+eng+"/submit-remediation", body, true)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		m := decodeBody(t, hf.do("client", "GET", "/api/app/portal/engagements/"+eng, "", false))
		updates := m["remediationUpdates"].([]any)
		last := updates[len(updates)-1].(map[string]any)
		if last["status"] != "in_progress" || last["owner"] != "Synthetic remediation owner" || last["note"] != "Synthetic note" {
			t.Fatal(last)
		}
		rec = hf.do("client", "POST", "/api/app/portal/engagements/"+eng+"/submit-remediation", `{"findingId":"`+ids["findingVisible"]+`","status":"nope"}`, true)
		if rec.Code != 400 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", "/api/app/portal/engagements/"+eng+"/submit-remediation", body, true)
		if m := decodeBody(t, rec); rec.Code != 422 || m["error"].(map[string]any)["message"] != "Client portal access is required" {
			t.Fatal(rec.Code, m)
		}
		var action string
		_ = hf.d.DB.System().QueryRow(context.Background(), `select action from audit_events where organisation_id = $1 and action = 'portal.remediation_updated' limit 1`, ids["orgA"]).Scan(&action)
		if action == "" {
			t.Fatal("no audit row")
		}
	})

	t.Run("comment, retest and Jira actions", func(t *testing.T) {
		rec := hf.do("client", "POST", "/api/app/portal/engagements/"+eng+"/add-comment",
			`{"targetType":"finding","targetId":"`+ids["findingVisible"]+`","body":"From HTTP"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", "/api/app/portal/engagements/"+eng+"/request-retest",
			`{"findingId":"`+ids["findingVisible"]+`","note":"please"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", "/api/app/portal/engagements/"+eng+"/push-finding-to-jira",
			`{"findingId":"`+ids["findingVisible"]+`"}`, true)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true,"data":"Jira is not connected"}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("internal administration and retests", func(t *testing.T) {
		rec := hf.do("tester", "GET", "/api/app/portal/engagements/"+eng+"/administration", "", false)
		m := decodeBody(t, rec)
		if rec.Code != 200 || len(m["grants"].([]any)) != 1 {
			t.Fatal(rec.Code, m)
		}
		rec = hf.do("client", "GET", "/api/app/portal/engagements/"+eng+"/administration", "", false)
		if rec.Code != 403 {
			t.Fatal("client reads administration", rec.Code)
		}
		rec = hf.do("tester", "GET", "/api/app/portal/engagements/"+eng+"/retests", "", false)
		m = decodeBody(t, rec)
		if rec.Code != 200 || len(m["attempts"].([]any)) == 0 || len(m["members"].([]any)) != 1 {
			t.Fatal(rec.Code, m)
		}
		rec = hf.do("tester", "POST", "/api/app/portal/engagements/"+eng+"/set-finding-visibility",
			`{"findingId":"`+ids["findingDraft"]+`","visible":"true"}`, true)
		if rec.Code != 404 {
			t.Fatal("unpublished finding shared", rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", "/api/app/portal/engagements/"+eng+"/set-finding-visibility",
			`{"findingId":"`+ids["findingHidden"]+`","visible":"true"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", "/api/app/portal/engagements/"+eng+"/set-finding-visibility",
			`{"findingId":"`+ids["findingHidden"]+`","visible":"false"}`, true)
		if rec.Code != 403 {
			t.Fatal("client changed visibility", rec.Code)
		}
	})
}

func TestPortalPostureSummaryAndCSVExport(t *testing.T) {
	hf := setupHTTP(t)
	ctx := context.Background()
	orgA := hf.ids["orgA"]
	clientA := hf.ids["clientA"]
	contactID := hf.ids["contactA"]
	tester := hf.ids["tester"]
	clientUser := hf.ids["clientUser"]

	// Add a second shared engagement for clientA and an unshared engagement for
	// the same organisation that must never leak into the client's posture.
	var eng2, unsharedEng string
	if err := hf.d.DB.System().QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, status)
values ($1, $2, 'Harbour Annual 2026', 'HB-2026', 'Web', 'reporting') returning id::text`, orgA, clientA).Scan(&eng2); err != nil {
		t.Fatal(err)
	}
	if _, err := hf.d.DB.System().Exec(ctx, `insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
values ($1, $2, $3, 'standard')`, orgA, eng2, contactID); err != nil {
		t.Fatal(err)
	}
	if err := hf.d.DB.System().QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, status)
values ($1, $2, 'Unshared Secret Test', 'SEC-999', 'Red Team', 'reporting') returning id::text`, orgA, clientA).Scan(&unsharedEng); err != nil {
		t.Fatal(err)
	}

	// Finding on eng2 sharing the same title as eng1's visible finding ("SQL injection" or similar)
	// plus a risk-accepted finding with rationale and an unshared/draft finding.
	var eng1Title string
	if err := hf.d.DB.System().QueryRow(ctx, `select title from findings where id = $1`, hf.ids["findingVisible"]).Scan(&eng1Title); err != nil {
		t.Fatal(err)
	}
	var recurringID, riskAcceptedID string
	if err := hf.d.DB.System().QueryRow(ctx, `insert into findings (organisation_id, engagement_id, identifier, title, severity, status, client_visible, published_at, author_id)
values ($1, $2, 'HB26-001', $3, 'critical', 'published', true, now(), $4) returning id::text`, orgA, eng2, eng1Title, tester).Scan(&recurringID); err != nil {
		t.Fatal(err)
	}
	// Failed retest on eng2's recurring finding.
	if _, err := hf.d.DB.System().Exec(ctx, `insert into retest_attempts (organisation_id, finding_id, requested_by, status, outcome, original_finding_version)
values ($1, $2, $3, 'completed', 'not_remediated', 1)`, orgA, recurringID, clientUser); err != nil {
		t.Fatal(err)
	}
	// Risk-accepted finding with a client remediation update rationale and formula-lead owner.
	if err := hf.d.DB.System().QueryRow(ctx, `insert into findings (organisation_id, engagement_id, identifier, title, severity, status, client_visible, published_at, client_owner, author_id)
values ($1, $2, 'HB26-002', 'Legacy TLS 1.1 on partner gateway', 'medium', 'risk_accepted', true, now(), '=Risk Committee', $3) returning id::text`, orgA, eng2, tester).Scan(&riskAcceptedID); err != nil {
		t.Fatal(err)
	}
	if _, err := hf.d.DB.System().Exec(ctx, `insert into remediation_updates (organisation_id, finding_id, submitted_by, status, owner, note)
values ($1, $2, $3, 'risk_accepted', '=Risk Committee', 'Accepted until Q3 partner cutover')`, orgA, riskAcceptedID, clientUser); err != nil {
		t.Fatal(err)
	}
	// Staff-accepted finding (reopened after an older client acceptance, then
	// re-accepted by staff with an internal transition comment that must never
	// leak and an earlier client note that must not resurface).
	var staffRiskID string
	if err := hf.d.DB.System().QueryRow(ctx, `insert into findings (organisation_id, engagement_id, identifier, title, severity, status, client_visible, published_at, author_id)
values ($1, $2, 'HB26-003', 'Staff accepted legacy cipher', 'low', 'risk_accepted', true, now(), $3) returning id::text`, orgA, eng2, tester).Scan(&staffRiskID); err != nil {
		t.Fatal(err)
	}
	if _, err := hf.d.DB.System().Exec(ctx, `insert into remediation_updates (organisation_id, finding_id, submitted_by, status, owner, note, created_at)
values ($1, $2, $3, 'risk_accepted', 'Stale Old Owner', 'Stale old client rationale', now() - interval '10 days')`, orgA, staffRiskID, clientUser); err != nil {
		t.Fatal(err)
	}
	if _, err := hf.d.DB.System().Exec(ctx, `insert into finding_transitions (organisation_id, finding_id, from_status, to_status, actor_id, comment, finding_version, created_at)
values ($1, $2, 'retested', 'risk_accepted', $3, 'INTERNAL STAFF COMMENT DO NOT LEAK', 2, now() - interval '1 day')`, orgA, staffRiskID, tester); err != nil {
		t.Fatal(err)
	}
	// Published finding on unshared engagement (must never appear in posture).
	if _, err := hf.d.DB.System().Exec(ctx, `insert into findings (organisation_id, engagement_id, identifier, title, severity, status, client_visible, published_at, author_id)
values ($1, $2, 'SEC-001', 'Unshared Critical Secret', 'critical', 'published', true, now(), $3)`, orgA, unsharedEng, tester); err != nil {
		t.Fatal(err)
	}

	rec := hf.do("client", "GET", "/api/app/portal/engagements", "", false)
	if rec.Code != 200 {
		t.Fatalf("portal engagements => %d %s", rec.Code, rec.Body.String())
	}
	bodyStr := rec.Body.String()
	if strings.Contains(bodyStr, "Unshared Critical Secret") || strings.Contains(bodyStr, "Unshared Secret Test") {
		t.Fatalf("unshared engagement leaked into portal posture: %s", bodyStr)
	}
	if strings.Contains(bodyStr, "INTERNAL STAFF COMMENT DO NOT LEAK") || strings.Contains(bodyStr, "Stale old client rationale") || strings.Contains(bodyStr, "Stale Old Owner") {
		t.Fatalf("internal staff comment or stale pre-reopen client note leaked into portal posture: %s", bodyStr)
	}
	var payload struct {
		Engagements []portal.EngagementView `json:"engagements"`
		Posture     *portal.PortalPosture   `json:"posture"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode listPage: %v", err)
	}
	if payload.Posture == nil {
		t.Fatal("expected posture summary on /api/app/portal/engagements")
	}
	if payload.Posture.SharedEngagements != 2 || payload.Posture.OpenFindings < 2 || payload.Posture.RiskAcceptedCount != 2 {
		t.Fatalf("unexpected posture counts: %+v", payload.Posture)
	}
	if len(payload.Posture.RecurringFindings) != 1 || payload.Posture.RecurringFindings[0].Reason != "recurring_and_failed_retest" {
		t.Fatalf("unexpected recurring findings: %+v", payload.Posture.RecurringFindings)
	}
	if len(payload.Posture.RiskAcceptedItems) != 2 {
		t.Fatalf("unexpected risk accepted register count: %+v", payload.Posture.RiskAcceptedItems)
	}
	byIdent := map[string]portal.PortalRiskAcceptedItem{}
	for _, it := range payload.Posture.RiskAcceptedItems {
		byIdent[it.Identifier] = it
	}
	clientItem := byIdent["HB26-002"]
	if clientItem.Rationale == nil || *clientItem.Rationale != "Accepted until Q3 partner cutover" || clientItem.AcceptedBy == nil || *clientItem.AcceptedBy == "" {
		t.Fatalf("unexpected client risk accepted item: %+v", clientItem)
	}
	staffItem := byIdent["HB26-003"]
	if staffItem.AcceptedBy == nil || *staffItem.AcceptedBy != "Assessment team" || staffItem.Rationale != nil {
		t.Fatalf("unexpected staff risk accepted item (want Assessment team, nil rationale): %+v", staffItem)
	}

	// CSV posture export neutralises spreadsheet formulas and denies internal users.
	csvRec := hf.do("client", "GET", "/api/portal/posture/export", "", false)
	if csvRec.Code != 200 || !strings.Contains(csvRec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("posture csv => %d %q %s", csvRec.Code, csvRec.Header().Get("Content-Type"), csvRec.Body.String())
	}
	csvBody := csvRec.Body.String()
	if !strings.Contains(csvBody, "'=Risk Committee") || strings.Contains(csvBody, "Unshared Critical Secret") {
		t.Fatalf("unexpected posture csv: %s", csvBody)
	}
	staffRec := hf.do("tester", "GET", "/api/portal/posture/export", "", false)
	if staffRec.Code != 422 && staffRec.Code != 403 {
		t.Fatalf("internal user should not access portal posture export, got %d", staffRec.Code)
	}
}
