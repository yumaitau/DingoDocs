package portal_test

// HTTP-level tests through the real server assembly (session cookie,
// SameOrigin, ownership, error envelopes, export bodies/headers).

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
		{Name: "reportsstub", Register: func(_ app.Router, d *app.Deps) error { d.Services.SetReports(portal.FakeReports(d)); return nil }},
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
		rec = hf.do("client", "GET", "/api/portal/engagements/"+eng+"/findings/export?format=xlsx", "", false)
		if rec.Code != 200 || rec.Body.String()[:2] != "PK" {
			t.Fatal(rec.Code)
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
		rec = hf.do("client", "GET", "/api/portal/reports/"+ids["reportInternalVersion"]+"/preview", "", false)
		if rec.Code != 404 || strings.TrimSpace(rec.Body.String()) != `{"error":"Report was not found"}` {
			t.Fatal(rec.Code, rec.Body.String())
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
