package engagements_test

// Cross-domain parts of src/server/services/engagement-workspace.integration.test.ts
// and runbooks.integration.test.ts. engagement-workspace.integration.test.ts
// is owned by engagements (OWNERSHIP.md), so these ports live here; they run
// against the fully assembled server (server.New with every domain), because
// globalSearch (platform, GET /api/search) and evidence upload (findings,
// POST /api/v1/engagements/{id}/evidence) are other domains' routes.
//
// On a single-domain branch those routes are not registered yet and answer
// the JSON 404 envelope; each subtest then t.Skip()s with that reason. On the
// integrated branch they run for real. An external test package is needed
// because internal/server imports this package.

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/server"
)

type stack struct {
	t       *testing.T
	ctx     context.Context
	db      *db.DB
	handler http.Handler
	store   *session.Store
	orgs    []string
	users   []string
}

func newStack(t *testing.T) *stack {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	storageRoot := t.TempDir()
	env := map[string]string{
		"BETTER_AUTH_URL": "http://localhost:3000", "DATABASE_URL": url,
		"STORAGE_PROVIDER": "local", "LOCAL_STORAGE_ROOT": storageRoot,
	}
	cfg, err := config.FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	deps := server.NewDeps(ctx, cfg, database)
	if err := server.Provide(deps); err != nil {
		t.Fatal(err)
	}
	handler, err := server.New(deps, server.Domains)
	if err != nil {
		t.Fatal(err)
	}
	s := &stack{t: t, ctx: ctx, db: database, handler: handler, store: deps.Sessions}
	t.Cleanup(func() { s.cleanup(); pool.Close() })
	return s
}

func (s *stack) exec(sql string, args ...any) {
	s.t.Helper()
	if _, err := s.db.Pool.Exec(s.ctx, sql, args...); err != nil {
		s.t.Fatalf("%s: %v", sql, err)
	}
}

func (s *stack) scalar(sql string, args ...any) any {
	s.t.Helper()
	var v any
	if err := s.db.Pool.QueryRow(s.ctx, sql, args...).Scan(&v); err != nil {
		s.t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func (s *stack) user(name string) string {
	id := httpx.NewUUID()
	s.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, id, name, id+"@test.invalid")
	s.users = append(s.users, id)
	return id
}

func (s *stack) org() string {
	id := httpx.NewUUID()
	s.exec(`insert into organisations (id, slug, name) values ($1, $2, 'Cross-domain org')`, id, "engx-"+id)
	s.orgs = append(s.orgs, id)
	return id
}

func (s *stack) cookies(user, org string) []*http.Cookie {
	s.t.Helper()
	sess, err := s.store.Create(s.ctx, user, "127.0.0.1", "go-test", false)
	if err != nil {
		s.t.Fatal(err)
	}
	return []*http.Cookie{
		{Name: s.store.Names.SessionToken, Value: session.SignCookieValue(sess.Token, s.store.Secret)},
		{Name: authz.ActiveOrganisationCookie, Value: org},
	}
}

func (s *stack) serviceKey(org, owner string, scopes []string) string {
	token := "dd_svc_" + strings.ReplaceAll(httpx.NewUUID()+httpx.NewUUID(), "-", "")
	sa := httpx.NewUUID()
	s.exec(`insert into service_accounts (id, organisation_id, name, created_by) values ($1, $2, 'Evidence agent', $3)`, sa, org, owner)
	s.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, service_account_id, expires_at)
values ($1, 'Evidence agent', $2, $3, $4, $5, 'service', $6, now() + interval '1 day')`, org, token[:12], authz.TokenHash(token), scopes, owner, sa)
	return token
}

func (s *stack) serve(req *http.Request) (int, []byte) {
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// routeMissing is true when the server answered the unknown-/api/* 404
// envelope (the owning domain has not registered the route on this branch).
func routeMissing(status int, body []byte) bool {
	return status == 404 && strings.Contains(string(body), `"not_found"`) && !strings.Contains(string(body), "ngagement")
}

func (s *stack) search(cookies []*http.Cookie, q string) (int, []map[string]any, []byte) {
	req := httptest.NewRequest("GET", "/api/search?q="+q, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	status, body := s.serve(req)
	var out struct {
		Results []map[string]any `json:"results"`
	}
	_ = json.Unmarshal(body, &out)
	return status, out.Results, body
}

func (s *stack) cleanup() {
	ctx := s.ctx
	if len(s.orgs) > 0 {
		if tx, err := s.db.Pool.Begin(ctx); err == nil {
			_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
			_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1::uuid[])`, s.orgs)
			_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
			_ = tx.Commit(ctx)
		}
		_, _ = s.db.Pool.Exec(ctx, `delete from organisations where id = any($1::uuid[])`, s.orgs)
	}
	if len(s.users) > 0 {
		_, _ = s.db.Pool.Exec(ctx, `delete from sessions where user_id = any($1::uuid[])`, s.users)
		_, _ = s.db.Pool.Exec(ctx, `delete from users where id = any($1::uuid[])`, s.users)
	}
}

func (s *stack) fixture() (org, owner, consultant, engagement string) {
	org = s.org()
	owner, consultant = s.user("Owner"), s.user("Consultant")
	s.exec(`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'organisation_owner', now()), ($1, $3, 'consultant', now())`, org, owner, consultant)
	client := httpx.NewUUID()
	s.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Cross client')`, client, org)
	engagement = httpx.NewUUID()
	s.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Cross', $4, 'Web Application Assessment', 'testing')`,
		engagement, org, client, "X-"+engagement[:8])
	s.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'engagement_manager'), ($1, $2, $4, 'consultant')`, org, engagement, owner, consultant)
	return
}

// "keeps private notes out of other members' workspace, API and search
// results" — the globalSearch half (the workspace and /api/v1 halves are in
// workspace_integration_test.go).
func TestPrivateNotesStayOutOfGlobalSearch(t *testing.T) {
	s := newStack(t)
	org, owner, consultant, engagement := s.fixture()
	ownerC, consultantC := s.cookies(owner, org), s.cookies(consultant, org)
	canary := "Cobaltprivatecanary" + strings.ReplaceAll(httpx.NewUUID()[:8], "-", "")
	for _, n := range []struct{ title, vis string }{{canary, "private"}, {"Shared note team" + canary, "team"}} {
		req := httptest.NewRequest("POST", "/api/app/engagements/engagements/"+engagement+"/create-workspace-note",
			strings.NewReader(`{"kind":"note","visibility":"`+n.vis+`","title":"`+n.title+`","body":"Confidential author note"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set(httpx.ActionHeader, "1")
		for _, c := range ownerC {
			req.AddCookie(c)
		}
		if status, body := s.serve(req); status != 200 {
			t.Fatal(status, string(body))
		}
	}
	status, results, body := s.search(consultantC, canary)
	if routeMissing(status, body) {
		t.Skip("GET /api/search (platform) is not registered on this branch")
	}
	if status != 200 {
		t.Fatal(status, string(body))
	}
	if len(results) != 0 {
		t.Fatalf("other member sees the private note in search: %v", results)
	}
	// Search matches the beginning of words, which must not get round the rule.
	if _, results, _ = s.search(consultantC, canary[:22]); len(results) != 0 {
		t.Fatalf("other member finds the private note by the start of a word: %v", results)
	}
	_, results, _ = s.search(ownerC, canary)
	if len(results) != 1 || results[0]["type"] != "note" {
		t.Fatalf("author should find exactly their private note: %v", results)
	}
}

// runbooks.integration.test.ts globalSearch assertions: a published
// runbook is searchable by its own organisation and invisible to another.
func TestRunbookTemplatesInGlobalSearch(t *testing.T) {
	s := newStack(t)
	org, owner, _, _ := s.fixture()
	other := s.org()
	outsider := s.user("Outsider")
	s.exec(`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'organisation_owner', now())`, other, outsider)
	ownerC := s.cookies(owner, org)
	word := "Attacksurface" + strings.ReplaceAll(httpx.NewUUID()[:8], "-", "")
	req := httptest.NewRequest("POST", "/api/app/engagements/create-runbook-template",
		strings.NewReader(`{"name":"`+word+` runbook","assessmentTypes":"Web application","stepTitle":["Map `+word+`"],"stepObjective":[""],"stepProcedure":["Enumerate"],"stepExpectedEvidence":["Notes"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set(httpx.ActionHeader, "1")
	for _, c := range ownerC {
		req.AddCookie(c)
	}
	if status, body := s.serve(req); status != 200 {
		t.Fatal(status, string(body))
	}
	templateID := s.scalar(`select id::text from runbook_templates where organisation_id = $1 and name = $2`, org, word+" runbook")
	status, results, body := s.search(ownerC, word)
	if routeMissing(status, body) {
		t.Skip("GET /api/search (platform) is not registered on this branch")
	}
	if status != 200 || len(results) != 1 || results[0]["type"] != "runbook" || results[0]["id"] != templateID || results[0]["href"] != "/runbooks" {
		t.Fatalf("%d %s", status, body)
	}
	if _, results, _ := s.search(s.cookies(outsider, other), word); len(results) != 0 {
		t.Fatalf("other organisation sees the runbook: %v", results)
	}
}

// "stops service principals uploading client-visible evidence" through the
// real /api/v1/engagements/{id}/evidence route with a dd_svc_ key.
func TestServiceKeysCannotUploadClientVisibleEvidence(t *testing.T) {
	s := newStack(t)
	org, owner, _, engagement := s.fixture()
	key := s.serviceKey(org, owner, []string{"evidence:write"})
	post := func(classification string) (int, []byte) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("classification", classification)
		// new File([...], "capture.txt", { type: "text/plain" }) in the TS test.
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", `form-data; name="files"; filename="capture.txt"`)
		h.Set("Content-Type", "text/plain")
		fw, _ := mw.CreatePart(h)
		_, _ = fw.Write([]byte("agent capture " + httpx.NewUUID()))
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/api/v1/engagements/"+engagement+"/evidence", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+key)
		return s.serve(req)
	}
	status, body := post("client_visible")
	if routeMissing(status, body) {
		t.Skip("POST /api/v1/engagements/{id}/evidence (findings) is not registered on this branch")
	}
	if status != 403 || !strings.Contains(string(body), `"service_account_forbidden"`) {
		t.Fatalf("client_visible: %d %s", status, body)
	}
	if n := s.scalar(`select count(*)::int from evidence where engagement_id = $1 and classification = 'client_visible'`, engagement); n != int32(0) {
		t.Fatal("client-visible evidence row was written", n)
	}
	if status, body := post("internal"); status != 201 {
		t.Fatalf("internal: %d %s", status, body)
	}
}
