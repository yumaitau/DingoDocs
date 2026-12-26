package engagements

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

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

// Integration harness: a real chi tree (the same Root/App split the server
// builds) over a migrated TEST_DATABASE_URL, so handlers, guards, session
// cookies, API keys, tenant scoping and SQL all run for real.

type env struct {
	t       *testing.T
	ctx     context.Context
	db      *db.DB
	deps    *app.Deps
	svc     *Service
	handler http.Handler
	orgs    []string
	users   []string
}

func newEnv(t *testing.T) *env {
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
	t.Cleanup(pool.Close)
	database := db.New(pool)
	cfg, err := config.FromEnv(func(k string) string {
		return map[string]string{"BETTER_AUTH_URL": "http://localhost:3000"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	sessions := &session.Store{DB: database, Secret: cfg.AuthSecret, Names: session.Names(false)}
	checker := &authz.Checker{DB: database}
	deps := &app.Deps{
		Config: cfg, DB: database, Sessions: sessions, Checker: checker,
		Auth:     &authz.Resolver{DB: database, Sessions: sessions, Checker: checker},
		Audit:    &audit.Logger{DB: database},
		Events:   events.Noop{},
		Services: &app.Services{},
	}
	root := newMux()
	appRouter := root.With(httpx.SameOrigin([]string{"http://localhost:3000"}))
	if err := Register(app.Router{Root: root, App: appRouter}, deps); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: ctx, db: database, deps: deps, svc: NewService(deps), handler: wrap(root)}
	t.Cleanup(e.cleanup)
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.db.Pool.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func (e *env) scalar(sql string, args ...any) any {
	e.t.Helper()
	var v any
	if err := e.db.Pool.QueryRow(e.ctx, sql, args...).Scan(&v); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func (e *env) user(name string) string {
	id := httpx.NewUUID()
	e.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, id, name, id+"@test.invalid")
	e.users = append(e.users, id)
	return id
}

func (e *env) org() string {
	id := httpx.NewUUID()
	e.exec(`insert into organisations (id, slug, name) values ($1, $2, 'Test org')`, id, "eng-"+id)
	e.orgs = append(e.orgs, id)
	return id
}

func (e *env) member(org, user, role string) {
	e.exec(`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, $3, now())`, org, user, role)
}

func (e *env) client(org, name string) string {
	id := httpx.NewUUID()
	e.exec(`insert into clients (id, organisation_id, name) values ($1, $2, $3)`, id, org, name)
	return id
}

func (e *env) engagement(org, client, status string, extra string) string {
	id := httpx.NewUUID()
	e.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status`+extraCols(extra)+`)
values ($1, $2, $3, 'Eng', $4, 'Web Application Assessment', $5`+extraVals(extra)+`)`, id, org, client, "T-"+id[:8], status)
	return id
}

func extraCols(extra string) string {
	if extra == "archived" {
		return ", archived_at"
	}
	return ""
}

func extraVals(extra string) string {
	if extra == "archived" {
		return ", now()"
	}
	return ""
}

func (e *env) engagementMember(org, engagement, user, role string) {
	e.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, $4)`, org, engagement, user, role)
}

// sessionCookie creates a real session row and returns its signed cookie.
func (e *env) sessionCookie(user, org string) []*http.Cookie {
	e.t.Helper()
	s, err := e.deps.Sessions.Create(e.ctx, user, "127.0.0.1", "go-test", false)
	if err != nil {
		e.t.Fatal(err)
	}
	return []*http.Cookie{
		{Name: e.deps.Sessions.Names.SessionToken, Value: session.SignCookieValue(s.Token, e.deps.Sessions.Secret)},
		{Name: authz.ActiveOrganisationCookie, Value: org},
	}
}

// apiKey inserts an api_keys row and returns the bearer token.
func (e *env) apiKey(org, owner string, scopes []string, service bool) string {
	token := "dd_pat_" + strings.ReplaceAll(httpx.NewUUID()+httpx.NewUUID(), "-", "")
	if service {
		token = "dd_svc_" + strings.ReplaceAll(httpx.NewUUID()+httpx.NewUUID(), "-", "")
		sa := httpx.NewUUID()
		e.exec(`insert into service_accounts (id, organisation_id, name, created_by) values ($1, $2, $3, $4)`, sa, org, "svc-"+sa[:8], owner)
		e.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, service_account_id, expires_at)
values ($1, 'test', $2, $3, $4, $5, 'service', $6, now() + interval '1 day')`, org, token[:12], authz.TokenHash(token), scopes, owner, sa)
		return token
	}
	e.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, user_id, expires_at)
values ($1, 'test', $2, $3, $4, $5, 'personal', $5, now() + interval '1 day')`, org, token[:12], authz.TokenHash(token), scopes, owner)
	return token
}

type resp struct {
	Status int
	Body   map[string]any
	Raw    []byte
}

func (e *env) do(method, path string, body any, cookies []*http.Cookie, bearer string) resp {
	e.t.Helper()
	var reader *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set(httpx.ActionHeader, "1")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	out := resp{Status: rec.Code, Raw: rec.Body.Bytes()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.Body)
	return out
}

func (r resp) errCode() string {
	if e, ok := r.Body["error"].(map[string]any); ok {
		s, _ := e["code"].(string)
		return s
	}
	return ""
}

func (r resp) errMessage() string {
	if e, ok := r.Body["error"].(map[string]any); ok {
		s, _ := e["message"].(string)
		return s
	}
	return ""
}

func (e *env) cleanup() {
	ctx := e.ctx
	if len(e.orgs) > 0 {
		tx, err := e.db.Pool.Begin(ctx)
		if err == nil {
			_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
			_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1::uuid[])`, e.orgs)
			_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
			_ = tx.Commit(ctx)
		}
		_, _ = e.db.Pool.Exec(ctx, `delete from organisations where id = any($1::uuid[])`, e.orgs)
	}
	if len(e.users) > 0 {
		_, _ = e.db.Pool.Exec(ctx, `delete from sessions where user_id = any($1::uuid[])`, e.users)
		_, _ = e.db.Pool.Exec(ctx, `delete from users where id = any($1::uuid[])`, e.users)
	}
}

func actorFor(org, user string) Actor { return Actor{OrganisationID: org, UserID: user} }
