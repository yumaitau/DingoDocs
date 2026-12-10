package authfederation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/app/authcore"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
)

// testEnv is a real server (all domains registered, ownership enforced)
// against TEST_DATABASE_URL.
type testEnv struct {
	t       *testing.T
	ctx     context.Context
	pool    *pgxpool.Pool
	DB      *db.DB
	Deps    *app.Deps
	Handler http.Handler
	Base    string // http://localhost:3000
	env     map[string]string
}

func newTestEnv(t *testing.T, extra map[string]string) *testEnv {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	env := map[string]string{
		"NODE_ENV": "production", "DATABASE_URL": dbURL,
		"BETTER_AUTH_SECRET": "federation-test-secret-federation-test-secret",
		"BETTER_AUTH_URL":    "http://localhost:3000", "TRUSTED_ORIGINS": "http://localhost:3000",
	}
	for k, v := range extra {
		env[k] = v
	}
	cfg, err := config.FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	d := db.New(pool)
	// Mirrors server.NewDeps / server.New (importing internal/server here
	// would be an import cycle).
	sessions := &session.Store{DB: d, Secret: cfg.AuthSecret, Names: session.Names(cfg.SecureCookies), Production: cfg.Production}
	checker := &authz.Checker{DB: d}
	deps := &app.Deps{Config: cfg, DB: d, Sessions: sessions, Checker: checker,
		Auth:  &authz.Resolver{DB: d, Sessions: sessions, Checker: checker},
		Audit: &audit.Logger{DB: d}, Events: events.Noop{}, Email: email.Noop{}, Services: &app.Services{}}
	root := chi.NewRouter()
	root.Use(httpx.RequestIDMiddleware)
	root.Use(authz.CacheMiddleware)
	router := app.Router{Root: root, App: root.With(httpx.SameOrigin(append([]string{cfg.AuthOrigin()}, cfg.TrustedOrigins...)))}
	// Same order as internal/server/domains.go: federation first, then
	// auth-core, which installs the AuthSessions port federation uses.
	if err := Register(router, deps); err != nil {
		t.Fatal(err)
	}
	if err := authcore.Register(router, deps); err != nil {
		t.Fatal(err)
	}
	var h http.Handler = root
	return &testEnv{t: t, ctx: ctx, pool: pool, DB: d, Deps: deps, Handler: h, Base: "http://localhost:3000", env: env}
}

func (e *testEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func (e *testEnv) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, sql, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// cleanupOrgs mirrors deleteAuditEventsForOrganisations + org/user deletes.
func (e *testEnv) cleanup(orgIDs, userIDs []string) {
	ctx := e.ctx
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
	_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1::uuid[]) or actor_id = any($2::uuid[])`, orgIDs, userIDs)
	_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
	if err := tx.Commit(ctx); err != nil {
		e.t.Fatal(err)
	}
	for _, id := range orgIDs {
		_, _ = e.pool.Exec(ctx, `delete from verification_tokens where identifier like $1`, "saml-%:"+id+":%")
	}
	_, _ = e.pool.Exec(ctx, `delete from users where id = any($1::uuid[])`, userIDs)
	_, _ = e.pool.Exec(ctx, `delete from organisations where id = any($1::uuid[])`, orgIDs)
}

type resp struct {
	*httptest.ResponseRecorder
}

func (r resp) location() string { return r.Header().Get("Location") }

func (r resp) cookie(name string) string {
	for _, c := range r.Header().Values("Set-Cookie") {
		if strings.HasPrefix(c, name+"=") {
			return c
		}
	}
	return ""
}

func (r resp) sessionCookie() string {
	for _, c := range r.Header().Values("Set-Cookie") {
		if strings.Contains(c, "session_token=") && !strings.Contains(c, "session_token=;") {
			return c
		}
	}
	return ""
}

func (e *testEnv) do(method, target string, body string, headers map[string]string) resp {
	e.t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, rdr)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.Handler.ServeHTTP(rec, req)
	return resp{rec}
}

func form(values map[string]string) string {
	v := url.Values{}
	for k, val := range values {
		v.Set(k, val)
	}
	return v.Encode()
}

func cookiePair(setCookie string) string {
	return strings.SplitN(setCookie, ";", 2)[0]
}
