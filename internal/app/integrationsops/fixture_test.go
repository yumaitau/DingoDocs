package integrationsops

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

// fixture is a migrated _e2e database with one organisation and owner.
type fixture struct {
	t       *testing.T
	pool    *pgxpool.Pool
	deps    *app.Deps
	svc     *Service
	org     string
	owner   string
	orgs    []string
	users   []string
	env     map[string]string
	envMu   sync.Mutex
	cleanup []func()
}

func newFixture(t *testing.T, env map[string]string) *fixture {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, pool: pool, env: map[string]string{"INTEGRATION_ENCRYPTION_KEY": "integration-test-key"}}
	for k, v := range env {
		f.env[k] = v
	}
	getenv := func(k string) string {
		f.envMu.Lock()
		defer f.envMu.Unlock()
		return f.env[k]
	}
	cfg, err := config.FromEnv(getenv)
	if err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	checker := &authz.Checker{DB: database}
	f.deps = &app.Deps{
		Config: cfg, DB: database, Checker: checker,
		Auth:     &authz.Resolver{DB: database, Checker: checker},
		Audit:    &audit.Logger{DB: database},
		Events:   events.Noop{},
		Services: &app.Services{},
	}
	f.svc = NewService(f.deps)
	f.org, f.owner = f.organisation("organisation_owner")
	t.Cleanup(f.close)
	return f
}

func (f *fixture) setEnv(k, v string) {
	f.envMu.Lock()
	f.env[k] = v
	f.envMu.Unlock()
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) user() string {
	id := uuid.NewString()
	f.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, id, "User "+id[:8], id+"@test.invalid")
	f.users = append(f.users, id)
	return id
}

// organisation creates an organisation plus a member with role.
func (f *fixture) organisation(role string) (orgID, userID string) {
	orgID = uuid.NewString()
	f.exec(`insert into organisations (id, slug, name) values ($1, $2, $3)`, orgID, "io-"+orgID, "Integration Tenant")
	f.orgs = append(f.orgs, orgID)
	userID = f.user()
	f.member(orgID, userID, role)
	return
}

func (f *fixture) member(orgID, userID, role string) {
	f.exec(`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, $3, now())`, orgID, userID, role)
}

func (f *fixture) actor() authz.Actor {
	return authz.Actor{OrganisationID: f.org, UserID: f.owner, Role: "organisation_owner"}
}

func (f *fixture) close() {
	ctx := context.Background()
	for i := len(f.cleanup) - 1; i >= 0; i-- {
		f.cleanup[i]()
	}
	if len(f.orgs) > 0 {
		tx, err := f.pool.Begin(ctx)
		if err == nil {
			tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
			tx.Exec(ctx, `delete from audit_events where organisation_id = any($1)`, f.orgs)
			tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
			tx.Commit(ctx)
		}
		f.pool.Exec(ctx, `delete from background_jobs where organisation_id = any($1)`, f.orgs)
		f.pool.Exec(ctx, `delete from organisations where id = any($1)`, f.orgs)
	}
	if len(f.users) > 0 {
		f.pool.Exec(ctx, `delete from users where id = any($1)`, f.users)
	}
	f.pool.Close()
}

// stubServer routes every outbound request (any hostname, any port) to a
// local test server while keeping the URL safety checks: names resolve to a
// public address, then the dialer connects to the test server instead.
func (f *fixture) stubServer(handler http.HandlerFunc) *httptest.Server {
	server := httptest.NewTLSServer(handler)
	f.cleanup = append(f.cleanup, server.Close)
	addr := server.Listener.Addr().String()
	f.svc.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	f.svc.HTTPClient = &http.Client{
		Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return server
}
