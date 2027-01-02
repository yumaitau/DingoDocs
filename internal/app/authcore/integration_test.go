package authcore_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/app/authcore"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/server"
)

type capturedAlert struct {
	To, Subject, Text string
}

// captureEmail records authentication emails (magic links, verify, reset) and alerts.
type captureEmail struct {
	mu       sync.Mutex
	sent     map[string]string
	sentOrg  map[string]string
	alerts   []capturedAlert
	failNext error
	onSend   func(to, link, orgName string) error
	onAlert  func(ctx context.Context, to, subject, text string) error
}

func (c *captureEmail) SendAuthentication(_ context.Context, to, link string, _ email.Purpose) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failNext != nil {
		err := c.failNext
		c.failNext = nil
		return err
	}
	c.sent[to] = link
	return nil
}

func (c *captureEmail) SendInvitation(_ context.Context, to, link, orgName string) error {
	c.mu.Lock()
	fn := c.onSend
	fail := c.failNext
	if fail != nil {
		c.failNext = nil
	}
	c.mu.Unlock()
	if fail != nil {
		return fail
	}
	if fn != nil {
		if err := fn(to, link, orgName); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent[to] = link
	if c.sentOrg == nil {
		c.sentOrg = map[string]string{}
	}
	c.sentOrg[to] = orgName
	return nil
}

func (c *captureEmail) SendAlert(ctx context.Context, to, subject, text string) error {
	c.mu.Lock()
	fn := c.onAlert
	c.mu.Unlock()
	if fn != nil {
		if err := fn(ctx, to, subject, text); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.alerts = append(c.alerts, capturedAlert{To: to, Subject: subject, Text: text})
	return nil
}

func (c *captureEmail) setOnAlert(fn func(ctx context.Context, to, subject, text string) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onAlert = fn
}

func (c *captureEmail) alertsFor(to string) []capturedAlert {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []capturedAlert
	for _, a := range c.alerts {
		if a.To == to {
			out = append(out, a)
		}
	}
	return out
}

func (c *captureEmail) setOnSend(fn func(to, link, orgName string) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onSend = fn
}

func (c *captureEmail) last(to string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent[to]
}

func (c *captureEmail) lastOrg(to string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sentOrg[to]
}

func (c *captureEmail) setFailNext(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failNext = err
}

type harness struct {
	t       *testing.T
	srv     *httptest.Server
	deps    *app.Deps
	pool    *pgxpool.Pool
	mail    *captureEmail
	base    string
	userIDs []string
	orgIDs  []string
	started time.Time
	written *writtenRows
}

// writtenRows is a pgx QueryTracer that records the keys of rows inserted
// through the harness pool into tables other test packages also write to.
type writtenRows struct {
	mu            sync.Mutex
	verifications []string
	loginAttempts []string
	authAudits    []authAuditKey
}

// authAuditKey identifies an organisation-less audit row (no org/user id to
// scope it by).
type authAuditKey struct {
	ActorID    *string `json:"actor_id"`
	Action     string  `json:"action"`
	TargetType string  `json:"target_type"`
	TargetID   *string `json:"target_id"`
}

func argString(args []any, i int) (string, bool) {
	if i >= len(args) {
		return "", false
	}
	s, ok := args[i].(string)
	return s, ok
}

func argNullableString(args []any, i int) *string {
	if s, ok := argString(args, i); ok {
		return &s
	}
	return nil
}

func (w *writtenRows) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	sql := strings.Join(strings.Fields(strings.ToLower(data.SQL)), " ")
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case strings.HasPrefix(sql, "insert into verification_tokens (identifier,"):
		if id, ok := argString(data.Args, 0); ok {
			w.verifications = append(w.verifications, id)
		}
	case strings.HasPrefix(sql, "insert into login_attempts (identifier,"):
		if id, ok := argString(data.Args, 0); ok {
			w.loginAttempts = append(w.loginAttempts, id)
		}
	case strings.HasPrefix(sql, "insert into audit_events (organisation_id, actor_id, action, target_type, target_id,"):
		action, ok1 := argString(data.Args, 2)
		targetType, ok2 := argString(data.Args, 3)
		if ok1 && ok2 && argNullableString(data.Args, 0) == nil {
			w.authAudits = append(w.authAudits, authAuditKey{
				ActorID: argNullableString(data.Args, 1), Action: action, TargetType: targetType, TargetID: argNullableString(data.Args, 4),
			})
		}
	}
	return ctx
}

func (w *writtenRows) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (w *writtenRows) snapshot() (verifications, loginAttempts []string, authAudits string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	audits, _ := json.Marshal(append([]authAuditKey{}, w.authAudits...))
	return append([]string{}, w.verifications...), append([]string{}, w.loginAttempts...), string(audits)
}

func newHarness(t *testing.T, env map[string]string) *harness {
	t.Helper()
	return newHarnessWith(t, env, func(context.Context, string) (bool, error) { return false, nil })
}

// newHarnessWith lets a test replace the HIBP check.
func newHarnessWith(t *testing.T, env map[string]string, pwned func(context.Context, string) (bool, error)) *harness {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	vars := map[string]string{
		"BETTER_AUTH_URL": base, "TRUSTED_ORIGINS": base, "BETTER_AUTH_SECRET": "integration-secret-0123456789abcdef",
		"REQUIRE_EMAIL_VERIFICATION": "false", "NODE_ENV": "test",
	}
	for k, v := range env {
		vars[k] = v
	}
	cfg, err := config.FromEnv(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	// Record the rows this harness inserts so cleanup only deletes its own:
	// `go test ./...` runs other packages against the same database at the
	// same time (e.g. authfederation's SAML replay reservations).
	written := &writtenRows{}
	poolCfg.ConnConfig.Tracer = written
	pool, err := pgxpool.NewWithConfig(context.Background(), poolCfg)
	if err != nil {
		t.Fatal(err)
	}
	deps := server.NewDeps(context.Background(), cfg, db.New(pool))
	mail := &captureEmail{sent: map[string]string{}}
	deps.Email = mail
	h, err := server.New(deps, []server.Domain{{Name: "authcore", Register: func(r app.Router, d *app.Deps) error {
		if err := authcore.Register(r, d); err != nil {
			return err
		}
		authcore.SetPasswordCheckForTests(r, d, pwned)
		return nil
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	srv.Start()
	hs := &harness{t: t, srv: srv, deps: deps, pool: pool, mail: mail, base: base, started: time.Now().Add(-time.Second), written: written}
	t.Cleanup(func() {
		srv.Close()
		authcore.WaitAdminNotificationsForTests(deps)
		hs.cleanup()
		pool.Close()
	})
	return hs
}

func (h *harness) cleanup() {
	ctx := context.Background()
	ids := append([]string{}, h.userIDs...)
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		h.t.Log(err)
		return
	}
	defer tx.Rollback(ctx)
	// Only rows this harness wrote (recorded by writtenRows): other packages
	// share the database and run concurrently under `go test ./...`.
	verifications, loginAttempts, authAudits := h.written.snapshot()
	_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
	_, _ = tx.Exec(ctx, `delete from audit_events where actor_id = any($1::uuid[]) or organisation_id = any($2::uuid[])`, ids, h.orgIDs)
	_, _ = tx.Exec(ctx, `delete from audit_events a using jsonb_to_recordset($1::jsonb) as k(actor_id uuid, action text, target_type text, target_id text)
where a.organisation_id is null and a.created_at >= $2 and a.action = k.action and a.target_type = k.target_type
  and a.actor_id is not distinct from k.actor_id and a.target_id is not distinct from k.target_id`, authAudits, h.started)
	_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
	_, _ = tx.Exec(ctx, `delete from organisations where id = any($1::uuid[])`, h.orgIDs)
	_, _ = tx.Exec(ctx, `delete from users where id = any($1::uuid[])`, ids)
	_, _ = tx.Exec(ctx, `delete from login_attempts where identifier = any($1::text[]) and occurred_at >= $2`, loginAttempts, h.started)
	_, _ = tx.Exec(ctx, `delete from verification_tokens where identifier = any($1::text[]) and created_at >= $2`, verifications, h.started)
	if err := tx.Commit(ctx); err != nil {
		h.t.Log(err)
	}
}

func (h *harness) createUser(email, password string, verified, twoFactor bool) string {
	h.t.Helper()
	var id string
	err := h.pool.QueryRow(context.Background(), `insert into users (name, email, email_verified, two_factor_enabled, role) values ('Test User', $1, $2, $3, 'user') returning id`,
		email, verified, twoFactor).Scan(&id)
	if err != nil {
		h.t.Fatal(err)
	}
	h.userIDs = append(h.userIDs, id)
	if password != "" {
		hash, _ := session.HashPassword(password)
		if _, err := h.pool.Exec(context.Background(), `insert into accounts (user_id, account_id, provider_id, password) values ($1::uuid, $1::text, 'credential', $2)`, id, hash); err != nil {
			h.t.Fatal(err)
		}
	}
	return id
}

func (h *harness) createOrg(name string) string {
	h.t.Helper()
	id := uuid.NewString()
	if _, err := h.pool.Exec(context.Background(), `insert into organisations (id, name, slug) values ($1, $2, $3)`, id, name, "t-"+id); err != nil {
		h.t.Fatal(err)
	}
	h.orgIDs = append(h.orgIDs, id)
	return id
}

func (h *harness) addMember(org, user, role string) {
	h.t.Helper()
	if _, err := h.pool.Exec(context.Background(), `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, $3)`, org, user, role); err != nil {
		h.t.Fatal(err)
	}
}

type client struct {
	h    *harness
	http *http.Client
}

func (h *harness) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{h: h, http: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type resp struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func (c *client) do(method, path string, body any, headers map[string]string) resp {
	c.h.t.Helper()
	var reader *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = strings.NewReader(string(b))
	} else {
		reader = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, c.h.base+path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", c.h.base)
		req.Header.Set("X-DingoDocs-Action", "1")
	}
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.h.t.Fatal(err)
	}
	defer res.Body.Close()
	var raw strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		raw.Write(buf[:n])
		if err != nil {
			break
		}
	}
	out := resp{status: res.StatusCode, header: res.Header, raw: raw.String()}
	_ = json.Unmarshal([]byte(out.raw), &out.body)
	return out
}

func (h *harness) sessionCount(userID string) int {
	var n int
	_ = h.pool.QueryRow(context.Background(), `select count(*) from sessions where user_id = $1`, userID).Scan(&n)
	return n
}

func setsSessionCookie(r resp) bool {
	for _, c := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "better-auth.session_token=") && !strings.HasPrefix(c, "better-auth.session_token=;") {
			return true
		}
	}
	return false
}

const pw = "Integration-Password-2026!"

func unique(prefix string) string {
	return prefix + "-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12] + "@test.invalid"
}

// ---------------------------------------------------------------------------

// TestHarnessCleanupKeepsOtherPackagesRows guards the shared-database race
// under `go test ./...`: the harness cleanup used to delete every
// verification_tokens row created since it started, including a concurrent
// authfederation SAML replay reservation.
func TestHarnessCleanupKeepsOtherPackagesRows(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("cleanup")
	h.createUser(email, pw, true, false)
	if r := h.client().do("POST", "/api/auth/request-password-reset", map[string]any{"email": email, "redirectTo": "/reset-password"}, nil); r.status != 200 {
		t.Fatalf("reset request %d %s", r.status, r.raw)
	}
	_ = h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "not-the-password"}, nil)

	// Rows written by "another package" (not through the harness pool).
	other, err := pgxpool.New(context.Background(), os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	foreign := "saml-assertion:" + uuid.NewString() + ":replay"
	foreignLogin := "foreign-" + uuid.NewString()
	foreignTarget := "foreign-" + uuid.NewString()
	ctx := context.Background()
	if _, err := other.Exec(ctx, `insert into verification_tokens (identifier, value, purpose, expires_at) values ($1, 'used', 'saml_assertion', now() + interval '1 hour')`, foreign); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Exec(ctx, `insert into login_attempts (identifier, succeeded) values ($1, false)`, foreignLogin); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Exec(ctx, `insert into audit_events (action, target_type, target_id) values ('authentication.rejected', 'authentication', $1)`, foreignTarget); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		tx, err := other.Begin(ctx)
		if err != nil {
			return
		}
		defer tx.Rollback(ctx)
		_, _ = tx.Exec(ctx, `delete from verification_tokens where identifier = $1`, foreign)
		_, _ = tx.Exec(ctx, `delete from login_attempts where identifier = $1`, foreignLogin)
		_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(ctx, `delete from audit_events where target_id = $1`, foreignTarget)
		_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
		_ = tx.Commit(ctx)
	})

	verifications, loginAttempts, _ := h.written.snapshot()
	if len(verifications) == 0 || len(loginAttempts) == 0 {
		t.Fatalf("harness did not record its own rows: %d verifications, %d login attempts", len(verifications), len(loginAttempts))
	}
	h.cleanup()

	count := func(sql string, args ...any) int {
		var n int
		if err := other.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`select count(*) from verification_tokens where identifier = any($1::text[])`, verifications); n != 0 {
		t.Fatal("own verification rows left behind", n)
	}
	if n := count(`select count(*) from login_attempts where identifier = any($1::text[])`, loginAttempts); n != 0 {
		t.Fatal("own login attempts left behind", n)
	}
	if count(`select count(*) from verification_tokens where identifier = $1`, foreign) != 1 {
		t.Fatal("cleanup deleted another package's verification row")
	}
	if count(`select count(*) from login_attempts where identifier = $1`, foreignLogin) != 1 {
		t.Fatal("cleanup deleted another package's login attempt")
	}
	if count(`select count(*) from audit_events where target_id = $1`, foreignTarget) != 1 {
		t.Fatal("cleanup deleted another package's authentication audit")
	}
}

func TestSignInSessionAndSignOut(t *testing.T) {
	h := newHarness(t, map[string]string{"SESSION_IDLE_MINUTES": "25"})
	email := unique("signin")
	id := h.createUser(email, pw, true, false)
	org := h.createOrg("Sign-in org")
	h.addMember(org, id, "consultant")
	c := h.client()

	r := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": strings.ToUpper(email), "password": pw}, nil)
	if r.status != 200 || r.body["token"] == nil || r.body["redirect"] != false || !setsSessionCookie(r) {
		t.Fatalf("sign-in: %d %s", r.status, r.raw)
	}
	// 1500 = the SESSION_IDLE_MINUTES=25 this test sets, whatever the database holds.
	if !strings.Contains(r.header.Get("Set-Cookie"), "Max-Age=1500; Path=/; HttpOnly; SameSite=Lax") {
		t.Fatal("cookie attributes", r.header.Values("Set-Cookie"))
	}
	user := r.body["user"].(map[string]any)
	if user["email"] != email || user["timeZone"] != "Australia/Sydney" || user["twoFactorEnabled"] != false {
		t.Fatal(user)
	}
	g := c.do("GET", "/api/auth/get-session", nil, nil)
	if g.status != 200 || g.body["user"].(map[string]any)["id"] != id || g.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("get-session %d %s", g.status, g.raw)
	}
	s := c.do("GET", "/api/app/session", nil, nil)
	if s.status != 200 || s.body["organisation"].(map[string]any)["organisationId"] != org || s.body["isClient"] != false {
		t.Fatalf("app session %d %s", s.status, s.raw)
	}
	// session.created audit, one row per membership.
	var audits int
	_ = h.pool.QueryRow(context.Background(), `select count(*) from audit_events where actor_id = $1 and action = 'authentication.session.created' and organisation_id = $2`, id, org).Scan(&audits)
	if audits != 1 {
		t.Fatal("session.created audit", audits)
	}
	var succeeded int
	_ = h.pool.QueryRow(context.Background(), `select count(*) from audit_events where action = 'authentication.succeeded' and organisation_id = $1`, org).Scan(&succeeded)
	if succeeded != 1 {
		t.Fatal("authentication.succeeded audit", succeeded)
	}
	// A late sign-out of an earlier session leaves this one alone.
	late := c.do("POST", "/api/auth/sign-out", map[string]any{"sessionId": "00000000-0000-4000-8000-000000000001"}, nil)
	if late.status != 200 || len(late.header.Values("Set-Cookie")) != 0 || h.sessionCount(id) != 1 {
		t.Fatalf("late sign-out of another session: %d %v, %d sessions left", late.status, late.header.Values("Set-Cookie"), h.sessionCount(id))
	}
	var own string
	if err := h.pool.QueryRow(context.Background(), `select id::text from sessions where user_id = $1`, id).Scan(&own); err != nil {
		t.Fatal(err)
	}
	o := c.do("POST", "/api/auth/sign-out", map[string]any{"sessionId": own}, nil)
	if o.status != 200 || o.body["success"] != true || h.sessionCount(id) != 0 {
		t.Fatalf("sign-out %d %s", o.status, o.raw)
	}
	if g := c.do("GET", "/api/auth/get-session", nil, nil); g.status != 200 || g.raw != "null" {
		t.Fatalf("after sign-out %d %q", g.status, g.raw)
	}
	if s := c.do("GET", "/api/app/session", nil, nil); s.status != 401 {
		t.Fatal("app session after sign-out", s.status)
	}
}

func TestLockoutAndEnumeration(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("lockout")
	c := h.client()
	for i := 0; i < 5; i++ {
		r := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "not-the-password"}, map[string]string{"X-Forwarded-For": "198.51.100.7"})
		if r.status != 401 || r.body["code"] != "INVALID_EMAIL_OR_PASSWORD" {
			t.Fatalf("attempt %d: %d %s", i, r.status, r.raw)
		}
	}
	locked := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "not-the-password"}, nil)
	if locked.status != 429 || locked.header.Get("Retry-After") != "900" || locked.body["message"] != "Too many sign-in attempts. Try again in 15 minutes." {
		t.Fatalf("lockout %d %v %s", locked.status, locked.header, locked.raw)
	}
	var n int
	_ = h.pool.QueryRow(context.Background(), `select count(*) from audit_events where action = 'authentication.locked_out' and target_id = left(encode(sha256($1::bytea), 'hex'), 24)`, email).Scan(&n)
	if n != 1 {
		t.Fatal("locked_out audit", n)
	}
	_, _ = h.pool.Exec(context.Background(), `delete from login_attempts where identifier = encode(sha256($1::bytea), 'hex')`, email)
	h.cleanupAuditByTarget(email)
	// An unreadable sign-in identifier is refused.
	bad := c.do("POST", "/api/auth/sign-in/email", nil, map[string]string{"Content-Type": "text/plain"})
	if bad.status != 400 || bad.body["message"] != "Send the sign-in email as JSON or form data." {
		t.Fatal(bad.status, bad.raw)
	}
}

func (h *harness) cleanupAuditByTarget(email string) {
	ctx := context.Background()
	tx, _ := h.pool.Begin(ctx)
	defer tx.Rollback(ctx)
	_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
	_, _ = tx.Exec(ctx, `delete from audit_events where target_id = left(encode(sha256($1::bytea), 'hex'), 24)`, email)
	_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
	_ = tx.Commit(ctx)
}

func TestCSRFOriginAndIPRateLimit(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("csrf")
	c := h.client()
	r := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "x"}, map[string]string{"Origin": "https://attacker.invalid"})
	if r.status != 403 || r.body["code"] != "INVALID_ORIGIN" {
		t.Fatalf("csrf %d %s", r.status, r.raw)
	}
	nav := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "x"}, map[string]string{"Origin": "", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"})
	if nav.status != 403 || nav.body["code"] != "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED" {
		t.Fatalf("navigate %d %s", nav.status, nav.raw)
	}
	cb := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "x", "callbackURL": "https://evil.invalid/x"}, nil)
	if cb.status != 403 || cb.body["code"] != "INVALID_CALLBACK_URL" {
		t.Fatalf("callback %d %s", cb.status, cb.raw)
	}
	_, _ = h.pool.Exec(context.Background(), `delete from login_attempts where identifier = encode(sha256($1::bytea), 'hex')`, email)
	h.cleanupAuditByTarget(email)
	// Global/sign-up rate limit: /sign-up/email allows 3 per 10s per IP.
	var last resp
	for i := 0; i < 4; i++ {
		last = c.do("POST", "/api/auth/sign-up/email", map[string]any{}, map[string]string{"X-Forwarded-For": "192.0.2.99"})
	}
	if last.status != 429 || last.header.Get("X-Retry-After") == "" || last.header.Get("Retry-After") != last.header.Get("X-Retry-After") {
		t.Fatalf("rate limit %d %v", last.status, last.header)
	}
}

func TestTOTPEnrolmentChallengeAndDisable(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("mfa")
	id := h.createUser(email, pw, true, false)
	c := h.client()
	if r := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil); r.status != 200 {
		t.Fatal(r.raw)
	}
	bad := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": "wrong-password-123"}, nil)
	if bad.status != 400 || bad.body["code"] != "INVALID_PASSWORD" {
		t.Fatal(bad.status, bad.raw)
	}
	en := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, nil)
	if en.status != 200 || en.body["method"] != "totp" {
		t.Fatal(en.status, en.raw)
	}
	uri := en.body["totpURI"].(string)
	secret := authcore.TOTPSecretFromURI(uri)
	if !strings.HasPrefix(uri, "otpauth://totp/DingoDocs:") || secret == "" || len(en.body["backupCodes"].([]any)) != 10 {
		t.Fatal(uri)
	}
	code := authcore.TOTPCodeForTests(secret, time.Now())
	v := c.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": code}, nil)
	if v.status != 200 || v.body["token"] == nil || !setsSessionCookie(v) {
		t.Fatalf("verify enrolment %d %s", v.status, v.raw)
	}
	var enabled bool
	_ = h.pool.QueryRow(context.Background(), `select two_factor_enabled from users where id = $1`, id).Scan(&enabled)
	if !enabled || h.sessionCount(id) != 1 {
		t.Fatal("enabled + rotated session", enabled, h.sessionCount(id))
	}
	// New sign-in requires the challenge.
	c2 := h.client()
	s := c2.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw, "callbackURL": "/engagements"}, nil)
	if s.status != 200 || s.body["twoFactorRedirect"] != true || setsSessionCookie(s) {
		t.Fatalf("challenge %d %s", s.status, s.raw)
	}
	if methods := s.body["twoFactorMethods"].([]any); len(methods) != 1 || methods[0] != "totp" {
		t.Fatal(methods)
	}
	wrong := c2.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": "000000"}, nil)
	if wrong.status != 401 || wrong.body["code"] != "INVALID_CODE" {
		t.Fatal(wrong.status, wrong.raw)
	}
	ok := c2.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(secret, time.Now()), "trustDevice": false}, nil)
	if ok.status != 200 || !setsSessionCookie(ok) {
		t.Fatalf("challenge verify %d %s", ok.status, ok.raw)
	}
	// Backup codes: rotate, then a recovery code completes a challenge.
	rot := c2.do("POST", "/api/auth/two-factor/generate-backup-codes", map[string]any{"password": pw}, nil)
	if rot.status != 200 || len(rot.body["backupCodes"].([]any)) != 10 {
		t.Fatal(rot.status, rot.raw)
	}
	backup := rot.body["backupCodes"].([]any)[0].(string)
	c3 := h.client()
	_ = c3.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil)
	bc := c3.do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup}, nil)
	if bc.status != 200 || !setsSessionCookie(bc) {
		t.Fatalf("backup %d %s", bc.status, bc.raw)
	}
	reuse := h.client()
	_ = reuse.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil)
	if r := reuse.do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup}, nil); r.status != 401 || r.body["code"] != "INVALID_BACKUP_CODE" {
		t.Fatal("reused backup code", r.status, r.raw)
	}
	// A backup code pasted without its hyphen is also accepted and consumed once.
	backup2 := rot.body["backupCodes"].([]any)[1].(string)
	c4 := h.client()
	_ = c4.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil)
	bc2 := c4.do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": strings.ReplaceAll(backup2, "-", "")}, nil)
	if bc2.status != 200 || !setsSessionCookie(bc2) {
		t.Fatalf("dashless backup %d %s", bc2.status, bc2.raw)
	}
	time.Sleep(10 * time.Millisecond)
	d := c2.do("POST", "/api/auth/two-factor/disable", map[string]any{"password": pw}, map[string]string{"X-Forwarded-For": "203.0.113.50"})
	if d.status != 200 || d.body["status"] != true {
		t.Fatal(d.status, d.raw)
	}
	_ = h.pool.QueryRow(context.Background(), `select two_factor_enabled from users where id = $1`, id).Scan(&enabled)
	if enabled {
		t.Fatal("disabled")
	}
	var mfaAudit int
	_ = h.pool.QueryRow(context.Background(), `select count(*) from audit_events where actor_id is null and action = 'authentication.mfa.disable' and target_type = 'authentication'`).Scan(&mfaAudit)
	if mfaAudit == 0 {
		t.Fatal("authentication.mfa.disable audit")
	}
}

func TestChangePasswordAndDevices(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("chpw")
	id := h.createUser(email, pw, true, false)
	org := h.createOrg("Change password org")
	h.addMember(org, id, "consultant")
	c, other := h.client(), h.client()
	_ = c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil)
	_ = other.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, map[string]string{"User-Agent": "other-device"})
	data := c.do("GET", "/api/app/authcore/account-security", nil, nil)
	if data.status != 200 || len(data.body["devices"].([]any)) != 2 {
		t.Fatalf("devices %d %s", data.status, data.raw)
	}
	// Account security returns only the caller's own passkey summaries without leaking publicKey/credentialID.
	otherUser := h.createUser(unique("chpw-other"), pw, true, false)
	_, _ = h.pool.Exec(context.Background(), `insert into passkeys (user_id, name, public_key, credential_id, counter, device_type, backed_up, created_at)
values ($1, 'Work Laptop', 'pk-secret-1', 'cred-secret-1', 0, 'multiDevice', true, now()),
       ($2, 'Other User Key', 'pk-secret-2', 'cred-secret-2', 0, 'singleDevice', false, now())`, id, otherUser)
	data = c.do("GET", "/api/app/authcore/account-security", nil, nil)
	if data.status != 200 {
		t.Fatalf("account-security with passkeys: %d %s", data.status, data.raw)
	}
	pks, hasPasskeys := data.body["passkeys"].([]any)
	if !hasPasskeys || len(pks) != 1 || pks[0].(map[string]any)["name"] != "Work Laptop" {
		t.Fatalf("expected only caller's passkey, got %s", data.raw)
	}
	if _, leaked := pks[0].(map[string]any)["publicKey"]; leaked {
		t.Fatalf("passkey summary leaked publicKey: %s", data.raw)
	}
	current := ""
	for _, d := range data.body["devices"].([]any) {
		if dev := d.(map[string]any); dev["userAgent"] != "other-device" {
			current = dev["id"].(string)
		}
	}
	if current == "" || data.body["currentSessionId"] != current {
		t.Fatalf("current session %v, want %q", data.body["currentSessionId"], current)
	}
	bad := c.do("POST", "/api/auth/change-password", map[string]any{"currentPassword": "wrong", "newPassword": "Another-Password-2026!"}, nil)
	if bad.status != 400 || bad.body["code"] != "INVALID_PASSWORD" {
		t.Fatal(bad.status, bad.raw)
	}
	short := c.do("POST", "/api/auth/change-password", map[string]any{"currentPassword": pw, "newPassword": "short"}, nil)
	if short.status != 400 || short.body["code"] != "PASSWORD_TOO_SHORT" {
		t.Fatal(short.status, short.raw)
	}
	ok := c.do("POST", "/api/auth/change-password", map[string]any{"currentPassword": pw, "newPassword": "Another-Password-2026!", "revokeOtherSessions": true}, nil)
	if ok.status != 200 || ok.body["token"] == nil || !setsSessionCookie(ok) || h.sessionCount(id) != 1 {
		t.Fatalf("change %d %s sessions=%d", ok.status, ok.raw, h.sessionCount(id))
	}
	if g := other.do("GET", "/api/auth/get-session", nil, nil); g.raw != "null" {
		t.Fatal("other device signed out", g.raw)
	}
	back := c.do("POST", "/api/auth/change-password", map[string]any{"currentPassword": "Another-Password-2026!", "newPassword": pw}, map[string]string{"X-Forwarded-For": "203.0.113.77"})
	if back.status != 200 || back.body["token"] != nil {
		t.Fatal(back.status, back.raw)
	}
	// Revoke a device through the account-security action.
	third := h.client()
	_ = third.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, map[string]string{"User-Agent": "third"})
	data = c.do("GET", "/api/app/authcore/account-security", nil, nil)
	var target string
	for _, d := range data.body["devices"].([]any) {
		if dev := d.(map[string]any); dev["userAgent"] == "third" {
			target = dev["id"].(string)
		}
	}
	rv := c.do("POST", "/api/app/authcore/revoke-own-session", map[string]any{"sessionId": target}, nil)
	if rv.status != 200 || rv.body["ok"] != true {
		t.Fatal(rv.status, rv.raw)
	}
	if g := third.do("GET", "/api/auth/get-session", nil, nil); g.raw != "null" {
		t.Fatal("revoked device", g.raw)
	}
	csrf := c.do("POST", "/api/app/authcore/revoke-own-session", map[string]any{"sessionId": target}, map[string]string{"X-DingoDocs-Action": ""})
	if csrf.status != 403 {
		t.Fatal("same-origin action header required", csrf.status)
	}
}

// Ports src/lib/auth/session-revocation.integration.test.ts.
func TestSessionRevocation(t *testing.T) {
	h := newHarness(t, nil)
	owner := h.createUser(unique("owner"), "", true, false)
	memberEmail := unique("member")
	member := h.createUser(memberEmail, pw, true, false)
	orgA, orgB := h.createOrg("A revoke test"), h.createOrg("B revoke test")
	h.addMember(orgA, owner, "organisation_owner")
	h.addMember(orgA, member, "consultant")
	h.addMember(orgB, member, "consultant")
	c := h.client()
	_ = c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": memberEmail, "password": pw}, nil)
	_, _ = h.pool.Exec(context.Background(), `update sessions set created_at = now() - interval '1 minute' where user_id = $1`, member)
	if r := c.do("GET", "/api/auth/passkey/generate-register-options", nil, nil); r.status != 200 {
		t.Fatal("control: unrevoked session may start passkey registration", r.status, r.raw)
	}
	security := h.deps.Services.AccountSecurity().(authcore.AccountSecurityPort)
	n, err := security.RevokeOrganisationUserSessionsCount(context.Background(), authzActor(orgA, owner), member)
	if err != nil || n != 1 {
		t.Fatal("revokes the member", n, err)
	}
	before := h.sessionCount(member)
	pk := c.do("GET", "/api/auth/passkey/generate-register-options", nil, nil)
	if pk.status != 401 || pk.body["code"] != "SESSION_REVOKED" {
		t.Fatal(pk.status, pk.raw)
	}
	rot := c.do("POST", "/api/auth/change-password", map[string]any{"currentPassword": pw, "newPassword": pw + "-next", "revokeOtherSessions": true}, nil)
	if rot.status != 401 || setsSessionCookie(rot) {
		t.Fatal("stops a revoked session minting a replacement", rot.status, rot.raw)
	}
	if r := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, nil); r.status != 401 {
		t.Fatal(r.status)
	}
	if h.sessionCount(member) != before {
		t.Fatal("no new sessions")
	}
	sA := c.do("GET", "/api/app/session", nil, map[string]string{"Cookie": "dingodocs_active_organisation=" + orgA})
	_ = sA
	// Hinted org A is revoked; unhinted lookup skips it and picks B.
	s := c.do("GET", "/api/app/session", nil, nil)
	if s.status != 200 || s.body["organisation"].(map[string]any)["organisationId"] != orgB {
		t.Fatal("other tenants still work", s.raw)
	}
	if r := c.do("POST", "/api/auth/sign-out", map[string]any{}, nil); r.status != 200 {
		t.Fatal("revoked session may still sign out", r.status)
	}
	// Absolute expiry.
	_ = c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": memberEmail, "password": pw}, nil)
	_, _ = h.pool.Exec(context.Background(), `update sessions set absolute_expires_at = now() - interval '1 second' where user_id = $1`, member)
	if g := c.do("GET", "/api/auth/get-session", nil, nil); g.raw != "null" || h.sessionCount(member) != 0 {
		t.Fatal("rejects a session past its absolute expiry and deletes the row", g.raw, h.sessionCount(member))
	}
}

// Ports src/lib/auth/sign-up-policy.integration.test.ts.
func TestSignUpPolicyModes(t *testing.T) {
	for _, mode := range []string{"open", "invite", "closed"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t, map[string]string{"SIGN_UP_MODE": mode})
			org := h.createOrg("Sign-up policy test")
			token := "pending-token-" + strings.ReplaceAll(uuid.NewString(), "-", "")
			invited := unique("invited")
			if _, err := h.pool.Exec(context.Background(), `insert into organisation_invitations (organisation_id, email, role, token_hash, expires_at)
values ($1, $2, 'read_only', encode(sha256($3::bytea), 'hex'), now() + interval '1 hour')`, org, invited, token); err != nil {
				t.Fatal(err)
			}
			n := 0
			signUp := func(email, inv string) resp {
				n++
				hdr := map[string]string{"X-Forwarded-For": "198.51.100." + string(rune('0'+n))}
				if inv != "" {
					hdr["x-dingodocs-invitation"] = inv
				}
				r := h.client().do("POST", "/api/auth/sign-up/email", map[string]any{"email": email, "name": "Sign-up Policy", "password": "Policy-" + uuid.NewString()}, hdr)
				if r.status == 200 {
					h.userIDs = append(h.userIDs, r.body["user"].(map[string]any)["id"].(string))
				}
				return r
			}
			switch mode {
			case "open":
				if r := signUp(unique("open"), ""); r.status != 200 || r.body["token"] == nil {
					t.Fatal("open mode creates any account", r.status, r.raw)
				}
			case "invite":
				for _, tc := range [][2]string{{invited, ""}, {invited, "wrong-token-xxxxxxxxxxxx"}, {unique("stranger"), token}} {
					if r := signUp(tc[0], tc[1]); r.status != 403 || r.body["code"] != "SIGN_UP_DISABLED" {
						t.Fatal("invite refusal", tc, r.status, r.raw)
					}
				}
				if r := signUp(strings.ToUpper(invited), token); r.status != 200 {
					t.Fatal("invite mode admits only the invited email with its token", r.status, r.raw)
				}
			case "closed":
				email := unique("closed")
				if r := signUp(email, ""); r.status != 403 || r.body["code"] != "SIGN_UP_DISABLED" {
					t.Fatal("closed mode refuses email sign-up", r.status, r.raw)
				}
				var exists bool
				_ = h.pool.QueryRow(context.Background(), `select exists(select 1 from users where email = $1)`, email).Scan(&exists)
				if exists {
					t.Fatal("no user row")
				}
			}
		})
	}
}

// Ports src/lib/auth/second-factor-session.integration.test.ts (magic link
// and verify-email cases; OAuth callbacks belong to auth-federation).
func TestSecondFactorSessionBlocks(t *testing.T) {
	h := newHarness(t, nil)
	enrolled := unique("enrolled")
	plain := unique("plain")
	unverifiedEnrolled := unique("uenrolled")
	unverifiedPlain := unique("uplain")
	ids := map[string]string{
		enrolled: h.createUser(enrolled, "", true, true), plain: h.createUser(plain, "", true, false),
		unverifiedEnrolled: h.createUser(unverifiedEnrolled, "", false, true), unverifiedPlain: h.createUser(unverifiedPlain, "", false, false),
	}
	magic := func(email string) resp {
		c := h.client()
		r := c.do("POST", "/api/auth/sign-in/magic-link", map[string]any{"email": email, "callbackURL": "/engagements", "errorCallbackURL": "/engagements"}, nil)
		if r.status != 200 {
			t.Fatal(r.status, r.raw)
		}
		link, _ := url.Parse(h.mail.last(email))
		return c.do("GET", link.RequestURI(), nil, nil)
	}
	r := magic(enrolled)
	loc, _ := url.Parse(r.header.Get("Location"))
	if r.status != 302 || loc.Path != "/sign-in" || loc.Query().Get("error") != "two_factor_required" || setsSessionCookie(r) || h.sessionCount(ids[enrolled]) != 0 {
		t.Fatal("magic-link verify issues no session to a TOTP-enrolled user", r.status, r.header)
	}
	r = magic(plain)
	loc, _ = url.Parse(r.header.Get("Location"))
	if r.status != 302 || loc.Path != "/engagements" || !setsSessionCookie(r) || h.sessionCount(ids[plain]) != 1 {
		t.Fatal("magic-link verify still signs in a user without TOTP", r.status, r.header)
	}
	verify := func(email string) resp {
		token := authcore.EmailVerificationTokenForTests("integration-secret-0123456789abcdef", email)
		return h.client().do("GET", "/api/auth/verify-email?token="+token+"&callbackURL=%2Fengagements", nil, nil)
	}
	r = verify(unverifiedEnrolled)
	loc, _ = url.Parse(r.header.Get("Location"))
	var verified bool
	_ = h.pool.QueryRow(context.Background(), `select email_verified from users where id = $1`, ids[unverifiedEnrolled]).Scan(&verified)
	if r.status != 302 || loc.Path != "/sign-in" || setsSessionCookie(r) || h.sessionCount(ids[unverifiedEnrolled]) != 0 || !verified {
		t.Fatal("verify-email verifies a TOTP-enrolled user but creates no session", r.status, r.header, verified)
	}
	r = verify(unverifiedPlain)
	if r.status != 302 || !setsSessionCookie(r) || h.sessionCount(ids[unverifiedPlain]) != 1 {
		t.Fatal("verify-email still auto signs in a user without TOTP", r.status, r.header)
	}
}

func TestPasswordResetFlow(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("reset")
	id := h.createUser(email, pw, true, false)
	c := h.client()
	_ = c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil)
	r := h.client().do("POST", "/api/auth/request-password-reset", map[string]any{"email": email, "redirectTo": "/reset-password"}, nil)
	if r.status != 200 || r.body["status"] != true {
		t.Fatal(r.status, r.raw)
	}
	unknown := h.client().do("POST", "/api/auth/request-password-reset", map[string]any{"email": unique("nobody"), "redirectTo": "/reset-password"}, nil)
	if unknown.status != 200 || unknown.raw != r.raw {
		t.Fatal("no enumeration", unknown.raw)
	}
	link, _ := url.Parse(h.mail.last(email))
	cb := h.client().do("GET", link.RequestURI(), nil, nil)
	loc, _ := url.Parse(cb.header.Get("Location"))
	if cb.status != 302 || loc.Path != "/reset-password" || loc.Query().Get("token") == "" {
		t.Fatal(cb.status, cb.header)
	}
	token := loc.Query().Get("token")
	done := h.client().do("POST", "/api/auth/reset-password", map[string]any{"token": token, "newPassword": "Reset-Password-2026-New!"}, nil)
	if done.status != 200 || h.sessionCount(id) != 0 {
		t.Fatal("reset revokes sessions", done.status, done.raw, h.sessionCount(id))
	}
	again := h.client().do("POST", "/api/auth/reset-password", map[string]any{"token": token, "newPassword": "Reset-Password-2026-New!"}, nil)
	if again.status != 400 || again.body["code"] != "INVALID_TOKEN" {
		t.Fatal(again.status, again.raw)
	}
	used := h.client().do("GET", link.RequestURI(), nil, nil)
	if l, _ := url.Parse(used.header.Get("Location")); l.Query().Get("error") != "INVALID_TOKEN" {
		t.Fatal(used.header)
	}
	if s := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "Reset-Password-2026-New!"}, nil); s.status != 200 {
		t.Fatal("sign in with new password", s.status)
	}
}

func TestSignUpOnboardingAndInvitation(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("newcomer")
	c := h.client()
	r := c.do("POST", "/api/auth/sign-up/email", map[string]any{"name": "New Comer", "email": email, "password": pw, "callbackURL": "/onboarding"}, nil)
	if r.status != 200 || r.body["token"] == nil {
		t.Fatal(r.status, r.raw)
	}
	h.userIDs = append(h.userIDs, r.body["user"].(map[string]any)["id"].(string))
	dup := h.client().do("POST", "/api/auth/sign-up/email", map[string]any{"name": "Dup", "email": email, "password": pw}, map[string]string{"X-Forwarded-For": "192.0.2.10"})
	if dup.status != 422 || dup.body["code"] != "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL" {
		t.Fatal(dup.status, dup.raw)
	}
	if s := c.do("GET", "/api/app/session", nil, nil); s.status != 200 || s.body["organisation"] != nil {
		t.Fatal("no organisation yet", s.raw)
	}
	if o := c.do("GET", "/api/app/authcore/onboarding", nil, nil); o.body["redirect"] != nil {
		t.Fatal(o.raw)
	}
	co := c.do("POST", "/api/app/authcore/create-organisation", map[string]any{"name": "  Army workspace  "}, nil)
	if co.status != 200 || co.body["redirect"] != "/dashboard" || !strings.Contains(co.header.Get("Set-Cookie"), "dingodocs_active_organisation=") {
		t.Fatal(co.status, co.raw)
	}
	s := c.do("GET", "/api/app/session", nil, nil)
	org := s.body["organisation"].(map[string]any)
	h.orgIDs = append(h.orgIDs, org["organisationId"].(string))
	if org["name"] != "Army workspace" || org["role"] != "organisation_owner" {
		t.Fatal(org)
	}
	if o := c.do("GET", "/api/app/authcore/onboarding", nil, nil); o.body["redirect"] != "/dashboard" {
		t.Fatal(o.raw)
	}
	short := c.do("POST", "/api/app/authcore/create-organisation", map[string]any{"name": "x"}, nil)
	if short.status != 400 {
		t.Fatal(short.status, short.raw)
	}
	// Invitation round trip via the AccountSecurity port.
	security := h.deps.Services.AccountSecurity().(authcore.AccountSecurityPort)
	inviteeEmail := unique("invitee")
	h.createUser(inviteeEmail, pw, true, false)
	ownerID := s.body["user"].(map[string]any)["id"].(string)
	if _, err := security.CreateSecureInvitation(context.Background(), authzActor(org["organisationId"].(string), ownerID), inviteeEmail, "consultant"); err != nil {
		t.Fatal(err)
	}
	link := h.mail.last(inviteeEmail)
	token := link[strings.LastIndex(link, "/")+1:]
	ic := h.client()
	_ = ic.do("POST", "/api/auth/sign-in/email", map[string]any{"email": inviteeEmail, "password": pw}, nil)
	if d := ic.do("GET", "/api/app/authcore/invite/"+token, nil, nil); d.body["email"] != inviteeEmail {
		t.Fatal(d.raw)
	}
	acc := ic.do("POST", "/api/app/authcore/invite/"+token+"/accept", map[string]any{}, nil)
	if acc.status != 200 || acc.body["redirect"] != "/dashboard" {
		t.Fatal(acc.status, acc.raw)
	}
	again := ic.do("POST", "/api/app/authcore/invite/"+token+"/accept", map[string]any{}, nil)
	if again.status != 422 || !strings.Contains(again.raw, "Invitation is invalid") {
		t.Fatal(again.status, again.raw)
	}
}

func TestMFAPolicyBlocksAppSession(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("blocked")
	id := h.createUser(email, pw, true, false)
	org := h.createOrg("MFA required org")
	h.addMember(org, id, "organisation_administrator")
	_, _ = h.pool.Exec(context.Background(), `update organisations set security_policy = '{"mfaMode":"admin_required"}' where id = $1`, org)
	c := h.client()
	_ = c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil)
	s := c.do("GET", "/api/app/session", nil, nil)
	mfa := s.body["mfa"].(map[string]any)
	if mfa["blocked"] != true || mfa["inScope"] != true {
		t.Fatal(s.raw)
	}
	if d := c.do("GET", "/api/app/authcore/account-security", nil, nil); d.status != 200 {
		t.Fatal("account security page data stays reachable", d.status, d.raw)
	}
	if r := c.do("POST", "/api/app/authcore/revoke-own-session", map[string]any{"sessionId": uuid.NewString()}, nil); r.status != 403 || !strings.Contains(r.raw, "mfa_required") {
		t.Fatal("actions denied while blocked", r.status, r.raw)
	}
	// Enrolment endpoints remain usable (/api/auth/* is always allowed).
	if r := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, nil); r.status != 200 {
		t.Fatal(r.status, r.raw)
	}
}

func TestAdminRevokeSessionsAlsoRevokesPersonalAPIKeys(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	orgA := h.createOrg("Lockout Org A")
	orgB := h.createOrg("Lockout Org B")
	owner := h.createUser(unique("lockout-owner"), pw, true, false)
	tester := h.createUser(unique("lockout-tester"), pw, true, false)
	h.addMember(orgA, owner, "organisation_owner")
	h.addMember(orgA, tester, "consultant")
	h.addMember(orgB, tester, "consultant")

	// Tester has a personal key in orgA, a personal key in orgB, and orgA also
	// has a service-account key that must survive.
	keyA := uuid.NewString()
	keyB := uuid.NewString()
	svcAcc := uuid.NewString()
	svcKey := uuid.NewString()
	if _, err := h.pool.Exec(ctx, `insert into api_keys (id, organisation_id, kind, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'personal', $3, $3, 'Laptop PAT A', 'dd_pat_a', $4, array['engagements:read'])`, keyA, orgA, tester, strings.Repeat("1", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `insert into api_keys (id, organisation_id, kind, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'personal', $3, $3, 'Laptop PAT B', 'dd_pat_b', $4, array['engagements:read'])`, keyB, orgB, tester, strings.Repeat("2", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `insert into service_accounts (id, organisation_id, name, created_by)
values ($1, $2, 'CI Scanner', $3)`, svcAcc, orgA, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `insert into api_keys (id, organisation_id, kind, service_account_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'service', $3, $4, 'CI Key', 'dd_svc_a', $5, array['engagements:read'])`, svcKey, orgA, svcAcc, owner, strings.Repeat("3", 64)); err != nil {
		t.Fatal(err)
	}

	security := h.deps.Services.AccountSecurity().(authcore.AccountSecurityPort)
	before, err := security.ListOrganisationUsers(ctx, orgA)
	if err != nil {
		t.Fatal(err)
	}
	foundBefore := false
	for _, u := range before {
		if u.UserID == tester {
			foundBefore = true
			if u.ActivePersonalAPIKeys != 1 {
				t.Fatalf("tester ActivePersonalAPIKeys before = %d, want 1", u.ActivePersonalAPIKeys)
			}
		}
	}
	if !foundBefore {
		t.Fatal("tester missing from ListOrganisationUsers")
	}

	if _, err := security.RevokeOrganisationUserSessionsCount(ctx, authzActor(orgA, owner), tester); err != nil {
		t.Fatal(err)
	}

	checkRevoked := func(id string, wantRevoked bool) {
		t.Helper()
		var revoked bool
		if err := h.pool.QueryRow(ctx, `select revoked_at is not null from api_keys where id = $1`, id).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if revoked != wantRevoked {
			t.Fatalf("key %s revoked=%v, want %v", id, revoked, wantRevoked)
		}
	}
	checkRevoked(keyA, true)
	checkRevoked(keyB, false)
	checkRevoked(svcKey, false)

	after, err := security.ListOrganisationUsers(ctx, orgA)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range after {
		if u.UserID == tester && u.ActivePersonalAPIKeys != 0 {
			t.Fatalf("tester ActivePersonalAPIKeys after = %d, want 0", u.ActivePersonalAPIKeys)
		}
	}
	var apiAccessEnded int
	if err := h.pool.QueryRow(ctx, `select coalesce((metadata->>'apiAccessEnded')::int, -1) from audit_events
where organisation_id = $1 and action = 'authentication.sessions.admin_revoked' and target_id = $2
order by created_at desc limit 1`, orgA, tester).Scan(&apiAccessEnded); err != nil || apiAccessEnded != 1 {
		t.Fatalf("audit apiAccessEnded=%d err=%v, want 1", apiAccessEnded, err)
	}

	// Platform-admin /api/auth/admin/revoke-user-sessions revokes personal keys
	// globally (now revoking keyB in orgB too) while keeping svcKey active and
	// recording apiAccessEnded per affected organisation.
	adminEmail := unique("plat-admin")
	adminID := h.createUser(adminEmail, pw, true, false)
	h.addMember(orgA, adminID, "platform_administrator")
	if _, err := h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID); err != nil {
		t.Fatal(err)
	}
	ac := h.client()
	if r := ac.do("POST", "/api/auth/sign-in/email", map[string]any{"email": adminEmail, "password": pw}, nil); r.status != 200 {
		t.Fatalf("admin sign-in: %d %s", r.status, r.raw)
	}
	if r := ac.do("POST", "/api/auth/admin/revoke-user-sessions", map[string]any{"userId": tester}, nil); r.status != 200 {
		t.Fatalf("admin revoke-user-sessions: %d %s", r.status, r.raw)
	}
	checkRevoked(keyB, true)
	checkRevoked(svcKey, false)
	var orgBApiEnded int
	if err := h.pool.QueryRow(ctx, `select coalesce((metadata->>'apiAccessEnded')::int, -1) from audit_events
where organisation_id = $1 and action = 'authentication.sessions.admin_revoked' and target_id = $2 and metadata->>'scope' = 'global_admin'
order by created_at desc limit 1`, orgB, tester).Scan(&orgBApiEnded); err != nil || orgBApiEnded != 1 {
		t.Fatalf("global admin audit apiAccessEnded=%d err=%v, want 1", orgBApiEnded, err)
	}
}
