package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
)

func testDeps(t *testing.T, env map[string]string) *app.Deps {
	t.Helper()
	lookup := func(k string) string {
		if env != nil {
			if v, ok := env[k]; ok {
				return v
			}
		}
		if k == "LOCAL_STORAGE_ROOT" {
			return t.TempDir()
		}
		return ""
	}
	cfg, err := config.FromEnv(lookup)
	if err != nil {
		t.Fatal(err)
	}
	var database *db.DB
	if url := os.Getenv("TEST_DATABASE_URL"); url != "" {
		pool, err := pgxpool.New(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		database = db.New(pool)
	}
	return NewDeps(context.Background(), cfg, database)
}

func newHandler(t *testing.T, deps *app.Deps, domains []Domain) http.Handler {
	t.Helper()
	h, err := New(deps, domains)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHealthAndSecurityHeaders(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.Header.Set("X-Request-Id", "req-123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["status"] != "ok" || body["service"] != "dingodocs" || !strings.HasSuffix(body["timestamp"], "Z") {
		t.Fatal(body)
	}
	for k, want := range map[string]string{
		"Cache-Control":             "no-store",
		"X-Request-Id":              "req-123",
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "strict-origin-when-cross-origin",
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Fatalf("%s = %q", k, got)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-eval") {
		t.Fatal(csp)
	}
}

func TestPreviewCSPOverrides(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	for path, want := range map[string]string{
		"/api/v1/evidence/abc/preview":    "default-src 'none'; img-src 'self' data:; media-src 'self'",
		"/api/portal/reports/abc/preview": "sandbox",
		"/api/v1/reports/abc/preview":     "sandbox",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), want) {
			t.Fatalf("%s: %s", path, rec.Header().Get("Content-Security-Policy"))
		}
	}
}

func TestUnknownAPIIsJSON404(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/nope", nil))
	if rec.Code != 404 || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"code":"not_found"`) || !strings.Contains(rec.Body.String(), `"requestId"`) {
		t.Fatal(rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
}

func TestSPARedirectsProtectedPathsLikeProxy(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/account/preferences", nil))
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "/sign-in?next=%2Faccount%2Fpreferences" {
		t.Fatal(rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/engagements?status=active", nil))
	if rec.Header().Get("Location") != "/sign-in?next=%2Fengagements%3Fstatus%3Dactive" {
		t.Fatal(rec.Header().Get("Location"))
	}
	for _, p := range []string{"/", "/sign-in", "/sign-up", "/invite/abc", "/reset-password"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s => %d", p, rec.Code)
		}
	}
	req := httptest.NewRequest("GET", "/dashboard", nil)
	req.Header.Set("Cookie", "__Secure-better-auth.session_token=x.y")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatal("cookie present => SPA shell", rec.Code)
	}
}

func TestOwnershipEnforced(t *testing.T) {
	bad := []Domain{{"portal", func(r app.Router, d *app.Deps) error {
		r.Root.Get("/api/v1/findings", func(http.ResponseWriter, *http.Request) {})
		return nil
	}}}
	if _, err := New(testDeps(t, nil), bad); err == nil || !strings.Contains(err.Error(), "owned by findings") {
		t.Fatalf("expected ownership error, got %v", err)
	}
	wrongApp := []Domain{{"platform", func(r app.Router, d *app.Deps) error {
		r.App.Get("/api/search", func(http.ResponseWriter, *http.Request) {})
		return nil
	}}}
	if _, err := New(testDeps(t, nil), wrongApp); err == nil {
		t.Fatal("App router must only carry /api/app/*")
	}
	ok := []Domain{{"engagements", func(r app.Router, d *app.Deps) error {
		r.Root.Get("/api/v1/engagements/{id}/notes", func(http.ResponseWriter, *http.Request) {})
		r.App.Post("/api/app/engagements/clients", func(http.ResponseWriter, *http.Request) {})
		return nil
	}}}
	if _, err := New(testDeps(t, nil), ok); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"/api/auth/sign-in/email":               "authcore",
		"/api/auth/sso/saml/{orgSlug}/acs":      "authfederation",
		"/api/v1/engagements/{id}/evidence":     "findings",
		"/api/v1/engagements/{id}/imports":      "importsexchange",
		"/api/v1/reports/{id}/exports/{format}": "reports",
		"/api/scim/v2/Users/{id}":               "authfederation",
		"/api/app/session":                      "authcore",
	}
	for p, want := range cases {
		if got := OwnerOf(p); got != want {
			t.Fatalf("%s owned by %s, want %s", p, got, want)
		}
	}
}

func TestSameOriginGuardOnAppRoutes(t *testing.T) {
	domains := []Domain{{"platform", func(r app.Router, d *app.Deps) error {
		r.App.Post("/api/app/platform/ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
		return nil
	}}}
	h := newHandler(t, testDeps(t, map[string]string{"BETTER_AUTH_URL": "http://localhost:3000"}), domains)
	post := func(origin, action string) int {
		req := httptest.NewRequest("POST", "http://localhost:3000/api/app/platform/ping", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if action != "" {
			req.Header.Set("X-DingoDocs-Action", action)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if post("http://localhost:3000", "1") != 204 {
		t.Fatal("same origin + header allowed")
	}
	if post("https://evil.example", "1") != 403 {
		t.Fatal("foreign origin refused")
	}
	if post("http://localhost:3000", "") != 403 {
		t.Fatal("missing action header refused")
	}
}

// The /api/v1 routes take a session cookie too, so a browser elsewhere must
// not be able to use it, while API keys and scripts carry on working.
func TestCrossOriginCookieRequestsAreRefused(t *testing.T) {
	domains := []Domain{{"findings", func(r app.Router, d *app.Deps) error {
		r.Root.Post("/api/v1/findings", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
		return nil
	}}}
	d := testDeps(t, map[string]string{"BETTER_AUTH_URL": "http://localhost:3000"})
	h := newHandler(t, d, domains)
	cookie := d.Sessions.Names.SessionToken + "=anything"
	post := func(headers map[string]string) int {
		req := httptest.NewRequest("POST", "http://localhost:3000/api/v1/findings", nil)
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for name, c := range map[string]struct {
		headers map[string]string
		want    int
	}{
		"another site":            {map[string]string{"Cookie": cookie, "Origin": "https://evil.example"}, 403},
		"another port":            {map[string]string{"Cookie": cookie, "Origin": "http://localhost:9999"}, 403},
		"sandboxed frame":         {map[string]string{"Cookie": cookie, "Origin": "null"}, 403},
		"sibling, no origin":      {map[string]string{"Cookie": cookie, "Sec-Fetch-Site": "same-site"}, 403},
		"the app itself":          {map[string]string{"Cookie": cookie, "Origin": "http://localhost:3000"}, 204},
		"a form on the app":       {map[string]string{"Cookie": cookie, "Sec-Fetch-Site": "same-origin"}, 204},
		"a script with a cookie":  {map[string]string{"Cookie": cookie}, 204},
		"an API key from a page":  {map[string]string{"Cookie": cookie, "Authorization": "Bearer x", "Origin": "https://evil.example"}, 204},
		"no cookie, other origin": {map[string]string{"Origin": "https://evil.example"}, 204},
	} {
		if got := post(c.headers); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

func TestReadyAgainstDatabase(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	dir := t.TempDir()
	h := newHandler(t, testDeps(t, map[string]string{"LOCAL_STORAGE_ROOT": dir}), Domains)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/ready", nil))
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var body struct {
		Status, Database, Storage string
		Jobs                      map[string]int
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Status != "ready" || body.Database != "ok" || body.Storage != "ok" {
		t.Fatal(rec.Body.String())
	}
	for _, k := range []string{"queued", "running", "retrying", "deadLetter"} {
		if _, ok := body.Jobs[k]; !ok {
			t.Fatal("missing jobs." + k)
		}
	}
}

func TestRecovererReturns500InternalError(t *testing.T) {
	domains := []Domain{{"platform", func(r app.Router, d *app.Deps) error {
		r.App.Get("/api/app/platform/boom", func(http.ResponseWriter, *http.Request) { panic("secret stack detail") })
		r.App.Get("/api/app/platform/stream-boom", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial-stream"))
			panic("mid-stream failure")
		})
		return nil
	}}}
	h := newHandler(t, testDeps(t, nil), domains)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/app/platform/boom", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"code":"internal_error"`) || strings.Contains(rec.Body.String(), "secret stack detail") || strings.Contains(rec.Body.String(), `"panic"`) {
		t.Fatalf("unexpected panic response body: %s", rec.Body.String())
	}

	streamRec := httptest.NewRecorder()
	h.ServeHTTP(streamRec, httptest.NewRequest("GET", "/api/app/platform/stream-boom", nil))
	if streamRec.Code != http.StatusOK || streamRec.Body.String() != "partial-stream" {
		t.Fatalf("mid-stream panic must not overwrite status or append JSON, got %d %q", streamRec.Code, streamRec.Body.String())
	}
}

func TestReadyReturns503WhenLocalStorageBecomesReadOnly(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses POSIX read-only directory permissions")
	}
	dir := t.TempDir()
	h := newHandler(t, testDeps(t, map[string]string{"LOCAL_STORAGE_ROOT": dir}), Domains)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/ready", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"not_ready"`) {
		t.Fatalf("expected 503 not_ready on read-only storage, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestResolveSessionLimitsClampsAndLogsWarning(t *testing.T) {
	cfg, err := config.FromEnv(func(k string) string {
		switch k {
		case "SESSION_IDLE_MINUTES":
			return "180"
		case "SESSION_ABSOLUTE_HOURS":
			return "1"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	idle, abs, source, envOverride := resolveSessionLimits(context.Background(), cfg, nil)
	_ = w.Close()
	os.Stderr = origStderr
	logged, _ := io.ReadAll(r)
	_ = r.Close()

	if idle != time.Hour || abs != time.Hour || !envOverride || source != "configured" {
		t.Fatalf("resolveSessionLimits = (%v, %v, %q, %v), want (1h, 1h, configured, true)", idle, abs, source, envOverride)
	}
	if !strings.Contains(string(logged), `"event":"session.limits.clamped"`) || !strings.Contains(string(logged), `"level":"warn"`) {
		t.Fatalf("expected session.limits.clamped warn log, got %q", string(logged))
	}
}

// installation_settings exists but can't be read: nobody gets the short limits
// by accident, and the log says so.
func TestUnreadableSessionLimitsKeepTheLongOnes(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	idle, abs, source, envOverride := resolveSessionLimits(context.Background(), nil, db.New(pool))
	_ = w.Close()
	os.Stderr = origStderr
	logged, _ := io.ReadAll(r)
	if idle != 8*time.Hour || abs != 12*time.Hour || source != "legacy_preserved" || envOverride {
		t.Fatalf("limits = (%v, %v, %q, %v), want the earlier 8h and 12h", idle, abs, source, envOverride)
	}
	if !strings.Contains(string(logged), `"event":"session.limits.load_failed"`) || !strings.Contains(string(logged), "longer limits") {
		t.Fatalf("no clear warning: %q", logged)
	}
}
