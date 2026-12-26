package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dingodocs/internal/app"
	"dingodocs/internal/httpx"
)

// Next 16.5 auto-implement-methods.js / resolveHandler on an existing
// route.ts (main:src/app/api/v1/engagements/route.ts exports GET and POST).
func TestAPIMethodsMatchNext(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	for _, c := range []struct {
		method, path string
		want         int
		allow        string
	}{
		{"DELETE", "/api/v1/engagements", 405, ""},
		{"PUT", "/api/v1/engagements", 405, ""},
		{"PATCH", "/api/v1/engagements", 405, ""},
		{"POST", "/api/openapi", 405, ""},
		{"POST", "/api/health", 405, ""},
		{"DELETE", "/api/v1/findings/abc", 405, ""},
		{"TRACE", "/api/v1/engagements", 400, ""},
		{"FOO", "/api/v1/engagements", 400, ""},
		{"FOO", "/api/mcp", 400, ""},
		{"OPTIONS", "/api/openapi", 204, "GET, HEAD, OPTIONS"},
		{"OPTIONS", "/api/v1/clients", 204, "GET, HEAD, OPTIONS"},
		{"OPTIONS", "/api/v1/engagements", 204, "GET, HEAD, OPTIONS, POST"},
		{"OPTIONS", "/api/v1/findings/abc", 204, "GET, HEAD, OPTIONS, PATCH"},
		{"OPTIONS", "/api/scim/v2/Users/abc", 204, "DELETE, GET, HEAD, OPTIONS, PATCH"},
		{"OPTIONS", "/api/v1/evidence/abc/download", 204, "OPTIONS, POST"},
		{"OPTIONS", "/api/mcp", 204, "GET, HEAD, OPTIONS, POST"},
		{"PUT", "/api/mcp", 405, ""},
		{"OPTIONS", "/api/auth/get-session", 204, "GET, HEAD, OPTIONS, POST"},
		{"DELETE", "/api/auth/sign-in/email", 405, ""},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.want || rec.Body.Len() != 0 || rec.Header().Get("Allow") != c.allow {
			t.Errorf("%s %s = %d %q Allow=%q, want %d Allow=%q", c.method, c.path, rec.Code, rec.Body.String(), rec.Header().Get("Allow"), c.want, c.allow)
		}
	}
	// A path that exists for no method is still the JSON 404 envelope.
	for _, m := range []string{"GET", "DELETE", "OPTIONS", "HEAD"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/api/v1/nope", nil))
		if rec.Code != 404 || (m != "HEAD" && !strings.Contains(rec.Body.String(), `"code":"not_found"`)) {
			t.Errorf("%s /api/v1/nope = %d %s", m, rec.Code, rec.Body.String())
		}
	}
}

// HEAD on a route that exports only GET runs GET (Next reuses the handler;
// the server drops the body).
func TestHeadRunsGet(t *testing.T) {
	var gotMethod string
	h := newHandler(t, testDeps(t, nil), []Domain{{"platform", func(r app.Router, d *app.Deps) error {
		r.Root.Get("/api/search", func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			httpx.WriteJSON(w, 200, map[string]string{"ok": "yes"})
		})
		return nil
	}}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("HEAD", "/api/search", nil))
	if rec.Code != 200 || gotMethod != "HEAD" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("HEAD /api/search = %d method=%q %v", rec.Code, gotMethod, rec.Header())
	}
	for _, p := range []string{"/api/ready", "/api/openapi", "/api/v1/clients"} {
		rec := httptest.NewRecorder()
		full := newHandler(t, testDeps(t, nil), Domains)
		full.ServeHTTP(rec, httptest.NewRequest("HEAD", p, nil))
		if rec.Code == 404 || rec.Code == 405 {
			t.Errorf("HEAD %s = %d", p, rec.Code)
		}
	}
}

// next.config.ts leaves trailingSlash unset: Next redirects /:path+/ to
// /:path+ with 308 for every method (load-custom-routes.js,
// router-server.js).
func TestTrailingSlashRedirect(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	for _, c := range []struct{ method, path, dest string }{
		{"GET", "/api/v1/engagements/", "/api/v1/engagements"},
		{"POST", "/api/mcp/", "/api/mcp"},
		{"GET", "/api/v1/engagements/?page=2", "/api/v1/engagements?page=2"},
		{"GET", "/dashboard/", "/dashboard"},
		{"POST", "/api/auth/sign-in/email/", "/api/auth/sign-in/email"},
		// Repeated slashes first, then (next request) the trailing slash.
		{"GET", "/api/scim/v2/Users//", "/api/scim/v2/Users/"},
		{"GET", "/api//v1/engagements?x=1", "/api/v1/engagements?x=1"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != 308 || rec.Header().Get("Location") != c.dest || rec.Header().Get("Refresh") != "0;url="+c.dest || rec.Body.String() != c.dest {
			t.Errorf("%s %s = %d %v %q", c.method, c.path, rec.Code, rec.Header(), rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("HEAD", "/dashboard/", nil))
	if rec.Code != 308 || rec.Header().Get("Location") != "/dashboard" || rec.Body.Len() != 0 {
		t.Fatalf("HEAD /dashboard/ = %d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code == 308 {
		t.Fatal("/ must not redirect")
	}
}

// Without a proxy, Next set x-forwarded-for to the socket peer
// (base-server.js `??= socket.remoteAddress`); a proxy-set header wins.
func TestForwardedForDefaultsToPeer(t *testing.T) {
	var seen []string
	h := newHandler(t, testDeps(t, nil), []Domain{{"platform", func(r app.Router, d *app.Deps) error {
		r.Root.Get("/api/search", func(w http.ResponseWriter, r *http.Request) {
			seen = append(seen, httpx.ClientIP(r))
		})
		return nil
	}}})
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.9:51234", "", "203.0.113.9"},
		{"[2001:db8::7]:443", "", "2001:db8::7"},
		{"203.0.113.9:51234", "198.51.100.1", "198.51.100.1"},
	} {
		req := httptest.NewRequest("GET", "/api/search", nil)
		req.RemoteAddr = c.remote
		if c.xff != "" {
			req.Header.Set("X-Forwarded-For", c.xff)
		}
		seen = nil
		h.ServeHTTP(httptest.NewRecorder(), req)
		if len(seen) != 1 || seen[0] != c.want {
			t.Errorf("remote %s xff %q: ClientIP = %v, want %s", c.remote, c.xff, seen, c.want)
		}
	}
}
