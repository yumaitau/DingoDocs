package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"dingodocs/internal/apperr"
)

func decode(t *testing.T, body string) map[string]any {
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Mirrors apiError() in src/lib/api/responses.ts.
func TestWriteErrorEnvelope(t *testing.T) {
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{apperr.Validation(), 400, "validation_error"},
		{apperr.InvalidJSON(), 400, "invalid_json"},
		{apperr.PayloadTooLarge(10), 413, "payload_too_large"},
		{apperr.Unauthenticated(), 401, "authentication_required"},
		{apperr.APIAuth("API key is invalid or expired", 0, ""), 401, "invalid_api_key"},
		{apperr.APIAuth("x", 403, "insufficient_scope"), 403, "insufficient_scope"},
		{apperr.MFARequired(), 403, "mfa_required"},
		{apperr.PermissionDenied("data:export", "nope"), 403, "permission_denied"},
		{apperr.EngagementAccess(), 404, "not_found"},
		{apperr.Conflict("busy"), 409, "conflict"},
		{apperr.Domain("Choose another status"), 422, "action_failed"},
		{fmt.Errorf("wrapped: %w", &apperr.Error{Status: 500, Code: "internal_error", Message: "Not on this engagement", Name: "FindingScopeError"}), 422, "action_failed"},
		{apperr.ServerFault("secret storage detail"), 500, "internal_error"},
		{apperr.Domain("secret wrapped detail").WithCause(&pgconn.PgError{Code: "23505"}), 500, "internal_error"},
		{errors.New("secret sql detail"), 500, "internal_error"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/api/v1/x", nil)
		req.Header.Set("X-Request-Id", "rid")
		rec := httptest.NewRecorder()
		WriteError(rec, req, c.err)
		body := decode(t, rec.Body.String())
		e := body["error"].(map[string]any)
		if rec.Code != c.status || e["code"] != c.code || body["requestId"] != "rid" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%v => %d cc=%q %s", c.err, rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
		}
		if c.status == 500 && strings.Contains(rec.Body.String(), "secret") {
			t.Fatal("500 must not leak the message")
		}
		if c.code == "invalid_api_key" && rec.Header().Get("WWW-Authenticate") != `Bearer realm="DingoDocs API"` {
			t.Fatal("missing WWW-Authenticate")
		}
	}
	rec := httptest.NewRecorder()
	WriteError(rec, httptest.NewRequest("GET", "/", nil), apperr.Validation(apperr.Issue{Code: "custom", Path: []any{"name"}, Message: "Required"}))
	if !strings.Contains(rec.Body.String(), `"details":[{"code":"custom","path":["name"],"message":"Required"}]`) {
		t.Fatal(rec.Body.String())
	}
}

func TestDecodeJSONLimits(t *testing.T) {
	var v map[string]any
	if err := DecodeJSON(httptest.NewRequest("POST", "/", strings.NewReader("")), 100, &v); err == nil || err.(*apperr.Error).Code != "invalid_json" {
		t.Fatal("empty body is invalid_json")
	}
	if err := DecodeJSON(httptest.NewRequest("POST", "/", strings.NewReader(`{"a":"`+strings.Repeat("x", 200)+`"}`)), 100, &v); err == nil || err.(*apperr.Error).Code != "payload_too_large" {
		t.Fatal("too large")
	}
	if err := DecodeOptionalJSON(httptest.NewRequest("POST", "/", strings.NewReader("  ")), 100, &v); err != nil {
		t.Fatal("optional empty is {}")
	}

	// ReadBody must fail fast on r.ContentLength > limit without touching r.Body.
	var bodyRead bool
	req := httptest.NewRequest("POST", "/", errOnRead{onRead: func() { bodyRead = true }})
	req.ContentLength = 250
	if _, err := ReadBody(req, 100); err == nil || err.(*apperr.Error).Code != "payload_too_large" {
		t.Fatalf("expected payload_too_large on ContentLength > limit, got %v", err)
	}
	if bodyRead {
		t.Fatal("ReadBody read from r.Body despite r.ContentLength exceeding limit")
	}
}

type errOnRead struct{ onRead func() }

func (e errOnRead) Read([]byte) (int, error) {
	if e.onRead != nil {
		e.onRead()
	}
	return 0, errors.New("unexpected read")
}

func TestWriteErrorClientGoneIsNotLogged(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("GET", "/api/app/session", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	WriteError(w, r, fmt.Errorf("query: %w", context.Canceled))
	if w.Code != 499 || w.Body.Len() != 0 {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	// A cancellation while the client is still connected is a real error.
	w = httptest.NewRecorder()
	WriteError(w, httptest.NewRequest("GET", "/x", nil), context.Canceled)
	if w.Code != 500 {
		t.Fatalf("live request: %d", w.Code)
	}
}

func TestSameOriginCSRFGuard(t *testing.T) {
	okHandler := SameOrigin([]string{"https://trusted.example.test"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	// Safe methods pass without CSRF headers.
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, httptest.NewRequest(method, "http://app.test/api/app/x", nil))
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s unexpectedly blocked: %d", method, rec.Code)
		}
	}

	cases := []struct {
		name    string
		origin  string
		sfs     string
		proto   string
		action  string
		allowed bool
	}{
		{"same origin with action header", "http://app.test", "", "", "1", true},
		{"same origin missing action header", "http://app.test", "", "", "", false},
		{"https via proxy header", "https://app.test", "", "https", "1", true},
		{"https via chained proxy header", "https://app.test", "", "https, http", "1", true},
		{"http client behind https hop rejected", "https://app.test", "", "http, https", "1", false},
		{"explicitly trusted origin", "https://trusted.example.test", "", "", "1", true},
		{"cross-site origin blocked", "https://evil.example.test", "", "", "1", false},
		{"null opaque origin blocked", "null", "", "", "1", false},
		{"no origin with sec-fetch-site same-origin", "", "same-origin", "", "1", true},
		{"no origin with sec-fetch-site cross-site", "", "cross-site", "", "1", false},
		{"no origin and no sec-fetch-site", "", "", "", "1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "http://app.test/api/app/x", nil)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.sfs != "" {
				req.Header.Set("Sec-Fetch-Site", tc.sfs)
			}
			if tc.proto != "" {
				req.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			if tc.action != "" {
				req.Header.Set(ActionHeader, tc.action)
			}
			rec := httptest.NewRecorder()
			okHandler.ServeHTTP(rec, req)
			if tc.allowed && rec.Code != http.StatusNoContent {
				t.Fatalf("expected allowed, got %d %s", rec.Code, rec.Body.String())
			}
			if !tc.allowed && (rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"csrf_failed"`)) {
				t.Fatalf("expected 403 csrf_failed, got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSecurityHeadersAndPreviewCSP(t *testing.T) {
	noop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })

	prod := SecurityHeaders(false)(noop)
	rec := httptest.NewRecorder()
	prod.ServeHTTP(rec, httptest.NewRequest("GET", "/dashboard", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing baseline headers: %v", rec.Header())
	}
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-eval") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("unexpected prod CSP: %s", csp)
	}

	dev := SecurityHeaders(true)(noop)
	rec = httptest.NewRecorder()
	dev.ServeHTTP(rec, httptest.NewRequest("GET", "/dashboard", nil))
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "'unsafe-eval'") {
		t.Fatalf("dev CSP missing unsafe-eval: %s", rec.Header().Get("Content-Security-Policy"))
	}

	rec = httptest.NewRecorder()
	prod.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/evidence/1111/preview", nil))
	if rec.Header().Get("Content-Security-Policy") != CSPEvidencePreview {
		t.Fatalf("evidence preview CSP mismatch: %s", rec.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(CSPEvidencePreview, "sandbox") {
		t.Fatalf("evidence preview CSP must include sandbox directive: %s", CSPEvidencePreview)
	}

	for _, path := range []string{"/api/v1/reports/1111/preview", "/api/portal/reports/1111/preview"} {
		rec = httptest.NewRecorder()
		prod.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Header().Get("Content-Security-Policy") != CSPReportPreview {
			t.Fatalf("%s CSP mismatch: %s", path, rec.Header().Get("Content-Security-Policy"))
		}
	}
}

func TestForwardedForAndClientIP(t *testing.T) {
	var seen string
	h := ForwardedFor(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = ClientIP(r)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.10:54321"
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "203.0.113.10" {
		t.Fatalf("ipv4: got %q", seen)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "[fe80::1%en0]:8443"
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "fe80::1" {
		t.Fatalf("ipv6 zone: got %q", seen)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.2, 10.0.0.1")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "198.51.100.2" {
		t.Fatalf("existing xff: got %q", seen)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "[2001:db8::5], 10.0.0.1")
	if got := ClientIP(req); got != "2001:db8::5" {
		t.Fatalf("bracketed ipv6 xff: got %q", got)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "spoofed-not-an-ip\r\ninjected, 10.0.0.1")
	if got := ClientIP(req); got != "" {
		t.Fatalf("non-IP xff must return empty, got %q", got)
	}
}

func TestWriteActionErrorRedactsDatabaseErrors(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/app/x", nil)
	req.Header.Set("X-Request-Id", "act-1")

	// Domain error preserves user-facing message at 422 action_failed and sets no-store.
	rec := httptest.NewRecorder()
	WriteActionError(rec, req, apperr.Domain("Finding title is required"), "Fallback")
	if rec.Code != 422 || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"action_failed"`) || !strings.Contains(rec.Body.String(), "Finding title is required") {
		t.Fatalf("domain action error: %d cc=%q %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	// Pre-existing Cache-Control header (e.g. private, no-store) is preserved.
	recPreset := httptest.NewRecorder()
	recPreset.Header().Set("Cache-Control", "private, no-store")
	WriteError(recPreset, req, apperr.Unauthenticated())
	if recPreset.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("preset Cache-Control overwritten: %q", recPreset.Header().Get("Cache-Control"))
	}

	// Database errors (direct or wrapped) collapse to fallback without leaking SQL details.
	pgErr := &pgconn.PgError{Code: "23505", Message: "duplicate key value violates unique constraint secret_idx"}
	for _, err := range []error{pgErr, apperr.Domain("raw sql").WithCause(pgErr)} {
		rec = httptest.NewRecorder()
		WriteActionError(rec, req, err, "Could not save record")
		if rec.Code != 422 || !strings.Contains(rec.Body.String(), "Could not save record") || strings.Contains(rec.Body.String(), "secret_idx") {
			t.Fatalf("db error leaked: %d %s", rec.Code, rec.Body.String())
		}
	}

	// 4xx application errors keep their original status/code.
	rec = httptest.NewRecorder()
	WriteActionError(rec, req, apperr.NotFound("Missing item"), "Fallback")
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), `"not_found"`) {
		t.Fatalf("4xx passthrough: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDecodeJSONInvalidUTF8AndContentLengthGuard(t *testing.T) {
	var v map[string]any
	req := httptest.NewRequest("POST", "/", strings.NewReader("{\"a\":\"\xff\xfe\"}"))
	if err := DecodeJSON(req, 100, &v); err == nil || err.(*apperr.Error).Code != "invalid_json" {
		t.Fatalf("invalid utf8: %v", err)
	}
	req = httptest.NewRequest("POST", "/", strings.NewReader(`{"a":"ok"}`))
	req.Header.Set("Content-Length", "9999")
	if err := DecodeJSON(req, 100, &v); err == nil || err.(*apperr.Error).Code != "payload_too_large" {
		t.Fatalf("declared content-length: %v", err)
	}
}

func TestRequestIDMiddlewareSanitisation(t *testing.T) {
	var seenID, seenIncoming string
	h := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenID = RequestID(r)
		seenIncoming = IncomingRequestID(r)
		w.WriteHeader(http.StatusNoContent)
	}))

	// Valid ID is preserved and echoed.
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set(RequestIDHeader, "trace-abc_123.4")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if seenID != "trace-abc_123.4" || seenIncoming != "trace-abc_123.4" || rec.Header().Get(RequestIDHeader) != "trace-abc_123.4" {
		t.Fatalf("valid id mismatch: %q %q %q", seenID, seenIncoming, rec.Header().Get(RequestIDHeader))
	}

	// Control chars, whitespace, or oversized IDs fall back to a generated UUID.
	for _, bad := range []string{"bad id", "line1\nline2", strings.Repeat("a", 129)} {
		req = httptest.NewRequest("GET", "/", nil)
		req.Header.Set(RequestIDHeader, bad)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if seenIncoming != "" || seenID == bad || len(seenID) != 36 {
			t.Fatalf("bad id %q not replaced: id=%q incoming=%q", bad, seenID, seenIncoming)
		}
	}
}

func TestReadBodyNegativeLimitAndSameOriginSchemeFilter(t *testing.T) {
	if _, err := ReadBody(httptest.NewRequest("POST", "/", strings.NewReader("a")), -5); err == nil {
		t.Fatal("negative limit must reject non-empty body")
	}
	if b, err := ReadBody(httptest.NewRequest("POST", "/", strings.NewReader("")), -5); err != nil || len(b) != 0 {
		t.Fatalf("empty body with negative limit: %q %v", b, err)
	}

	guarded := SameOrigin([]string{"javascript://evil.test", "ftp://files.test", "https://trusted.test"})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, origin := range []string{"javascript://evil.test", "ftp://files.test"} {
		req := httptest.NewRequest("POST", "http://app.test/api/app/x", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set(ActionHeader, "1")
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("non-HTTP origin %q allowed: %d", origin, rec.Code)
		}
	}
}

func TestSameOriginCanonicalAndHostGuards(t *testing.T) {
	okHandler := SameOrigin([]string{"https://trusted.example.test:443/"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	cases := []struct {
		name    string
		host    string
		origin  string
		proto   string
		allowed bool
	}{
		{"empty host with bare scheme origin blocked", "", "http://", "", false},
		{"empty host with host origin blocked", "", "http://app.test", "", false},
		{"origin with path blocked", "app.test", "http://app.test/evil", "", false},
		{"origin with query blocked", "app.test", "http://app.test?a=1", "", false},
		{"origin with fragment blocked", "app.test", "http://app.test#x", "", false},
		{"origin with userinfo blocked", "app.test", "http://user@app.test", "", false},
		{"http host default port normalised", "app.test:80", "http://app.test", "", true},
		{"http origin default port normalised", "app.test", "http://app.test:80", "", true},
		{"https host default port normalised", "app.test:443", "https://app.test", "https", true},
		{"https origin default port normalised", "app.test", "https://app.test:443", "https", true},
		{"non-default port mismatch blocked", "app.test:8080", "http://app.test", "", false},
		{"allowed list default port normalised", "app.test", "https://trusted.example.test", "", true},
		{"ipv6 host and port matched", "[::1]:3000", "http://[::1]:3000", "", true},
		{"host with smuggled path rejected", "app.test/evil", "http://app.test", "", false},
		{"host with userinfo rejected", "evil@app.test", "http://app.test", "", false},
		{"host with backslash rejected", `app.test\evil`, "http://app.test", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "http://app.test/api/app/x", nil)
			req.Host = tc.host
			req.Header.Set("Origin", tc.origin)
			if tc.proto != "" {
				req.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			req.Header.Set(ActionHeader, "1")
			rec := httptest.NewRecorder()
			okHandler.ServeHTTP(rec, req)
			if tc.allowed && rec.Code != http.StatusNoContent {
				t.Fatalf("expected allowed, got %d %s", rec.Code, rec.Body.String())
			}
			if !tc.allowed && (rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"csrf_failed"`)) {
				t.Fatalf("expected 403 csrf_failed, got %d %s", rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("rejects duplicate Origin and duplicate Action headers", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://app.test/api/app/x", nil)
		req.Host = "app.test"
		req.Header.Add("Origin", "http://app.test")
		req.Header.Add("Origin", "https://evil.test")
		req.Header.Set(ActionHeader, "1")
		rec := httptest.NewRecorder()
		okHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("duplicate Origin allowed: %d", rec.Code)
		}

		req2 := httptest.NewRequest("POST", "http://app.test/api/app/x", nil)
		req2.Host = "app.test"
		req2.Header.Set("Origin", "http://app.test")
		req2.Header.Add(ActionHeader, "1")
		req2.Header.Add(ActionHeader, "0")
		rec2 := httptest.NewRecorder()
		okHandler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("duplicate Action header allowed: %d", rec2.Code)
		}
	})
}
