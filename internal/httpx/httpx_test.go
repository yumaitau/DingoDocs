package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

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
		{errors.New("secret sql detail"), 500, "internal_error"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/api/v1/x", nil)
		req.Header.Set("X-Request-Id", "rid")
		rec := httptest.NewRecorder()
		WriteError(rec, req, c.err)
		body := decode(t, rec.Body.String())
		e := body["error"].(map[string]any)
		if rec.Code != c.status || e["code"] != c.code || body["requestId"] != "rid" {
			t.Fatalf("%v => %d %s", c.err, rec.Code, rec.Body.String())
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
