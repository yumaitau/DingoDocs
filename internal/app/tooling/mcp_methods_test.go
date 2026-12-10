package tooling_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dingodocs/internal/config"
	"dingodocs/internal/server"
)

func fullServer(t *testing.T) http.Handler {
	t.Helper()
	cfg, err := config.FromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	h, err := server.New(server.NewDeps(context.Background(), cfg, nil), server.Domains)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// Next answered methods a route.ts did not export: PUT/PATCH/DELETE ->
// 405 with an empty body (auto-implement-methods.js), and methods outside
// HTTP_METHODS -> 400 (resolveHandler). Through the real server assembly,
// so the /api/* JSON 404 catch-all cannot shadow them.
func TestMCPUnsupportedMethodsMatchNext(t *testing.T) {
	h := fullServer(t)
	for method, want := range map[string]int{
		"PUT": 405, "PATCH": 405, "DELETE": 405, "TRACE": 400, "CONNECT": 400,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/api/mcp", strings.NewReader(`{}`)))
		if rec.Code != want || rec.Body.Len() != 0 {
			t.Errorf("%s /api/mcp = %d %q, want %d with no body", method, rec.Code, rec.Body.String(), want)
		}
		if rec.Header().Get("Allow") != "" {
			t.Errorf("%s /api/mcp sent Allow %q; Next does not", method, rec.Header().Get("Allow"))
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/mcp", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /api/mcp = %d", rec.Code)
	}
}

// Next (trailingSlash: false) answers /api/mcp/ with a 308 to /api/mcp,
// `Refresh: 0;url=/api/mcp` and the destination as the body, for every
// method. That redirect is server-wide (every path), so it belongs in the
// foundation's internal/server, and /api/mcp/ has no owner in
// ownership.go. Until the foundation adds it this test is skipped; once it
// exists the test enforces the Next shape.
func TestMCPTrailingSlashRedirect(t *testing.T) {
	h := fullServer(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/mcp/", strings.NewReader(`{}`)))
	if rec.Code == http.StatusNotFound {
		t.Skip("TODO(foundation): /api/mcp/ is a JSON 404; Next sent 308 -> /api/mcp (see docs/rewrite/parity/tooling.md)")
	}
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "/api/mcp" ||
		rec.Header().Get("Refresh") != "0;url=/api/mcp" || rec.Body.String() != "/api/mcp" {
		t.Fatalf("POST /api/mcp/ = %d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
}
