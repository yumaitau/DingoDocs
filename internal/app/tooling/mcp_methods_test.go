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
// method. The redirect is server-wide (internal/server/nextroutes.go).
func TestMCPTrailingSlashRedirect(t *testing.T) {
	h := fullServer(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/mcp/", strings.NewReader(`{}`)))
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "/api/mcp" ||
		rec.Header().Get("Refresh") != "0;url=/api/mcp" || rec.Body.String() != "/api/mcp" {
		t.Fatalf("POST /api/mcp/ = %d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
}
