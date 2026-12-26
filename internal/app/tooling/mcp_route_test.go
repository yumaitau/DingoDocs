package tooling

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app/tooling/jsonv"
	"dingodocs/internal/app/tooling/mcp"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

// Ports src/app/api/mcp/route.test.ts plus the GET/202/auth behaviour of
// route.ts.

const testToken = "dd_pat_abcdefghijklmnopqrstuvwxyz0123456789"

type countingAPI struct {
	mcp.API
	ingests int
}

func (c *countingAPI) IngestScannerResults(context.Context, *jsonv.Object, string) (any, error) {
	c.ingests++
	return jsonv.NewObject("ok", true), nil
}

func newTestRouter(h *mcpHandler) http.Handler {
	r := chi.NewRouter()
	r.Use(httpx.RequestIDMiddleware)
	r.Get("/api/mcp", mcpGet)
	r.Options("/api/mcp", mcpOptions)
	r.Post("/api/mcp", h.post)
	return r
}

func envelope(content string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ingest_scanner_results","arguments":{"engagementId":"00000000-0000-4000-8000-000000000001","adapter":"json","content":` + jsonv.QuoteString(content) + `}}}`
}

func post(t *testing.T, h http.Handler, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func stubHandler(api mcp.API, scopes []string) *mcpHandler {
	return &mcpHandler{
		authenticate: func(r *http.Request) (authz.Actor, error) {
			if authz.BearerToken(r) == "" {
				return authz.Actor{}, apperr.APIAuth("Bearer API key is required", 401, "")
			}
			return authz.Actor{OrganisationID: "org", APIKeyID: "key", Scopes: scopes}, nil
		},
		api: func(*http.Request, string) mcp.API { return api },
	}
}

func TestLargestScannerSourceFitsAfterJSONEscaping(t *testing.T) {
	// Quotes and backslashes escape to two bytes each.
	worst := envelope(strings.Repeat(`"`, maxScannerImportBytes))
	if len(worst) > ScannerImportEnvelopeBytes {
		t.Fatalf("worst-case envelope %d > cap %d", len(worst), ScannerImportEnvelopeBytes)
	}
}

func TestAccepts1Point2MBScannerEnvelope(t *testing.T) {
	api := &countingAPI{}
	body := envelope(strings.Repeat("x", 1_200_000))
	if len(body) <= 1_048_576 {
		t.Fatal("body must exceed the default 1 MiB JSON limit")
	}
	rec := post(t, newTestRouter(stubHandler(api, []string{"imports:write"})), body, nil)
	if rec.Code != 200 || api.ingests != 1 {
		t.Fatalf("status %d ingests %d body %s", rec.Code, api.ingests, rec.Body.String())
	}
}

func TestReturns413ForEnvelopeOverCap(t *testing.T) {
	api := &countingAPI{}
	rec := post(t, newTestRouter(stubHandler(api, []string{"imports:write"})), envelope(strings.Repeat("x", ScannerImportEnvelopeBytes)), nil)
	if rec.Code != 413 {
		t.Fatalf("status %d", rec.Code)
	}
	var body struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != "payload_too_large" || api.ingests != 0 {
		t.Fatalf("body %s ingests %d", rec.Body.String(), api.ingests)
	}
}

func TestMCPInfoAndOptions(t *testing.T) {
	h := newTestRouter(stubHandler(&countingAPI{}, nil))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/mcp", nil))
	want := `{"name":"dingodocs","version":"0.1.0","transport":"jsonrpc","protocolVersion":"2024-11-05","endpoint":"/api/mcp","authentication":"Bearer dd_pat_ or dd_svc_ API key"}`
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("GET %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("OPTIONS", "/api/mcp", nil))
	if rec.Code != 204 || rec.Header().Get("Allow") != "GET, HEAD, OPTIONS, POST" {
		t.Fatalf("OPTIONS %d %v", rec.Code, rec.Header())
	}
}

func TestMCPPostEnvelopes(t *testing.T) {
	h := newTestRouter(stubHandler(&countingAPI{}, []string{"engagements:read"}))
	// Notification -> 202 with no body.
	rec := post(t, h, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if rec.Code != 202 || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("notification %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
	}
	// An invalid envelope without an id still gets 202 (isJsonRpcNotification).
	rec = post(t, h, `{"jsonrpc":"1.0","method":"x"}`, nil)
	if rec.Code != 202 {
		t.Fatalf("invalid notification %d", rec.Code)
	}
	rec = post(t, h, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil)
	if rec.Code != 200 || rec.Body.String() != `{"jsonrpc":"2.0","id":1,"result":{}}` || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("ping %d %s %q", rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
	}
	rec = post(t, h, `{not json`, map[string]string{"X-Request-Id": "req-1"})
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"code":"invalid_json"`) || !strings.Contains(rec.Body.String(), `"requestId":"req-1"`) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid json %d %s Cache-Control=%q", rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
	}
	rec = post(t, h, ``, nil)
	if rec.Code != 400 {
		t.Fatalf("empty body %d", rec.Code)
	}
	rec = post(t, h, "\xff", nil)
	if rec.Code != 400 {
		t.Fatalf("invalid utf-8 %d", rec.Code)
	}
	rec = post(t, h, `null`, nil)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"internal_error"`) {
		t.Fatalf("null body %d %s", rec.Code, rec.Body.String())
	}
	// Missing bearer -> 401 + WWW-Authenticate, before the body is read.
	req := httptest.NewRequest("POST", "/api/mcp", strings.NewReader(`{}`))
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)
	if out.Code != 401 || out.Header().Get("WWW-Authenticate") != `Bearer realm="DingoDocs API"` || out.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("no bearer %d %v", out.Code, out.Header())
	}
	// Defensive: even if authenticate succeeds without a Bearer header, post returns 401 instead of 500.
	permissive := newTestRouter(&mcpHandler{
		authenticate: func(*http.Request) (authz.Actor, error) {
			return authz.Actor{OrganisationID: "org", APIKeyID: "key"}, nil
		},
		api: func(*http.Request, string) mcp.API { return &countingAPI{} },
	})
	out = httptest.NewRecorder()
	permissive.ServeHTTP(out, httptest.NewRequest("POST", "/api/mcp", strings.NewReader(`{}`)))
	if out.Code != 401 || out.Header().Get("WWW-Authenticate") != `Bearer realm="DingoDocs API"` {
		t.Fatalf("missing bearer after auth %d %v", out.Code, out.Header())
	}
}

func TestLoopbackAPIIgnoresHostHeader(t *testing.T) {
	req := httptest.NewRequest("POST", "http://attacker.example/api/mcp", nil)
	c := loopbackAPI("3107")(req, testToken).(*mcp.Client)
	if c.BaseURL != "http://127.0.0.1:3107" || c.APIKey != testToken {
		t.Fatalf("client %s", c.BaseURL)
	}
	req = httptest.NewRequest("POST", "http://localhost:4123/api/mcp", nil)
	if c := loopbackAPI("3000")(req, testToken).(*mcp.Client); c.BaseURL != "http://127.0.0.1:4123" {
		t.Fatalf("loopback port not preserved: %s", c.BaseURL)
	}
}

// Behind a real listener the forward target is the port the request
// arrived on; a client-supplied `Host: localhost:<port>` cannot redirect
// the bearer to another loopback service.
func TestLoopbackAPIUsesListenerPortNotHost(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = loopbackAPI("3000")(r, testToken).(*mcp.Client).BaseURL
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for _, host := range []string{"localhost:1", "127.0.0.1:5432", "attacker.example", ""} {
		req, _ := http.NewRequest("POST", srv.URL+"/api/mcp", nil)
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if got != "http://127.0.0.1:"+port {
			t.Fatalf("Host %q forwarded to %s, want listener port %s", host, got, port)
		}
	}
}
