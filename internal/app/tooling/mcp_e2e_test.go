package tooling_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"dingodocs/internal/app/tooling/seed"
	"dingodocs/internal/app/tooling/testdb"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/server"
)

// End-to-end /api/mcp through the real server assembly (all domains
// registered, real API-key authentication against TEST_DATABASE_URL, real
// loopback forwarding to /api/v1 on the listening port).
func TestMCPEndToEndAgainstDatabase(t *testing.T) {
	pool, url := testdb.Open(t)
	ctx := context.Background()
	database := db.New(pool)
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}

	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	token := "dd_pat_" + hex.EncodeToString(raw)
	var keyID string
	if err := pool.QueryRow(ctx, `insert into api_keys (organisation_id, name, kind, user_id, key_prefix, key_hash, scopes, created_by)
values ($1, 'tooling e2e', 'personal', $2, $3, $4, $5, $2) returning id`,
		seed.OrganisationID, seed.UserID, token[:12], authz.TokenHash(token), []string{"engagements:read"}).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from api_keys where id = $1`, keyID) })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	env := map[string]string{"DATABASE_URL": url, "PORT": port}
	cfg, err := config.FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	deps := server.NewDeps(ctx, cfg, database)
	if err := server.Provide(deps); err != nil {
		t.Fatal(err)
	}
	handler, err := server.New(deps, server.Domains)
	if err != nil {
		t.Fatal(err)
	}
	// Observe what the MCP route forwards to /api/v1 on this listener
	// (rewrite/findings reads X-DingoDocs-Source for sourceProvenance).
	type forwarded struct{ method, path, auth, source string }
	var mu sync.Mutex
	var seen []forwarded
	observed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			mu.Lock()
			seen = append(seen, forwarded{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("X-DingoDocs-Source")})
			mu.Unlock()
		}
		handler.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: observed}
	go func() { _ = srv.Serve(listener) }()
	defer srv.Close()
	base := "http://" + listener.Addr().String()

	call := func(auth, body string) (int, string) {
		req, _ := http.NewRequest("POST", base+"/api/mcp", strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	if code, body := call("", `{}`); code != 401 || !strings.Contains(body, `"invalid_api_key"`) {
		t.Fatalf("no key: %d %s", code, body)
	}
	if code, body := call("Bearer dd_pat_unknownunknownunknownunknown", `{}`); code != 401 || !strings.Contains(body, "API key is invalid or expired") {
		t.Fatalf("bad key: %d %s", code, body)
	}
	code, body := call("Bearer "+token, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if code != 200 || !strings.Contains(body, `"name":"list_engagements"`) || strings.Contains(body, `"ingest_scanner_results"`) {
		t.Fatalf("tools/list: %d %s", code, body)
	}
	code, body = call("Bearer "+token, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_finding_write_up","arguments":{}}}`)
	if code != 200 || !strings.Contains(body, `API key does not grant findings:write`) {
		t.Fatalf("scope: %d %s", code, body)
	}
	// list_engagements forwards to GET /api/v1/engagements on the loopback
	// listener with the same bearer. Until the engagements domain ports that
	// route the JSON 404 envelope comes back as a tool error; once it exists
	// the call succeeds. Either way the request must have reached /api/v1.
	code, body = call("Bearer "+token, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_engagements","arguments":{}}}`)
	if code != 200 {
		t.Fatalf("list_engagements: %d %s", code, body)
	}
	if !strings.Contains(body, `"isError":false`) && !strings.Contains(body, `"text":"Not found"`) {
		t.Fatalf("list_engagements unexpected: %s", body)
	}
	mu.Lock()
	got := append([]forwarded(nil), seen...)
	mu.Unlock()
	if len(got) != 1 || got[0] != (forwarded{"GET", "/api/v1/engagements?pageSize=100", "Bearer " + token, "mcp"}) {
		t.Fatalf("forwarded requests = %+v, want one GET /api/v1/engagements?pageSize=100 with the caller's bearer and X-DingoDocs-Source: mcp", got)
	}
	var lastUsed *string
	if err := pool.QueryRow(ctx, `select last_used_at::text from api_keys where id = $1`, keyID).Scan(&lastUsed); err != nil || lastUsed == nil {
		t.Fatalf("api key last_used_at not updated: %v", err)
	}
	if code, _ := call("Bearer "+token, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 {
		t.Fatalf("notification: %d", code)
	}
}
