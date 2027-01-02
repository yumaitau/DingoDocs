package tooling_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app/tooling/mcp"
	"dingodocs/internal/app/tooling/seed"
	"dingodocs/internal/app/tooling/testdb"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/server"
)

// seedOwnerKey creates a personal API key for the seeded organisation owner.
func seedOwnerKey(t *testing.T, pool *pgxpool.Pool, scopes ...string) (token, id string) {
	t.Helper()
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	token = "dd_pat_" + hex.EncodeToString(raw)
	if err := pool.QueryRow(context.Background(), `insert into api_keys (organisation_id, name, kind, user_id, key_prefix, key_hash, scopes, created_by)
values ($1, 'tooling e2e', 'personal', $2, $3, $4, $5, $2) returning id`,
		seed.OrganisationID, seed.UserID, token[:12], authz.TokenHash(token), scopes).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from api_keys where id = $1`, id) })
	return token, id
}

// serveMCP runs the real server on a loopback port and returns its origin.
// observe sees every request, including the ones MCP forwards to /api/v1.
func serveMCP(t *testing.T, database *db.DB, url string, observe func(*http.Request)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	env := map[string]string{"DATABASE_URL": url, "PORT": port, "LOCAL_STORAGE_ROOT": t.TempDir()}
	cfg, err := config.FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	deps := server.NewDeps(context.Background(), cfg, database)
	if err := server.Provide(deps); err != nil {
		t.Fatal(err)
	}
	handler, err := server.New(deps, server.Domains)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observe(r)
		handler.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + listener.Addr().String()
}

func postMCP(t *testing.T, base, auth, body string) (int, string) {
	t.Helper()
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

	token, keyID := seedOwnerKey(t, pool, "engagements:read")
	// Observe what the MCP route forwards to /api/v1 on this listener
	// (rewrite/findings reads X-DingoDocs-Source for sourceProvenance).
	type forwarded struct{ method, path, auth, source string }
	var mu sync.Mutex
	var seen []forwarded
	base := serveMCP(t, database, url, func(r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			mu.Lock()
			seen = append(seen, forwarded{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("X-DingoDocs-Source")})
			mu.Unlock()
		}
	})

	call := func(auth, body string) (int, string) { return postMCP(t, base, auth, body) }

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

	// Full-scope personal key receives the complete 31-tool catalog in order
	// (including update_engagement and update_task), matching container-smoke.mjs.
	fullToken, _ := seedOwnerKey(t, pool,
		"engagements:read", "engagements:write", "clients:read",
		"findings:read", "findings:write", "reports:read",
		"tasks:read", "tasks:write", "evidence:write",
		"notes:write", "imports:write", "webhooks:manage", "notifications:manage",
	)
	code, body = call("Bearer "+fullToken, `{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}`)
	if code != 200 {
		t.Fatalf("full tools/list: %d %s", code, body)
	}
	var listed struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &listed); err != nil {
		t.Fatalf("decode full tools/list: %v (%s)", err, body)
	}
	if len(listed.Result.Tools) != len(mcp.Tools) {
		t.Fatalf("full tools/list returned %d tools, want %d", len(listed.Result.Tools), len(mcp.Tools))
	}
	for i, want := range mcp.Tools {
		if got := listed.Result.Tools[i].Name; got != want.Name {
			t.Fatalf("full tools/list[%d] = %q, want %q", i, got, want.Name)
		}
	}
}

// An agent creates a task, progresses it and clears a field over HTTP MCP,
// against the real /api/v1 handlers.
func TestMCPUpdatesTasksAgainstDatabase(t *testing.T) {
	pool, url := testdb.Open(t)
	ctx := context.Background()
	database := db.New(pool)
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}
	base := serveMCP(t, database, url, func(*http.Request) {})
	token, _ := seedOwnerKey(t, pool, "tasks:write")
	// call returns the tool's text content and whether it was an error.
	call := func(token, tool string, arguments map[string]any) (string, bool) {
		t.Helper()
		request, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": arguments}})
		code, body := postMCP(t, base, "Bearer "+token, string(request))
		var out struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || code != 200 || len(out.Result.Content) != 1 {
			t.Fatalf("%s: %d %s", tool, code, body)
		}
		return out.Result.Content[0].Text, out.Result.IsError
	}
	type task struct {
		ID, Title, Status string
		Description       *string
	}
	parse := func(text string, isError bool) (out task) {
		t.Helper()
		if err := json.Unmarshal([]byte(text), &out); err != nil || isError {
			t.Fatalf("tool failed: %s", text)
		}
		return out
	}

	created := parse(call(token, "create_task", map[string]any{"engagementId": seed.EngagementID, "title": "MCP task", "description": "Draft"}))
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from tasks where id = $1`, created.ID) })
	if created.Status != "todo" || created.Description == nil {
		t.Fatalf("created %+v", created)
	}
	updated := parse(call(token, "update_task", map[string]any{"taskId": created.ID, "status": "done", "description": nil}))
	if updated != (task{ID: created.ID, Title: "MCP task", Status: "done"}) {
		t.Fatalf("updated %+v", updated)
	}
	if text, isError := call(token, "update_task", map[string]any{"taskId": created.ID}); !isError || text != "Request validation failed" {
		t.Fatalf("empty patch: %v %s", isError, text)
	}
	if text, isError := call(token, "update_task", map[string]any{"taskId": seed.UserID, "status": "done"}); !isError || text != "Task was not found" {
		t.Fatalf("unknown task: %v %s", isError, text)
	}
	readOnly, _ := seedOwnerKey(t, pool, "tasks:read")
	if text, isError := call(readOnly, "update_task", map[string]any{"taskId": created.ID, "status": "todo"}); !isError || text != "API key does not grant tasks:write" {
		t.Fatalf("missing scope: %v %s", isError, text)
	}
	var status string
	if err := pool.QueryRow(ctx, `select status::text from tasks where id = $1`, created.ID).Scan(&status); err != nil || status != "done" {
		t.Fatalf("stored status %q: %v", status, err)
	}
}

// seedPersonalKey creates a personal API key for an arbitrary user in the seeded org.
func seedPersonalKey(t *testing.T, pool *pgxpool.Pool, userID string, scopes ...string) (token, id string) {
	t.Helper()
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	token = "dd_pat_" + hex.EncodeToString(raw)
	if err := pool.QueryRow(context.Background(), `insert into api_keys (organisation_id, name, kind, user_id, key_prefix, key_hash, scopes, created_by)
values ($1, 'tooling e2e personal', 'personal', $2, $3, $4, $5, $6) returning id`,
		seed.OrganisationID, userID, token[:12], authz.TokenHash(token), scopes, seed.UserID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from api_keys where id = $1`, id) })
	return token, id
}

// seedServiceKey creates a service account and dd_svc_ API key in the seeded org.
func seedServiceKey(t *testing.T, pool *pgxpool.Pool, scopes ...string) (token, keyID string) {
	t.Helper()
	var svcID string
	if err := pool.QueryRow(context.Background(), `insert into service_accounts (organisation_id, name, created_by)
values ($1, 'tooling e2e svc', $2) returning id`, seed.OrganisationID, seed.UserID).Scan(&svcID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from service_accounts where id = $1`, svcID) })
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	token = "dd_svc_" + hex.EncodeToString(raw)
	if err := pool.QueryRow(context.Background(), `insert into api_keys (organisation_id, name, kind, service_account_id, key_prefix, key_hash, scopes, created_by)
values ($1, 'tooling e2e svc key', 'service', $2, $3, $4, $5, $6) returning id`,
		seed.OrganisationID, svcID, token[:12], authz.TokenHash(token), scopes, seed.UserID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from api_keys where id = $1`, keyID) })
	return token, keyID
}

// An agent with a manager/owner personal key updates engagement details, clears
// nullable fields and enforces optimistic locking over HTTP MCP, while missing
// scopes, consultant keys, service-account keys and archived engagements are
// refused.
func TestMCPUpdatesEngagementsAgainstDatabase(t *testing.T) {
	pool, url := testdb.Open(t)
	ctx := context.Background()
	database := db.New(pool)
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}
	base := serveMCP(t, database, url, func(*http.Request) {})

	var engID string
	if err := pool.QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, security_classification, start_date, end_date, reporting_deadline, objectives, assumptions, constraints, dependencies, status)
values ($1, $2, 'MCP Before', 'MCP-ENG-1', 'Web Assessment', 'Internal', '2026-07-01', '2026-07-10', '2026-07-17', 'Initial objectives', 'Initial assumptions', 'Initial constraints', 'Initial dependencies', 'testing')
returning id`, seed.OrganisationID, seed.ClientID).Scan(&engID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from engagement_members where engagement_id = $1`, engID)
		_, _ = pool.Exec(context.Background(), `delete from engagements where id = $1`, engID)
	})

	// Seed a consultant member who can access the engagement but lacks engagement:edit.
	var consultantID string
	if err := pool.QueryRow(ctx, `insert into users (email, name, email_verified)
values ('mcp-consultant@dingodocs.local', 'MCP Consultant', true) returning id`).Scan(&consultantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		if tx, err := pool.Begin(bg); err == nil {
			_, _ = tx.Exec(bg, `alter table audit_events disable trigger audit_events_append_only`)
			_, _ = tx.Exec(bg, `delete from audit_events where actor_id = $1`, consultantID)
			_, _ = tx.Exec(bg, `alter table audit_events enable trigger audit_events_append_only`)
			_ = tx.Commit(bg)
		}
		_, _ = pool.Exec(bg, `delete from organisation_members where user_id = $1`, consultantID)
		_, _ = pool.Exec(bg, `delete from users where id = $1`, consultantID)
	})
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at)
values ($1, $2, 'consultant', now())`, seed.OrganisationID, consultantID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
values ($1, $2, $3, 'consultant')`, seed.OrganisationID, engID, consultantID); err != nil {
		t.Fatal(err)
	}

	ownerWrite, _ := seedOwnerKey(t, pool, "engagements:write")
	ownerRead, _ := seedOwnerKey(t, pool, "engagements:read")
	consultantWrite, _ := seedPersonalKey(t, pool, consultantID, "engagements:write")
	svcWrite, _ := seedServiceKey(t, pool, "engagements:write")

	call := func(token, tool string, arguments map[string]any) (string, bool) {
		t.Helper()
		request, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": arguments}})
		code, body := postMCP(t, base, "Bearer "+token, string(request))
		var out struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || code != 200 || len(out.Result.Content) != 1 {
			t.Fatalf("%s: %d %s", tool, code, body)
		}
		return out.Result.Content[0].Text, out.Result.IsError
	}

	type engagement struct {
		ID                     string  `json:"id"`
		Name                   string  `json:"name"`
		Reference              string  `json:"reference"`
		Type                   string  `json:"type"`
		SecurityClassification string  `json:"securityClassification"`
		StartDate              *string `json:"startDate"`
		EndDate                *string `json:"endDate"`
		ReportingDeadline      *string `json:"reportingDeadline"`
		Objectives             *string `json:"objectives"`
		Assumptions            *string `json:"assumptions"`
		Constraints            *string `json:"constraints"`
		Dependencies           *string `json:"dependencies"`
		Version                int     `json:"version"`
	}
	parse := func(text string, isError bool) (out engagement) {
		t.Helper()
		if isError {
			t.Fatalf("tool failed: %s", text)
		}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("unmarshal failed (%v): %s", err, text)
		}
		return out
	}
	snapshot := func() string {
		var s string
		if err := pool.QueryRow(ctx, `select concat_ws('|', name, reference, type, security_classification, coalesce(start_date::text,'<null>'), coalesce(end_date::text,'<null>'), coalesce(reporting_deadline::text,'<null>'), coalesce(objectives,'<null>'), coalesce(assumptions,'<null>'), coalesce(constraints,'<null>'), coalesce(dependencies,'<null>'), version) from engagements where id = $1`, engID).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	// 1. Update details with version guard.
	updated := parse(call(ownerWrite, "update_engagement", map[string]any{
		"engagementId":           engID,
		"name":                   "MCP After",
		"reference":              "MCP-ENG-2",
		"type":                   "API Assessment",
		"securityClassification": "Confidential",
		"endDate":                "2026-07-15",
		"objectives":             "Updated objectives",
		"version":                1,
	}))
	if updated.ID != engID || updated.Name != "MCP After" || updated.Reference != "MCP-ENG-2" || updated.Version != 2 {
		t.Fatalf("updated %+v", updated)
	}
	if updated.Objectives == nil || *updated.Objectives != "Updated objectives" || updated.EndDate == nil || *updated.EndDate != "2026-07-15" {
		t.Fatalf("updated fields %+v", updated)
	}

	// 2. Clear nullable date and text fields with explicit null; omitted fields stay.
	cleared := parse(call(ownerWrite, "update_engagement", map[string]any{
		"engagementId":      engID,
		"reportingDeadline": nil,
		"objectives":        nil,
		"assumptions":       nil,
		"version":           2,
	}))
	if cleared.Version != 3 || cleared.ReportingDeadline != nil || cleared.Objectives != nil || cleared.Assumptions != nil {
		t.Fatalf("cleared %+v", cleared)
	}
	if cleared.Constraints == nil || *cleared.Constraints != "Initial constraints" {
		t.Fatalf("omitted constraints changed: %+v", cleared)
	}
	wantRow := "MCP After|MCP-ENG-2|API Assessment|Confidential|2026-07-01|2026-07-15|<null>|<null>|<null>|Initial constraints|Initial dependencies|3"
	if got := snapshot(); got != wantRow {
		t.Fatalf("stored row = %q, want %q", got, wantRow)
	}

	// 3. Audit events recorded for the updates.
	var auditCount int
	if err := pool.QueryRow(ctx, `select count(*) from audit_events where action = 'engagement.updated' and target_id = $1`, engID).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("audit count = %d (err=%v), want 2", auditCount, err)
	}

	// 4. Stale version refused.
	if text, isError := call(ownerWrite, "update_engagement", map[string]any{"engagementId": engID, "name": "Stale", "version": 1}); !isError || text != "Engagement changed; reload and try again" {
		t.Fatalf("stale version: %v %s", isError, text)
	}
	// 5. Empty patch (with or without version) refused.
	if text, isError := call(ownerWrite, "update_engagement", map[string]any{"engagementId": engID}); !isError || text != "Request validation failed" {
		t.Fatalf("empty patch: %v %s", isError, text)
	}
	if text, isError := call(ownerWrite, "update_engagement", map[string]any{"engagementId": engID, "version": 3}); !isError || text != "Request validation failed" {
		t.Fatalf("version-only patch: %v %s", isError, text)
	}
	// 6. End date before stored start date refused.
	if text, isError := call(ownerWrite, "update_engagement", map[string]any{"engagementId": engID, "endDate": "2026-06-30"}); !isError || text != "Request validation failed" {
		t.Fatalf("end before start: %v %s", isError, text)
	}
	// 7. Unknown engagement refused.
	if text, isError := call(ownerWrite, "update_engagement", map[string]any{"engagementId": seed.UserID, "name": "Missing"}); !isError || text != "Record is not available in the active organisation" {
		t.Fatalf("unknown engagement: %v %s", isError, text)
	}
	// 8. Missing scope refused before hitting the API.
	if text, isError := call(ownerRead, "update_engagement", map[string]any{"engagementId": engID, "name": "ReadOnly"}); !isError || text != "API key does not grant engagements:write" {
		t.Fatalf("missing scope: %v %s", isError, text)
	}
	// 9. Consultant personal key with engagements:write lacks engagement:edit.
	if text, isError := call(consultantWrite, "update_engagement", map[string]any{"engagementId": engID, "name": "Consultant"}); !isError || text == "" {
		t.Fatalf("consultant key must be refused: %v %s", isError, text)
	}
	// 10. Service-account key with engagements:write is refused engagement:edit.
	if text, isError := call(svcWrite, "update_engagement", map[string]any{"engagementId": engID, "name": "Service"}); !isError || !strings.Contains(text, "Service account API keys cannot use engagement:edit") {
		t.Fatalf("service-account key: %v %s", isError, text)
	}
	// None of the refused calls mutated the row.
	if got := snapshot(); got != wantRow {
		t.Fatalf("refused calls mutated row: %q", got)
	}

	// 11. Archived engagement refused.
	if _, err := pool.Exec(ctx, `update engagements set status = 'archived', archived_at = now() where id = $1`, engID); err != nil {
		t.Fatal(err)
	}
	if text, isError := call(ownerWrite, "update_engagement", map[string]any{"engagementId": engID, "name": "Too Late"}); !isError || text == "" {
		t.Fatalf("archived engagement must be refused: %v %s", isError, text)
	}
	if got := snapshot(); got != wantRow {
		t.Fatalf("archived engagement mutated: %q", got)
	}
}

func TestMCPCapturesAndAttachesEvidenceAgainstDatabase(t *testing.T) {
	pool, url := testdb.Open(t)
	ctx := context.Background()
	database := db.New(pool)
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}
	base := serveMCP(t, database, url, func(*http.Request) {})

	var engID string
	if err := pool.QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, security_classification, status)
values ($1, $2, 'MCP Evidence Eng', 'MCP-EV-1', 'Web Assessment', 'Internal', 'testing')
returning id`, seed.OrganisationID, seed.ClientID).Scan(&engID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from finding_evidence where finding_id in (select id from findings where engagement_id = $1)`, engID)
		_, _ = pool.Exec(context.Background(), `delete from findings where engagement_id = $1`, engID)
		_, _ = pool.Exec(context.Background(), `delete from evidence where engagement_id = $1`, engID)
		_, _ = pool.Exec(context.Background(), `delete from engagements where id = $1`, engID)
	})

	ownerKey, _ := seedOwnerKey(t, pool, "evidence:write", "findings:write")

	call := func(tool string, arguments map[string]any) (string, bool) {
		t.Helper()
		request, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": arguments}})
		code, body := postMCP(t, base, "Bearer "+ownerKey, string(request))
		if code != 200 {
			t.Fatalf("%s HTTP %d: %s", tool, code, body)
		}
		var out struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("decode %s: %v (%s)", tool, err, body)
		}
		text := ""
		if len(out.Result.Content) > 0 {
			text = out.Result.Content[0].Text
		}
		return text, out.Result.IsError
	}

	// 1. Capture text evidence via real /api/v1/engagements/{id}/evidence {"results":[...]} envelope.
	text, isError := call("capture_evidence", map[string]any{
		"engagementId":   engID,
		"classification": "internal",
		"filename":       "nmap-output.txt",
		"mediaType":      "text/plain",
		"content":        "PORT STATE SERVICE\n443/tcp open https\n",
	})
	if isError {
		t.Fatalf("capture_evidence failed: %s", text)
	}
	var captured struct {
		OK       bool   `json:"ok"`
		ID       string `json:"id"`
		Filename string `json:"filename"`
		SHA256   string `json:"sha256"`
		Version  int    `json:"version"`
	}
	if err := json.Unmarshal([]byte(text), &captured); err != nil {
		t.Fatalf("decode capture_evidence result: %v (%s)", err, text)
	}
	if !captured.OK || captured.ID == "" || captured.Filename != "nmap-output.txt" || captured.SHA256 == "" || captured.Version != 1 {
		t.Fatalf("unexpected capture_evidence payload: %+v", captured)
	}

	// 2. Duplicate upload surfaces the real upload error from results[0].error instead of a generic 400.
	dupText, dupErr := call("capture_evidence", map[string]any{
		"engagementId":   engID,
		"classification": "internal",
		"filename":       "nmap-output.txt",
		"mediaType":      "text/plain",
		"content":        "PORT STATE SERVICE\n443/tcp open https\n",
	})
	if !dupErr || !strings.Contains(strings.ToLower(dupText), "duplicate") {
		t.Fatalf("duplicate capture_evidence = (%v, %q), want duplicate error", dupErr, dupText)
	}

	// 3. Attach the captured evidence ID to a draft finding end-to-end.
	createText, createErr := call("create_finding_write_up", map[string]any{
		"engagementId": engID,
		"identifier":   "MCP-EV-001",
		"title":        "Open HTTPS service",
		"severity":     "informational",
	})
	if createErr {
		t.Fatalf("create_finding_write_up failed: %s", createText)
	}
	var createdFinding struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(createText), &createdFinding); err != nil || createdFinding.ID == "" {
		t.Fatalf("decode finding: %v (%s)", err, createText)
	}
	attachText, attachErr := call("attach_evidence_to_finding", map[string]any{
		"findingId":   createdFinding.ID,
		"evidenceIds": []string{captured.ID},
	})
	if attachErr {
		t.Fatalf("attach_evidence_to_finding failed: %s", attachText)
	}
}

func TestMCPRefusalsAuditAccessRefusedWithServiceKeyAttribution(t *testing.T) {
	pool, url := testdb.Open(t)
	ctx := context.Background()
	database := db.New(pool)
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}

	// Create a dedicated service account and dd_svc_ key with engagements:read + findings:write.
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	svcToken := "dd_svc_" + hex.EncodeToString(raw)
	svcPrefix := svcToken[:12]
	var saID, keyID string
	if err := pool.QueryRow(ctx, `insert into service_accounts (organisation_id, name, created_by)
values ($1, 'MCP Refusal Test Bot', $2) returning id`, seed.OrganisationID, seed.UserID).Scan(&saID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into api_keys (organisation_id, name, kind, service_account_id, key_prefix, key_hash, scopes, created_by)
values ($1, 'MCP Refusal Svc Key', 'service', $2, $3, $4, $5, $6) returning id`,
		seed.OrganisationID, saID, svcPrefix, authz.TokenHash(svcToken), []string{"engagements:read"}, seed.UserID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	rawFull := make([]byte, 24)
	_, _ = rand.Read(rawFull)
	fullSvcToken := "dd_svc_" + hex.EncodeToString(rawFull)
	fullSvcPrefix := fullSvcToken[:12]
	var fullKeyID string
	if err := pool.QueryRow(ctx, `insert into api_keys (organisation_id, name, kind, service_account_id, key_prefix, key_hash, scopes, created_by)
values ($1, 'MCP Full Svc Key', 'service', $2, $3, $4, $5, $6) returning id`,
		seed.OrganisationID, saID, fullSvcPrefix, authz.TokenHash(fullSvcToken), []string{"findings:write"}, seed.UserID).Scan(&fullKeyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tx, err := pool.Begin(context.Background())
		if err == nil {
			defer tx.Rollback(context.Background())
			_, _ = tx.Exec(context.Background(), `alter table audit_events disable trigger audit_events_append_only`)
			_, _ = tx.Exec(context.Background(), `delete from audit_events where action = 'access.refused' and target_type = 'mcp_tool' and metadata->>'serviceAccountId' = $1`, saID)
			_, _ = tx.Exec(context.Background(), `alter table audit_events enable trigger audit_events_append_only`)
			_ = tx.Commit(context.Background())
		}
		_, _ = pool.Exec(context.Background(), `delete from api_keys where id in ($1, $2)`, keyID, fullKeyID)
		_, _ = pool.Exec(context.Background(), `delete from service_accounts where id = $1`, saID)
	})

	base := serveMCP(t, database, url, func(*http.Request) {})

	// 1. Missing scope refusal -> HTTP 200 JSON-RPC isError:true + access.refused with service key attribution.
	code, body := postMCP(t, base, "Bearer "+svcToken, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"create_finding_write_up","arguments":{}}}`)
	if code != 200 || !strings.Contains(body, `API key does not grant findings:write`) {
		t.Fatalf("scope refusal: %d %s", code, body)
	}
	var scopeReason, scopeKind, scopeSA string
	if err := pool.QueryRow(ctx, `select metadata->>'reason', metadata->>'apiKeyKind', metadata->>'serviceAccountName'
from audit_events
where organisation_id = $1 and action = 'access.refused' and target_type = 'mcp_tool' and target_id = 'create_finding_write_up'
  and metadata->>'apiKeyId' = $2
order by created_at desc limit 1`, seed.OrganisationID, keyID).Scan(&scopeReason, &scopeKind, &scopeSA); err != nil {
		t.Fatalf("missing MCP scope access.refused row: %v", err)
	}
	if !strings.Contains(scopeReason, "findings:write") || scopeKind != "service" || scopeSA != "MCP Refusal Test Bot" {
		t.Fatalf("unexpected MCP scope refusal audit: reason=%q kind=%q sa=%q", scopeReason, scopeKind, scopeSA)
	}

	// 2. Forbidden agent workflow transition -> HTTP 200 JSON-RPC isError:true + access.refused with service key attribution.
	code, body = postMCP(t, base, "Bearer "+fullSvcToken, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"transition_finding","arguments":{"findingId":"11111111-1111-1111-1111-111111111111","status":"published"}}}`)
	if code != 200 || !strings.Contains(body, `"isError":true`) {
		t.Fatalf("transition refusal: %d %s", code, body)
	}
	var transTool, transKind, transSA string
	if err := pool.QueryRow(ctx, `select metadata->>'tool', metadata->>'apiKeyKind', metadata->>'serviceAccountName'
from audit_events
where organisation_id = $1 and action = 'access.refused' and target_type = 'mcp_tool' and target_id = 'transition_finding'
  and metadata->>'apiKeyId' = $2
order by created_at desc limit 1`, seed.OrganisationID, fullKeyID).Scan(&transTool, &transKind, &transSA); err != nil {
		t.Fatalf("missing MCP transition access.refused row: %v", err)
	}
	if transTool != "transition_finding" || transKind != "service" || transSA != "MCP Refusal Test Bot" {
		t.Fatalf("unexpected MCP transition refusal audit: tool=%q kind=%q sa=%q", transTool, transKind, transSA)
	}
}
