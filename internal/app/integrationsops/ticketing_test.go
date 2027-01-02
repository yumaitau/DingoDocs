package integrationsops

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
)

// Stubbed-HTTP tests for jira.ts, ado.ts, github-issues.ts and
// servicenow.ts: request shapes, error messages, provenance merge and the
// raw audit rows the TS services inserted.

type captured struct {
	Method, Path, RawQuery, Host string
	Header                       http.Header
	Body                         []byte
}

type stub struct {
	mu       sync.Mutex
	requests []captured
	reply    func(r captured) (int, string)
}

func (s *stub) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c := captured{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Host, r.Header.Clone(), body}
	s.mu.Lock()
	s.requests = append(s.requests, c)
	s.mu.Unlock()
	status, out := 200, "{}"
	if s.reply != nil {
		status, out = s.reply(c)
	}
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, out)
}

func (s *stub) last(t *testing.T) captured {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		t.Fatal("no outbound request")
	}
	return s.requests[len(s.requests)-1]
}

func (f *fixture) withStub(s *stub) { f.stubServer(s.handler) }

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// finding inserts an engagement + finding and returns the finding id.
func (f *fixture) finding(status string, provenance string, summary, detail, remediation *string) string {
	client, engagement, finding := uuid.NewString(), uuid.NewString(), uuid.NewString()
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, $3)`, client, f.org, "Ticket Client "+client[:8])
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Ticket Eng', $4, 'Web')`,
		engagement, f.org, client, "TK-"+engagement[:8])
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, executive_summary, technical_detail, remediation, source_provenance)
values ($1, $2, $3, 'DD-7', 'Stored XSS', $4, 'high', $5, $6, $7, $8::jsonb)`,
		finding, f.org, engagement, status, summary, detail, remediation, provenance)
	return finding
}

type auditRow struct {
	ActorID, TargetType, TargetID string
	Metadata                      map[string]any
}

func (f *fixture) audits(action string) []auditRow {
	f.t.Helper()
	rows, err := f.pool.Query(context.Background(), `select coalesce(actor_id::text, ''), coalesce(target_type, ''), coalesce(target_id::text, ''), metadata
from audit_events where organisation_id = $1 and action = $2 order by created_at`, f.org, action)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		var meta []byte
		if err := rows.Scan(&r.ActorID, &r.TargetType, &r.TargetID, &meta); err != nil {
			f.t.Fatal(err)
		}
		_ = json.Unmarshal(meta, &r.Metadata)
		out = append(out, r)
	}
	return out
}

func (f *fixture) scoped(fn func(ctx context.Context) error) error {
	return f.deps.DB.WithTenant(context.Background(), f.org, fn)
}

func strp(s string) *string { return &s }

func errText(err error) string {
	if err == nil {
		return ""
	}
	return userFacingError(err, "fallback")
}

func TestJiraSaveTestPushPull(t *testing.T) {
	f := newFixture(t, nil)
	s := &stub{}
	f.withStub(s)
	ctx := context.Background()
	a := f.actor()

	// Not configured yet.
	if _, err := f.svc.TestJiraConnection(ctx, a); errText(err) != "Jira integration is not configured" {
		t.Fatalf("unconfigured: %v", err)
	}
	// Validation messages (zod) and the HTTPS-only outbound check.
	for _, c := range []struct {
		in   JiraConfig
		want string
	}{
		{JiraConfig{BaseURL: "not a url", Email: "a@b.co", APIToken: "12345678"}, "Invalid URL"},
		{JiraConfig{BaseURL: "https://jira.example.com", Email: "a..b@x.com", APIToken: "12345678"}, "Invalid email address"},
		{JiraConfig{BaseURL: "https://jira.example.com", Email: "a@b.co", APIToken: "short"}, "Too small: expected string to have >=8 characters"},
		{JiraConfig{BaseURL: "http://jira.example.com", Email: "a@b.co", APIToken: "12345678"}, "URL must use HTTPS"},
	} {
		err := f.scoped(func(ctx context.Context) error { return f.svc.SaveJiraConnection(ctx, a, c.in, nil) })
		if errText(err) != c.want {
			t.Fatalf("%+v: %q want %q", c.in, errText(err), c.want)
		}
	}
	// A stored "projectKey": null fails jiraConfigSchema (.optional() only
	// accepts undefined) instead of reading as absent.
	nullKey, _ := f.svc.encrypt(`{"baseUrl":"https://acme.atlassian.net","email":"a@b.co","apiToken":"12345678","projectKey":null}`)
	f.exec(`insert into integration_connections (organisation_id, provider, configuration_encrypted) values ($1, 'jira', $2)`, f.org, nullKey)
	if _, err := f.svc.TestJiraConnection(ctx, a); errText(err) != "Invalid input: expected string, received null" {
		t.Fatalf("null projectKey: %v", err)
	}
	f.exec(`delete from integration_connections where organisation_id = $1`, f.org)
	// Save (trailing slashes trimmed) then overwrite in place (one row).
	save := JiraConfig{BaseURL: "https://acme.atlassian.net///", Email: "bot@acme.io", APIToken: "jira-token-123", IssueType: " Bug "}
	for range 2 {
		if err := f.scoped(func(ctx context.Context) error { return f.svc.SaveJiraConnection(ctx, a, save, nil) }); err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	var stored string
	f.pool.QueryRow(ctx, `select count(*), max(configuration_encrypted) from integration_connections where organisation_id = $1 and provider = 'jira'`, f.org).Scan(&rows, &stored)
	if rows != 1 || strings.Contains(stored, "jira-token-123") {
		t.Fatalf("rows %d, secret stored in clear: %v", rows, strings.Contains(stored, "jira-token-123"))
	}
	plain, _ := f.svc.decrypt(stored)
	if plain != `{"baseUrl":"https://acme.atlassian.net","email":"bot@acme.io","apiToken":"jira-token-123","issueType":"Bug"}` {
		t.Fatalf("stored config %s", plain)
	}
	saved := f.audits("integration.jira.saved")
	if len(saved) != 2 || saved[0].TargetType != "integration_connection" || saved[0].TargetID != f.org || saved[0].ActorID != f.owner ||
		!reflect.DeepEqual(saved[0].Metadata, map[string]any{"provider": "jira", "baseUrl": "https://acme.atlassian.net"}) {
		t.Fatalf("saved audit %+v", saved)
	}

	// testJiraConnection: GET /rest/api/3/myself with basic auth.
	s.reply = func(captured) (int, string) { return 200, `{"displayName":"Bot","emailAddress":"bot@acme.io"}` }
	result, err := f.svc.TestJiraConnection(ctx, a)
	if err != nil || !result.OK || *result.DisplayName != "Bot" || *result.EmailAddress != "bot@acme.io" {
		t.Fatalf("%+v %v", result, err)
	}
	req := s.last(t)
	if req.Method != "GET" || req.Path != "/rest/api/3/myself" || req.Host != "acme.atlassian.net" ||
		req.Header.Get("Authorization") != basic("bot@acme.io", "jira-token-123") || req.Header.Get("Accept") != "application/json" {
		t.Fatalf("myself request %+v", req)
	}
	s.reply = func(captured) (int, string) { return 200, `<html>login</html>` }
	if _, err := f.svc.TestJiraConnection(ctx, a); errText(err) != `Unexpected token '<', "<html>login</html>" is not valid JSON` {
		t.Fatalf("test non-JSON 200: %v", err)
	}
	s.reply = func(captured) (int, string) { return 401, `nope` }
	if _, err := f.svc.TestJiraConnection(ctx, a); errText(err) != "Jira connection test failed (HTTP 401)" {
		t.Fatalf("test 401: %v", err)
	}

	// pushFindingToJira needs projectKey.
	finding := f.finding("draft", `{"scanner":"burp"}`, strp("  "), strp("  Reflected input  "), strp("Encode output"))
	if _, err := f.svc.PushFindingToJira(ctx, a, finding); errText(err) != "Jira projectKey is required to create issues" {
		t.Fatalf("no project key: %v", err)
	}
	save.ProjectKey = " SEC "
	save.IssueType = ""
	if err := f.scoped(func(ctx context.Context) error { return f.svc.SaveJiraConnection(ctx, a, save, nil) }); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.PushFindingToJira(ctx, a, uuid.NewString()); errText(err) != "Finding was not found" {
		t.Fatalf("missing finding: %v", err)
	}
	s.reply = func(captured) (int, string) { return 400, strings.Repeat("e", 250) }
	if _, err := f.svc.PushFindingToJira(ctx, a, finding); errText(err) != "Jira create issue failed (HTTP 400): "+strings.Repeat("e", 200) {
		t.Fatalf("create 400: %v", err)
	}
	s.reply = func(captured) (int, string) { return 500, "" }
	if _, err := f.svc.PushFindingToJira(ctx, a, finding); errText(err) != "Jira create issue failed (HTTP 500)" {
		t.Fatalf("create 500: %v", err)
	}
	s.reply = func(captured) (int, string) { return 201, `{"id":"10001"}` }
	if _, err := f.svc.PushFindingToJira(ctx, a, finding); errText(err) != "Jira did not return an issue key" {
		t.Fatalf("no key: %v", err)
	}
	s.reply = func(captured) (int, string) { return 201, `{"key":"SEC-42","id":"10042"}` }
	pushed, err := f.svc.PushFindingToJira(ctx, a, finding)
	if err != nil || pushed.JiraKey != "SEC-42" || pushed.JiraID != "10042" {
		t.Fatalf("%+v %v", pushed, err)
	}
	req = s.last(t)
	var body map[string]any
	_ = json.Unmarshal(req.Body, &body)
	wantBody := map[string]any{"fields": map[string]any{
		"project": map[string]any{"key": "SEC"},
		"summary": "DD-7: Stored XSS",
		"description": map[string]any{"type": "doc", "version": float64(1), "content": []any{map[string]any{
			"type": "paragraph", "content": []any{map[string]any{"type": "text",
				// executiveSummary is blank -> title; technical detail trimmed.
				"text": "DingoDocs finding DD-7\nSeverity: high\nStatus: draft\nStored XSS\nReflected input\nRemediation:\nEncode output"}},
		}}},
		"issuetype": map[string]any{"name": "Task"},
	}}
	if req.Method != "POST" || req.Path != "/rest/api/3/issue" || req.Header.Get("Content-Type") != "application/json" ||
		req.Header.Get("Authorization") != basic("bot@acme.io", "jira-token-123") || !reflect.DeepEqual(body, wantBody) {
		t.Fatalf("create request %s %s\n%s", req.Method, req.Path, req.Body)
	}
	var provenance map[string]any
	var raw []byte
	f.pool.QueryRow(ctx, `select source_provenance from findings where id = $1`, finding).Scan(&raw)
	_ = json.Unmarshal(raw, &provenance)
	if !reflect.DeepEqual(provenance, map[string]any{"scanner": "burp", "jiraKey": "SEC-42"}) {
		t.Fatalf("provenance %s", raw)
	}
	created := f.audits("integration.jira.issue_created")
	if len(created) != 1 || created[0].TargetType != "finding" || created[0].TargetID != finding ||
		!reflect.DeepEqual(created[0].Metadata, map[string]any{"jiraKey": "SEC-42"}) {
		t.Fatalf("issue audit %+v", created)
	}

	// pullJiraStatus.
	bare := f.finding("draft", `null`, nil, nil, nil)
	if _, err := f.svc.PullJiraStatus(ctx, a, bare); errText(err) != "Finding has no jiraKey in sourceProvenance" {
		t.Fatalf("no key: %v", err)
	}
	f.exec(`update findings set source_provenance = '{"jiraKey":"SEC/42 x:@+(1)"}' where id = $1`, finding)
	s.reply = func(captured) (int, string) { return 404, `{}` }
	if _, err := f.svc.PullJiraStatus(ctx, a, finding); errText(err) != "Jira get issue failed (HTTP 404)" {
		t.Fatalf("get 404: %v", err)
	}
	req = s.last(t)
	// encodeURIComponent of the key, ?fields=status.
	if req.Path != "/rest/api/3/issue/SEC%2F42%20x%3A%40%2B(1)" || req.RawQuery != "fields=status" {
		t.Fatalf("pull request path %q query %q", req.Path, req.RawQuery)
	}
	s.reply = func(captured) (int, string) { return 200, `{"fields":{"status":{"name":"  "}}}` }
	if _, err := f.svc.PullJiraStatus(ctx, a, finding); errText(err) != "Jira issue status was missing" {
		t.Fatalf("missing status: %v", err)
	}
	s.reply = func(captured) (int, string) { return 200, `{"fields":{"status":{"name":"Backlog"}}}` }
	pulled, err := f.svc.PullJiraStatus(ctx, a, finding)
	if err != nil || pulled.Mapped != nil || pulled.Transitioned || pulled.RemoteStatus != "Backlog" {
		t.Fatalf("unmapped %+v %v", pulled, err)
	}
	s.reply = func(captured) (int, string) { return 200, `{"fields":{"status":{"name":"Draft"}}}` }
	pulled, err = f.svc.PullJiraStatus(ctx, a, finding)
	if err != nil || pulled.Mapped == nil || *pulled.Mapped != "draft" || pulled.Transitioned {
		t.Fatalf("same status %+v %v", pulled, err)
	}
	// A different mapped status goes through the findings port.
	s.reply = func(captured) (int, string) { return 200, `{"fields":{"status":{"name":"Ready  for Retest"}}}` }
	if _, err := f.svc.PullJiraStatus(ctx, a, finding); errText(err) != "Findings service is not available" {
		t.Fatalf("no findings port: %v", err)
	}
	port := &fakeFindings{}
	f.deps.Services.SetFindings(port)
	pulled, err = f.svc.PullJiraStatus(ctx, a, finding)
	if err != nil || !pulled.Transitioned || *pulled.Mapped != "ready_for_retest" || pulled.JiraKey != "SEC/42 x:@+(1)" {
		t.Fatalf("transition %+v %v", pulled, err)
	}
	if !reflect.DeepEqual(port.calls, []string{finding + "|ready_for_retest|Synced from Jira SEC/42 x:@+(1) status \"Ready  for Retest\""}) {
		t.Fatalf("transition calls %v", port.calls)
	}
}

type fakeFindings struct{ calls []string }

func (*fakeFindings) CheckCvss(_, _ *string) (calculated, problem string) { return "", "" }

func (p *fakeFindings) Transition(_ context.Context, _ authz.Actor, id, to, comment string) error {
	p.calls = append(p.calls, id+"|"+to+"|"+comment)
	return nil
}

func (p *fakeFindings) ScheduleDefaults(context.Context, string, string, string, *time.Time) (*time.Time, *time.Time, error) {
	return nil, nil, nil
}

var _ app.Findings = (*fakeFindings)(nil)

func TestDisabledConnectionIsNotConfigured(t *testing.T) {
	f := newFixture(t, nil)
	f.withStub(&stub{})
	off := false
	a := f.actor()
	if err := f.scoped(func(ctx context.Context) error {
		return f.svc.SaveJiraConnection(ctx, a, JiraConfig{BaseURL: "https://acme.atlassian.net", Email: "a@b.co", APIToken: "12345678"}, &off)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.TestJiraConnection(context.Background(), a); errText(err) != "Jira integration is not configured" {
		t.Fatalf("disabled: %v", err)
	}
}

func TestAzureDevOpsGitHubServiceNowRequests(t *testing.T) {
	f := newFixture(t, nil)
	s := &stub{}
	f.withStub(s)
	a := f.actor()
	run := func(fn func(ctx context.Context) error) error { return f.scoped(fn) }

	// ---- Azure DevOps
	var adoOut map[string]any
	if err := run(func(ctx context.Context) error {
		_, err := f.svc.CreateAzureDevOpsIssue(ctx, a, "t", "d")
		return err
	}); errText(err) != "Azure DevOps integration is not configured" {
		t.Fatalf("ado unconfigured: %v", err)
	}
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveAzureDevOpsConnection(ctx, a, AzureDevOpsConfig{Organisation: " acme org ", Project: " Web App ", PAT: "ado-pat-12345"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	s.reply = func(captured) (int, string) {
		return 200, `{"id":77,"url":"https://dev.azure.com/x/_apis/wit/workItems/77"}`
	}
	err := run(func(ctx context.Context) error {
		var err error
		adoOut, err = f.svc.CreateAzureDevOpsIssue(ctx, a, strings.Repeat("T", 300), "Body")
		return err
	})
	req := s.last(t)
	var patch []map[string]any
	_ = json.Unmarshal(req.Body, &patch)
	if err != nil || req.Host != "dev.azure.com" || req.Path != "/acme%20org/Web%20App/_apis/wit/workitems/$Issue" ||
		req.RawQuery != "api-version=7.1" || req.Header.Get("Content-Type") != "application/json-patch+json" ||
		req.Header.Get("Authorization") != basic("", "ado-pat-12345") || len(patch) != 2 ||
		patch[0]["path"] != "/fields/System.Title" || len(patch[0]["value"].(string)) != 255 || patch[1]["value"] != "Body" {
		t.Fatalf("ado request %v %+v %s", err, req, req.Body)
	}
	if adoOut["id"] == nil || *adoOut["id"].(*float64) != 77 {
		t.Fatalf("ado out %+v", adoOut)
	}
	if got := f.audits("integration.azure_devops.issue_created"); len(got) != 1 || got[0].Metadata["workItemId"] != float64(77) || got[0].TargetID != f.org {
		t.Fatalf("ado audit %+v", got)
	}
	if got := f.audits("integration.azure_devops.saved"); len(got) != 1 || !reflect.DeepEqual(got[0].Metadata, map[string]any{"provider": "azure_devops"}) {
		t.Fatalf("ado saved %+v", got)
	}
	// Custom base URL (trailing slashes trimmed) and the failure message.
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveAzureDevOpsConnection(ctx, a, AzureDevOpsConfig{Organisation: "o", Project: "p", PAT: "ado-pat-12345", BaseURL: "https://ado.acme.io/tfs//"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	s.reply = func(captured) (int, string) { return 403, `{}` }
	if err := run(func(ctx context.Context) error { _, err := f.svc.CreateAzureDevOpsIssue(ctx, a, "t", "d"); return err }); errText(err) != "Azure DevOps create issue failed (HTTP 403)" {
		t.Fatalf("ado 403: %v", err)
	}
	if req := s.last(t); req.Host != "ado.acme.io" || req.Path != "/tfs/p/_apis/wit/workitems/$Issue" {
		t.Fatalf("ado base url %+v", req)
	}

	// ---- GitHub Issues
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveGitHubIssuesConnection(ctx, a, GitHubConfig{Owner: " acme ", Repo: "web app", Token: "ghp_123456789"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.audits("integration.github.saved"); len(got) != 1 || !reflect.DeepEqual(got[0].Metadata, map[string]any{"provider": "github", "owner": "acme", "repo": "web app"}) {
		t.Fatalf("github saved %+v", got)
	}
	s.reply = func(captured) (int, string) {
		return 201, `{"number":12,"html_url":"https://github.com/acme/web/issues/12","id":9001}`
	}
	var gh map[string]any
	if err := run(func(ctx context.Context) error {
		var err error
		gh, err = f.svc.CreateGitHubIssue(ctx, a, "Title", "Body")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	req = s.last(t)
	var ghBody map[string]any
	_ = json.Unmarshal(req.Body, &ghBody)
	if req.Host != "api.github.com" || req.Path != "/repos/acme/web%20app/issues" || req.Header.Get("Authorization") != "Bearer ghp_123456789" ||
		req.Header.Get("Accept") != "application/vnd.github+json" || req.Header.Get("X-Github-Api-Version") != "2022-11-28" ||
		!reflect.DeepEqual(ghBody, map[string]any{"title": "Title", "body": "Body"}) {
		t.Fatalf("github request %+v %s", req, req.Body)
	}
	if *gh["url"].(*string) != "https://github.com/acme/web/issues/12" {
		t.Fatalf("github out %+v", gh)
	}
	if got := f.audits("integration.github.issue_created"); len(got) != 1 || !reflect.DeepEqual(got[0].Metadata, map[string]any{"issueNumber": float64(12), "issueId": float64(9001)}) {
		t.Fatalf("github audit %+v", got)
	}
	s.reply = func(captured) (int, string) { return 422, `{}` }
	if err := run(func(ctx context.Context) error { _, err := f.svc.CreateGitHubIssue(ctx, a, "t", "b"); return err }); errText(err) != "GitHub create issue failed (HTTP 422)" {
		t.Fatalf("github 422: %v", err)
	}

	// ---- ServiceNow
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveServiceNowConnection(ctx, a, ServiceNowConfig{InstanceURL: "http://acme.service-now.com", Username: "u", Password: "p"}, nil)
	}); errText(err) != "URL must use HTTPS" {
		t.Fatalf("servicenow http: %v", err)
	}
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveServiceNowConnection(ctx, a, ServiceNowConfig{InstanceURL: "https://acme.service-now.com/", Username: " svc ", Password: "secret"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	var stored string
	f.pool.QueryRow(context.Background(), `select configuration_encrypted from integration_connections where organisation_id = $1 and provider = 'servicenow'`, f.org).Scan(&stored)
	if plain, _ := f.svc.decrypt(stored); plain != `{"instanceUrl":"https://acme.service-now.com","username":"svc","password":"secret","table":"incident"}` {
		t.Fatalf("servicenow config %s", plain)
	}
	s.reply = func(captured) (int, string) { return 201, `{"result":{"sys_id":"abc","number":"INC0010"}}` }
	if err := run(func(ctx context.Context) error {
		_, err := f.svc.CreateServiceNowIncident(ctx, a, strings.Repeat("s", 200), "desc")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	req = s.last(t)
	var snBody map[string]any
	_ = json.Unmarshal(req.Body, &snBody)
	if req.Path != "/api/now/table/incident" || req.Header.Get("Authorization") != basic("svc", "secret") ||
		len(snBody["short_description"].(string)) != 160 || snBody["description"] != "desc" {
		t.Fatalf("servicenow request %+v %s", req, req.Body)
	}
	if got := f.audits("integration.servicenow.issue_created"); len(got) != 1 || !reflect.DeepEqual(got[0].Metadata, map[string]any{"sysId": "abc", "number": "INC0010"}) {
		t.Fatalf("servicenow audit %+v", got)
	}
	s.reply = func(captured) (int, string) { return 500, `` }
	if err := run(func(ctx context.Context) error {
		_, err := f.svc.CreateServiceNowIncident(ctx, a, "s", "d")
		return err
	}); errText(err) != "ServiceNow create failed (HTTP 500)" {
		t.Fatalf("servicenow 500: %v", err)
	}
}

func TestPushFindingToJiraRejectsArchivedAndGitHubRejectsControlChars(t *testing.T) {
	f := newFixture(t, nil)
	s := &stub{}
	f.withStub(s)
	ctx := context.Background()
	a := f.actor()

	if err := f.scoped(func(ctx context.Context) error {
		return f.svc.SaveJiraConnection(ctx, a, JiraConfig{
			BaseURL: "https://acme.atlassian.net", Email: "bot@acme.io", APIToken: "jira-token-123", ProjectKey: "SEC",
		}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	finding := f.finding("draft", `{"jiraKey":"SEC-99"}`, strp("Summary"), strp("Detail"), strp("Fix"))
	f.exec(`update engagements set archived_at = now() where id = (select engagement_id from findings where id = $1)`, finding)

	if _, err := f.svc.PushFindingToJira(ctx, a, finding); errText(err) != "Archived engagements cannot be modified" {
		t.Fatalf("archived push: %v", err)
	}
	if _, err := f.svc.PullJiraStatus(ctx, a, finding); errText(err) != "Archived engagements cannot be modified" {
		t.Fatalf("archived pull: %v", err)
	}

	// Cancelled engagement (even without archived_at) is also read-only for Jira push/pull.
	f.exec(`update engagements set archived_at = null, status = 'cancelled' where id = (select engagement_id from findings where id = $1)`, finding)
	if _, err := f.svc.PushFindingToJira(ctx, a, finding); errText(err) != "Archived engagements cannot be modified" {
		t.Fatalf("cancelled push: %v", err)
	}
	if _, err := f.svc.PullJiraStatus(ctx, a, finding); errText(err) != "Archived engagements cannot be modified" {
		t.Fatalf("cancelled pull: %v", err)
	}

	// Soft-deleted client makes finding invisible to Jira push/pull before any outbound call.
	f.exec(`update engagements set status = 'testing' where id = (select engagement_id from findings where id = $1)`, finding)
	f.exec(`update clients set deleted_at = now() where id = (select client_id from engagements where id = (select engagement_id from findings where id = $1))`, finding)
	if _, err := f.svc.PushFindingToJira(ctx, a, finding); errText(err) != "Finding was not found" {
		t.Fatalf("soft-deleted client push: %v", err)
	}
	if _, err := f.svc.PullJiraStatus(ctx, a, finding); errText(err) != "Finding was not found" {
		t.Fatalf("soft-deleted client pull: %v", err)
	}

	s.mu.Lock()
	calls := len(s.requests)
	s.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected 0 outbound Jira calls for read-only/deleted engagements, got %d", calls)
	}

	if err := f.scoped(func(ctx context.Context) error {
		return f.svc.SaveGitHubIssuesConnection(ctx, a, GitHubConfig{
			Owner: "acme", Repo: "web", Token: "ghp_123456789\r\nX-Injected: 1",
		}, nil)
	}); err == nil || !strings.Contains(errText(err), "control characters") {
		t.Fatalf("expected GitHub token control-char rejection, got %v", err)
	}

	// Non-UUID finding IDs return Finding was not found without SQLSTATE 22P02.
	if _, err := f.svc.PushFindingToJira(ctx, a, "not-a-uuid"); errText(err) != "Finding was not found" {
		t.Fatalf("invalid uuid push: %v", err)
	}
	if _, err := f.svc.PullJiraStatus(ctx, a, "not-a-uuid"); errText(err) != "Finding was not found" {
		t.Fatalf("invalid uuid pull: %v", err)
	}

	// Credential control-character and Basic-Auth colon checks across Jira, ADO, and ServiceNow.
	if err := f.scoped(func(ctx context.Context) error {
		return f.svc.SaveJiraConnection(ctx, a, JiraConfig{
			BaseURL: "https://acme.atlassian.net", Email: "bot@acme.io", APIToken: "jira-token\r\ninjected", ProjectKey: "SEC",
		}, nil)
	}); err == nil || !strings.Contains(errText(err), "control characters") {
		t.Fatalf("expected Jira control-char rejection, got %v", err)
	}
	if err := f.scoped(func(ctx context.Context) error {
		return f.svc.SaveAzureDevOpsConnection(ctx, a, AzureDevOpsConfig{
			Organisation: "acme", Project: "sec", PAT: "ado-pat-token\nnewline",
		}, nil)
	}); err == nil || !strings.Contains(errText(err), "control characters") {
		t.Fatalf("expected ADO control-char rejection, got %v", err)
	}
	if err := f.scoped(func(ctx context.Context) error {
		return f.svc.SaveServiceNowConnection(ctx, a, ServiceNowConfig{
			InstanceURL: "https://acme.service-now.com", Username: "svc:user", Password: "secret-password",
		}, nil)
	}); err == nil || !strings.Contains(errText(err), "control characters") {
		t.Fatalf("expected ServiceNow colon rejection, got %v", err)
	}

	// PushFindingToJira scrubs client redactionTerms from summary and description.
	redFinding := f.finding("draft", `{}`, strp("Issue on INTERNAL-HOST"), strp("Detail on INTERNAL-HOST"), strp("Patch INTERNAL-HOST"))
	f.exec(`update clients set report_preferences = '{"redactionTerms":"Stored XSS, INTERNAL-HOST"}' where id = (select client_id from engagements where id = (select engagement_id from findings where id = $1))`, redFinding)
	s.reply = func(captured) (int, string) { return 201, `{"key":"SEC-100","id":"10100"}` }
	if _, err := f.svc.PushFindingToJira(ctx, a, redFinding); err != nil {
		t.Fatalf("redacted jira push failed: %v", err)
	}
	req := s.last(t)
	if strings.Contains(string(req.Body), "INTERNAL-HOST") || strings.Contains(string(req.Body), "Stored XSS") || !strings.Contains(string(req.Body), "[REDACTED]") {
		t.Fatalf("Jira payload leaked client redaction terms: %s", req.Body)
	}
}
