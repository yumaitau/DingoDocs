package mcp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"dingodocs/internal/app/tooling/jsonv"
)

// Ports src/mcp/protocol.test.ts, src/mcp/client.test.ts and checks the
// catalog against testdata/tools.json (dumped from src/mcp/tools.ts).

const testUUID = "00000000-0000-4000-8000-000000000009"

// fakeAPI records calls; unimplemented methods fail the test.
type fakeAPI struct {
	API
	ingested    []*jsonv.Object
	modes       []string
	transitions []string
	reports     []string
}

func (f *fakeAPI) ListEngagements(context.Context, string) (any, error) {
	return []any{jsonv.NewObject("id", "eng-1")}, nil
}

func (f *fakeAPI) IngestScannerResults(_ context.Context, in *jsonv.Object, mode string) (any, error) {
	f.ingested = append(f.ingested, in)
	f.modes = append(f.modes, mode)
	return jsonv.NewObject("mode", mode, "publication", "draft"), nil
}

func (f *fakeAPI) TransitionFinding(_ context.Context, id, status string, reason any) (any, error) {
	f.transitions = append(f.transitions, id+"|"+status+"|"+jsonv.JSString(reason))
	return jsonv.NewObject("ok", true), nil
}

func (f *fakeAPI) TransitionReport(_ context.Context, id, status string) (any, error) {
	f.reports = append(f.reports, id+"|"+status)
	return jsonv.NewObject("ok", true), nil
}

func rpcCall(t *testing.T, text string, api API, scopes []string, opts Options) *jsonv.Object {
	t.Helper()
	req, err := jsonv.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Handle(context.Background(), req, api, Principal{Scopes: scopes}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func toolNames(res *jsonv.Object) []string {
	result, _ := res.Get("result")
	tools, _ := result.(*jsonv.Object).Get("tools")
	var names []string
	for _, t := range tools.([]any) {
		n, _ := t.(*jsonv.Object).Get("name")
		names = append(names, n.(string))
	}
	return names
}

func resultIsError(t *testing.T, res *jsonv.Object) bool {
	t.Helper()
	result, ok := res.Get("result")
	if !ok {
		t.Fatalf("no result: %s", jsonv.Stringify(res, ""))
	}
	v, _ := result.(*jsonv.Object).Get("isError")
	return v == true
}

func TestListsLiveTestingToolCatalog(t *testing.T) {
	res := rpcCall(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, &fakeAPI{},
		[]string{"engagements:read", "engagements:write", "findings:write", "notes:write", "imports:write"}, Options{})
	names := toolNames(res)
	for _, want := range []string{"update_engagement", "ingest_scanner_results", "add_testing_note", "add_timeline_entry"} {
		if !contains(names, want) {
			t.Errorf("missing %s in %v", want, names)
		}
	}
	limited := toolNames(rpcCall(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, &fakeAPI{}, []string{"engagements:read"}, Options{}))
	if !contains(limited, "list_engagements") || contains(limited, "update_engagement") || contains(limited, "ingest_scanner_results") {
		t.Errorf("limited catalog wrong: %v", limited)
	}
	if len(Tools) != 31 {
		t.Fatalf("catalog has %d tools, want 31", len(Tools))
	}
}

func TestInitializesAndEnforcesScopesWithoutPublishing(t *testing.T) {
	api := &fakeAPI{}
	init := rpcCall(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, api, nil, Options{})
	result, _ := init.Get("result")
	if v, _ := result.(*jsonv.Object).Get("protocolVersion"); v != ProtocolVersion {
		t.Fatalf("protocolVersion %v", v)
	}
	info, _ := result.(*jsonv.Object).Get("serverInfo")
	if n, _ := info.(*jsonv.Object).Get("name"); n != "dingodocs" {
		t.Fatalf("serverInfo %v", n)
	}
	denied := rpcCall(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ingest_scanner_results","arguments":{"engagementId":"00000000-0000-4000-8000-000000000001","adapter":"nuclei","content":"{}"}}}`,
		api, []string{"findings:write"}, Options{})
	if !resultIsError(t, denied) {
		t.Fatal("scope denial must be a tool error")
	}
	allowed := rpcCall(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ingest_scanner_results","arguments":{"engagementId":"00000000-0000-4000-8000-000000000001","adapter":"nuclei","content":"{\"info\":{\"name\":\"x\",\"severity\":\"low\"}}"}}}`,
		api, []string{"imports:write"}, Options{AllowFilePath: false})
	if resultIsError(t, allowed) {
		t.Fatalf("allowed call failed: %s", jsonv.Stringify(allowed, ""))
	}
	if len(api.modes) != 1 || api.modes[0] != "ingest" {
		t.Fatalf("ingest mode %v", api.modes)
	}
}

func TestRejectsServerSideFilePathOnHTTP(t *testing.T) {
	res := rpcCall(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ingest_scanner_results","arguments":{"engagementId":"00000000-0000-4000-8000-000000000001","adapter":"nuclei","filePath":"/etc/passwd"}}}`,
		&fakeAPI{}, []string{"imports:write"}, Options{AllowFilePath: false})
	if !resultIsError(t, res) || !strings.Contains(jsonv.Stringify(res, ""), "filePath is only supported") {
		t.Fatalf("got %s", jsonv.Stringify(res, ""))
	}
}

// findingTransitionPermission / reportTransitionPermission copied from
// src/server/services/findings.ts and src/lib/reports/transition-permission.ts
// (owned by findings / reports) to keep the invariant tested here.
var (
	findingStatuses = []string{"draft", "in_progress", "ready_for_review", "changes_requested", "peer_reviewed", "qa_approved", "published", "remediation_in_progress", "ready_for_retest", "retested", "resolved", "risk_accepted", "closed"}
	reportStatuses  = []string{"draft", "internal_review", "changes_requested", "qa_approved", "client_review", "approved", "published", "superseded", "archived"}
)

func findingTransitionPermission(status string) string {
	if contains([]string{"changes_requested", "peer_reviewed", "qa_approved", "published", "retested", "resolved", "risk_accepted", "closed"}, status) {
		return "finding:approve"
	}
	return "finding:create"
}

func reportTransitionPermission(status string) string {
	switch {
	case contains([]string{"published", "superseded", "archived"}, status):
		return "report:publish"
	case contains([]string{"changes_requested", "qa_approved", "client_review", "approved"}, status):
		return "finding:approve"
	}
	return "finding:create"
}

func schemaStatusEnum(t *testing.T, tool string) []any {
	t.Helper()
	s := GetTool(tool).InputSchema.JSONSchema(SchemaHTTP)
	props, _ := s.Get("properties")
	status, _ := props.(*jsonv.Object).Get("status")
	enum, _ := status.(*jsonv.Object).Get("enum")
	return enum.([]any)
}

func TestOnlyOffersAgentsAuthoringTransitionTargets(t *testing.T) {
	for _, s := range AgentFindingTransitionTargets {
		if findingTransitionPermission(s) != "finding:create" {
			t.Errorf("finding target %s is not an authoring state", s)
		}
	}
	for _, s := range findingStatuses {
		if findingTransitionPermission(s) == "finding:create" && !contains(AgentFindingTransitionTargets, s) {
			t.Errorf("authoring finding state %s missing", s)
		}
	}
	for _, s := range AgentReportTransitionTargets {
		if reportTransitionPermission(s) != "finding:create" {
			t.Errorf("report target %s is not an authoring state", s)
		}
	}
	for _, s := range reportStatuses {
		if reportTransitionPermission(s) == "finding:create" && !contains(AgentReportTransitionTargets, s) {
			t.Errorf("authoring report state %s missing", s)
		}
	}
	if got := jsonv.Stringify(schemaStatusEnum(t, "transition_finding"), ""); got != jsonv.Stringify(toAny(AgentFindingTransitionTargets), "") {
		t.Errorf("finding enum %s", got)
	}
	if got := jsonv.Stringify(schemaStatusEnum(t, "transition_report"), ""); got != jsonv.Stringify(toAny(AgentReportTransitionTargets), "") {
		t.Errorf("report enum %s", got)
	}
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func TestRejectsHumanDecisionsForAnyKeyType(t *testing.T) {
	cases := []struct{ name, args string }{
		{"transition_finding", `{"findingId":"` + testUUID + `","status":"published"}`},
		{"transition_finding", `{"findingId":"` + testUUID + `","status":"closed"}`},
		{"transition_finding", `{"findingId":"` + testUUID + `","status":"qa_approved"}`},
		{"transition_report", `{"reportId":"` + testUUID + `","status":"published"}`},
		{"transition_report", `{"reportId":"` + testUUID + `","status":"approved"}`},
		{"transition_report", `{"reportId":"` + testUUID + `","status":"qa_approved"}`},
	}
	for _, c := range cases {
		api := &fakeAPI{}
		res := rpcCall(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"`+c.name+`","arguments":`+c.args+`}}`,
			api, []string{"findings:write"}, Options{})
		if !resultIsError(t, res) || !strings.Contains(jsonv.Stringify(res, ""), HumanDecisionMessage) {
			t.Errorf("%s %s: %s", c.name, c.args, jsonv.Stringify(res, ""))
		}
		if len(api.transitions)+len(api.reports) != 0 {
			t.Errorf("%s reached the API", c.name)
		}
	}
}

func TestPassesAuthoringTransitionsToREST(t *testing.T) {
	api := &fakeAPI{}
	res := rpcCall(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"transition_finding","arguments":{"findingId":"`+testUUID+`","status":"ready_for_review"}}}`,
		api, []string{"findings:write"}, Options{})
	if resultIsError(t, res) {
		t.Fatal(jsonv.Stringify(res, ""))
	}
	if len(api.transitions) != 1 || api.transitions[0] != testUUID+"|ready_for_review|undefined" {
		t.Fatalf("transitions %v", api.transitions)
	}
}

func TestStdioToolHandlerRejectsHumanDecisions(t *testing.T) {
	api := &fakeAPI{}
	_, err := GetTool("transition_report").Call(context.Background(), api, jsonv.NewObject("reportId", testUUID, "status", "published"))
	var human *HumanDecisionRequiredError
	if !errors.As(err, &human) || !strings.Contains(err.Error(), "Approval and publication are human decisions") {
		t.Fatalf("err = %v", err)
	}
	if len(api.reports) != 0 {
		t.Fatal("transitionReport must not be called")
	}
}

// client.test.ts
func TestInternalLoopbackOrigin(t *testing.T) {
	cases := []struct{ url, port, want string }{
		{"https://attacker.example/api/mcp", "", "http://127.0.0.1:3000"},
		{"http://169.254.169.254/api/mcp", "4000", "http://127.0.0.1:4000"},
		{"http://127.0.0.1:3107/api/mcp", "", "http://127.0.0.1:3107"},
		{"http://localhost:3005/api/mcp", "", "http://127.0.0.1:3005"},
		{"http://[::1]:3006/api/mcp", "", "http://127.0.0.1:3006"},
		{"https://app.example/api/mcp", "bad", "http://127.0.0.1:3000"},
		{"http://localhost/api/mcp", "4100", "http://127.0.0.1:4100"},
		{"::not a url", "4200", "http://127.0.0.1:4200"},
	}
	for _, c := range cases {
		if got := InternalLoopbackOrigin(c.url, c.port); got != c.want {
			t.Errorf("InternalLoopbackOrigin(%q, %q) = %q, want %q", c.url, c.port, got, c.want)
		}
	}
}

func TestFromEnvironmentAcceptsEitherURLVariable(t *testing.T) {
	env := map[string]string{"DINGODOCS_API_URL": "https://dingodocs.example/", "DINGODOCS_API_KEY": "dd_pat_test"}
	c, err := FromEnvironment(func(k string) string { return env[k] })
	if err != nil || c.BaseURL != "https://dingodocs.example" {
		t.Fatalf("client %+v err %v", c, err)
	}
	env = map[string]string{"DINGODOCS_URL": "https://a.example//", "DINGODOCS_API_URL": "https://b.example", "DINGODOCS_API_KEY": "k"}
	if c, _ := FromEnvironment(func(k string) string { return env[k] }); c.BaseURL != "https://a.example" {
		t.Fatalf("DINGODOCS_URL must win, got %s", c.BaseURL)
	}
	if _, err := FromEnvironment(func(string) string { return "" }); err != ErrMissingURL {
		t.Fatalf("err %v", err)
	}
	if _, err := FromEnvironment(func(k string) string { return map[string]string{"DINGODOCS_URL": "x"}[k] }); err != ErrMissingKey {
		t.Fatalf("err %v", err)
	}
}

// The Go JSON Schemas must equal z.toJSONSchema output (testdata/tools.json,
// dumped by testdata/dump-tools.ts) including key order, plus titles,
// descriptions, annotations and scopes.
func TestCatalogMatchesTypeScriptDump(t *testing.T) {
	raw, err := os.ReadFile("testdata/tools.json")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := jsonv.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	list := decoded.([]any)
	if len(list) != len(Tools) {
		t.Fatalf("TS has %d tools, Go %d", len(list), len(Tools))
	}
	for i, item := range list {
		want := item.(*jsonv.Object)
		tool := Tools[i]
		got := jsonv.NewObject(
			"name", tool.Name,
			"title", tool.Title,
			"description", tool.Description,
			"inputSchema", tool.InputSchema.JSONSchema(SchemaHTTP),
			"annotations", tool.Annotations.object(),
			"requiredScopes", toAny(tool.RequiredScopes),
		)
		if g, w := jsonv.Stringify(got, "  "), jsonv.Stringify(want, "  "); g != w {
			t.Errorf("tool %d (%s) differs\n got: %s\nwant: %s", i, tool.Name, g, w)
		}
	}
}

func TestIntSchemaParsingAndJSONSchema(t *testing.T) {
	schema := Obj(F("version", Int().Min(1).Max(10).Opt().Describe("Row version")))
	// Valid integer via json.Number (including whole-number float notation like 2.0).
	for _, tc := range []struct{ raw, want string }{
		{`{"version":3}`, `{"version":3}`},
		{`{"version":2.0}`, `{"version":2}`},
	} {
		val, err := jsonv.Decode([]byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}
		parsed, issues := schema.Parse(val)
		if issues != nil || jsonv.Stringify(parsed, "") != tc.want {
			t.Fatalf("valid int %s: parsed=%v issues=%v", tc.raw, parsed, issues)
		}
	}
	// Absent optional field is omitted.
	val, _ := jsonv.Decode([]byte(`{}`))
	parsed, issues := schema.Parse(val)
	if issues != nil || jsonv.Stringify(parsed, "") != `{}` {
		t.Fatalf("absent opt int: parsed=%v issues=%v", parsed, issues)
	}
	// Rejects non-integer float, unsafe integer, string, null, negative / below min, above max.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`{"version":1.5}`, "Invalid input: expected int, received number"},
		{`{"version":9007199254740993}`, "Invalid input: expected int, received number"},
		{`{"version":"3"}`, "Invalid input: expected number, received string"},
		{`{"version":null}`, "Invalid input: expected number, received null"},
		{`{"version":-1}`, "Too small: expected number to be >=1"},
		{`{"version":0}`, "Too small: expected number to be >=1"},
		{`{"version":11}`, "Too big: expected number to be <=10"},
	} {
		v, err := jsonv.Decode([]byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}
		_, iss := schema.Parse(v)
		if len(iss) != 1 || iss[0].Message != tc.want {
			t.Errorf("%s => %+v, want %q", tc.raw, iss, tc.want)
		}
	}
	// Nullable integer accepts null and negative values when unbounded.
	nullableInt := Obj(F("offset", Int().Nullable()))
	for _, tc := range []struct{ raw, want string }{
		{`{"offset":null}`, `{"offset":null}`},
		{`{"offset":-5}`, `{"offset":-5}`},
	} {
		v, _ := jsonv.Decode([]byte(tc.raw))
		p, iss := nullableInt.Parse(v)
		if iss != nil || jsonv.Stringify(p, "") != tc.want {
			t.Errorf("nullable int %s => parsed=%v issues=%v", tc.raw, p, iss)
		}
	}
	if got := jsonv.Stringify(nullableInt.JSONSchema(SchemaHTTP), ""); got != `{"type":"object","properties":{"offset":{"anyOf":[{"type":"integer"},{"type":"null"}]}},"required":["offset"],"additionalProperties":false}` {
		t.Errorf("nullable int schema: %s", got)
	}
	// JSON Schema output for HTTP and Stdio.
	httpSchema := jsonv.Stringify(schema.JSONSchema(SchemaHTTP), "")
	wantHTTP := `{"type":"object","properties":{"version":{"description":"Row version","type":"integer","minimum":1,"maximum":10}},"additionalProperties":false}`
	if httpSchema != wantHTTP {
		t.Errorf("HTTP schema:\n got: %s\nwant: %s", httpSchema, wantHTTP)
	}
	stdioSchema := jsonv.Stringify(schema.JSONSchema(SchemaStdio), "")
	wantStdio := `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"version":{"description":"Row version","type":"integer","minimum":1,"maximum":10}}}`
	if stdioSchema != wantStdio {
		t.Errorf("Stdio schema:\n got: %s\nwant: %s", stdioSchema, wantStdio)
	}
}

func TestUpdateFindingWriteUpExpectedVersion(t *testing.T) {
	var tool *Tool
	for _, item := range Tools {
		if item.Name == "update_finding_write_up" {
			tool = item
			break
		}
	}
	if tool == nil {
		t.Fatal("update_finding_write_up not found")
	}
	const fid = "00000000-0000-4000-8000-000000000002"
	valid, _ := jsonv.Decode([]byte(`{"findingId":"` + fid + `","changeSummary":"Refine remediation","expectedVersion":3}`))
	parsed, iss := tool.InputSchema.Parse(valid)
	if iss != nil {
		t.Fatalf("valid expectedVersion rejected: %+v", iss)
	}
	obj := parsed.(*jsonv.Object)
	if v, ok := obj.Get("expectedVersion"); !ok || jsonv.Stringify(v, "") != "3" {
		t.Fatalf("expectedVersion not preserved: %v %v", v, ok)
	}
	for _, bad := range []string{`0`, `-1`, `"3"`, `1.5`} {
		raw, _ := jsonv.Decode([]byte(`{"findingId":"` + fid + `","changeSummary":"Refine remediation","expectedVersion":` + bad + `}`))
		if _, iss := tool.InputSchema.Parse(raw); len(iss) == 0 {
			t.Fatalf("expected validation error for expectedVersion=%s", bad)
		}
	}
}

// Keep scripts/container-smoke.mjs in sync with the MCP tool catalog so adding
// a tool or required scope fails unit tests immediately instead of breaking E2E.
func TestContainerSmokeMatchesCatalog(t *testing.T) {
	smokePath := filepath.Join("..", "..", "..", "..", "scripts", "container-smoke.mjs")
	raw, err := os.ReadFile(smokePath)
	if err != nil {
		t.Fatalf("read %s: %v", smokePath, err)
	}
	src := string(raw)

	countMatch := regexp.MustCompile(`EXPECTED_MCP_TOOL_COUNT\s*=\s*(\d+)`).FindStringSubmatch(src)
	if len(countMatch) != 2 {
		t.Fatalf("EXPECTED_MCP_TOOL_COUNT constant not found in %s", smokePath)
	}
	gotCount, err := strconv.Atoi(countMatch[1])
	if err != nil {
		t.Fatalf("parse EXPECTED_MCP_TOOL_COUNT: %v", err)
	}
	if gotCount != len(Tools) {
		t.Fatalf("scripts/container-smoke.mjs expects %d MCP tools, but catalog has %d", gotCount, len(Tools))
	}

	scopesBlock := regexp.MustCompile(`(?s)scopes:\s*\[(.*?)\]`).FindStringSubmatch(src)
	if len(scopesBlock) != 2 {
		t.Fatalf("scopes array not found in %s", smokePath)
	}
	quoted := regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(scopesBlock[1], -1)
	var scopes []string
	for _, m := range quoted {
		scopes = append(scopes, m[1])
	}
	if len(scopes) == 0 {
		t.Fatalf("no scopes parsed from %s", smokePath)
	}
	for _, tool := range Tools {
		for _, req := range tool.RequiredScopes {
			if !contains(scopes, req) {
				t.Errorf("tool %q requires scope %q which is missing from scripts/container-smoke.mjs", tool.Name, req)
			}
		}
	}

	res := rpcCall(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, &fakeAPI{}, scopes, Options{})
	names := toolNames(res)
	if len(names) != len(Tools) {
		t.Fatalf("tools/list with container-smoke scopes returned %d tools, want %d", len(names), len(Tools))
	}
	for i, tool := range Tools {
		if names[i] != tool.Name {
			t.Errorf("tool[%d] = %q, want %q", i, names[i], tool.Name)
		}
	}
}
