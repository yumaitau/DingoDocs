package mcp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/app/tooling/jsonv"
)

func TestClientEscapesPathSegments(t *testing.T) {
	var rawPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"ok":true}}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, fixtureKey)
	if _, err := c.GetEngagement(context.Background(), "../admin"); err != nil {
		t.Fatal(err)
	}
	if rawPath != "/api/v1/engagements/..%2Fadmin" {
		t.Fatalf("EscapedPath = %q, want /api/v1/engagements/..%%2Fadmin", rawPath)
	}
	if _, err := c.UpdateEngagement(context.Background(), "../admin", jsonv.NewObject("name", "Updated")); err != nil {
		t.Fatal(err)
	}
	if rawPath != "/api/v1/engagements/..%2Fadmin" {
		t.Fatalf("UpdateEngagement EscapedPath = %q, want /api/v1/engagements/..%%2Fadmin", rawPath)
	}
}

func TestClientRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		chunk := []byte(strings.Repeat("a", 1<<20))
		for i := 0; i < 33; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, fixtureKey)
	_, err := c.ListEngagements(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "exceeded size limit") {
		t.Fatalf("got err = %v, want size limit error", err)
	}
}

func TestInternalLoopbackOriginValidatesPortRange(t *testing.T) {
	if got := InternalLoopbackOrigin("http://localhost:0/api/mcp", "99999"); got != "http://127.0.0.1:3000" {
		t.Fatalf("got %q, want default port 3000 for out-of-range ports", got)
	}
	if got := InternalLoopbackOrigin("http://attacker.example:8443/api/mcp", "4000"); got != "http://127.0.0.1:4000" {
		t.Fatalf("got %q, want env port 4000 for non-loopback host", got)
	}
	if got := InternalLoopbackOrigin("http://127.0.0.1:8080/api/mcp", "4000"); got != "http://127.0.0.1:8080" {
		t.Fatalf("got %q, want valid loopback port 8080", got)
	}
}

func TestClientTrimsTrailingSlashesAndReadLineLimited(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"///", fixtureKey)
	if _, err := c.ListEngagements(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/engagements" {
		t.Fatalf("path = %q, want /api/v1/engagements", gotPath)
	}

	line, err := readLineLimited(bufio.NewReaderSize(strings.NewReader("hello world\n"), 4), 32)
	if err != nil || line != "hello world\n" {
		t.Fatalf("readLineLimited multi-chunk = (%q, %v)", line, err)
	}
	if _, err := readLineLimited(bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 64)), 16), 32); !errors.Is(err, ErrStdioLineTooLong) {
		t.Fatalf("readLineLimited oversized = %v, want ErrStdioLineTooLong", err)
	}
}

func TestClientRefusesRedirectsAndCapsLocalFileReads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, fixtureKey)
	if _, err := c.ListEngagements(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected 302 refusal without following redirect, got %v", err)
	}

	dir := t.TempDir()
	if _, err := c.IngestScannerResults(context.Background(), jsonv.NewObject("engagementId", "00000000-0000-4000-8000-000000000001", "adapter", "csv", "filePath", dir), "ingest"); err == nil || !strings.Contains(err.Error(), "EISDIR") {
		t.Fatalf("directory filePath = %v, want EISDIR", err)
	}
	oversized := filepath.Join(dir, "huge.csv")
	if err := os.WriteFile(oversized, make([]byte, maxScannerImportBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.IngestScannerResults(context.Background(), jsonv.NewObject("engagementId", "00000000-0000-4000-8000-000000000001", "adapter", "csv", "filePath", oversized), "ingest"); err == nil || !strings.Contains(err.Error(), "maximum allowed size") {
		t.Fatalf("oversized filePath = %v, want size error", err)
	}

	tr, ok := defaultMCPHTTPClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("defaultMCPHTTPClient must enforce TLS 1.2 minimum")
	}
}

func TestCanParseURLIPv4NumberValidation(t *testing.T) {
	for _, valid := range []string{
		"https://example.com/path",
		"http://127.0.0.1:8080/",
		"http://0x7f.1/",
		"http://255.255.255.255/",
		"http://0xffffffff/",
		"http://0377.0377.0377.0377/",
		"http://0000000000000001.2.3.4/",
		"http://example.com:00000000080/",
		"https://a.b.c.d.-1/",
		"http://[::1]:8080/",
	} {
		if !CanParseURL(valid) {
			t.Errorf("CanParseURL(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{
		"http://999.1.2.3/",
		"http://1.2.3.256/",
		"http://0x100000000/",
		"http://040000000000/",
		"http://1.2.3.4.5/",
		"http://1.0x+1.3.4/",
		"http://1.-2.3.4/",
		"http://example.com:65536/",
	} {
		if CanParseURL(invalid) {
			t.Errorf("CanParseURL(%q) = true, want false", invalid)
		}
	}

	// Huge digit runs in ports or IPv4 labels must be rejected in linear time.
	started := time.Now()
	hugePort := "http://example.com:" + strings.Repeat("9", 200_000) + "/"
	hugeIPv4 := "http://" + strings.Repeat("9", 200_000) + "/"
	hugeHex := "http://1.2.3.0x" + strings.Repeat("f", 200_000) + "/"
	for _, u := range []string{hugePort, hugeIPv4, hugeHex} {
		if CanParseURL(u) {
			t.Fatalf("expected huge numeric URL (len=%d) to be rejected", len(u))
		}
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("CanParseURL on huge numeric inputs took %s (expected linear time)", elapsed)
	}
}

func TestCaptureEvidenceDefaultsToRestrictedWhenRestrictionReasonProvided(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"ok":true,"id":"ev-1","filename":"a.txt","sha256":"abc","version":1}]}`))
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, APIKey: "dd_pat_test", HTTP: srv.Client()}

	// Without classification or restrictionReason -> defaults to internal.
	if _, err := c.CaptureEvidence(context.Background(), jsonv.NewObject(
		"engagementId", "00000000-0000-4000-8000-000000000001",
		"content", "plain output",
	)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bodies[0], "name=\"classification\"\r\n\r\ninternal\r\n") {
		t.Fatalf("expected internal default without restrictionReason, got: %q", bodies[0])
	}

	// With restrictionReason and omitted classification -> defaults to restricted.
	if _, err := c.CaptureEvidence(context.Background(), jsonv.NewObject(
		"engagementId", "00000000-0000-4000-8000-000000000001",
		"content", "sensitive output",
		"restrictionReason", "Contains production credentials",
	)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bodies[1], "name=\"classification\"\r\n\r\nrestricted\r\n") {
		t.Fatalf("expected restricted default when restrictionReason is set, got: %q", bodies[1])
	}
}

// An agent's filters and every log field reach the API unchanged.
func TestTimelineToolsPassEveryField(t *testing.T) {
	const engagement = "00000000-0000-4000-8000-000000000001"
	call := func(name, arguments string, scopes ...string) string {
		t.Helper()
		request, err := jsonv.Decode([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + arguments + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		res, err := Handle(context.Background(), request, NewClient(startEcho(t), fixtureKey), Principal{Scopes: scopes}, Options{})
		if err != nil {
			return "error: " + err.Error()
		}
		return jsonv.Stringify(res, "")
	}
	entry := `{"engagementId":"` + engagement + `","phase":"Lateral movement","description":"Logged on","occurredAt":"2026-08-03T02:00:00Z","endedAt":"2026-08-03T02:05:00Z","operator":"alice","sourceHost":"203.0.113.10","destinationHost":"dc01","tool":"ssh","commands":"ssh dc01","commandOutput":"ok","attackMappings":"T1021.004","detectionStatus":"missed","detectionNotes":"none","timeToDetectSeconds":0,"evidenceIds":["` + engagement + `"]}`
	got := call("add_timeline_entry", entry, "notes:write")
	for _, want := range []string{"endedAt", "operator", "203.0.113.10", "destinationHost", "commandOutput", "missed", "detectionNotes", "timeToDetectSeconds", "evidenceIds"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s did not reach the API: %s", want, got)
		}
	}
	if got := call("add_timeline_entry", entry, "engagements:read"); strings.Contains(got, "203.0.113.10") || !strings.Contains(got, "notes:write") {
		t.Errorf("a key without notes:write was not refused: %s", got)
	}
	got = call("list_timeline", `{"engagementId":"`+engagement+`","operator":"alice & bob","pageSize":5}`, "engagements:read")
	if !strings.Contains(got, "operator=alice+%26+bob") || !strings.Contains(got, "pageSize=5") {
		t.Errorf("filters: %s", got)
	}
}

// Every list that the API cuts into pages says how long it is and can be read on.
func TestListToolsReportTheFullTotal(t *testing.T) {
	const engagement = "00000000-0000-4000-8000-000000000001"
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.RequestURI()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"1"}],"pagination":{"page":3,"pageSize":1,"total":240},"requestId":null}`))
	}))
	defer srv.Close()
	for tool, path := range map[string]string{
		"list_engagements": "/engagements?pageSize=100&page=3",
		"list_findings":    "/findings?pageSize=100&engagementId=" + engagement + "&page=3",
		"list_tasks":       "/tasks?pageSize=100&engagementId=" + engagement + "&page=3",
		"list_notes":       "/engagements/" + engagement + "/notes?page=3",
		"list_assets":      "/engagements/" + engagement + "/assets?page=3",
		"list_templates":   "/templates?page=3",
		"list_timeline":    "/engagements/" + engagement + "/timeline?page=3",
	} {
		arguments := `{"engagementId":"` + engagement + `","page":3}`
		if tool == "list_engagements" || tool == "list_templates" {
			arguments = `{"page":3}`
		}
		request, err := jsonv.Decode([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		res, err := Handle(context.Background(), request, NewClient(srv.URL, fixtureKey), Principal{Scopes: []string{"engagements:read", "findings:read", "tasks:read"}}, Options{})
		if err != nil {
			t.Fatal(tool, err)
		}
		if got := jsonv.Stringify(res, ""); !strings.Contains(got, `240`) || !strings.Contains(got, "pagination") {
			t.Errorf("%s hides the total: %s", tool, got)
		}
		if !strings.HasSuffix(asked, path) {
			t.Errorf("%s asked for %s", tool, asked)
		}
	}
}

// An older server does not send a total; the tool must not hide that.
func TestListToolsSayWhenTheServerGivesNoTotal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"1"}],"requestId":null}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, fixtureKey)
	got, err := c.ListNotes(context.Background(), "x", "")
	if err != nil || !strings.HasPrefix(jsonv.Stringify(got, ""), `{"data":[{"id":"1"}],"notice":"This DingoDocs server does not say how long the list is`) {
		t.Errorf("%v %v", jsonv.Stringify(got, ""), err)
	}
	if got, err := c.ListNotes(context.Background(), "x", "2"); err == nil || !strings.Contains(err.Error(), "Update the server") {
		t.Errorf("page 2 repeated page 1: %v %v", got, err)
	}
}
