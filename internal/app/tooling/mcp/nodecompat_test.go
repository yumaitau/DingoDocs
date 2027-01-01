package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"

	"dingodocs/internal/app/tooling/jsonv"
)

type nodeCompatCases struct {
	UTF8 []struct {
		Hex  string `json:"hex"`
		Text string `json:"text"`
	} `json:"utf8"`
	Multipart []struct {
		Filename string `json:"filename"`
		Type     string `json:"type"`
		Body     string `json:"body"`
	} `json:"multipart"`
}

func loadNodeCompat(t *testing.T) nodeCompatCases {
	t.Helper()
	raw, err := os.ReadFile("testdata/nodecompat-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c nodeCompatCases
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// readFile(path, "utf8") in ingestScannerResults: one U+FFFD per maximal
// invalid subsequence, recorded from Node.
func TestDecodeUTF8MatchesNode(t *testing.T) {
	for _, c := range loadNodeCompat(t).UTF8 {
		data, _ := hex.DecodeString(c.Hex)
		if got := decodeUTF8(data); got != c.Text {
			t.Errorf("decodeUTF8(%s) = %q, want %q", c.Hex, got, c.Text)
		}
	}
}

// captureEvidence's FormData as undici encodes it: filename escaping,
// File type normalisation and CRLF field values, recorded from Node.
func TestUndiciMultipartMatchesNode(t *testing.T) {
	for _, c := range loadNodeCompat(t).Multipart {
		form := newUndiciForm()
		if err := form.file("files", c.Filename, c.Type, []byte("body")); err != nil {
			t.Fatal(err)
		}
		_ = form.field("classification", "restricted")
		_ = form.field("restrictionReason", "line1\nline2\rline3\r\nline4 \"q\"")
		boundary := form.mw.Boundary()
		body, _, err := form.close()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ReplaceAll(string(body), boundary, "BOUNDARY"); got != c.Body {
			t.Errorf("filename %q type %q\n got %q\nwant %q", c.Filename, c.Type, got, c.Body)
		}
	}
}

// The stdio client end to end: invalid UTF-8 in a scanner file reaches
// /imports exactly as Node decoded it, and capture_evidence sends the
// undici-normalised filename and media type.
func TestStdioClientFileEncodingMatchesNode(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "dd_pat_x")
	c.ReadFile = func(string) ([]byte, error) { return []byte("ok\xff\xfe\n\xe2\x82"), nil }
	in := jsonv.NewObject("engagementId", "e", "adapter", "json", "filePath", "/scan.json")
	if _, err := c.IngestScannerResults(context.Background(), in, ""); err != nil {
		t.Fatal(err)
	}
	// JSON.stringify keeps U+FFFD raw and escapes the newline.
	if !strings.Contains(bodies[0], "\"content\":\"ok\ufffd\ufffd\\n\ufffd\"") {
		t.Fatalf("ingest body %s", bodies[0])
	}
	ev := jsonv.NewObject("engagementId", "e", "classification", "internal", "filePath", "/x", "filename", `we"ird\name`+"\n", "mediaType", "Text/Plain")
	if _, err := c.CaptureEvidence(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bodies[1], `filename="we%22ird\name%0A"`) || !strings.Contains(bodies[1], "Content-Type: text/plain\r\n") {
		t.Fatalf("evidence body %q", bodies[1])
	}
}

// withErrors in src/mcp/server.ts logged every tool failure with
// console.error(error); argument validation failures never reached it.
func TestStdioServerLogsToolFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"Not found"}}`))
	}))
	defer srv.Close()
	var stderr, stdout strings.Builder
	s := &StdioServer{API: NewClient(srv.URL, "dd_pat_x"), Stderr: &stderr}
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_engagements","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"capture_evidence","arguments":{"engagementId":"00000000-0000-4000-8000-000000000001"}}}`,
		// Rejected by the input schema (zod enum) before withErrors: not logged.
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"transition_report","arguments":{"reportId":"00000000-0000-4000-8000-000000000003","status":"published"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_finding","arguments":{}}}`,
	}, "\n") + "\n"
	if err := s.Serve(context.Background(), strings.NewReader(input), &stdout); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	sort.Strings(lines)
	if len(lines) != 2 || lines[0] != "Error: Not found" || lines[1] != "Error: Provide exactly one of content or filePath" {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Count(stdout.String(), `"isError":true`) != 4 {
		t.Fatalf("stdout = %s", stdout.String())
	}
}

type panickingAPI struct{ API }

func (panickingAPI) ListEngagements(context.Context, string) (any, error) {
	panic("unexpected nil dereference")
}

func TestStdioServerRecoversToolPanic(t *testing.T) {
	var stdout strings.Builder
	s := &StdioServer{API: panickingAPI{}}
	input := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_engagements","arguments":{}}}` + "\n"
	if err := s.Serve(context.Background(), strings.NewReader(input), &stdout); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), `"isError":true`) || !strings.Contains(stdout.String(), "DingoDocs MCP request failed") {
		t.Fatalf("expected recovered tool error, got %s", stdout.String())
	}
}
