package mcp

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"dingodocs/internal/app/tooling/jsonv"
)

const fixtureKey = "dd_pat_fixturefixturefixturefixture"

func samplePath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("testdata/sample-scan.txt")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type httpCase struct {
	Name          string   `json:"name"`
	Request       string   `json:"request"`
	Scopes        []string `json:"scopes"`
	AllowFilePath bool     `json:"allowFilePath"`
	Response      string   `json:"response"`
}

// Replays testdata/http-cases.json (recorded from src/mcp/protocol.ts with
// the real DingoDocsApiClient) through the Go handler and client. Every
// response must match byte for byte. update_engagement and update_task
// postdate the port; their entries here, in stdio-cases.json and in tools.json
// are written by hand.
func TestHTTPProtocolMatchesTypeScript(t *testing.T) {
	raw, err := os.ReadFile("testdata/http-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []httpCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 90 {
		t.Fatalf("expected the full fixture set, got %d cases", len(cases))
	}
	base := startEcho(t)
	sample := samplePath(t)
	client := NewClient(base, fixtureKey)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			request, err := jsonv.Decode([]byte(strings.ReplaceAll(c.Request, "@SAMPLE@", sample)))
			if err != nil {
				t.Fatal(err)
			}
			res, err := Handle(context.Background(), request, client, Principal{Scopes: c.Scopes}, Options{AllowFilePath: c.AllowFilePath})
			got := "null"
			switch {
			case err != nil:
				got = "THROW " + err.Error()
			case res != nil:
				got = jsonv.Stringify(res, "")
			}
			got = strings.ReplaceAll(got, sample, "@SAMPLE@")
			if got != c.Response {
				t.Errorf("response mismatch\n got: %s\nwant: %s", got, c.Response)
			}
		})
	}
}

type stdioFixture struct {
	Input     []string `json:"input"`
	Responses []string `json:"responses"`
}

// Replays testdata/stdio-cases.json (recorded from src/mcp/server.ts, the
// @modelcontextprotocol/sdk stdio server) through the Go stdio server.
func TestStdioServerMatchesTypeScript(t *testing.T) {
	raw, err := os.ReadFile("testdata/stdio-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx stdioFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	base := startEcho(t)
	sample := samplePath(t)
	client, err := FromEnvironment(func(k string) string {
		return map[string]string{"DINGODOCS_URL": base + "/", "DINGODOCS_API_KEY": fixtureKey}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	// The recording read the recording host's /etc/passwd; testdata/passwd
	// pins that content (basename "passwd" is part of the expected body) so
	// the case does not depend on the machine running the test.
	passwd, err := filepath.Abs("testdata/passwd")
	if err != nil {
		t.Fatal(err)
	}
	input := strings.NewReplacer("@SAMPLE@", sample, "@PASSWD@", passwd).Replace(strings.Join(fx.Input, "\n") + "\n")
	pr, pw := io.Pipe()
	var out strings.Builder
	done := make(chan error, 1)
	go func() {
		done <- (&StdioServer{API: client}).Serve(context.Background(), strings.NewReader(input), pw)
		_ = pw.Close()
	}()
	b, _ := io.ReadAll(pr)
	out.Write(b)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(out.String(), "\n") {
		if line != "" {
			got = append(got, strings.ReplaceAll(line, sample, "@SAMPLE@"))
		}
	}
	want := append([]string{}, fx.Responses...)
	sort.Strings(got)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("got %d responses, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("response mismatch\n got: %s\nwant: %s", got[i], want[i])
		}
	}
}
