package tooling

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Replays testdata/cli/cli-cases.json, recorded from scripts/dingodocs.mjs
// by testdata/cli/gen-cli-fixtures.mjs: same argv, env, input files and
// (replayed) API responses must give the same exit code, stdout, stderr,
// written files and outgoing requests.

type recordedRequest struct {
	Method      string  `json:"method"`
	Path        string  `json:"path"`
	Auth        *string `json:"auth"`
	Accept      *string `json:"accept"`
	ContentType *string `json:"contentType"`
	Body        *string `json:"body"`
	Status      int     `json:"status"`
	Response    string  `json:"response"`
}

type cliCase struct {
	Name     string            `json:"name"`
	Args     []string          `json:"args"`
	Files    map[string]string `json:"files"`
	Env      map[string]string `json:"env"`
	ExitCode int               `json:"exitCode"`
	Stdout   string            `json:"stdout"`
	Stderr   string            `json:"stderr"`
	Written  map[string]string `json:"written"`
	Requests []recordedRequest `json:"requests"`
}

var cliCommandsByName = map[string]func(ctx context.Context, env *cliEnv, args cliArgs) error{
	"export-findings":  exportFindings,
	"import-findings":  importFindings,
	"export-templates": exportTemplates,
	"gate":             gate,
}

// cliMain mirrors main() in scripts/dingodocs.mjs (top-level dispatch). In
// the Go binary, cmd/dingodocs dispatches subcommands; this helper keeps the
// Node edge cases (no command, --help, unknown command) under test.
func cliMain(ctx context.Context, env *cliEnv, argv []string) int {
	args := parseCLIArgs(argv)
	command := ""
	if len(args.positional) > 0 {
		command = args.positional[0]
	}
	if command == "" || args.values["help"] != "" || args.values["h"] != "" {
		code := 0
		if command != "" {
			code = 1
		}
		_ = env.usage(code)
		return code
	}
	fn, ok := cliCommandsByName[command]
	if !ok {
		_ = env.die(`unknown command "` + command + `"`)
		return 1
	}
	return runCLI(ctx, env, fn, argv[1:])
}

func ptr(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

func TestCLIMatchesNodeScript(t *testing.T) {
	raw, err := os.ReadFile("testdata/cli/cli-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []cliCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 25 {
		t.Fatalf("expected the full CLI fixture set, got %d", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var mu sync.Mutex
			var got []recordedRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				defer mu.Unlock()
				idx := len(got)
				rec := recordedRequest{Method: r.Method, Path: r.URL.RequestURI()}
				for _, h := range []struct {
					dst  **string
					name string
				}{{&rec.Auth, "Authorization"}, {&rec.Accept, "Accept"}, {&rec.ContentType, "Content-Type"}} {
					if v := r.Header.Get(h.name); v != "" {
						*h.dst = &v
					}
				}
				if len(body) > 0 {
					s := string(body)
					rec.Body = &s
				}
				got = append(got, rec)
				if idx >= len(c.Requests) {
					w.WriteHeader(599)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.Requests[idx].Status)
				_, _ = io.WriteString(w, c.Requests[idx].Response)
			}))
			defer srv.Close()
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for name, content := range c.Files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			env := map[string]string{}
			for k, v := range c.Env {
				env[k] = strings.Replace(v, "@API@", srv.URL, 1)
			}
			var stdout, stderr strings.Builder
			cli := &cliEnv{
				Getenv: func(k string) string { return env[k] },
				Stdout: &stdout, Stderr: &stderr, Cwd: dir, HTTP: srv.Client(),
			}
			code := cliMain(context.Background(), cli, c.Args)
			if code != c.ExitCode {
				t.Errorf("exit %d, want %d", code, c.ExitCode)
			}
			if stdout.String() != c.Stdout {
				t.Errorf("stdout\n got: %q\nwant: %q", stdout.String(), c.Stdout)
			}
			gotErr := strings.ReplaceAll(strings.ReplaceAll(stderr.String(), srv.URL, "@API@"), dir, "@DIR@")
			if gotErr != c.Stderr {
				t.Errorf("stderr\n got: %q\nwant: %q", gotErr, c.Stderr)
			}
			for name, want := range c.Written {
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Errorf("missing written file %s", name)
					continue
				}
				if string(data) != want {
					t.Errorf("%s\n got: %q\nwant: %q", name, data, want)
				}
			}
			entries, _ := os.ReadDir(dir)
			if extra := len(entries) - len(c.Files) - len(c.Written); extra != 0 {
				t.Errorf("wrote %d unexpected files", extra)
			}
			if len(got) != len(c.Requests) {
				t.Fatalf("made %d requests, want %d", len(got), len(c.Requests))
			}
			for i, want := range c.Requests {
				g := got[i]
				if g.Method != want.Method || g.Path != want.Path || ptr(g.Auth) != ptr(want.Auth) ||
					ptr(g.Accept) != ptr(want.Accept) || ptr(g.ContentType) != ptr(want.ContentType) || ptr(g.Body) != ptr(want.Body) {
					t.Errorf("request %d\n got: %s %s auth=%s accept=%s ct=%s body=%s\nwant: %s %s auth=%s accept=%s ct=%s body=%s", i,
						g.Method, g.Path, ptr(g.Auth), ptr(g.Accept), ptr(g.ContentType), ptr(g.Body),
						want.Method, want.Path, ptr(want.Auth), ptr(want.Accept), ptr(want.ContentType), ptr(want.Body))
				}
			}
		})
	}
}

func TestYAMLEscapeRoundTrip(t *testing.T) {
	for _, v := range []string{"plain", "a: b", "#x", "-x", " lead", "trail ", "true", "null", `q"uote`, "back\\slash", "multi\nline", "", "ünï"} {
		doc := &yamlDoc{values: map[string]string{}}
		doc.set("title", v)
		parsed := parseYamlDocs(serializeDocs([]*yamlDoc{doc}, []string{"title"}))
		if v == "" {
			if len(parsed) != 0 {
				t.Errorf("empty value should serialise to no document")
			}
			continue
		}
		if got, _ := parsed[0].get("title"); got != v {
			t.Errorf("round trip %q -> %q", v, got)
		}
	}
}

func TestWriteFileUsesOwnerOnlyPermissions(t *testing.T) {
	dir := t.TempDir()
	env := &cliEnv{Cwd: dir}
	if err := env.writeFile("findings.yaml", "title: Secret PoC\n"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "findings.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file permissions = %o, want 600", perm)
	}
	if defaultCLIHTTPClient.Timeout <= 0 {
		t.Fatal("defaultCLIHTTPClient must set a non-zero timeout")
	}
	if defaultCLIHTTPClient.CheckRedirect == nil {
		t.Fatal("defaultCLIHTTPClient must not follow redirects by default")
	}
	tr, ok := defaultCLIHTTPClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("defaultCLIHTTPClient must enforce TLS 1.2 minimum")
	}
	if _, err := env.readFile(dir); err == nil || !strings.Contains(err.Error(), "EISDIR") {
		t.Fatalf("readFile(dir) = %v, want EISDIR", err)
	}
}

func TestExportTemplatesReadsEveryPage(t *testing.T) {
	const total = 230
	run := func(t *testing.T, paged bool) (int, string, string) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			first := 0
			if paged && r.URL.Query().Get("page") == "2" {
				first = 200
			}
			rows := []map[string]any{}
			for i := first; i < min(first+200, total); i++ {
				rows = append(rows, map[string]any{"id": fmt.Sprintf("template-%03d", i), "title": "Template"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": rows})
		}))
		defer srv.Close()
		dir := t.TempDir()
		var stdout, stderr strings.Builder
		env := &cliEnv{Stdout: &stdout, Stderr: &stderr, Cwd: dir, HTTP: srv.Client(), Getenv: func(name string) string {
			return map[string]string{"DINGODOCS_API_URL": srv.URL, "DINGODOCS_API_KEY": "test-key"}[name]
		}}
		code := cliMain(context.Background(), env, []string{"export-templates", "--out", "templates.yaml"})
		written, _ := os.ReadFile(filepath.Join(dir, "templates.yaml"))
		return code, string(written), stderr.String()
	}
	code, written, stderr := run(t, true)
	if code != 0 || strings.Count(written, "id: template-") != total {
		t.Fatalf("code %d, %d templates, stderr %q", code, strings.Count(written, "id: template-"), stderr)
	}
	if code, _, stderr := run(t, false); code == 0 || !strings.Contains(stderr, "only the first 200 templates") {
		t.Fatalf("a server without paging must not look complete: code %d, stderr %q", code, stderr)
	}
}
