package tooling

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ready" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"not_ready"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ok.Close()
	if err := healthcheck(context.Background(), ok.URL+"/api/health", nil); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := healthcheck(context.Background(), ok.URL+"/api/ready", &out); err == nil {
		t.Fatal("503 must fail")
	}
	if out.String() != "{\"status\":\"not_ready\"}\n" {
		t.Fatalf("--print body = %q", out.String())
	}
	ok.Close()
	if err := healthcheck(context.Background(), ok.URL+"/api/health", nil); err == nil {
		t.Fatal("connection refused must fail")
	}
}

// A path without a leading slash (or any unknown argument) is a usage
// error, never a silent probe of /api/health.
func TestHealthcheckArguments(t *testing.T) {
	var paths []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
	}))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = listener
	srv.Start()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	t.Setenv("PORT", port)
	for _, bad := range [][]string{{"api/ready"}, {"--verbose"}, {"/api/ready", "/api/health"}, {"/api/ready", "--print", "x"}} {
		if err := runHealthcheck(context.Background(), bad); err == nil || err.Error() != healthcheckUsage {
			t.Errorf("runHealthcheck(%q) = %v, want usage error", bad, err)
		}
	}
	if len(paths) != 0 {
		t.Fatalf("usage errors must not probe, got %v", paths)
	}
	for _, good := range [][]string{nil, {"/api/ready"}, {"--print", "/api/ready"}} {
		if err := runHealthcheck(context.Background(), good); err != nil {
			t.Errorf("runHealthcheck(%q) = %v", good, err)
		}
	}
	if want := []string{"/api/health", "/api/ready", "/api/ready"}; len(paths) != 3 || paths[0] != want[0] || paths[1] != want[1] || paths[2] != want[2] {
		t.Fatalf("paths = %v", paths)
	}
}

func TestHealthcheckRejectsInvalidPortPathAndRedirects(t *testing.T) {
	t.Setenv("PORT", "99999")
	if err := runHealthcheck(context.Background(), nil); err == nil {
		t.Fatal("out-of-range PORT must fail")
	}
	t.Setenv("PORT", "notaport")
	if err := runHealthcheck(context.Background(), nil); err == nil {
		t.Fatal("non-numeric PORT must fail")
	}

	t.Setenv("PORT", "3000")
	for _, bad := range [][]string{{"//evil.example/api/health"}, {"/api/health\r\nX-Bad: 1"}, {"/api/health extra"}} {
		if err := runHealthcheck(context.Background(), bad); err == nil || err.Error() != healthcheckUsage {
			t.Fatalf("runHealthcheck(%q) = %v, want usage error", bad, err)
		}
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	if err := healthcheck(context.Background(), target.URL+"/redirect", nil); err == nil {
		t.Fatal("302 redirect must fail healthcheck rather than follow to 200")
	}
}
