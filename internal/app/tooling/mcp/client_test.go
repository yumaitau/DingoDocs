package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	_, err := c.ListEngagements(context.Background())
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
