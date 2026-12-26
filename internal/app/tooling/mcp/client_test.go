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
