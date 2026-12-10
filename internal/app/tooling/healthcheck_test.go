package tooling

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ready" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	if err := healthcheck(context.Background(), ok.URL+"/api/health"); err != nil {
		t.Fatal(err)
	}
	if err := healthcheck(context.Background(), ok.URL+"/api/ready"); err == nil {
		t.Fatal("503 must fail")
	}
	ok.Close()
	if err := healthcheck(context.Background(), ok.URL+"/api/health"); err == nil {
		t.Fatal("connection refused must fail")
	}
}
