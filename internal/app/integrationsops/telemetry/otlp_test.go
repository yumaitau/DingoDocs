package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"
)

func TestSetupNoEndpointIsNoOp(t *testing.T) {
	prev := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	otel.SetTracerProvider(noop.NewTracerProvider())

	if shutdown := Setup(context.Background(), func(string) string { return "" }); shutdown != nil {
		t.Fatalf("expected nil shutdown when OTEL_EXPORTER_OTLP_ENDPOINT is unset")
	}
}

func TestSetupInvalidEndpointIgnored(t *testing.T) {
	prev := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	otel.SetTracerProvider(noop.NewTracerProvider())

	if shutdown := Setup(context.Background(), func(k string) string {
		if k == "OTEL_EXPORTER_OTLP_ENDPOINT" {
			return "ftp://collector.invalid"
		}
		return ""
	}); shutdown != nil {
		t.Fatalf("expected nil shutdown for unsupported endpoint scheme")
	}
}

func TestSetupExportsSpansViaOTLPHTTPJSON(t *testing.T) {
	prev := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	var mu sync.Mutex
	var gotPath, gotAuth, gotContentType string
	var gotPayload otlpExportRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	env := map[string]string{
		"OTEL_EXPORTER_OTLP_ENDPOINT": srv.URL,
		"OTEL_EXPORTER_OTLP_HEADERS":  "Authorization=Bearer%20abc+def/ghi==,X-Env=prod",
		"OTEL_SERVICE_NAME":           "dingodocs-test",
	}
	shutdown := Setup(context.Background(), func(k string) string { return env[k] })
	if shutdown == nil {
		t.Fatal("expected non-nil shutdown when OTEL_EXPORTER_OTLP_ENDPOINT is set")
	}

	if err := WithSpan(context.Background(), "job.process", map[string]any{"job.type": "evidence.scan", "job.attempt": 1}, func(context.Context) error {
		return nil
	}); err != nil {
		t.Fatalf("WithSpan ok: %v", err)
	}
	_ = WithSpan(context.Background(), "job.fail", map[string]any{"job.type": "report.generate"}, func(context.Context) error {
		return errors.New("boom")
	})

	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/v1/traces" {
		t.Fatalf("path = %q, want /v1/traces", gotPath)
	}
	if gotAuth != "Bearer abc+def/ghi==" {
		t.Fatalf("Authorization = %q, want Bearer abc+def/ghi==", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", gotContentType)
	}
	if len(gotPayload.ResourceSpans) != 1 || len(gotPayload.ResourceSpans[0].ScopeSpans) != 1 {
		t.Fatalf("unexpected OTLP payload: %+v", gotPayload)
	}
	spans := gotPayload.ResourceSpans[0].ScopeSpans[0].Spans
	if len(spans) != 2 {
		t.Fatalf("exported spans = %d, want 2", len(spans))
	}
	if spans[0].Name != "job.process" || spans[0].Status.Code != 1 {
		t.Fatalf("span[0] = %+v, want job.process Ok(1)", spans[0])
	}
	if spans[1].Name != "job.fail" || spans[1].Status.Code != 2 || spans[1].Status.Message != "errorString" {
		t.Fatalf("span[1] = %+v, want job.fail Error(2) errorString", spans[1])
	}
}

func TestOTLPExporterDoesNotFollowRedirects(t *testing.T) {
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	exp := &otlpHTTPExporter{
		endpoint: redirector.URL + "/v1/traces",
		headers:  map[string]string{"Authorization": "Bearer secret"},
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	// Trigger a real span export via a synchronous tracer provider.
	prev := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	shutdown := Setup(context.Background(), func(k string) string {
		if k == "OTEL_EXPORTER_OTLP_ENDPOINT" {
			return redirector.URL
		}
		if k == "OTEL_EXPORTER_OTLP_HEADERS" {
			return "Authorization=Bearer%20secret"
		}
		return ""
	})
	_ = WithSpan(context.Background(), "job.redirect", nil, func(context.Context) error { return nil })
	_ = shutdown(context.Background())
	if followed {
		t.Fatal("OTLP exporter followed redirect and could leak auth headers")
	}
	if err := exp.ExportSpans(context.Background(), nil); err != nil {
		t.Fatalf("empty export should be no-op: %v", err)
	}
}

func TestOTLPExporterRetriesTransientAndHandlesPartialSuccess(t *testing.T) {
	prev := otel.GetTracerProvider()
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		n := attempts
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedSpans":"1","errorMessage":"attribute dropped"}}`))
	}))
	defer srv.Close()

	shutdown := Setup(context.Background(), func(k string) string {
		if k == "OTEL_EXPORTER_OTLP_ENDPOINT" {
			return srv.URL
		}
		return ""
	})
	_ = WithSpan(context.Background(), "job.retry", nil, func(context.Context) error { return nil })
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2 (retry 503 once, do not retry 200 partialSuccess)", attempts)
	}
}
