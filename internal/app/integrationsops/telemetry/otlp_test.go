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
		"OTEL_EXPORTER_OTLP_HEADERS":  "Authorization=Bearer%20secret-token,X-Env=prod",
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
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("Authorization = %q, want Bearer secret-token", gotAuth)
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
