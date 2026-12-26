package telemetry

import (
	"context"
	"errors"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type DomainFailure struct{}

func (*DomainFailure) Error() string { return "secret detail" }

// Install installs a recording provider and returns it (tests only).
func Install(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)))
	t.Cleanup(func() { otel.SetTracerProvider(previous) })
	return recorder
}

// withSpan: OK on success; on failure the status message is the error
// class name, never its message (telemetry.ts).
func TestWithSpanStatusAndAttributes(t *testing.T) {
	recorder := Install(t)
	_ = WithSpan(context.Background(), "job.process", map[string]any{"job.type": "x", "job.attempt": 2}, func(context.Context) error { return nil })
	err := WithSpan(context.Background(), "job.process", nil, func(context.Context) error { return &DomainFailure{} })
	_ = WithSpan(context.Background(), "job.process", nil, func(context.Context) error { return errors.New("plain") })
	spans := recorder.Ended()
	if err == nil || len(spans) != 3 {
		t.Fatalf("err %v spans %d", err, len(spans))
	}
	if spans[0].Status().Code != codes.Ok || spans[0].Name() != "job.process" {
		t.Fatalf("ok span %+v", spans[0].Status())
	}
	attrs := map[attribute.Key]attribute.Value{}
	for _, kv := range spans[0].Attributes() {
		attrs[kv.Key] = kv.Value
	}
	if attrs["job.type"].AsString() != "x" || attrs["job.attempt"].AsInt64() != 2 {
		t.Fatalf("attrs %v", spans[0].Attributes())
	}
	if s := spans[1].Status(); s.Code != codes.Error || s.Description != "DomainFailure" {
		t.Fatalf("error span %+v", s)
	}
	if s := spans[2].Status(); s.Code != codes.Error || s.Description != "errorString" {
		t.Fatalf("plain error span %+v", s)
	}
	if got := errorName(nil); got != "UnknownError" {
		t.Fatalf("errorName(nil) = %q, want UnknownError", got)
	}
}
