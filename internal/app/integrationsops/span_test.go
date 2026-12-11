package integrationsops

import (
	"context"
	"errors"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"dingodocs/internal/app"
	"dingodocs/internal/config"
	"dingodocs/internal/jobs"
)

// processJob ran every job inside withSpan("job.process", {job.type,
// job.attempt}); the Go registry (used by the dispatcher and
// /api/internal/jobs/run) does the same, including the "no handler" failure.
func TestJobsRunInsideJobProcessSpan(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)))
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	cfg, _ := config.FromEnv(func(string) string { return "" })
	st := newState(&app.Deps{Config: cfg, Services: &app.Services{}})
	st.registry.Register("report.generate", func(context.Context, jobs.Job) error { return errors.New("render failed") })
	_ = st.registry.Handle(context.Background(), jobs.Job{ID: "1", Type: "health.noop", Attempts: 1})
	_ = st.registry.Handle(context.Background(), jobs.Job{ID: "2", Type: "report.generate", Attempts: 3})
	err := st.registry.Handle(context.Background(), jobs.Job{ID: "3", Type: "unknown.type", Attempts: 1})
	if err == nil || err.Error() != "No handler registered for job type unknown.type" {
		t.Fatalf("no handler: %v", err)
	}
	spans := recorder.Ended()
	if len(spans) != 3 {
		t.Fatalf("spans %d", len(spans))
	}
	for i, want := range []struct {
		jobType string
		attempt int64
		code    codes.Code
	}{{"health.noop", 1, codes.Ok}, {"report.generate", 3, codes.Error}, {"unknown.type", 1, codes.Error}} {
		attrs := map[attribute.Key]attribute.Value{}
		for _, kv := range spans[i].Attributes() {
			attrs[kv.Key] = kv.Value
		}
		if spans[i].Name() != "job.process" || attrs["job.type"].AsString() != want.jobType ||
			attrs["job.attempt"].AsInt64() != want.attempt || attrs["job.runtime"].AsString() != "go" || spans[i].Status().Code != want.code {
			t.Fatalf("span %d: %s %v %+v", i, spans[i].Name(), spans[i].Attributes(), spans[i].Status())
		}
	}
}
