// Package telemetry provides OpenTelemetry span instrumentation (WithSpan)
// and optional OTLP/HTTP JSON trace export when OTEL_EXPORTER_OTLP_ENDPOINT
// is configured. When unset, spans go to the global no-op tracer provider.
package telemetry

import (
	"context"
	"fmt"
	"reflect"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const tracerName = "dingodocs"

func toAttributes(attrs map[string]any) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(attrs))
	for k, v := range attrs {
		switch x := v.(type) {
		case string:
			out = append(out, attribute.String(k, x))
		case bool:
			out = append(out, attribute.Bool(k, x))
		case int:
			out = append(out, attribute.Int(k, x))
		case int64:
			out = append(out, attribute.Int64(k, x))
		case float64:
			out = append(out, attribute.Float64(k, x))
		default:
			out = append(out, attribute.String(k, fmt.Sprint(x)))
		}
	}
	return out
}

// WithSpan mirrors withSpan: OK status on success; on failure the status
// message is the error type name, never its message.
func WithSpan(ctx context.Context, name string, attrs map[string]any, operation func(ctx context.Context) error) error {
	ctx, span := otel.Tracer(tracerName).Start(ctx, name, trace.WithAttributes(toAttributes(attrs)...))
	defer span.End()
	err := operation(ctx)
	if err != nil {
		span.SetStatus(codes.Error, errorName(err))
		return err
	}
	span.SetStatus(codes.Ok, "")
	return nil
}

func errorName(err error) string {
	if err == nil {
		return "UnknownError"
	}
	t := reflect.TypeOf(err)
	if t == nil {
		return "UnknownError"
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Name() == "" {
		return "UnknownError"
	}
	return t.Name()
}
