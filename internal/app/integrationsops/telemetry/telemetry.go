// Package telemetry ports src/lib/observability/telemetry.ts (withSpan)
// and adds the OTLP exporter wiring the Node app only declared
// (OTEL_EXPORTER_OTLP_ENDPOINT in .env.example / docker-compose.yml).
// Without that variable spans go to the global no-op provider, exactly like
// @opentelemetry/api without an SDK.
package telemetry

import (
	"context"
	"fmt"
	"reflect"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const tracerName = "dingodocs"

// Setup installs an OTLP/HTTP batch exporter when
// OTEL_EXPORTER_OTLP_ENDPOINT is set (the exporter itself reads the
// standard OTEL_* variables). It returns a shutdown function.
func Setup(ctx context.Context, getenv func(string) string, version string) (func(context.Context) error, error) {
	if getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") == "" {
		return func(context.Context) error { return nil }, nil
	}
	exporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, err
	}
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(
		attribute.String("service.name", "dingodocs"),
		attribute.String("service.version", version),
	))
	if err != nil {
		res = resource.Default()
	}
	provider := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter), sdktrace.WithResource(res))
	otel.SetTracerProvider(provider)
	return provider.Shutdown, nil
}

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
	ctx, span := otel.Tracer(tracerName).Start(ctx, name)
	defer span.End()
	span.SetAttributes(toAttributes(attrs)...)
	err := operation(ctx)
	if err != nil {
		span.SetStatus(codes.Error, errorName(err))
		return err
	}
	span.SetStatus(codes.Ok, "")
	return nil
}

func errorName(err error) string {
	t := reflect.TypeOf(err)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Name() == "" {
		return "UnknownError"
	}
	return t.Name()
}
