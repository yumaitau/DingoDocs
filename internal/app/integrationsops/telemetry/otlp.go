package telemetry

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"dingodocs/internal/logx"
)

// Setup installs a global OpenTelemetry TracerProvider exporting spans via
// OTLP/HTTP JSON when OTEL_EXPORTER_OTLP_ENDPOINT is configured. When unset,
// it leaves the global no-op provider active and returns a nil shutdown func.
func Setup(ctx context.Context, getenv func(string) string) func(context.Context) error {
	rawEndpoint := strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if rawEndpoint == "" {
		return nil
	}
	tracesURL, host, err := resolveTracesURL(rawEndpoint)
	if err != nil {
		logx.Warn("telemetry.otlp.invalid_endpoint", map[string]any{"detail": err.Error()})
		return nil
	}
	serviceName := strings.TrimSpace(getenv("OTEL_SERVICE_NAME"))
	if serviceName == "" {
		serviceName = "dingodocs"
	}
	headers := parseOTLPHeaders(getenv("OTEL_EXPORTER_OTLP_HEADERS"))
	exporter := &otlpHTTPExporter{
		endpoint: tracesURL,
		headers:  headers,
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	res := resource.NewSchemaless(attribute.String("service.name", serviceName))
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	)
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		if err != nil {
			logx.Warn("telemetry.otlp.error", map[string]any{"detail": err.Error()})
		}
	}))
	otel.SetTracerProvider(tp)
	logx.Info("telemetry.otlp.enabled", map[string]any{"host": host, "serviceName": serviceName})
	return tp.Shutdown
}

func resolveTracesURL(raw string) (endpoint, host string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("OTEL_EXPORTER_OTLP_ENDPOINT is not a valid URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", fmt.Errorf("OTEL_EXPORTER_OTLP_ENDPOINT must use http:// or https:// with a host")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/traces"
	} else if !strings.HasSuffix(u.Path, "/v1/traces") {
		u.Path = strings.TrimRight(u.Path, "/") + "/v1/traces"
	}
	return u.String(), u.Host, nil
}

// parseOTLPHeaders parses the standard W3C/OTel comma-separated key=value
// header list (percent-decoding values per the OTLP specification).
func parseOTLPHeaders(raw string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if decoded, err := url.PathUnescape(v); err == nil {
			v = decoded
		}
		out[k] = v
	}
	return out
}

// otlpHTTPExporter implements sdktrace.SpanExporter over OTLP/HTTP JSON
// without pulling additional exporter module trees into go.mod.
type otlpHTTPExporter struct {
	endpoint string
	headers  map[string]string
	client   *http.Client
}

func (e *otlpHTTPExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if len(spans) == 0 {
		return nil
	}
	body, err := marshalOTLPJSON(spans)
	if err != nil {
		return err
	}
	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range e.headers {
			req.Header.Set(k, v)
		}
		resp, err := e.client.Do(req)
		if err != nil {
			lastErr = err
			if attempt+1 == maxAttempts || ctx.Err() != nil {
				return err
			}
			if waitErr := sleepWithContext(ctx, time.Duration(100<<attempt)*time.Millisecond); waitErr != nil {
				return waitErr
			}
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			logOTLPPartialSuccess(respBody)
			return nil
		}
		lastErr = fmt.Errorf("otlp export returned HTTP %d", resp.StatusCode)
		if !isRetryableOTLPStatus(resp.StatusCode) || attempt+1 == maxAttempts {
			return lastErr
		}
		delay := retryAfterDelay(resp.Header.Get("Retry-After"), time.Duration(100<<attempt)*time.Millisecond)
		if waitErr := sleepWithContext(ctx, delay); waitErr != nil {
			return waitErr
		}
	}
	return lastErr
}

func isRetryableOTLPStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func retryAfterDelay(header string, fallback time.Duration) time.Duration {
	header = strings.TrimSpace(header)
	if secs, err := strconv.Atoi(header); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > 2*time.Second {
			return 2 * time.Second
		}
		return d
	}
	return fallback
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func logOTLPPartialSuccess(body []byte) {
	if len(body) == 0 {
		return
	}
	var parsed struct {
		PartialSuccess *struct {
			RejectedSpans json.RawMessage `json:"rejectedSpans"`
			ErrorMessage  string          `json:"errorMessage"`
		} `json:"partialSuccess"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.PartialSuccess == nil {
		return
	}
	rejected := strings.Trim(strings.TrimSpace(string(parsed.PartialSuccess.RejectedSpans)), `"`)
	n, err := strconv.ParseInt(rejected, 10, 64)
	if err != nil || n <= 0 {
		return
	}
	msg := strings.TrimSpace(parsed.PartialSuccess.ErrorMessage)
	if len(msg) > 200 {
		msg = msg[:200]
	}
	logx.Warn("telemetry.otlp.partial_success", map[string]any{
		"rejectedSpans": n,
		"detail":        msg,
	})
}

func (e *otlpHTTPExporter) Shutdown(context.Context) error { return nil }

// Minimal OTLP/HTTP JSON trace request structs (per opentelemetry-proto
// opentelemetry/proto/trace/v1/trace.proto).
type otlpExportRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes,omitempty"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId,omitempty"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes,omitempty"`
	Status            otlpStatus     `json:"status"`
}

type otlpStatus struct {
	Message string `json:"message,omitempty"`
	Code    int    `json:"code"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string  `json:"stringValue,omitempty"`
	BoolValue   *bool    `json:"boolValue,omitempty"`
	IntValue    *string  `json:"intValue,omitempty"`
	DoubleValue *float64 `json:"doubleValue,omitempty"`
}

func marshalOTLPJSON(spans []sdktrace.ReadOnlySpan) ([]byte, error) {
	var resAttrs []otlpKeyValue
	if len(spans) > 0 && spans[0].Resource() != nil {
		resAttrs = encodeAttributes(spans[0].Resource().Attributes())
	}
	encoded := make([]otlpSpan, 0, len(spans))
	for _, sp := range spans {
		sc := sp.SpanContext()
		tid := sc.TraceID()
		sid := sc.SpanID()
		item := otlpSpan{
			TraceID:           hex.EncodeToString(tid[:]),
			SpanID:            hex.EncodeToString(sid[:]),
			Name:              sp.Name(),
			Kind:              otlpSpanKind(sp.SpanKind()),
			StartTimeUnixNano: fmt.Sprintf("%d", sp.StartTime().UnixNano()),
			EndTimeUnixNano:   fmt.Sprintf("%d", sp.EndTime().UnixNano()),
			Attributes:        encodeAttributes(sp.Attributes()),
			Status: otlpStatus{
				Code:    otlpStatusCode(sp.Status().Code),
				Message: sp.Status().Description,
			},
		}
		if sp.Parent().IsValid() {
			pid := sp.Parent().SpanID()
			item.ParentSpanID = hex.EncodeToString(pid[:])
		}
		encoded = append(encoded, item)
	}
	return json.Marshal(otlpExportRequest{
		ResourceSpans: []otlpResourceSpans{{
			Resource: otlpResource{Attributes: resAttrs},
			ScopeSpans: []otlpScopeSpans{{
				Scope: otlpScope{Name: tracerName},
				Spans: encoded,
			}},
		}},
	})
}

func otlpSpanKind(k trace.SpanKind) int {
	switch k {
	case trace.SpanKindInternal:
		return 1
	case trace.SpanKindServer:
		return 2
	case trace.SpanKindClient:
		return 3
	case trace.SpanKindProducer:
		return 4
	case trace.SpanKindConsumer:
		return 5
	default:
		return 1
	}
}

func otlpStatusCode(c codes.Code) int {
	switch c {
	case codes.Ok:
		return 1
	case codes.Error:
		return 2
	default:
		return 0
	}
}

func encodeAttributes(attrs []attribute.KeyValue) []otlpKeyValue {
	if len(attrs) == 0 {
		return nil
	}
	out := make([]otlpKeyValue, 0, len(attrs))
	for _, kv := range attrs {
		var val otlpAnyValue
		switch kv.Value.Type() {
		case attribute.BOOL:
			b := kv.Value.AsBool()
			val.BoolValue = &b
		case attribute.INT64:
			s := fmt.Sprintf("%d", kv.Value.AsInt64())
			val.IntValue = &s
		case attribute.FLOAT64:
			f := kv.Value.AsFloat64()
			val.DoubleValue = &f
		default:
			s := kv.Value.Emit()
			val.StringValue = &s
		}
		out = append(out, otlpKeyValue{Key: string(kv.Key), Value: val})
	}
	return out
}
