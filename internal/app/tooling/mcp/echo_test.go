package mcp

import (
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dingodocs/internal/app/tooling/jsonv"
)

// Go twin of testdata/echo-server.mjs: identical canonical responses so the
// recorded TS transcripts can be replayed against the Go client.
var echoFailures = map[string]struct {
	status int
	body   string
}{
	"00000000-0000-4000-8000-0000000000e1": {404, `{"error":{"code":"not_found","message":"The requested engagement was not found"},"requestId":"r"}`},
	"00000000-0000-4000-8000-0000000000e2": {500, "<html>oops</html>"},
	"00000000-0000-4000-8000-0000000000e3": {200, `{"items":[]}`},
	"00000000-0000-4000-8000-0000000000e4": {200, "not json"},
	"00000000-0000-4000-8000-0000000000e5": {403, `{"error":{"code":"insufficient_scope","message":""}}`},
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func startEcho(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		for id, f := range echoFailures {
			if strings.Contains(r.URL.RequestURI(), id) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(f.status)
				_, _ = w.Write([]byte(f.body))
				return
			}
		}
		contentType := r.Header.Get("Content-Type")
		var body any
		switch {
		case strings.HasPrefix(contentType, "multipart/form-data"):
			_, params, _ := mime.ParseMediaType(contentType)
			mr := multipart.NewReader(strings.NewReader(string(raw)), params["boundary"])
			parts := []any{}
			for {
				p, err := mr.NextRawPart()
				if err != nil {
					break
				}
				value, _ := io.ReadAll(p)
				_, dp, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
				var filename any
				if fn, ok := dp["filename"]; ok {
					filename = fn
				}
				parts = append(parts, jsonv.NewObject(
					"name", nullable(dp["name"]),
					"filename", filename,
					"type", nullable(strings.TrimSpace(p.Header.Get("Content-Type"))),
					"value", string(value),
				))
			}
			body = parts
		case len(raw) > 0:
			body = string(raw)
		}
		ct := any(nil)
		if contentType != "" {
			ct = strings.Split(contentType, ";")[0]
		}
		data := jsonv.NewObject(
			"method", r.Method,
			"path", r.URL.RequestURI(),
			"auth", nullable(r.Header.Get("Authorization")),
			"source", nullable(r.Header.Get("X-DingoDocs-Source")),
			"contentType", ct,
			"body", body,
		)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jsonv.Stringify(jsonv.NewObject("data", data), "")))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}
