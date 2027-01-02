package audit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Mirrors redactAuditValues in src/lib/audit/log.ts and checks nested slices.
func TestRedact(t *testing.T) {
	input := map[string]any{
		"name":   "x",
		"apiKey": "dd_pat_x",
		"nested": map[string]any{"password": "p", "ok": 1},
		"list": []any{
			"a",
			map[string]any{"accessToken": "tok-1", "label": "keep"},
			[]any{map[string]any{"Authorization": "Bearer abc"}},
		},
		"records": []map[string]any{
			{"webhookSecret": "whsec_1", "id": "w1"},
		},
		"headers": map[string]string{
			"Authorization": "Bearer secret-tok",
			"X-Request-Id":  "req-1",
		},
		"headerList": []map[string]string{
			{"cookie": "sid=abc", "accept": "application/json"},
		},
	}
	out := Redact(input)
	if out["apiKey"] != "[REDACTED]" || out["name"] != "x" {
		t.Fatal(out)
	}
	nested := out["nested"].(map[string]any)
	if nested["password"] != "[REDACTED]" || nested["ok"] != 1 {
		t.Fatal(nested)
	}
	list := out["list"].([]any)
	if list[0] != "a" {
		t.Fatalf("scalar list item altered: %v", list[0])
	}
	item := list[1].(map[string]any)
	if item["accessToken"] != "[REDACTED]" || item["label"] != "keep" {
		t.Fatalf("slice map not redacted: %v", item)
	}
	deep := list[2].([]any)[0].(map[string]any)
	if deep["Authorization"] != "[REDACTED]" {
		t.Fatalf("nested slice map not redacted: %v", deep)
	}
	recs := out["records"].([]map[string]any)
	if recs[0]["webhookSecret"] != "[REDACTED]" || recs[0]["id"] != "w1" {
		t.Fatalf("[]map[string]any not redacted: %v", recs)
	}
	hdrs := out["headers"].(map[string]string)
	if hdrs["Authorization"] != "[REDACTED]" || hdrs["X-Request-Id"] != "req-1" {
		t.Fatalf("map[string]string not redacted: %v", hdrs)
	}
	hdrList := out["headerList"].([]map[string]string)
	if hdrList[0]["cookie"] != "[REDACTED]" || hdrList[0]["accept"] != "application/json" {
		t.Fatalf("[]map[string]string not redacted: %v", hdrList)
	}
	// Original input must not be mutated.
	if input["records"].([]map[string]any)[0]["webhookSecret"] != "whsec_1" ||
		input["headers"].(map[string]string)["Authorization"] != "Bearer secret-tok" ||
		input["headerList"].([]map[string]string)[0]["cookie"] != "sid=abc" {
		t.Fatal("caller input mutated")
	}
	if Redact(nil) != nil {
		t.Fatal("nil stays nil")
	}
}

func TestMetaFromRequest(t *testing.T) {
	if got := MetaFrom(nil); got != (RequestMeta{}) {
		t.Fatalf("nil request: %+v", got)
	}
	req := httptest.NewRequest("POST", "/api/v1/findings", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	req.Header.Set("User-Agent", "DingoTest/1.0")
	req.Header.Set("X-Request-Id", "req-42")
	got := MetaFrom(req)
	if got.IPAddress != "203.0.113.9" || got.UserAgent != "DingoTest/1.0" || got.RequestID != "req-42" {
		t.Fatalf("unexpected meta: %+v", got)
	}
}

func TestImpersonationContextAndAttribution(t *testing.T) {
	// Without impersonation context, actorID and metadata are untouched.
	actor := "user-1"
	orig := map[string]any{"k": "v"}
	out := ApplyImpersonation(context.Background(), &actor, orig)
	if actor != "user-1" || out["impersonatedBy"] != nil {
		t.Fatalf("unexpected mutation without impersonation: actor=%q meta=%v", actor, out)
	}

	// Middleware installs mutable holder populated downstream during request handling.
	var capturedActor string
	var capturedMeta map[string]any
	h := ContextMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		SetImpersonation(r.Context(), Impersonation{ImpersonatedBy: "admin-1", ImpersonatedUserID: "target-1"})
		capturedActor = "target-1"
		capturedMeta = ApplyImpersonation(r.Context(), &capturedActor, orig)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/v1/test", nil))
	if capturedActor != "admin-1" || capturedMeta["impersonatedBy"] != "admin-1" || capturedMeta["impersonatedUserId"] != "target-1" || capturedMeta["k"] != "v" {
		t.Fatalf("unexpected middleware attribution: actor=%q meta=%v", capturedActor, capturedMeta)
	}
	if _, mutated := orig["impersonatedBy"]; mutated {
		t.Fatal("caller metadata map was mutated")
	}

	// ApplyImpersonationAny supports struct metadata as well.
	ctx := WithImpersonation(context.Background(), Impersonation{ImpersonatedBy: "admin-2", ImpersonatedUserID: "target-2"})
	actor2 := "target-2"
	anyOut := ApplyImpersonationAny(ctx, &actor2, struct {
		Field string `json:"field"`
	}{Field: "title"})
	m, ok := anyOut.(map[string]any)
	if !ok || actor2 != "admin-2" || m["field"] != "title" || m["impersonatedBy"] != "admin-2" || m["impersonatedUserId"] != "target-2" {
		t.Fatalf("unexpected ApplyImpersonationAny: actor=%q meta=%#v", actor2, anyOut)
	}
}
