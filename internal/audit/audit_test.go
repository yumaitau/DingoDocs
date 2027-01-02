package audit

import (
	"context"
	"encoding/json"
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

func TestRedactSafeIdentifierKeys(t *testing.T) {
	input := map[string]any{
		"jiraKey":            "SEC-101",
		"stableKey":          "finding-stable-1",
		"apiKeyId":           "11111111-1111-1111-1111-111111111111",
		"apiKeyKind":         "service",
		"apiKeyPrefix":       "dd_svc_abcd",
		"serviceAccountId":   "22222222-2222-2222-2222-222222222222",
		"serviceAccountName": "Scanner Bot",
		// Must stay strictly redacted:
		"apiKey":       "dd_svc_secretvalue",
		"apiKeySecret": "super-secret",
		"secretKey":    "s3-secret",
		"keyHash":      "deadbeef",
		"myJiraKey":    "should-redact",
		"password":     "hunter2",
		"accessToken":  "tok-123",
	}
	out := Redact(input)
	for k, want := range map[string]string{
		"jiraKey":            "SEC-101",
		"stableKey":          "finding-stable-1",
		"apiKeyId":           "11111111-1111-1111-1111-111111111111",
		"apiKeyKind":         "service",
		"apiKeyPrefix":       "dd_svc_abcd",
		"serviceAccountId":   "22222222-2222-2222-2222-222222222222",
		"serviceAccountName": "Scanner Bot",
	} {
		if out[k] != want {
			t.Errorf("safe key %q = %v, want %q", k, out[k], want)
		}
	}
	for _, secret := range []string{"apiKey", "apiKeySecret", "secretKey", "keyHash", "myJiraKey", "password", "accessToken"} {
		if out[secret] != "[REDACTED]" {
			t.Errorf("secret key %q = %v, want [REDACTED]", secret, out[secret])
		}
	}
}

func TestContextMetaAPIKeyPrincipalAndRefusal(t *testing.T) {
	var gotMeta RequestMeta
	var gotMetaMap map[string]any
	var gotPrincipal Principal
	var gotRefusal bool

	h := ContextMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		gotMeta = MetaFromContext(ctx)
		SetPrincipal(ctx, Principal{OrganisationID: "org-1", ActorID: "creator-1", ServiceAccountID: "sa-1"})
		SetAPIKey(ctx, APIKeyAttribution{
			APIKeyID:           "key-1",
			APIKeyKind:         "service",
			APIKeyPrefix:       "dd_svc_1234",
			ServiceAccountID:   "sa-1",
			ServiceAccountName: "CI Scanner",
		})
		MarkRefusalAudited(ctx)
		gotPrincipal = PrincipalFrom(ctx)
		gotRefusal = IsRefusalAudited(ctx)
		gotMetaMap = ApplyAPIKey(ctx, map[string]any{"existing": true})
	}))
	req := httptest.NewRequest("POST", "/api/v1/findings", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("User-Agent", "Scanner/2.0")
	req.Header.Set("X-Request-Id", "req-ctx-1")
	h.ServeHTTP(httptest.NewRecorder(), req)

	if gotMeta.IPAddress != "198.51.100.7" || gotMeta.UserAgent != "Scanner/2.0" || gotMeta.RequestID != "req-ctx-1" {
		t.Fatalf("unexpected context meta: %+v", gotMeta)
	}
	if gotPrincipal.OrganisationID != "org-1" || gotPrincipal.ActorID != "creator-1" || gotPrincipal.ServiceAccountID != "sa-1" {
		t.Fatalf("unexpected principal: %+v", gotPrincipal)
	}
	if !gotRefusal {
		t.Fatal("expected IsRefusalAudited true")
	}
	if gotMetaMap["apiKeyId"] != "key-1" || gotMetaMap["apiKeyKind"] != "service" || gotMetaMap["apiKeyPrefix"] != "dd_svc_1234" ||
		gotMetaMap["serviceAccountId"] != "sa-1" || gotMetaMap["serviceAccountName"] != "CI Scanner" || gotMetaMap["existing"] != true {
		t.Fatalf("unexpected ApplyAPIKey metadata: %#v", gotMetaMap)
	}

	// Personal API keys leave metadata untouched.
	patCtx := WithAPIKey(context.Background(), APIKeyAttribution{
		APIKeyID:     "pat-1",
		APIKeyKind:   "personal",
		APIKeyPrefix: "dd_pat_9999",
	})
	orig := map[string]any{"fields": []string{"status"}}
	patOut := ApplyAPIKey(patCtx, orig)
	if _, exists := patOut["apiKeyId"]; exists {
		t.Fatalf("personal key should not inject apiKeyId: %#v", patOut)
	}
}

func TestRedactNormalizesStructsPointersSlicesAndNamedMaps(t *testing.T) {
	type nestedCred struct {
		Password string `json:"password"`
		JiraKey  string `json:"jiraKey"`
		Label    string `json:"label"`
	}
	type customMeta map[string]any
	var nilPtr *nestedCred

	input := map[string]any{
		"structVal": nestedCred{Password: "s3cr3t", JiraKey: "SEC-42", Label: "ok"},
		"ptrVal":    &nestedCred{Password: "ptr-secret", JiraKey: "SEC-43", Label: "ptr-ok"},
		"nilPtr":    nilPtr,
		"sliceVal": []nestedCred{
			{Password: "slice-secret", JiraKey: "SEC-44", Label: "item-1"},
		},
		"namedMap": customMeta{"accessToken": "tok-named", "apiKeyPrefix": "dd_svc_1234"},
		"headers": http.Header{
			"Authorization": {"Bearer super-secret"},
			"Accept":        {"application/json"},
		},
		"raw": json.RawMessage(`{"apiKey":"raw-secret","stableKey":"stable-1"}`),
	}
	out := Redact(input)

	sv := out["structVal"].(map[string]any)
	if sv["password"] != "[REDACTED]" || sv["jiraKey"] != "SEC-42" || sv["label"] != "ok" {
		t.Fatalf("structVal not redacted properly: %#v", sv)
	}
	pv := out["ptrVal"].(map[string]any)
	if pv["password"] != "[REDACTED]" || pv["jiraKey"] != "SEC-43" || pv["label"] != "ptr-ok" {
		t.Fatalf("ptrVal not redacted properly: %#v", pv)
	}
	if out["nilPtr"] != nil {
		t.Fatalf("nilPtr = %#v, want nil", out["nilPtr"])
	}
	sl := out["sliceVal"].([]any)
	sl0 := sl[0].(map[string]any)
	if sl0["password"] != "[REDACTED]" || sl0["jiraKey"] != "SEC-44" || sl0["label"] != "item-1" {
		t.Fatalf("sliceVal not redacted properly: %#v", sl0)
	}
	nm := out["namedMap"].(map[string]any)
	if nm["accessToken"] != "[REDACTED]" || nm["apiKeyPrefix"] != "dd_svc_1234" {
		t.Fatalf("namedMap not redacted properly: %#v", nm)
	}
	hdrs := out["headers"].(map[string]any)
	if hdrs["Authorization"] != "[REDACTED]" {
		t.Fatalf("http.Header Authorization not redacted: %#v", hdrs)
	}
	raw := out["raw"].(map[string]any)
	if raw["apiKey"] != "[REDACTED]" || raw["stableKey"] != "stable-1" {
		t.Fatalf("json.RawMessage not redacted properly: %#v", raw)
	}
}

func TestSanitiseRefusalPath(t *testing.T) {
	cases := []struct {
		pattern string
		raw     string
		want    string
	}{
		{"/api/app/authcore/invite/{token}/accept", "/api/app/authcore/invite/LIVE-SECRET-1/accept", "/api/app/authcore/invite/{token}/accept"},
		{"/api/auth/*", "/api/auth/reset-password/RESET-SECRET-2", "/api/auth/reset-password/[redacted]"},
		{"", "/api/v1/invitations/INV-SECRET-3/accept", "/api/v1/invitations/[redacted]/accept"},
		{"", "/api/auth/reset-password//RESET-SECRET-4", "/api/auth/reset-password//[redacted]"},
		{"", "/api/app/authcore/invite/INV-SECRET-5", "/api/app/authcore/invite/[redacted]"},
		{"/api/app/platform/audit", "/api/app/platform/audit", "/api/app/platform/audit"},
	}
	for _, tc := range cases {
		if got := SanitiseRefusalPath(tc.pattern, tc.raw); got != tc.want {
			t.Errorf("SanitiseRefusalPath(%q, %q) = %q, want %q", tc.pattern, tc.raw, got, tc.want)
		}
	}
}
