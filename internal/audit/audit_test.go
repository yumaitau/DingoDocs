package audit

import "testing"

// Mirrors redactAuditValues in src/lib/audit/log.ts.
func TestRedact(t *testing.T) {
	out := Redact(map[string]any{
		"name":   "x",
		"apiKey": "dd_pat_x",
		"nested": map[string]any{"password": "p", "ok": 1},
		"list":   []any{"a"},
	})
	if out["apiKey"] != "[REDACTED]" || out["name"] != "x" {
		t.Fatal(out)
	}
	nested := out["nested"].(map[string]any)
	if nested["password"] != "[REDACTED]" || nested["ok"] != 1 {
		t.Fatal(nested)
	}
	if Redact(nil) != nil {
		t.Fatal("nil stays nil")
	}
}
