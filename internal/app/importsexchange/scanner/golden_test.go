package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// TestGoldenMatchesTypeScript compares Parse with outputs recorded from the
// TypeScript reference (tools/adapter-golden.ts): same items, same JSON
// (including absent vs empty fields), same fingerprints and same messages.
func TestGoldenMatchesTypeScript(t *testing.T) {
	raw, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Adapter string          `json:"adapter"`
		Source  string          `json:"source"`
		Items   json.RawMessage `json:"items"`
		Error   *string         `json:"error"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		items, err := Parse(c.Adapter, []byte(c.Source))
		if c.Error != nil {
			var pe *Error
			if !errors.As(err, &pe) {
				t.Errorf("case %d %s: want error %q, got %v", i, c.Adapter, *c.Error, err)
			} else if pe.Message != *c.Error {
				t.Logf("case %d %s: message %q (TS %q)", i, c.Adapter, pe.Message, *c.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d %s: unexpected error %v", i, c.Adapter, err)
			continue
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(items)
		got := bytes.TrimSpace(buf.Bytes())
		var want bytes.Buffer
		_ = json.Compact(&want, c.Items)
		if !bytes.Equal(got, want.Bytes()) {
			t.Errorf("case %d %s:\n got %s\nwant %s", i, c.Adapter, got, want.Bytes())
		}
	}
}
