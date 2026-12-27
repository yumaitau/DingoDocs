package authcore

import (
	"encoding/json"
	"os"
	"testing"
)

// TestMatchesOriginPatternFixtures compares the Go port against
// better-auth 1.7.25 matchesOriginPattern (testdata/origin-fixtures.json,
// produced by testdata/gen-origin-fixtures.mjs from the real module).
func TestMatchesOriginPatternFixtures(t *testing.T) {
	raw, err := os.ReadFile("testdata/origin-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		P   string `json:"p"`
		U   string `json:"u"`
		Rel bool   `json:"rel"`
		M   bool   `json:"m"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	fails := 0
	for _, c := range cases {
		if got := matchesOriginPattern(c.U, c.P, c.Rel); got != c.M {
			fails++
			t.Errorf("matchesOriginPattern(%q, %q, %v) = %v, better-auth says %v", c.U, c.P, c.Rel, got, c.M)
		}
	}
	if len(cases) < 400 {
		t.Fatal("fixture too small", len(cases))
	}
}

func TestMatchesOriginPatternHardening(t *testing.T) {
	rejected := []struct {
		pattern string
		raw     string
	}{
		// Scheme-less wildcards must only accept http/https, never executable or local schemes.
		{"*.example.com", "javascript://app.example.com/%0aalert(1)"},
		{"*.example.com", "data://app.example.com/text/html"},
		{"*.example.com", "vbscript://app.example.com/run"},
		{"*.example.com", "file://app.example.com/etc/passwd"},
		{"*.example.com", "ftp://app.example.com/pub"},
		{"*", "javascript://app.example.com/%0aalert(1)"},
		// Userinfo and backslash authority smuggling (Go net/url vs WHATWG parser differential).
		{"https://app.example.com", "https://evil.example@app.example.com/cb"},
		{"https://app.example.com", "https://evil.example\\@app.example.com/cb"},
		{"https://app.example.com", "https://evil.example%5c@app.example.com/cb"},
		{"https://app.example.com", "https://app.example.com\\evil.example"},
		{"https://*.example.com", "https://evil.example@app.example.com/cb"},
		{"*.example.com", "https://evil.example@app.example.com/cb"},
		{"https://app.example.com", "https:/app.example.com"},
		// C0/C1 control characters must never match.
		{"https://app.example.com", "https://app.example.com/\r\nSet-Cookie: x=1"},
		{"https://app.example.com", "https://app.example.com/\u0085next"},
		{"*.example.com", "https://app.example.com/\u007fbad"},
	}
	for _, tc := range rejected {
		if matchesOriginPattern(tc.raw, tc.pattern, true) {
			t.Errorf("matchesOriginPattern(%q, %q, true) = true, want false", tc.raw, tc.pattern)
		}
	}

	if !matchesOriginPattern("https://app.example.com/cb", "*.example.com", true) {
		t.Error("expected https URL to match schemeless wildcard")
	}
	if !matchesOriginPattern("http://app.example.com:80/cb", "*.example.com", true) {
		t.Error("expected http default-port URL to match schemeless wildcard")
	}
	if !wildcardMatch("https://*.café.test", "https://sub.café.test") {
		t.Error("expected UTF-8 wildcard pattern to match cleanly")
	}
}
