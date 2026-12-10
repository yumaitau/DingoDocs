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
