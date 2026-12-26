package main

import (
	"testing"
)

func TestParseMigrateArgs(t *testing.T) {
	statusOnly, err := parseMigrateArgs(nil)
	if err != nil || statusOnly {
		t.Fatalf("empty args = (%v, %v), want (false, nil)", statusOnly, err)
	}
	statusOnly, err = parseMigrateArgs([]string{"status"})
	if err != nil || !statusOnly {
		t.Fatalf("status arg = (%v, %v), want (true, nil)", statusOnly, err)
	}
	for _, bad := range [][]string{{"--status"}, {"dry-run"}, {"status", "extra"}} {
		if _, err := parseMigrateArgs(bad); err == nil {
			t.Fatalf("parseMigrateArgs(%q) must fail", bad)
		}
	}
}
