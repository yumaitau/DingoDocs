package seed

import (
	"context"
	"testing"
)

func TestLibrariesMatchTypeScriptCounts(t *testing.T) {
	findings := FindingLibrary()
	if len(findings) != 130 {
		t.Fatalf("FINDING_LIBRARY has %d templates, want 130", len(findings))
	}
	seen := map[string]bool{}
	for _, f := range findings {
		if seen[f.StableKey] {
			t.Fatalf("duplicate stable key %s", f.StableKey)
		}
		seen[f.StableKey] = true
	}
	runbooks := RunbookLibrary()
	steps := 0
	for _, r := range runbooks {
		steps += len(r.Steps)
	}
	if len(runbooks) != 12 || steps != 126 {
		t.Fatalf("RUNBOOK_LIBRARY %d templates / %d steps, want 12 / 126", len(runbooks), steps)
	}
}

func TestRequireDisposable(t *testing.T) {
	for url, ok := range map[string]bool{
		"postgres://u:p@127.0.0.1:5432/x_e2e":   true,
		"postgres://u:p@localhost/x_e2e":        true,
		"postgres://u:p@[::1]:5432/x_e2e":       true,
		"postgres://u:p@db.example:5432/x_e2e":  false,
		"postgres://u:p@127.0.0.1:5432/x":       false,
		"postgres://u:p@127.0.0.1:5432/x_e2e/y": false,
		"":                                      false,
	} {
		if got := RequireDisposable(url) == nil; got != ok {
			t.Errorf("RequireDisposable(%q) = %v, want %v", url, got, ok)
		}
	}
}

func TestRefusesProduction(t *testing.T) {
	if err := Run(context.Background(), nil, Options{Production: true}); err != ErrProduction {
		t.Fatalf("err = %v", err)
	}
}
