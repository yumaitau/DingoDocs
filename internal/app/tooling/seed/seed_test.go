package seed

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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
	seenRunbooks := map[string]bool{}
	byName := map[string]RunbookTemplate{}
	for _, r := range runbooks {
		if seenRunbooks[r.Name] {
			t.Fatalf("duplicate runbook name %q", r.Name)
		}
		seenRunbooks[r.Name] = true
		byName[r.Name] = r
		steps += len(r.Steps)
	}
	if len(runbooks) != 14 || steps != 149 {
		t.Fatalf("RUNBOOK_LIBRARY %d templates / %d steps, want 14 / 149", len(runbooks), steps)
	}
	for name, wantType := range map[string]string{
		"Red Team Exercise (ATT&CK Operations & Governance)":     "Red Team Exercise",
		"Purple Team Exercise (Detection Validation & Coverage)": "Purple Team Exercise",
	} {
		rb, ok := byName[name]
		if !ok {
			t.Fatalf("missing runbook %q", name)
		}
		if !slices.Contains(rb.AssessmentTypes, wantType) {
			t.Fatalf("%q assessmentTypes = %v, want %q", name, rb.AssessmentTypes, wantType)
		}
		if len(rb.Steps) < 10 {
			t.Fatalf("%q has only %d steps", name, len(rb.Steps))
		}
		for i, st := range rb.Steps {
			if st.Title == "" || st.Procedure == "" || st.Objective == nil || *st.Objective == "" || st.ExpectedEvidence == nil || *st.ExpectedEvidence == "" {
				t.Fatalf("%q step %d missing required narrative fields: %+v", name, i+1, st)
			}
		}
	}

	// Verify UI accuracy and timestamp guidance in the red and purple team runbooks.
	rt := byName["Red Team Exercise (ATT&CK Operations & Governance)"]
	pt := byName["Purple Team Exercise (Detection Validation & Coverage)"]
	for label, step := range map[string]RunbookStep{"red-team step 4": rt.Steps[3], "purple-team step 4": pt.Steps[3]} {
		if !strings.Contains(step.Procedure, "DingoDocs profile time zone") || strings.Contains(step.Procedure, "with UTC start and end times") {
			t.Fatalf("%s timestamp guidance inaccurate: %q", label, step.Procedure)
		}
	}
	if !strings.Contains(rt.Steps[3].Procedure, "top-level ATT&CK IDs") {
		t.Fatalf("red-team step 4 should reference top-level ATT&CK IDs: %q", rt.Steps[3].Procedure)
	}
	if strings.Contains(pt.Steps[1].Procedure, "complete two-person approval for both") || !strings.Contains(pt.Steps[1].Procedure, "second authorised reviewer") {
		t.Fatalf("purple-team step 2 should not claim enforced two-person RoE approval: %q", pt.Steps[1].Procedure)
	}
	if strings.Contains(pt.Steps[4].Procedure, "not_tested") || !strings.Contains(pt.Steps[4].Procedure, "Not tested") {
		t.Fatalf("purple-team step 5 should use UI dropdown labels (Not tested): %q", pt.Steps[4].Procedure)
	}

	// Keep tooling/seed/data/runbook-library.json and engagements/runbook_library.json identical in content.
	engBytes, err := os.ReadFile(filepath.Join("..", "..", "engagements", "runbook_library.json"))
	if err != nil {
		t.Fatalf("read engagements/runbook_library.json: %v", err)
	}
	var engLib []RunbookTemplate
	if err := json.Unmarshal(engBytes, &engLib); err != nil {
		t.Fatalf("unmarshal engagements/runbook_library.json: %v", err)
	}
	if !reflect.DeepEqual(runbooks, engLib) {
		t.Fatalf("tooling/seed/data/runbook-library.json and engagements/runbook_library.json diverged")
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
