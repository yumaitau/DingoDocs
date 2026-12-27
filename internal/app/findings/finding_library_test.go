package findings

import (
	"context"
	"testing"
)

func TestFindingLibraryData(t *testing.T) {
	lib := FindingLibrary()
	// FINDING_LIBRARY has 130 entries (the reviewer's "133" counted
	// `stableKey:` occurrences in the type and seed function too; tsx
	// confirms FINDING_LIBRARY.length === 130).
	if len(lib) != 130 {
		t.Fatalf("FINDING_LIBRARY has %d templates, want 130", len(lib))
	}
	keys := map[string]bool{}
	for _, item := range lib {
		if keys[item.StableKey] {
			t.Fatal("duplicate stableKey", item.StableKey)
		}
		keys[item.StableKey] = true
		if item.Title == "" || item.Summary == "" || item.TechnicalDescription == "" || item.Remediation == "" || len(item.Tags) == 0 {
			t.Fatalf("incomplete template %+v", item)
		}
		switch item.Severity {
		case "informational", "low", "medium", "high", "critical":
		default:
			t.Fatal(item.StableKey, item.Severity)
		}
	}
	if !keys["broken-function-level-auth"] || !keys["exported-android-activity"] {
		t.Fatal("expected entries missing")
	}
}

func TestSeedFindingLibrary(t *testing.T) {
	f := newFixture(t)
	org := f.org("Library Seed")
	// An existing template with a library key (any version/status) is kept.
	existing := f.id()
	f.exec(`insert into finding_templates (id, organisation_id, stable_key, version, title, summary, technical_description, severity, remediation, review_status)
values ($1,$2,'broken-function-level-auth',3,'Custom','s','t','low','r','draft')`, existing, org)
	ctx := context.Background()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inserted, skipped, err := SeedFindingLibrary(ctx, tx, org)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if inserted != 129 || skipped != 1 {
		t.Fatal(inserted, skipped)
	}
	if n := f.count(`select count(*) from finding_templates where organisation_id = $1 and review_status = 'approved' and version = 1`, org); n != 129 {
		t.Fatal("approved v1 rows", n)
	}
	if got := f.scalar(`select title || '|' || version::text from finding_templates where id = $1`, existing); got != "Custom|3" {
		t.Fatal("existing template changed", got)
	}
	// Optional fields default to empty arrays; mappings stored as jsonb.
	if got := f.scalar(`select (count(*) filter (where "references" is null or assessment_types is null or jsonb_typeof(mappings) <> 'array'))::text
from finding_templates where organisation_id = $1`, org); got != "0" {
		t.Fatal(got)
	}
	// Approved library templates are searchable for engagement creation.
	matches := must(tenant(f, org, func(ctx context.Context) ([]Template, error) {
		return f.svc.SearchTemplates(ctx, org, "exported-android-activity", true, 1)
	}))
	if len(matches) != 1 || matches[0].ReviewStatus != "approved" {
		t.Fatal(matches)
	}
	// Idempotent.
	inserted, skipped, err = SeedFindingLibrary(ctx, f.pool, org)
	if err != nil || inserted != 0 || skipped != 130 {
		t.Fatal(inserted, skipped, err)
	}
}
