package engagements

import (
	"context"
	"slices"
	"testing"
)

const (
	redTeamRunbookName    = "Red Team Exercise (ATT&CK Operations & Governance)"
	purpleTeamRunbookName = "Purple Team Exercise (Detection Validation & Coverage)"
)

func TestRunbookLibraryData(t *testing.T) {
	lib := RunbookLibrary()
	if len(lib) != 14 || lib[0].Name != "OWASP WSTG Web Assessment" {
		t.Fatalf("len=%d first=%q", len(lib), lib[0].Name)
	}
	steps := 0
	byName := map[string]RunbookLibraryTemplate{}
	for _, tpl := range lib {
		if len(tpl.Steps) == 0 {
			t.Fatal(tpl.Name)
		}
		byName[tpl.Name] = tpl
		steps += len(tpl.Steps)
	}
	if steps != 149 {
		t.Fatalf("steps=%d want 149", steps)
	}
	if rt, ok := byName[redTeamRunbookName]; !ok || !slices.Contains(rt.AssessmentTypes, "Red Team Exercise") || len(rt.Steps) != 12 {
		t.Fatalf("unexpected red team runbook: %+v", rt)
	}
	if pt, ok := byName[purpleTeamRunbookName]; !ok || !slices.Contains(pt.AssessmentTypes, "Purple Team Exercise") || len(pt.Steps) != 11 {
		t.Fatalf("unexpected purple team runbook: %+v", pt)
	}
}

func TestSeedRunbookLibraryIdempotent(t *testing.T) {
	e := newEnv(t)
	org, user := e.org(), e.user("Seeder")
	run := func() (int, int) {
		var inserted, total int
		ok0(t, e.db.Tx(e.ctx, func(ctx context.Context) (err error) {
			inserted, total, err = SeedRunbookLibrary(ctx, e.db.Q(ctx), org, user)
			return err
		}))
		return inserted, total
	}
	if ins, total := run(); ins != 14 || total != 14 {
		t.Fatal(ins, total)
	}
	if ins, _ := run(); ins != 0 {
		t.Fatal("second run inserted", ins)
	}
	// Archiving an existing seeded template must not trigger a unique-constraint failure on re-seed.
	e.exec(`update runbook_templates set archived_at = now() where organisation_id = $1 and name = $2`, org, redTeamRunbookName)
	if ins, total := run(); ins != 0 || total != 14 {
		t.Fatalf("re-seed with archived template inserted=%d total=%d, want 0/14", ins, total)
	}
	if n := e.scalar(`select count(*)::int from runbook_template_steps where organisation_id = $1`, org); n != int32(149) {
		t.Fatal(n)
	}
}

func TestSeededRedAndPurpleTeamRunbooksAttachToMatchingEngagements(t *testing.T) {
	e := newEnv(t)
	org, user := e.org(), e.user("Ops Lead")
	client := e.client(org, "Harbour Exercises Pty Ltd")
	actor := actorFor(org, user)

	ok0(t, e.db.Tx(e.ctx, func(ctx context.Context) error {
		_, _, err := SeedRunbookLibrary(ctx, e.db.Q(ctx), org, user)
		return err
	}))

	cases := []struct {
		name           string
		assessmentType string
		wantSteps      int
	}{
		{redTeamRunbookName, "Red Team Exercise", 12},
		{purpleTeamRunbookName, "Purple Team Exercise", 11},
	}
	for _, tc := range cases {
		engID := e.engagement(org, client, "testing", "")
		e.exec(`update engagements set type = $1 where id = $2`, tc.assessmentType, engID)

		var tplID string
		if err := e.db.Pool.QueryRow(e.ctx, `select id::text from runbook_templates
where organisation_id = $1 and name = $2 and status = 'published' and archived_at is null`, org, tc.name).Scan(&tplID); err != nil {
			t.Fatalf("%s lookup: %v", tc.name, err)
		}

		var applied EngagementRunbook
		var listed []EngagementRunbook
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) (err error) {
			if applied, err = e.svc.ApplyRunbookTemplate(ctx, actor, engID, tplID); err != nil {
				return err
			}
			listed, err = e.svc.ListEngagementRunbooks(ctx, org, engID)
			return err
		}))
		if len(listed) != 1 || listed[0].ID != applied.ID || listed[0].TemplateName != tc.name || len(listed[0].Steps) != tc.wantSteps {
			t.Fatalf("%s listed = %+v, want %d steps", tc.name, listed, tc.wantSteps)
		}
		rb := listed[0]
		if rb.Steps[0].Objective == nil || *rb.Steps[0].Objective == "" ||
			rb.Steps[0].ExpectedEvidence == nil || *rb.Steps[0].ExpectedEvidence == "" {
			t.Fatalf("%s step 1 missing objective/expectedEvidence: %+v", tc.name, rb.Steps[0])
		}
		note := "Confirmed approved rules and scope."
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
			_, err := e.svc.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{
				EngagementID: engID, StepID: rb.Steps[0].ID, Status: "completed", Notes: &note,
			})
			return err
		}))
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) (err error) {
			listed, err = e.svc.ListEngagementRunbooks(ctx, org, engID)
			return err
		}))
		if len(listed) != 1 || listed[0].Steps[0].Status != "completed" {
			t.Fatalf("%s listed after step update = %+v", tc.name, listed)
		}
	}
}
