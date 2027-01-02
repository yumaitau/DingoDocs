package seed_test

import (
	"context"
	"testing"

	"dingodocs/internal/app/tooling/seed"
	"dingodocs/internal/app/tooling/testdb"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
)

// Migrates a fresh TEST_DATABASE_URL itself (testdb.Open), so it no longer
// needs a manual `dingodocs migrate` first.
// Runs the demo seed twice against TEST_DATABASE_URL: the second run must
// not duplicate data (on conflict do nothing / library de-duplication) and
// the admin password must verify with the Better Auth hash format.
func TestSeedIsIdempotentAgainstDatabase(t *testing.T) {
	pool, _ := testdb.Open(t)
	ctx := context.Background()
	database := db.New(pool)
	counts := func() map[string]int {
		out := map[string]int{}
		for _, table := range []string{"finding_templates", "runbook_templates", "runbook_template_steps", "findings", "report_versions", "tasks"} {
			var n int
			if err := pool.QueryRow(ctx, "select count(*) from "+table+" where organisation_id = $1", seed.OrganisationID).Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[table] = n
		}
		return out
	}
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}
	first := counts()
	if first["finding_templates"] < 131 || first["runbook_templates"] < 14 || first["runbook_template_steps"] < 149 {
		t.Fatalf("seeded counts %v", first)
	}
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}
	if second := counts(); len(second) != len(first) || second["finding_templates"] != first["finding_templates"] ||
		second["runbook_templates"] != first["runbook_templates"] || second["findings"] != first["findings"] {
		t.Fatalf("second run changed counts: %v -> %v", first, second)
	}
	var hash string
	if err := pool.QueryRow(ctx, `select password from accounts where user_id = $1 and provider_id = 'credential'`, seed.UserID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if ok, err := session.VerifyPassword(hash, seed.AdminPassword); err != nil || !ok {
		t.Fatalf("admin password does not verify: %v", err)
	}
	if inserted, skipped, err := seed.SeedFindingLibrary(ctx, pool, seed.OrganisationID); err != nil || inserted != 0 || skipped != 130 {
		t.Fatalf("library re-run inserted=%d skipped=%d err=%v", inserted, skipped, err)
	}
	if inserted, total, err := seed.SeedRunbookLibrary(ctx, pool, seed.OrganisationID, seed.UserID); err != nil || inserted != 0 || total != 14 {
		t.Fatalf("runbook re-run inserted=%d total=%d err=%v", inserted, total, err)
	}
	if err := seed.TesterArmy(ctx, database, "army-password-for-test", nil); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `select password from accounts where user_id = $1`, seed.ArmyQAUserID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if ok, _ := session.VerifyPassword(hash, "army-password-for-test"); !ok {
		t.Fatal("tester army password does not verify")
	}
}

func TestSeedRunbookLibraryIdempotentWithArchivedTemplate(t *testing.T) {
	pool, _ := testdb.Open(t)
	ctx := context.Background()
	database := db.New(pool)
	if err := seed.Run(ctx, database, seed.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `update runbook_templates set archived_at = now()
where organisation_id = $1 and name = 'Red Team Exercise (ATT&CK Operations & Governance)'`, seed.OrganisationID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `update runbook_templates set archived_at = null
where organisation_id = $1 and name = 'Red Team Exercise (ATT&CK Operations & Governance)'`, seed.OrganisationID)
	})
	inserted, total, err := seed.SeedRunbookLibrary(ctx, pool, seed.OrganisationID, seed.UserID)
	if err != nil {
		t.Fatalf("SeedRunbookLibrary failed after archiving template: %v", err)
	}
	if inserted != 0 || total != 14 {
		t.Fatalf("SeedRunbookLibrary inserted=%d total=%d, want 0/14", inserted, total)
	}
}
