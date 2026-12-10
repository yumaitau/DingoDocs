package seed

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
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

// Runs the demo seed twice against TEST_DATABASE_URL: the second run must
// not duplicate data (on conflict do nothing / library de-duplication) and
// the admin password must verify with the Better Auth hash format.
func TestSeedIsIdempotentAgainstDatabase(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	if err := RequireDisposable(url); err != nil {
		t.Skip("TEST_DATABASE_URL is not a disposable _e2e database")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	database := db.New(pool)
	counts := func() map[string]int {
		out := map[string]int{}
		for _, table := range []string{"finding_templates", "runbook_templates", "runbook_template_steps", "findings", "report_versions", "tasks"} {
			var n int
			if err := pool.QueryRow(ctx, "select count(*) from "+table+" where organisation_id = $1", OrganisationID).Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[table] = n
		}
		return out
	}
	if err := Run(ctx, database, Options{}); err != nil {
		t.Fatal(err)
	}
	first := counts()
	if first["finding_templates"] < 131 || first["runbook_templates"] < 12 || first["runbook_template_steps"] < 126 {
		t.Fatalf("seeded counts %v", first)
	}
	if err := Run(ctx, database, Options{}); err != nil {
		t.Fatal(err)
	}
	if second := counts(); len(second) != len(first) || second["finding_templates"] != first["finding_templates"] ||
		second["runbook_templates"] != first["runbook_templates"] || second["findings"] != first["findings"] {
		t.Fatalf("second run changed counts: %v -> %v", first, second)
	}
	var hash string
	if err := pool.QueryRow(ctx, `select password from accounts where user_id = $1 and provider_id = 'credential'`, UserID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if ok, err := session.VerifyPassword(hash, AdminPassword); err != nil || !ok {
		t.Fatalf("admin password does not verify: %v", err)
	}
	if inserted, skipped, err := SeedFindingLibrary(ctx, pool, OrganisationID); err != nil || inserted != 0 || skipped != 130 {
		t.Fatalf("library re-run inserted=%d skipped=%d err=%v", inserted, skipped, err)
	}
	if inserted, total, err := SeedRunbookLibrary(ctx, pool, OrganisationID, UserID); err != nil || inserted != 0 || total != 12 {
		t.Fatalf("runbook re-run inserted=%d total=%d err=%v", inserted, total, err)
	}
	if err := TesterArmy(ctx, database, "army-password-for-test", nil); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `select password from accounts where user_id = $1`, ArmyQAUserID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if ok, _ := session.VerifyPassword(hash, "army-password-for-test"); !ok {
		t.Fatal("tester army password does not verify")
	}
}
