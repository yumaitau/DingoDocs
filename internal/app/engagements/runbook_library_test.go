package engagements

import (
	"context"
	"testing"
)

func TestRunbookLibraryData(t *testing.T) {
	lib := RunbookLibrary()
	if len(lib) != 12 || lib[0].Name != "OWASP WSTG Web Assessment" {
		t.Fatal(len(lib))
	}
	steps := 0
	for _, tpl := range lib {
		if len(tpl.Steps) == 0 {
			t.Fatal(tpl.Name)
		}
		steps += len(tpl.Steps)
	}
	if steps != 126 {
		t.Fatal(steps)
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
	if ins, total := run(); ins != 12 || total != 12 {
		t.Fatal(ins, total)
	}
	if ins, _ := run(); ins != 0 {
		t.Fatal("second run inserted", ins)
	}
	if n := e.scalar(`select count(*)::int from runbook_template_steps where organisation_id = $1`, org); n != int32(126) {
		t.Fatal(n)
	}
}
