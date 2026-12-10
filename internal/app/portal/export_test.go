package portal

// Bridges the internal DB fixture to the external portal_test package (the
// HTTP tests import internal/server, which imports this package).

import (
	"context"
	"testing"

	"dingodocs/internal/app"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

// Fixture is the exported view of the seeded test tenant.
type Fixture struct {
	IDs      map[string]string
	Recorder *events.Recorder
	f        *fixture
}

// SetupFixture seeds the portal tenant (skips without TEST_DATABASE_URL).
func SetupFixture(t *testing.T) *Fixture {
	f := setup(t)
	return &Fixture{IDs: f.ids, Recorder: f.recorder, f: f}
}

// UseDeps points the fixture at another Deps (same database).
func (x *Fixture) UseDeps(d *app.Deps) { x.f.d = d; x.f.svc = &Service{D: d} }

// FakeReports is the test Reports port.
func FakeReports(d *app.Deps) app.Reports { return fakeReports{d} }

// DB is the fixture's database.
func (x *Fixture) DB() *db.DB { return x.f.d.DB }

// Ctx is a background context.
func (x *Fixture) Ctx() context.Context { return x.f.ctx }
