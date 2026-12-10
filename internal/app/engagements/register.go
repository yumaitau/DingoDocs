// Package engagements is the engagements domain. Clients, engagements, engagement workspace (scope, assets, rules of engagement, team, notes, timeline, tasks, time), planning (schedule, programs, opportunities, SLA policies, saved views), runbooks, engagement health. Implements the app.EngagementWorkspace port.
//
// OWNERSHIP: only the engagements agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/engagements.md.
package engagements

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/engagements/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
