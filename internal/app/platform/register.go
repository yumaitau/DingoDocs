// Package platform is the platform domain. App shell data (navigation, organisation switcher), dashboard, analytics, audit log + audit export, settings (security/ops panels not owned elsewhere), team, preferences (time zone, locale), global search, notifications inbox, OpenAPI document, retention/legal holds/data region.
//
// OWNERSHIP: only the platform agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/platform.md.
package platform

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/platform/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
