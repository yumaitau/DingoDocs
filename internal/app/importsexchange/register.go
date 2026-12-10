// Package importsexchange is the imports-exchange domain. Scanner import adapters (preview/apply), import runs, organisation bundle import/export (data exchange).
//
// OWNERSHIP: only the imports-exchange agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/imports-exchange.md.
package importsexchange

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/importsexchange/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
