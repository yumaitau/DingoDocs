// Package findings is the findings domain. Findings, finding templates/library, CVSS/risk matrix/SLA/QA lint, finding transitions and comments threads, evidence (upload, scanning, annotations, preview/download), retests via API, AI finding assist UI hooks. Implements app.Findings and app.Evidence ports.
//
// OWNERSHIP: only the findings agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/findings.md.
package findings

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/findings/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
