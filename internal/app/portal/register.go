// Package portal is the portal domain. Client portal (engagements, findings, remediation, retests, report approval, portal security page, portal exports/previews) and comment threads. Implements app.Portal and app.Comments ports.
//
// OWNERSHIP: only the portal agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/portal.md.
package portal

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/portal/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
