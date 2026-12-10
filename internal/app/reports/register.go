// Package reports is the reports domain. Reports, report templates and layout editor, report versions/reviews/transitions, rendering (pdf/docx/html/osai/professional templates), redaction, disclosure templates, diff, exports. Implements app.Reports port.
//
// OWNERSHIP: only the reports agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/reports.md.
package reports

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/reports/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
