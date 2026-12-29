// Package importsexchange is the imports-exchange domain. Scanner import adapters (preview/apply), import runs, organisation bundle import/export (data exchange).
//
// OWNERSHIP: only the imports-exchange agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/imports-exchange.md.
package importsexchange

import "dingodocs/internal/app"

// Register installs this domain's routes.
//
//	POST /api/v1/engagements/{id}/imports         src/app/api/v1/engagements/[id]/imports/route.ts
//	GET  /api/v1/imports/{id}                     src/app/api/v1/imports/[id]/route.ts
//	POST /api/exports/organisation                src/app/api/exports/organisation/route.ts
//	GET  /api/app/importsexchange/imports         (app)/imports/page.tsx data
//	GET  /api/app/importsexchange/imports/{id}    (app)/imports/[id]/page.tsx data
//	POST /api/app/importsexchange/preview-scanner-import         previewScannerImportAction
//	POST /api/app/importsexchange/imports/{id}/apply             applyScannerImportAction
//	POST /api/app/importsexchange/import-organisation-bundle     importOrganisationBundleAction
func Register(r app.Router, d *app.Deps) error {
	h := &handlers{svc: &service{d: d}, d: d}
	r.Root.Post("/api/v1/engagements/{id}/imports", detached(h.postEngagementImports))
	r.Root.Get("/api/v1/imports/{id}", h.getImport)
	// ExportOrganisation is a read-only download protected by a per-org
	// advisory lock; keep r.Context() so disconnecting frees the lock at once.
	r.Root.Post("/api/exports/organisation", h.exportOrganisation)

	r.App.Get("/api/app/importsexchange/imports", h.importsPage)
	r.App.Get("/api/app/importsexchange/imports/{id}", h.importPreviewPage)
	r.App.Post("/api/app/importsexchange/preview-scanner-import", detached(h.previewScannerImportAction))
	r.App.Post("/api/app/importsexchange/imports/{id}/apply", detached(h.applyScannerImportAction))
	r.App.Post("/api/app/importsexchange/imports/{id}/discard", detached(h.discardScannerImportAction))
	r.App.Post("/api/app/importsexchange/imports/{id}/undo", detached(h.undoScannerImportAction))
	r.App.Post("/api/app/importsexchange/import-organisation-bundle", detached(h.importOrganisationBundleAction))
	return nil
}
