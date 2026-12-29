// Package reports is the reports domain. Reports, report templates and layout editor, report versions/reviews/transitions, rendering (pdf/docx/html/osai/professional templates), redaction, disclosure templates, diff, exports. Implements app.Reports port.
//
// OWNERSHIP: only the reports agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/reports.md.
package reports

import (
	"context"
	"net/http"

	"dingodocs/internal/app"
	"dingodocs/internal/events"
)

// Register installs this domain's routes and cross-domain ports.
func Register(r app.Router, d *app.Deps) error {
	svc := NewService(d)
	h := &handlers{d: d, svc: svc}

	// Mutations finish even if the client disconnects mid-request (a Next
	// server action / route handler kept running after the browser
	// navigated away; the e2e suites reload right after clicking).
	post := func(rt interface {
		Post(string, http.HandlerFunc)
	}, pattern string, fn http.HandlerFunc) {
		rt.Post(pattern, detached(fn))
	}

	// /api/v1 (bearer keys or internal sessions; no SameOrigin).
	r.Root.Get("/api/v1/reports", h.list)
	post(r.Root, "/api/v1/reports", h.create)
	post(r.Root, "/api/v1/reports/{id}/transition", h.transition)
	post(r.Root, "/api/v1/reports/{id}/export", h.export)
	r.Root.Get("/api/v1/reports/{id}/preview", h.preview)
	// The report page posts plain <form method="post"> downloads here; Next
	// route handlers had no Origin check either.
	post(r.Root, "/api/v1/reports/{id}/exports/{format}", h.download)

	// Server-action replacements (SameOrigin + X-DingoDocs-Action).
	post(r.App, "/api/app/reports/create-report-template", h.createTemplateAction)
	post(r.App, "/api/app/reports/templates/{id}/revise", h.reviseTemplateAction)
	post(r.App, "/api/app/reports/create-report", h.createReportAction)
	post(r.App, "/api/app/reports/reports/{id}/refresh-findings", h.refreshFindingsAction)
	post(r.App, "/api/app/reports/reports/{id}/transition", h.transitionAction)
	post(r.App, "/api/app/reports/reports/{id}/queue-generation", h.queueGenerationAction)
	post(r.App, "/api/app/reports/reports/{id}/create-revision", h.createRevisionAction)
	post(r.App, "/api/app/reports/reports/{id}/save-draft", h.saveDraftAction)
	post(r.App, "/api/app/reports/reports/{id}/discard-draft", h.discardDraftAction)
	r.App.Get("/api/app/reports/reports/{id}/template-switch-preview", h.previewTemplateSwitchAction)
	post(r.App, "/api/app/reports/reports/{id}/switch-template", h.switchTemplateAction)
	post(r.App, "/api/app/reports/reports/{id}/undo-template-switch", h.undoTemplateSwitchAction)
	post(r.App, "/api/app/reports/reports/{id}/comments", h.addCommentAction)

	// Page data.
	r.App.Get("/api/app/reports/reports", h.listPageData)
	r.App.Get("/api/app/reports/reports/{id}", h.reportPageData)
	r.App.Get("/api/app/reports/reports/{id}/edit", h.editPageData)
	r.App.Get("/api/app/reports/templates", h.templatesPageData)
	r.App.Get("/api/app/reports/templates/new", h.newTemplatePageData)
	r.App.Get("/api/app/reports/templates/{id}", h.templatePageData)
	r.App.Get("/api/app/reports/engagements/{id}/reports", h.engagementReportsData)

	if jobs := d.Services.Jobs(); jobs != nil {
		jobs.RegisterHandler("report.generate", func(ctx context.Context, organisationID string, payload map[string]any) error {
			return svc.HandleJobForOrg(ctx, organisationID, payload)
		})
	}
	d.Services.SetReports(&port{svc: svc, d: d})
	return nil
}

// detached runs h with a context that is not cancelled when the client
// goes away, keeping request values (request id, session cache).
func detached(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r.WithContext(context.WithoutCancel(r.Context())))
	}
}

// NewService wires the report engine to shared deps.
func NewService(d *app.Deps) *Service {
	s := &Service{
		DB:      d.DB,
		Audit:   d.Audit,
		Events:  func() events.Emitter { return d.Events },
		Storage: storageFor(d),
	}
	s.Enqueue = func(ctx context.Context, organisationID, jobType string, payload map[string]any, key string) (string, error) {
		if jobs := d.Services.Jobs(); jobs != nil {
			return jobs.Enqueue(ctx, organisationID, jobType, payload, key)
		}
		return s.enqueueDirect(ctx, organisationID, jobType, payload, key)
	}
	return s
}
