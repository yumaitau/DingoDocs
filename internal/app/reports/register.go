// Package reports is the reports domain. Reports, report templates and layout editor, report versions/reviews/transitions, rendering (pdf/docx/html/osai/professional templates), redaction, disclosure templates, diff, exports. Implements app.Reports port.
//
// OWNERSHIP: only the reports agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/reports.md.
package reports

import (
	"context"
	"errors"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

// Register installs this domain's routes and cross-domain ports.
func Register(r app.Router, d *app.Deps) error {
	svc := NewService(d)
	h := &handlers{d: d, svc: svc}

	// /api/v1 (bearer keys or internal sessions; no SameOrigin).
	r.Root.Get("/api/v1/reports", h.list)
	r.Root.Post("/api/v1/reports", h.create)
	r.Root.Post("/api/v1/reports/{id}/transition", h.transition)
	r.Root.Post("/api/v1/reports/{id}/export", h.export)
	r.Root.Get("/api/v1/reports/{id}/preview", h.preview)
	// The report page posts plain <form method="post"> downloads here; Next
	// route handlers had no Origin check either.
	r.Root.Post("/api/v1/reports/{id}/exports/{format}", h.download)

	// Server-action replacements (SameOrigin + X-DingoDocs-Action).
	r.App.Post("/api/app/reports/create-report-template", h.createTemplateAction)
	r.App.Post("/api/app/reports/templates/{id}/revise", h.reviseTemplateAction)
	r.App.Post("/api/app/reports/create-report", h.createReportAction)
	r.App.Post("/api/app/reports/reports/{id}/refresh-findings", h.refreshFindingsAction)
	r.App.Post("/api/app/reports/reports/{id}/transition", h.transitionAction)
	r.App.Post("/api/app/reports/reports/{id}/queue-generation", h.queueGenerationAction)
	r.App.Post("/api/app/reports/reports/{id}/create-revision", h.createRevisionAction)
	r.App.Post("/api/app/reports/reports/{id}/save-draft", h.saveDraftAction)

	// Page data.
	r.App.Get("/api/app/reports/reports", h.listPageData)
	r.App.Get("/api/app/reports/reports/{id}", h.reportPageData)
	r.App.Get("/api/app/reports/reports/{id}/edit", h.editPageData)
	r.App.Get("/api/app/reports/templates", h.templatesPageData)
	r.App.Get("/api/app/reports/templates/new", h.newTemplatePageData)
	r.App.Get("/api/app/reports/templates/{id}", h.templatePageData)
	r.App.Get("/api/app/reports/engagements/{id}/reports", h.engagementReportsData)

	if jobs := d.Services.Jobs(); jobs != nil {
		jobs.RegisterHandler("report.generate", func(ctx context.Context, _ string, payload map[string]any) error {
			return svc.HandleJob(ctx, payload)
		})
	}
	d.Services.SetReports(&port{svc: svc, d: d})
	return nil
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

// port implements app.Reports for portal.
type port struct {
	svc *Service
	d   *app.Deps
}

func (p *port) scoped(ctx context.Context, organisationID string, fn func(ctx context.Context) error) error {
	if db.CurrentOrganisationID(ctx) == organisationID {
		return fn(ctx)
	}
	return p.d.DB.WithTenant(ctx, organisationID, fn)
}

// CreateRevision mirrors createReportRevision for portal retests.
func (p *port) CreateRevision(ctx context.Context, a authz.Actor, reportID string) (string, error) {
	var id string
	err := p.scoped(ctx, a.OrganisationID, func(ctx context.Context) error {
		v, err := p.svc.CreateRevision(ctx, audit.RequestMeta{}, actorOf(a), reportID)
		if err == nil {
			id = v.ID
		}
		return err
	})
	return id, err
}

// RenderClientVersion mirrors presentClientReport + renderReport.
func (p *port) RenderClientVersion(ctx context.Context, organisationID string, content []byte, format string) ([]byte, string, error) {
	if !IsFormat(format) {
		return nil, "", errors.New("unsupported report format")
	}
	model, err := parseModel(content)
	if err != nil {
		return nil, "", err
	}
	var client *DocumentModel
	err = p.scoped(ctx, organisationID, func(ctx context.Context) error {
		client, err = p.svc.PresentClientReport(ctx, organisationID, model)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, err := Render(client, format)
	return out, MediaTypes[format], err
}
