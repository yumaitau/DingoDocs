package reports

import (
	"context"
	"errors"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Port extends app.Reports (ARCHITECTURE.md §4: owners may extend their
// port in their own port.go). Consumers type-assert:
//
//	p, ok := d.Services.Reports().(reports.Port)
type Port interface {
	app.Reports
	// CreateRevisionWithMeta is CreateRevision with the caller's request
	// metadata, so the report.revision_created audit row carries the
	// portal request's ip / user agent / request id like TS recordAudit
	// (which read next/headers of the portal request).
	CreateRevisionWithMeta(ctx context.Context, meta audit.RequestMeta, a authz.Actor, reportID string) (versionID string, err error)
}

// ClientFormats are the formats the portal renders: export allows pdf|docx
// (src/app/api/portal/reports/[versionId]/export formatSchema) and preview
// renders html.
var ClientFormats = []string{"pdf", "docx", "html"}

// port implements Port for portal.
type port struct {
	svc *Service
	d   *app.Deps
}

var _ Port = (*port)(nil)

func (p *port) scoped(ctx context.Context, organisationID string, fn func(ctx context.Context) error) error {
	if db.CurrentOrganisationID(ctx) == organisationID {
		return fn(ctx)
	}
	return p.d.DB.WithTenant(ctx, organisationID, fn)
}

// CreateRevision mirrors createReportRevision for portal retests (without
// request metadata; prefer CreateRevisionWithMeta).
func (p *port) CreateRevision(ctx context.Context, a authz.Actor, reportID string) (string, error) {
	return p.CreateRevisionWithMeta(ctx, audit.RequestMeta{}, a, reportID)
}

// CreateRevisionWithMeta mirrors createReportRevision.
func (p *port) CreateRevisionWithMeta(ctx context.Context, meta audit.RequestMeta, a authz.Actor, reportID string) (string, error) {
	var id string
	err := p.scoped(ctx, a.OrganisationID, func(ctx context.Context) error {
		v, err := p.svc.CreateRevision(ctx, meta, actorOf(a), reportID)
		if err == nil {
			id = v.ID
		}
		return err
	})
	return id, err
}

// CheckClientApproval also covers versions already in review at upgrade.
func (p *port) CheckClientApproval(content []byte) error {
	model, err := parseModel(content)
	if err != nil {
		return err
	}
	if err := checkScreenshots(model); err != nil {
		return apperr.Domain("A screenshot is missing. Ask the report author to correct the report before you approve it.")
	}
	return nil
}

// RenderClientVersion mirrors presentClientReport + renderReport for the
// portal preview (html) and export (pdf|docx) routes.
func (p *port) RenderClientVersion(ctx context.Context, organisationID string, content []byte, format string) ([]byte, string, error) {
	if !contains(ClientFormats, format) {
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
