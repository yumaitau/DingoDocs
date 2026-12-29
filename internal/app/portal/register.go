// Package portal is the portal domain. Client portal (engagements, findings, remediation, retests, report approval, portal security page, portal exports/previews) and comment threads. Implements app.Portal and app.Comments ports.
//
// OWNERSHIP: only the portal agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/portal.md.
package portal

import (
	"context"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
)

// Register installs this domain's routes and cross-domain ports.
//
// /api/portal/* (Root): the three export/preview routes.
// /api/app/portal/* (App): page data (GET) and server-action replacements
// (POST). Bound action arguments beyond the engagement id travel in the
// JSON body because chi path parameter names are fixed (ARCHITECTURE §3).
func Register(r app.Router, d *app.Deps) error {
	svc := &Service{D: d}
	h := &handlers{d: d, svc: svc}

	r.Root.Get("/api/portal/engagements/{id}/findings/export", h.exportFindings)
	r.Root.Get("/api/portal/reports/{versionId}/export", h.exportReport)
	r.Root.Get("/api/portal/reports/{versionId}/preview", h.previewReport)
	r.Root.Get("/api/portal/posture/export", h.exportPosture)

	// Client portal pages.
	r.App.Get("/api/app/portal/engagements", h.listPage)
	r.App.Get("/api/app/portal/engagements/{id}", h.engagementPage)
	r.App.Get("/api/app/portal/security", h.securityPage)
	r.App.Post("/api/app/portal/security/revoke-session", h.revokeOwnSession)

	// Client portal actions (src/server/actions/client-portal.ts).
	r.App.Post("/api/app/portal/engagements/{id}/add-comment", h.addComment)
	r.App.Post("/api/app/portal/engagements/{id}/push-finding-to-jira", h.pushToJira)
	r.App.Post("/api/app/portal/engagements/{id}/submit-remediation", h.submitRemediation)
	r.App.Post("/api/app/portal/engagements/{id}/request-retest", h.requestRetest)
	r.App.Post("/api/app/portal/engagements/{id}/cancel-retest", h.cancelOwnRetest)
	r.App.Post("/api/app/portal/engagements/{id}/approve-report", h.approveReport)
	r.App.Post("/api/app/portal/engagements/{id}/upload-remediation-evidence", h.uploadEvidence)

	// Comments on findings and reports, for staff and clients alike.
	r.App.Post("/api/app/portal/comments/{id}/edit", h.editComment)
	r.App.Post("/api/app/portal/comments/{id}/remove", h.removeComment)

	// Internal workspace sections (Retesting, Client Portal).
	r.App.Get("/api/app/portal/engagements/{id}/retests", h.retestsSection)
	r.App.Get("/api/app/portal/engagements/{id}/administration", h.administrationSection)
	r.App.Post("/api/app/portal/schedule-retest", h.scheduleRetest)
	r.App.Post("/api/app/portal/add-retest-note", h.addRetestNote)
	r.App.Post("/api/app/portal/attach-retest-evidence", h.attachRetestEvidence)
	r.App.Post("/api/app/portal/complete-retest", h.completeRetest)
	r.App.Post("/api/app/portal/cancel-retest", h.cancelRetest)
	r.App.Post("/api/app/portal/engagements/{id}/grant-access", h.grantAccess)
	r.App.Post("/api/app/portal/engagements/{id}/revoke-access", h.revokeAccess)
	r.App.Post("/api/app/portal/engagements/{id}/set-finding-visibility", h.setFindingVisibility)
	r.App.Post("/api/app/portal/engagements/{id}/set-report-visibility", h.setReportVisibility)

	d.Services.SetPortal(portalPort{svc})
	d.Services.SetComments(commentsPort{&Comments{D: d}})
	return nil
}

type portalPort struct{ s *Service }

// ListEngagements implements app.Portal (listPortalEngagements).
func (p portalPort) ListEngagements(ctx context.Context, organisationID, userID string) ([]authz.PortalGrant, error) {
	return p.s.ListEngagements(ctx, Actor{OrganisationID: organisationID, UserID: userID})
}
