// Package findings is the findings domain. Findings, finding templates/library, CVSS/risk matrix/SLA/QA lint, finding transitions and comments threads, evidence (upload, scanning, annotations, preview/download), retests via API, AI finding assist UI hooks. Implements app.Findings and app.Evidence ports.
//
// OWNERSHIP: only the findings agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/findings.md.
package findings

import (
	"context"
	"net/http"
	"sync"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
	"dingodocs/internal/logx"
)

// Register installs this domain's routes and cross-domain ports.
func Register(r app.Router, d *app.Deps) error {
	svc := NewService(d)
	ev := NewEvidenceService(d)
	h := &handlers{svc: svc, evidence: ev, auth: d.Auth, checker: d.Checker, db: d.DB}
	x := &actions{handlers: h, assist: &Assist{svc: svc, evidence: ev}}
	if onRegister != nil {
		onRegister(x)
	}

	// /api/v1 (bearer keys or internal sessions)
	r.Root.Get("/api/v1/findings", h.listFindings)
	r.Root.Post("/api/v1/findings", h.createFinding)
	r.Root.Post("/api/v1/findings/from-template", h.createFromTemplate)
	r.Root.Get("/api/v1/findings/{id}", h.getFinding)
	r.Root.Patch("/api/v1/findings/{id}", h.patchFinding)
	r.Root.Post("/api/v1/findings/{id}/transition", h.transitionFinding)
	r.Root.Post("/api/v1/findings/{id}/retest", h.retestFinding)
	r.Root.Post("/api/v1/findings/{id}/evidence", h.linkFindingEvidence)
	r.Root.Get("/api/v1/templates", h.listTemplates)
	r.Root.Post("/api/v1/templates", h.createTemplate)
	r.Root.Get("/api/v1/templates/{id}", h.getTemplate)
	r.Root.Post("/api/v1/templates/{id}", h.reviseTemplate)
	r.Root.Post("/api/v1/engagements/{id}/evidence", h.uploadEvidence)
	r.Root.Post("/api/v1/evidence/{id}/download", h.downloadEvidence)
	r.Root.Get("/api/v1/evidence/{id}/preview", h.previewEvidence)

	// /api/app/findings (server actions + page data; SameOrigin)
	r.App.Get("/api/app/findings/library", x.library)
	r.App.Post("/api/app/findings/templates", x.createTemplate)
	r.App.Post("/api/app/findings/templates/{id}/revise", x.reviseTemplate)
	r.App.Post("/api/app/findings/templates/{id}/review", x.reviewTemplate)
	r.App.Post("/api/app/findings/risk-matrices", x.createRiskMatrix)
	r.App.Get("/api/app/findings/engagements/{id}/findings", x.findingsSection)
	r.App.Get("/api/app/findings/engagements/{id}/evidence", x.evidenceSection)
	r.App.Get("/api/app/findings/engagements/{id}/qa", x.qaSection)
	r.App.Post("/api/app/findings/engagements/{id}/findings", x.createEngagementFinding)
	r.App.Post("/api/app/findings/engagements/{id}/custom-finding", x.createCustomEngagementFinding)
	r.App.Post("/api/app/findings/engagements/{id}/bulk-update", x.bulkUpdate)
	r.App.Post("/api/app/findings/engagements/{id}/qa-lint", x.qaLint)
	r.App.Post("/api/app/findings/engagements/{id}/remove-findings", x.removeFindings)
	r.App.Post("/api/app/findings/engagements/{id}/restore-findings", x.restoreFindings)
	r.App.Post("/api/app/findings/findings/{id}/narrative", x.updateNarrative)
	r.App.Post("/api/app/findings/findings/{id}/transition", x.transition)
	r.App.Post("/api/app/findings/findings/{id}/comments", x.addComment)
	r.App.Post("/api/app/findings/findings/{id}/evidence-links", x.linkEvidence)
	r.App.Post("/api/app/findings/findings/{id}/assets", x.updateAssets)
	r.App.Post("/api/app/findings/findings/{id}/apply-template", x.applyTemplate)
	r.App.Post("/api/app/findings/findings/{id}/accept-cvss-score", x.acceptCvssScore)
	r.App.Post("/api/app/findings/findings/{id}/enrich-intel", x.enrichIntel)
	r.App.Post("/api/app/findings/findings/{id}/assist", x.requestAssist)
	r.App.Post("/api/app/findings/findings/{id}/assist/accept", x.acceptAssist)
	r.App.Post("/api/app/findings/evidence/{id}/annotations", x.annotate)
	r.App.Post("/api/app/findings/evidence/{id}/classification", x.classifyEvidence)

	d.Services.SetFindings(&findingsPort{svc: svc})
	d.Services.SetEvidence(ev)
	// evidence.scan jobs (scanEvidenceJob). integrations-ops installs the
	// Jobs port in Provide, before any Register, so this normally registers
	// here. If the port is missing (no dispatcher), retry on every upload and
	// log once: with MALWARE_SCAN_URL set, uploads stay 'pending' (withheld)
	// until a handler scans them.
	ev.scanHandler = &scanRegistration{services: d.Services, scan: ev.ScanJobForOrg}
	if !ev.scanHandler.ensure() && d.Config.Get("MALWARE_SCAN_URL") != "" {
		logx.Error("evidence.scan_handler_unavailable", map[string]any{
			"reason": "jobs port not installed; uploads stay pending until a handler is registered"})
	}
	return nil
}

// scanRegistration registers the evidence.scan handler once the Jobs port
// exists (idempotent, safe for concurrent uploads).
type scanRegistration struct {
	mu         sync.Mutex
	registered bool
	services   *app.Services
	scan       func(ctx context.Context, organisationID, evidenceID string) error
}

// ensure registers the handler if possible and reports whether it is.
func (s *scanRegistration) ensure() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.registered {
		return true
	}
	jobs := s.services.Jobs()
	if jobs == nil {
		return false
	}
	jobs.RegisterHandler("evidence.scan", func(ctx context.Context, organisationID string, payload map[string]any) error {
		id, _ := payload["evidenceId"].(string)
		return s.scan(ctx, organisationID, id)
	})
	s.registered = true
	return true
}

// onRegister lets tests reach the instances Register wires (stub outbound
// clients, DNS and storage). Always nil outside tests.
var onRegister func(x *actions)

// findingsPort implements app.Findings.
type findingsPort struct{ svc *Service }

// Transition mirrors transitionFinding for other domains (Jira sync). The
// caller's actor must already be authorised; the call runs in its tenant.
func (p *findingsPort) Transition(ctx context.Context, a authz.Actor, findingID, toStatus, comment string) error {
	var c *string
	if comment != "" {
		c = &comment
	}
	return p.svc.d.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		_, err := p.svc.TransitionFinding(ctx, Actor{OrganisationID: a.OrganisationID, UserID: a.UserID},
			TransitionInput{FindingID: findingID, ToStatus: toStatus, Comment: c})
		return err
	})
}

// ScheduleDefaults mirrors findingScheduleDefaults (uses Q(ctx)).
func (p *findingsPort) ScheduleDefaults(ctx context.Context, organisationID, clientID, severity string, dueAt *time.Time) (*time.Time, *time.Time, error) {
	return p.svc.ScheduleDefaults(ctx, organisationID, clientID, severity, dueAt)
}

// CheckCvss lets reports name the scores that differ from their vector.
func (p *findingsPort) CheckCvss(vector, score *string) (calculated, problem string) {
	if check := checkCvss(vector, score); check != nil {
		return check.CalculatedScore, check.Problem
	}
	return "", ""
}

var _ app.Evidence = (*EvidenceService)(nil)
var _ app.Findings = (*findingsPort)(nil)
var _ http.Handler = http.HandlerFunc(nil)
