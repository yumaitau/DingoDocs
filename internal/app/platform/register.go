// Package platform is the platform domain. App shell data (navigation, organisation switcher), dashboard, analytics, audit log + audit export, settings (security/ops panels not owned elsewhere), team, preferences (time zone, locale), global search, notifications inbox, OpenAPI document, retention/legal holds/data region.
//
// OWNERSHIP: only the platform agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/platform.md.
package platform

import (
	"net/http"

	"dingodocs/internal/app"
)

// handler is a platform endpoint with its dependencies.
type handler struct{ d *app.Deps }

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/platform/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	h := &handler{d: d}

	// Public / bearer-free API routes (Root: no SameOrigin).
	r.Root.Get("/api/openapi", serveOpenAPI)
	r.Root.Get("/api/search", h.search)
	r.Root.Get("/api/notifications", h.listNotifications)
	r.Root.Post("/api/notifications", h.markNotifications)
	r.Root.Get("/api/exports/audit", h.exportAudit)

	// Page data (server components -> GET JSON).
	r.App.Get("/api/app/platform/landing", h.landing)
	r.App.Get("/api/app/platform/dashboard", h.dashboard)
	r.App.Get("/api/app/platform/analytics", h.analytics)
	r.App.Get("/api/app/platform/audit", h.auditPage)
	r.App.Get("/api/app/platform/team", h.team)
	r.App.Get("/api/app/platform/settings", h.settings)
	r.App.Get("/api/app/platform/preferences", h.preferences)
	r.App.Get("/api/app/platform/engagements/{id}/audit", h.engagementAudit)

	// Server actions (src/server/actions/{preferences,security}.ts).
	post := func(path string, fn http.HandlerFunc) { r.App.Post("/api/app/platform/"+path, fn) }
	post("update-time-zone", h.updateTimeZone)
	post("revoke-own-session", h.revokeOwnSession)
	post("revoke-user-sessions", h.revokeUserSessions)
	post("create-invitation", h.createInvitation)
	post("update-member-role", h.updateMemberRole)
	post("remove-member", h.removeMember)
	post("revoke-invitation", h.revokeInvitation)
	post("invitations/{token}/accept", h.acceptInvitation)
	post("place-legal-hold", h.placeLegalHold)
	post("release-legal-hold", h.releaseLegalHold)
	post("purge-retention", h.purgeRetention)
	post("update-data-region", h.updateDataRegion)
	post("save-mfa-policy", h.saveMFAPolicy)
	post("save-jira-connection", h.saveJiraConnection)
	post("test-jira-connection", h.testJiraConnection)
	post("create-scim-token", h.createSCIMToken)
	post("add-scim-domain", h.addSCIMDomain)
	post("verify-scim-domain", h.verifySCIMDomain)
	post("remove-scim-domain", h.removeSCIMDomain)
	post("save-sso-policy", h.saveSSOPolicy)
	post("adopt-default-session-limits", h.adoptDefaultSessionLimits)

	registerRetentionJobs(d)
	return nil
}
