package server

import (
	"fmt"
	"strings"
)

// Route ownership. Every route a domain registers must resolve (longest
// matching rule wins) to that domain. A rule ending in "/" is a prefix rule;
// anything else must equal the chi pattern exactly. This is what keeps nine
// parallel domain branches from registering each other's routes. Only the
// foundation edits this file; ask for a change instead of working around it.
type rule struct {
	pattern string
	domain  string
}

var ownershipRules = []rule{
	// foundation (internal/server)
	{"/api/health", "foundation"},
	{"/api/ready", "foundation"},

	// auth-core: Better Auth-compatible core + the SPA session endpoint.
	{"/api/auth/", "authcore"},
	{"/api/app/session", "authcore"},
	{"/api/app/authcore/", "authcore"},

	// auth-federation: SSO/SAML, social + generic OAuth, account linking, SCIM.
	{"/api/auth/sso/", "authfederation"},
	{"/api/auth/saml/", "authfederation"},
	{"/api/auth/callback/", "authfederation"},
	{"/api/auth/oauth2/", "authfederation"},
	{"/api/auth/sign-in/social", "authfederation"},
	{"/api/auth/sign-in/oauth2", "authfederation"},
	{"/api/auth/oauth-proxy-callback", "authfederation"},
	{"/api/auth/link-social", "authfederation"},
	{"/api/auth/unlink-account", "authfederation"},
	{"/api/auth/list-accounts", "authfederation"},
	{"/api/auth/account-info", "authfederation"},
	{"/api/auth/get-access-token", "authfederation"},
	{"/api/auth/refresh-token", "authfederation"},
	{"/api/scim/", "authfederation"},
	{"/api/app/authfederation/", "authfederation"},

	// engagements: clients, engagements + workspace, planning, runbooks, tasks.
	{"/api/v1/clients", "engagements"},
	{"/api/v1/engagements", "engagements"},
	{"/api/v1/engagements/{id}", "engagements"},
	{"/api/v1/engagements/{id}/assets", "engagements"},
	{"/api/v1/engagements/{id}/notes", "engagements"},
	{"/api/v1/engagements/{id}/scope", "engagements"},
	{"/api/v1/engagements/{id}/time", "engagements"},
	{"/api/v1/engagements/{id}/timeline", "engagements"},
	{"/api/v1/engagements/{id}/cleanup-items", "engagements"},
	{"/api/v1/engagements/{id}/runbook-steps/{stepId}", "engagements"},
	{"/api/v1/tasks", "engagements"},
	{"/api/v1/tasks/{id}", "engagements"},
	{"/api/app/engagements/", "engagements"},

	// findings: findings, finding templates, evidence, retests via API.
	{"/api/v1/findings", "findings"},
	{"/api/v1/findings/{id}", "findings"},
	{"/api/v1/findings/{id}/evidence", "findings"},
	{"/api/v1/findings/{id}/retest", "findings"},
	{"/api/v1/findings/{id}/transition", "findings"},
	{"/api/v1/findings/from-template", "findings"},
	{"/api/v1/templates", "findings"},
	{"/api/v1/templates/{id}", "findings"},
	{"/api/v1/engagements/{id}/evidence", "findings"},
	{"/api/v1/evidence/{id}/download", "findings"},
	{"/api/v1/evidence/{id}/preview", "findings"},
	{"/api/app/findings/", "findings"},

	// reports: reports, report templates, rendering/exports.
	{"/api/v1/reports", "reports"},
	{"/api/v1/reports/{id}/export", "reports"},
	{"/api/v1/reports/{id}/exports/{format}", "reports"},
	{"/api/v1/reports/{id}/preview", "reports"},
	{"/api/v1/reports/{id}/transition", "reports"},
	{"/api/app/reports/", "reports"},

	// portal: client portal + comments.
	{"/api/portal/", "portal"},
	{"/api/app/portal/", "portal"},

	// imports-exchange: scanner imports, organisation import/export.
	{"/api/v1/engagements/{id}/imports", "importsexchange"},
	{"/api/v1/imports/{id}", "importsexchange"},
	{"/api/exports/organisation", "importsexchange"},
	{"/api/app/importsexchange/", "importsexchange"},

	// platform: dashboard/analytics/audit/settings/search/notifications/shell.
	{"/api/search", "platform"},
	{"/api/notifications", "platform"},
	{"/api/openapi", "platform"},
	{"/api/exports/audit", "platform"},
	{"/api/app/platform/", "platform"},

	// integrations-ops: API keys, webhooks, channels, AI, jobs, storage, email.
	{"/api/v1/webhooks", "integrationsops"},
	{"/api/v1/webhooks/{id}/rotate", "integrationsops"},
	{"/api/v1/notification-channels", "integrationsops"},
	{"/api/internal/", "integrationsops"},
	{"/api/app/integrationsops/", "integrationsops"},

	// tooling: MCP over HTTP (+ CLI subcommands, seeds, harness).
	{"/api/mcp", "tooling"},
	{"/api/app/tooling/", "tooling"},
}

// OwnerOf returns the domain owning a chi pattern ("" if none).
func OwnerOf(pattern string) string {
	best, owner := -1, ""
	for _, r := range ownershipRules {
		match := false
		if strings.HasSuffix(r.pattern, "/") {
			match = strings.HasPrefix(pattern, r.pattern)
		} else {
			match = pattern == r.pattern
		}
		if match && len(r.pattern) > best {
			best, owner = len(r.pattern), r.domain
		}
	}
	return owner
}

// checkOwnership validates the routes a domain added.
func checkOwnership(domain string, patterns []string) error {
	for _, p := range patterns {
		if !strings.HasPrefix(p, "/api/") {
			return fmt.Errorf("%s registered %q: domains only register /api/* routes (pages are SPA routes)", domain, p)
		}
		if owner := OwnerOf(p); owner != domain {
			if owner == "" {
				owner = "nobody"
			}
			return fmt.Errorf("%s registered %q, which is owned by %s (see internal/server/ownership.go)", domain, p, owner)
		}
	}
	return nil
}
