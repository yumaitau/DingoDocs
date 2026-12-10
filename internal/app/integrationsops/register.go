// Package integrationsops is the integrations-ops domain. API keys and service accounts, webhooks, notification channels, Jira/ADO/GitHub/ServiceNow, AI providers, background job queue + Go dispatcher, storage providers (local/s3/azure), email delivery, SIEM, domain event fan-out, observability, AWS Marketplace licence.
//
// OWNERSHIP: only the integrations-ops agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/integrations-ops.md.
package integrationsops

import (
	"context"

	"dingodocs/internal/app"
)

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/integrationsops/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}

// Provide may replace d.Events, d.Storage and d.Email with real
// implementations and install the app.Jobs port. Called before any domain's
// Register.
func Provide(d *app.Deps) error {
	_ = d
	return nil
}

// Start launches background work (job dispatcher, licence revalidation)
// after the HTTP server is listening; it must return promptly and stop when
// ctx is cancelled. Replaces the Next.js instrumentation.ts + /api/internal/
// jobs/start route.go dance: the dispatcher now runs in-process.
func Start(ctx context.Context, d *app.Deps) error {
	_ = ctx
	_ = d
	return nil
}
