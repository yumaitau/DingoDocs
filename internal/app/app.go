// Package app is the contract between the server and the domain packages.
//
// Every domain lives in internal/app/<domain> (Go package names have no
// hyphens): authcore, authfederation, engagements, findings, reports,
// portal, importsexchange, platform, integrationsops, tooling. Each exposes:
//
//	func Register(r app.Router, d *app.Deps) error
//
// The server (internal/server/routes.go, owned by foundation) already calls
// every Register in a fixed order, so domain agents only edit files inside
// their own package directory. Route ownership (which domain may register
// which path prefix) is fixed in docs/rewrite/ARCHITECTURE.md §Routes;
// registering a path owned by another domain is a contract violation.
//
// integrationsops additionally exposes
//
//	func Provide(d *app.Deps) error           // swap in real Events/Storage/Email
//	func Start(ctx context.Context, d *app.Deps) error // job dispatcher etc.
//
// and tooling exposes Commands() for CLI subcommands.
package app

import (
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/storage"
)

// Deps are the shared services every domain receives. Fields are set before
// any Register call; Provide may replace Events, Storage and Email.
type Deps struct {
	Config   *config.Config
	DB       *db.DB
	Sessions *session.Store
	Auth     *authz.Resolver
	Checker  *authz.Checker
	Audit    *audit.Logger
	Events   events.Emitter
	Storage  storage.Provider // nil until integrations-ops provides it
	Email    email.Sender
	// Services is a typed registry for cross-domain calls (see services.go).
	Services *Services
}
