package server

import (
	"context"
	"strings"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
)

// NewDeps wires shared services from configuration and an open database.
func NewDeps(_ context.Context, cfg *config.Config, database *db.DB) *app.Deps {
	sessions := &session.Store{
		DB:         database,
		Secret:     cfg.AuthSecret,
		Names:      session.Names(cfg.SecureCookies),
		Production: cfg.Production,
	}
	checker := &authz.Checker{DB: database}
	return &app.Deps{
		Config:   cfg,
		DB:       database,
		Sessions: sessions,
		Checker:  checker,
		Auth:     &authz.Resolver{DB: database, Sessions: sessions, Checker: checker},
		Audit:    &audit.Logger{DB: database, SIEMWebhookURL: strings.TrimSpace(cfg.Get("SIEM_WEBHOOK_URL")), Production: cfg.Production},
		Events:   events.Noop{},
		Email:    email.Noop{},
		Services: &app.Services{},
	}
}
