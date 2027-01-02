package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/logx"
)

// NewDeps wires shared services from configuration and an open database.
func NewDeps(ctx context.Context, cfg *config.Config, database *db.DB) *app.Deps {
	idle, abs, source, envOverride := resolveSessionLimits(ctx, cfg, database)
	sessions := &session.Store{
		DB:               database,
		Secret:           cfg.AuthSecret,
		PreviousSecret:   cfg.PreviousAuthSecret,
		Names:            session.Names(cfg.SecureCookies),
		Production:       cfg.Production,
		LimitsRefreshTTL: session.DefaultLimitsRefreshTTL,
	}
	sessions.SetLimits(idle, abs, source, envOverride)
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

// ApplySessionLimits shortens the sessions that exist to the limits this
// server runs with. serve calls it once at start-up; commands that only borrow
// NewDeps must not, because they may run without the server's environment.
func ApplySessionLimits(ctx context.Context, d *app.Deps) {
	n, err := d.Sessions.ShortenExistingSessions(ctx)
	if err != nil {
		// Each session is still shortened when it is next used.
		logx.Warn("session.limits.shorten_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		return
	}
	if n > 0 {
		limits := d.Sessions.Limits()
		logx.Info("session.limits.applied", map[string]any{"sessionsShortened": n, "idleSeconds": limits.IdleSeconds, "absoluteSeconds": limits.AbsoluteSeconds})
	}
}

// resolveSessionLimits reads installation_settings. When that fails or the
// row is missing, the earlier, longer limits apply until the periodic refresh
// can read it: refusing to start would lock everybody out, and the short
// limits would sign people out of an installation that never chose them.
func resolveSessionLimits(ctx context.Context, cfg *config.Config, database *db.DB) (idle, abs time.Duration, source string, envOverride bool) {
	idle = session.ExpiresIn
	abs = session.DefaultAbsoluteTTL
	source = session.SourceLegacy
	if database != nil {
		qctx := ctx
		if qctx == nil {
			qctx = context.Background()
		}
		var idleSec, absSec int
		var dbSource string
		err := database.System().QueryRow(qctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true limit 1`).Scan(&idleSec, &absSec, &dbSource)
		if err == nil && idleSec >= 60 && absSec >= 900 {
			idle = time.Duration(idleSec) * time.Second
			abs = time.Duration(absSec) * time.Second
			source = dbSource
		} else {
			reason := "invalid_values"
			if db.IsNoRows(err) {
				reason = "row_missing"
			} else if err != nil {
				reason = fmt.Sprintf("%T", err)
			}
			logx.Warn("session.limits.load_failed", map[string]any{
				"reason":          reason,
				"idleSeconds":     int(idle / time.Second),
				"absoluteSeconds": int(abs / time.Second),
				"detail":          "installation_settings could not be read, so the longer limits of earlier versions apply. They are replaced as soon as the table can be read; check that migrations ran and that the database user may read it.",
			})
		}
	}
	if cfg != nil {
		if cfg.SessionIdleMinutes > 0 {
			idle = time.Duration(cfg.SessionIdleMinutes) * time.Minute
			source = session.SourceConfigured
			envOverride = true
		}
		if cfg.SessionAbsoluteHours > 0 {
			abs = time.Duration(cfg.SessionAbsoluteHours) * time.Hour
			source = session.SourceConfigured
			envOverride = true
		}
	}
	if idle > abs {
		logx.Warn("session.limits.clamped", map[string]any{
			"idleSeconds":     int(idle / time.Second),
			"absoluteSeconds": int(abs / time.Second),
			"source":          source,
		})
		idle = abs
	}
	return idle, abs, source, envOverride
}
