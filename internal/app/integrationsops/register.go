// Package integrationsops is the integrations-ops domain. API keys and service accounts, webhooks, notification channels, Jira/ADO/GitHub/ServiceNow, AI providers, background job queue + Go dispatcher, storage providers (local/s3/azure), email delivery, SIEM, domain event fan-out, observability, AWS Marketplace licence.
//
// OWNERSHIP: only the integrations-ops agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/integrations-ops.md.
package integrationsops

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/app/integrationsops/mail"
	"dingodocs/internal/app/integrationsops/marketplace"
	"dingodocs/internal/app/integrationsops/objstore"
	"dingodocs/internal/app/integrationsops/telemetry"
	"dingodocs/internal/jobs"
	"dingodocs/internal/logx"
	"dingodocs/internal/outbound"
	"dingodocs/internal/storage"
)

// state is the per-process domain state shared by Provide/Register/Start.
// One server per process (the binary), so package state is fine; tests that
// build several servers call Provide each time and get a fresh state.
type state struct {
	service  *Service
	registry *jobs.Registry
	delivery *jobs.Delivery

	mu      sync.Mutex
	runtime *jobs.Runtime
}

var (
	current   *state
	currentMu sync.Mutex
)

func getState(d *app.Deps) *state {
	currentMu.Lock()
	defer currentMu.Unlock()
	if current == nil || current.service.D != d {
		current = newState(d)
	}
	return current
}

func newState(d *app.Deps) *state {
	st := &state{service: NewService(d), registry: jobs.NewRegistry()}
	var pool *pgxpool.Pool
	if d.DB != nil { // route-only tests build Deps without a database
		pool = d.DB.Pool
	}
	st.delivery = &jobs.Delivery{
		Pool:     pool,
		Outbound: outbound.Options{AllowHTTP: !d.Config.Production},
		Decrypt:  st.service.decrypt,
		Now:      time.Now,
	}
	st.delivery.SendMail = jobs.NewDelivery(pool).SendMail
	st.delivery.Install(st.registry)
	return st
}

// newStorageForRegion mirrors storageForRegion.
func newStorageForRegion(ctx context.Context, getenv func(string) string, region string) (storage.Provider, error) {
	return objstore.ForRegion(ctx, getenv, region)
}

// Provide replaces d.Events, d.Storage and d.Email with real
// implementations and installs the app.Jobs port. Called before any
// domain's Register.
func Provide(d *app.Deps) error {
	st := getState(d)
	store, err := objstore.New(context.Background(), d.Config.Get)
	if err != nil {
		// TS threw lazily on first storage() use; keep serving (readiness
		// reports not_ready) instead of refusing to start.
		logx.Error("storage.unavailable", map[string]any{"errorMessage": err.Error()})
	} else {
		d.Storage = store
	}
	d.Email = mail.NewSender(d.Config.Get)
	d.Events = &Emitter{S: st.service}
	if d.Services.Jobs() == nil {
		d.Services.SetJobs(&JobsPort{Service: st.service, Registry: st.registry})
	}
	return nil
}

// Register installs this domain's routes. Register full paths on r.Root
// (/api/v1, /api/internal) or r.App (/api/app/integrationsops/...).
func Register(r app.Router, d *app.Deps) error {
	st := getState(d)
	s := st.service

	v1 := v1Handlers{s: s}
	r.Root.Get("/api/v1/webhooks", v1.listWebhooks)
	r.Root.Post("/api/v1/webhooks", v1.createWebhook)
	r.Root.Post("/api/v1/webhooks/{id}/rotate", v1.rotateWebhook)
	r.Root.Get("/api/v1/notification-channels", v1.listChannels)
	r.Root.Post("/api/v1/notification-channels", v1.createChannel)

	internal := internalHandlers{s: s, reg: st.registry, runtime: func() *jobs.Runtime {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.runtime
	}}
	r.Root.Post("/api/internal/jobs/start", internal.start)
	r.Root.Post("/api/internal/jobs/run", internal.run)

	a := appHandlers{s: s}
	r.App.Get("/api/app/integrationsops/integrations", a.page)
	r.App.Post("/api/app/integrationsops/create-api-key", a.stateAction("Could not create API key", a.createAPIKey))
	r.App.Post("/api/app/integrationsops/revoke-api-key", a.revokeAPIKey)
	r.App.Post("/api/app/integrationsops/create-webhook", a.stateAction("Could not create webhook", a.createWebhook))
	r.App.Post("/api/app/integrationsops/rotate-webhook", a.stateAction("Could not rotate webhook secret", a.rotateWebhook))
	r.App.Post("/api/app/integrationsops/create-notification-channel", a.stateAction("Could not create channel", a.createChannel))
	r.App.Post("/api/app/integrationsops/configure-ai", a.stateAction("Could not configure AI", a.configureAI))
	r.App.Post("/api/app/integrationsops/request-ai-draft", a.stateAction("Could not generate AI draft", a.requestAIDraft))
	return nil
}

// Start runs the startup work that instrumentation.ts did, in-process:
// AWS Marketplace licence enforcement (exits the process when a Marketplace
// build is not entitled), OTEL exporter setup, the background job
// dispatcher (every job type, no Node callback) and the daily retention
// enqueue. It returns promptly; background work stops when ctx is done.
func Start(ctx context.Context, d *app.Deps) error {
	st := getState(d)
	licenceDeps := marketplace.Deps{Getenv: d.Config.Get}
	lease := marketplace.Enforce(ctx, licenceDeps)
	marketplace.StartRevalidation(ctx, licenceDeps, lease)

	shutdown, err := telemetry.Setup(ctx, d.Config.Get, d.Config.GetDefault("APP_VERSION", "dev"))
	if err != nil {
		logx.Warn("telemetry.setup_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
	} else {
		go func() {
			<-ctx.Done()
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = shutdown(c)
		}()
	}

	if d.Config.Get("JOB_RUNTIME") == "disabled" {
		logx.Warn("job.worker_disabled", map[string]any{"reason": "JOB_RUNTIME=disabled"})
		return nil
	}
	options := jobs.OptionsFromEnv(d.Config.Get)
	pool := d.DB.Pool
	options.Daily = func(ctx context.Context, now time.Time) error {
		return jobs.EnqueueScheduledRetention(ctx, pool, now)
	}
	st.mu.Lock()
	if st.runtime == nil {
		st.runtime = jobs.StartRuntime(ctx, pool, st.registry, options)
	}
	st.mu.Unlock()
	return nil
}

// Registry exposes the job registry (tests, tooling).
func Registry(d *app.Deps) *jobs.Registry { return getState(d).registry }

// ServiceFor exposes the domain service (tests, tooling).
func ServiceFor(d *app.Deps) *Service { return getState(d).service }
