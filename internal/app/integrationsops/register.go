// Package integrationsops is the integrations-ops domain. API keys and service accounts, webhooks, notification channels, Jira/ADO/GitHub/ServiceNow, AI providers, background job queue + Go dispatcher, storage providers (local/s3/azure), email delivery, SIEM, domain event fan-out, observability, AWS Marketplace licence.
//
// OWNERSHIP: only the integrations-ops agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/integrations-ops.md.
package integrationsops

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/app/integrationsops/mail"
	"dingodocs/internal/app/integrationsops/marketplace"
	"dingodocs/internal/app/integrationsops/objstore"
	"dingodocs/internal/app/integrationsops/telemetry"
	"dingodocs/internal/authz"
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

	mu           sync.Mutex
	runtime      *jobs.Runtime
	ctx          context.Context // Start's context (dispatcher lifetime)
	otelShutdown func(context.Context) error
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
	st.registry.Around = jobSpan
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

// jobSpan mirrors processJob/runNodeJob's withSpan("job.process", ...):
// every job (including "no handler" failures, which ran inside runJob)
// runs in a span with job.type and job.attempt. job.runtime is "go" (TS
// set "node" on the Node callback lane, which no longer exists).
func jobSpan(ctx context.Context, job jobs.Job, run func(ctx context.Context) error) error {
	return telemetry.WithSpan(ctx, "job.process", map[string]any{
		"job.type": job.Type, "job.attempt": job.Attempts, "job.runtime": "go",
	}, run)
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
	store, err := objstore.NewOrUnavailable(context.Background(), d.Config.Get)
	if err != nil {
		// TS threw lazily on first storage() use; keep serving. d.Storage
		// is an objstore.Unavailable that returns the same error from every
		// call, so readiness reports not_ready and uploads fail with the
		// configuration error rather than a nil dereference.
		logx.Error("storage.unavailable", map[string]any{"errorType": fmt.Sprintf("%T", err)})
	}
	d.Storage = store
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

	internal := internalHandlers{s: s, reg: st.registry, ensureRuntime: func() (*jobs.Runtime, bool) {
		return st.ensureRuntime(d)
	}}
	r.Root.Post("/api/internal/jobs/start", internal.start)
	r.Root.Post("/api/internal/jobs/run", internal.run)

	a := appHandlers{s: s}
	r.App.Get("/api/app/integrationsops/integrations", a.page)
	r.App.Post("/api/app/integrationsops/create-api-key", a.stateAction(authz.IntegrationConfigure, "Could not create API key", a.createAPIKey))
	r.App.Post("/api/app/integrationsops/revoke-api-key", a.revokeAPIKey)
	r.App.Post("/api/app/integrationsops/create-webhook", a.stateAction(authz.IntegrationConfigure, "Could not create webhook", a.createWebhook))
	r.App.Post("/api/app/integrationsops/rotate-webhook", a.stateAction(authz.IntegrationConfigure, "Could not rotate webhook secret", a.rotateWebhook))
	r.App.Post("/api/app/integrationsops/toggle-webhook", a.toggleWebhook)
	r.App.Post("/api/app/integrationsops/delete-webhook", a.deleteWebhook)
	r.App.Post("/api/app/integrationsops/create-notification-channel", a.stateAction(authz.IntegrationConfigure, "Could not create channel", a.createChannel))
	r.App.Post("/api/app/integrationsops/toggle-notification-channel", a.toggleChannel)
	r.App.Post("/api/app/integrationsops/delete-notification-channel", a.deleteChannel)
	r.App.Post("/api/app/integrationsops/configure-ai", a.stateAction(authz.IntegrationConfigure, "Could not configure AI", a.configureAI))
	r.App.Post("/api/app/integrationsops/request-ai-draft", a.stateAction("", "Could not generate AI draft", a.requestAIDraft))
	return nil
}

// Licence is the AWS Marketplace licence held by this process (nil-safe;
// nil outside Marketplace builds).
type Licence struct {
	deps  marketplace.Deps
	lease *marketplace.Lease
}

// LicenceGated reports whether a cmd/dingodocs subcommand runs behind the
// licence check. The Node image's entrypoint checked the licence before
// `exec "$@"`, so every container command (server, migrate, CLI) was gated.
// Help/usage and `healthcheck` are not: Docker HEALTHCHECK commands never
// went through the entrypoint, and a check-out per probe would consume a
// contract seat every 30 seconds.
func LicenceGated(command string) bool {
	switch command {
	case "", "help", "-h", "--help", "healthcheck":
		return false
	}
	return true
}

// EnforceLicence mirrors enforceAwsMarketplaceLicenseOrExit: on a
// Marketplace build it checks the entitlement out (retrying transient
// failures) or exits the process with status 1; other builds return
// without any AWS call. cmd/dingodocs calls it before a gated command does
// anything else (in particular before migrations), and calls Release
// before exiting.
func EnforceLicence(ctx context.Context, getenv func(string) string) *Licence {
	d := marketplace.Deps{Getenv: getenv}
	lease := marketplace.Enforce(ctx, d)
	if lease == nil {
		return nil
	}
	return &Licence{deps: d, lease: lease}
}

// StartRevalidation starts the 15-minute heartbeat (serve only, like
// instrumentation.ts's startRevalidation: true).
func (l *Licence) StartRevalidation(ctx context.Context) {
	if l != nil {
		marketplace.StartRevalidation(ctx, l.deps, l.lease)
	}
}

// Release checks the consumed seat back in and waits for it.
func (l *Licence) Release() {
	if l != nil {
		l.lease.Release()
	}
}

// Start runs the startup work that instrumentation.ts did, in-process: the
// background job dispatcher (every job type, no Node
// callback) and the daily retention enqueue. Marketplace licence
// enforcement runs earlier, in cmd/dingodocs (EnforceLicence). It returns
// promptly; background work stops when ctx is done.
func Start(ctx context.Context, d *app.Deps) error {
	st := getState(d)
	if shutdown := telemetry.Setup(ctx, d.Config.Get); shutdown != nil {
		st.mu.Lock()
		st.otelShutdown = shutdown
		st.mu.Unlock()
	}

	if d.Config.Get("JOB_RUNTIME") == "disabled" {
		logx.Warn("job.worker_disabled", map[string]any{"reason": "JOB_RUNTIME=disabled"})
		return nil
	}
	st.mu.Lock()
	st.ctx = ctx
	st.mu.Unlock()
	st.ensureRuntime(d)
	return nil
}

// Stop cancels the in-process job dispatcher (if started) and waits up to
// timeout for in-flight jobs to finish before the database pool closes.
func Stop(d *app.Deps, timeout time.Duration) {
	if d == nil {
		return
	}
	currentMu.Lock()
	st := current
	if st == nil || st.service.D != d {
		currentMu.Unlock()
		return
	}
	currentMu.Unlock()
	st.mu.Lock()
	rt := st.runtime
	st.runtime = nil
	otelShutdown := st.otelShutdown
	st.otelShutdown = nil
	st.mu.Unlock()
	if rt != nil {
		rt.Stop(timeout)
	}
	if otelShutdown != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = otelShutdown(shutCtx)
		cancel()
	}
}

// ensureRuntime starts the dispatcher once (under Start's context, or the
// background context when /api/internal/jobs/start asks before Start ran,
// e.g. with JOB_RUNTIME=disabled).
func (st *state) ensureRuntime(d *app.Deps) (*jobs.Runtime, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.runtime != nil {
		return st.runtime, false
	}
	if d.DB == nil || d.DB.Pool == nil {
		return nil, false
	}
	ctx := st.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	options := jobs.OptionsFromEnv(d.Config.Get)
	pool := d.DB.Pool
	options.Daily = func(ctx context.Context, now time.Time) error {
		return errors.Join(jobs.EnqueueScheduledRetention(ctx, pool, now), RemindDueTasks(ctx, pool, now))
	}
	st.runtime = jobs.StartRuntime(ctx, pool, st.registry, options)
	return st.runtime, true
}

// Registry exposes the job registry (tests, tooling).
func Registry(d *app.Deps) *jobs.Registry { return getState(d).registry }

// ServiceFor exposes the domain service (tests, tooling).
func ServiceFor(d *app.Deps) *Service { return getState(d).service }
