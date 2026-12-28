package jobs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// developmentAuthSecret matches DEVELOPMENT_AUTH_SECRET in src/lib/auth/secret.ts.
const developmentAuthSecret = "development-secret-change-before-production"

var placeholderAuthSecrets = map[string]bool{
	developmentAuthSecret:                   true,
	"replace-with-at-least-32-random-bytes": true,
}

// AuthSecret mirrors resolveAuthSecret: production refuses placeholders.
func AuthSecret() (string, error) {
	configured := strings.TrimSpace(os.Getenv("BETTER_AUTH_SECRET"))
	production := os.Getenv("NODE_ENV") == "production"
	if configured != "" {
		if production && placeholderAuthSecrets[strings.ToLower(configured)] {
			return "", errors.New("BETTER_AUTH_SECRET must not be a placeholder in production")
		}
		return configured, nil
	}
	if production {
		return "", errors.New("BETTER_AUTH_SECRET is required in production")
	}
	return developmentAuthSecret, nil
}

// GoJobTypes run on the delivery lane (network fan-out, high concurrency).
// Every other registered type runs on the "work" lane (report rendering,
// evidence scanning, retention), which used to be the Node callback lane.
var GoJobTypes = []string{"health.noop", "webhook.deliver", "notification.deliver"}

// Registry maps job types to in-process handlers. It replaces the Go→Node
// callback (/api/internal/jobs/run): every job now runs in this process.
type Registry struct {
	mu       sync.RWMutex
	handlers map[string]Handler
	// Around, when set, wraps every handled job (the "job.process" span).
	Around func(ctx context.Context, job Job, run func(ctx context.Context) error) error
}

// NewRegistry returns an empty registry with health.noop installed.
func NewRegistry() *Registry {
	r := &Registry{handlers: map[string]Handler{}}
	r.Register("health.noop", func(context.Context, Job) error { return nil })
	return r
}

// Register installs (or replaces) the handler for a job type.
func (r *Registry) Register(jobType string, h Handler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[jobType] = h
}

// Lookup returns the handler for a type.
func (r *Registry) Lookup(jobType string) (Handler, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	h, ok := r.handlers[jobType]
	return h, ok
}

// Handle runs a job, failing it (like runJob's final throw) when no
// handler is registered for its type.
func (r *Registry) Handle(ctx context.Context, job Job) error {
	run := func(ctx context.Context) error {
		h, ok := r.Lookup(job.Type)
		if !ok {
			return fmt.Errorf("No handler registered for job type %s", job.Type)
		}
		return h(ctx, job)
	}
	if r.Around != nil {
		return r.Around(ctx, job, run)
	}
	return run(ctx)
}

// RuntimeOptions configure the in-process dispatcher (JOB_* env vars).
type RuntimeOptions struct {
	DeliveryConcurrency int // JOB_DELIVERY_CONCURRENCY (16)
	WorkConcurrency     int // JOB_NODE_CONCURRENCY (2), kept for env compat
	Poll                time.Duration
	Location            *time.Location // CRON_TIMEZONE
	// Daily runs once a day at 02:15 local (retention and task reminders).
	Daily func(ctx context.Context, now time.Time) error
}

// Runtime is the running dispatcher.
type Runtime struct {
	started time.Time
	done    chan struct{}
	cancel  context.CancelFunc
}

// StartRuntime launches the dispatcher on pool until ctx is cancelled.
// Unlike the old Start it needs no callback origin and no separate pool.
func StartRuntime(ctx context.Context, pool *pgxpool.Pool, registry *Registry, o RuntimeOptions) *Runtime {
	if o.DeliveryConcurrency <= 0 {
		o.DeliveryConcurrency = 16
	} else if o.DeliveryConcurrency > 256 {
		o.DeliveryConcurrency = 256
	}
	if o.WorkConcurrency <= 0 {
		o.WorkConcurrency = 2
	} else if o.WorkConcurrency > 64 {
		o.WorkConcurrency = 64
	}
	if o.Poll <= 0 {
		o.Poll = 2 * time.Second
	} else if o.Poll < 100*time.Millisecond {
		o.Poll = 100 * time.Millisecond
	} else if o.Poll > 5*time.Minute {
		o.Poll = 5 * time.Minute
	}
	dispatcher := &Dispatcher{
		Pool: pool,
		Poll: o.Poll,
		Lanes: []Lane{
			{Name: "delivery", Filter: TypeFilter{Types: GoJobTypes}, Concurrency: o.DeliveryConcurrency, Handle: registry.Handle},
			{Name: "work", Filter: TypeFilter{Types: GoJobTypes, Exclude: true}, Concurrency: o.WorkConcurrency, Handle: registry.Handle},
		},
		Daily:    o.Daily,
		DailyAt:  [2]int{2, 15},
		Location: o.Location,
	}
	runCtx, cancel := context.WithCancel(ctx)
	rt := &Runtime{started: time.Now(), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(rt.done)
		dispatcher.Run(runCtx)
	}()
	Log("info", "job.worker_started", map[string]any{
		"runtime": "go", "deliveryConcurrency": o.DeliveryConcurrency, "workConcurrency": o.WorkConcurrency,
	})
	return rt
}

// Stop cancels claiming and waits (up to timeout) for in-flight jobs.
func (rt *Runtime) Stop(timeout time.Duration) {
	if rt == nil {
		return
	}
	rt.cancel()
	if timeout <= 0 {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-rt.done:
	case <-timer.C:
	}
}

// Since is when the runtime started.
func (rt *Runtime) Since() time.Time { return rt.started }

// Done is closed after the dispatcher exits.
func (rt *Runtime) Done() <-chan struct{} { return rt.done }

// EnvInt reads a positive integer setting with a default.
func envInt(getenv func(string) string, name string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(getenv(name)))
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

// OptionsFromEnv reads JOB_DELIVERY_CONCURRENCY, JOB_NODE_CONCURRENCY,
// JOB_POLL_MS and CRON_TIMEZONE (default Australia/Sydney).
func OptionsFromEnv(getenv func(string) string) RuntimeOptions {
	zone := getenv("CRON_TIMEZONE")
	if zone == "" {
		zone = "Australia/Sydney"
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location = time.UTC
	}
	return RuntimeOptions{
		DeliveryConcurrency: envInt(getenv, "JOB_DELIVERY_CONCURRENCY", 16),
		WorkConcurrency:     envInt(getenv, "JOB_NODE_CONCURRENCY", 2),
		Poll:                time.Duration(envInt(getenv, "JOB_POLL_MS", 2000)) * time.Millisecond,
		Location:            location,
	}
}
