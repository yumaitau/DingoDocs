package jobs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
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

// Worker is the process-wide singleton the start route launches. Production
// serves every Go route from one process, so package state is shared.
type Worker struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	started time.Time
}

var worker Worker

// StartOptions come from the Node.js process that triggers the start.
type StartOptions struct {
	// CallbackOrigin is the Next.js server's own loopback origin.
	CallbackOrigin string
}

// Start launches the dispatcher once per process; later calls are no-ops.
func Start(options StartOptions) (started bool, err error) {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.cancel != nil {
		return false, nil
	}
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return false, errors.New("DATABASE_URL is not set")
	}
	secret, err := AuthSecret()
	if err != nil {
		return false, err
	}
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return false, fmt.Errorf("DATABASE_URL is invalid: %w", err)
	}
	// The pool is shared by every lane; keep it modest beside Node's pool.
	config.MaxConns = int32(EnvInt("JOB_DATABASE_POOL_MAX", 8))
	config.MaxConnIdleTime = 30 * time.Second
	config.ConnConfig.ConnectTimeout = 10 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		cancel()
		return false, err
	}
	location, err := time.LoadLocation(envOr("CRON_TIMEZONE", "Australia/Sydney"))
	if err != nil {
		location = time.UTC
	}
	delivery := NewDelivery(pool)
	native := map[string]Handler{
		"health.noop": func(context.Context, Job) error { return nil },
		"webhook.deliver": func(ctx context.Context, job Job) error {
			id, ok := job.Payload["deliveryId"].(string)
			if !ok {
				return errors.New("Webhook job payload is invalid")
			}
			return delivery.DeliverWebhook(ctx, id)
		},
		"notification.deliver": func(ctx context.Context, job Job) error {
			id, ok := job.Payload["deliveryId"].(string)
			if !ok {
				return errors.New("Notification job payload is invalid")
			}
			return delivery.DeliverNotification(ctx, id)
		},
	}
	node := &NodeCallback{
		URL:   strings.TrimRight(options.CallbackOrigin, "/") + "/api/internal/jobs/run",
		Token: InternalJobToken(secret),
		// Loopback to our own server only; no proxy, no redirects.
		Client: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	dispatcher := &Dispatcher{
		Pool: pool,
		Poll: time.Duration(EnvInt("JOB_POLL_MS", 2000)) * time.Millisecond,
		Lanes: []Lane{
			{
				Name:        "delivery",
				Filter:      TypeFilter{Types: GoJobTypes},
				Concurrency: EnvInt("JOB_DELIVERY_CONCURRENCY", 16),
				Handle: func(ctx context.Context, job Job) error {
					return native[job.Type](ctx, job)
				},
			},
			{
				Name:        "node",
				Filter:      TypeFilter{Types: GoJobTypes, Exclude: true},
				Concurrency: EnvInt("JOB_NODE_CONCURRENCY", 2),
				Handle:      node.Handle,
			},
		},
		Daily: func(ctx context.Context, now time.Time) error {
			return EnqueueScheduledRetention(ctx, pool, now)
		},
		DailyAt:  [2]int{2, 15},
		Location: location,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer pool.Close()
		dispatcher.Run(ctx)
	}()
	worker.cancel = cancel
	worker.done = done
	worker.started = time.Now()
	Log("info", "job.worker_started", map[string]any{
		"runtime": "go", "callback": node.URL,
		"deliveryConcurrency": dispatcher.Lanes[0].Concurrency,
		"nodeConcurrency":     dispatcher.Lanes[1].Concurrency,
	})
	return true, nil
}

// Status reports whether the dispatcher is running and since when.
func Status() (running bool, since time.Time) {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	return worker.cancel != nil, worker.started
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
