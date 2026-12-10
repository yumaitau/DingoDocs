package jobs

// LEGACY: the Next.js stack's Go route (src/app/api/internal/jobs/start/
// route.go) starts a dispatcher that hands non-delivery jobs back to Node
// over /api/internal/jobs/run. The Go server does NOT use this; it runs
// everything in-process through Registry + StartRuntime. This file exists
// only so the reference Next app keeps building and working until the
// integrator deletes src/. Remove it together with that route.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// NodeCallback hands a claimed job to the Node.js runtime over the app's own
// loopback HTTP endpoint, authenticated with InternalJobToken.
type NodeCallback struct {
	URL    string
	Token  string
	Client *http.Client
}

// Handle posts the job and treats any non-2xx reply as a job failure.
func (n *NodeCallback) Handle(ctx context.Context, job Job) error {
	body, err := json.Marshal(map[string]any{"id": job.ID, "type": job.Type, "payload": job.Payload, "attempt": job.Attempts})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("content-type", "application/json")
	request.Header.Set("authorization", "Bearer "+n.Token)
	response, err := n.Client.Do(request)
	if err != nil {
		return fmt.Errorf("Node job handler is unreachable: %w", err)
	}
	defer response.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(response.Body, 8<<10))
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	var failure struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(reply, &failure) == nil && failure.Error != "" {
		return errors.New(failure.Error)
	}
	return fmt.Errorf("Node job handler returned HTTP %d", response.StatusCode)
}

// EnvInt reads a positive integer setting with a default.
func EnvInt(name string, fallback int) int {
	value, err := strconv.Atoi(os.Getenv(name))
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

type legacyWorker struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	started time.Time
}

var legacy legacyWorker

// StartOptions come from the Node.js process that triggers the start.
type StartOptions struct {
	CallbackOrigin string
}

// Start launches the legacy dispatcher once per process.
func Start(options StartOptions) (started bool, err error) {
	legacy.mu.Lock()
	defer legacy.mu.Unlock()
	if legacy.cancel != nil {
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
	config.MaxConns = int32(EnvInt("JOB_DATABASE_POOL_MAX", 8))
	config.MaxConnIdleTime = 30 * time.Second
	config.ConnConfig.ConnectTimeout = 10 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		cancel()
		return false, err
	}
	delivery := NewDelivery(pool)
	registry := NewRegistry()
	delivery.Install(registry)
	node := &NodeCallback{
		URL:   strings.TrimRight(options.CallbackOrigin, "/") + "/api/internal/jobs/run",
		Token: InternalJobToken(secret),
		Client: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	options2 := OptionsFromEnv(os.Getenv)
	dispatcher := &Dispatcher{
		Pool: pool,
		Poll: options2.Poll,
		Lanes: []Lane{
			{Name: "delivery", Filter: TypeFilter{Types: GoJobTypes}, Concurrency: options2.DeliveryConcurrency, Handle: registry.Handle},
			{Name: "node", Filter: TypeFilter{Types: GoJobTypes, Exclude: true}, Concurrency: options2.WorkConcurrency, Handle: node.Handle},
		},
		Daily:    func(ctx context.Context, now time.Time) error { return EnqueueScheduledRetention(ctx, pool, now) },
		DailyAt:  [2]int{2, 15},
		Location: options2.Location,
	}
	go func() {
		defer pool.Close()
		dispatcher.Run(ctx)
	}()
	legacy.cancel = cancel
	legacy.started = time.Now()
	Log("info", "job.worker_started", map[string]any{"runtime": "go", "callback": node.URL})
	return true, nil
}

// Status reports whether the legacy dispatcher is running and since when.
func Status() (running bool, since time.Time) {
	legacy.mu.Lock()
	defer legacy.mu.Unlock()
	return legacy.cancel != nil, legacy.started
}
