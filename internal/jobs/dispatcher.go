package jobs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// GoJobTypes are delivered natively in Go. Every other type is handed to the
// Node.js callback (report rendering, evidence scanning and retention need
// JavaScript libraries).
var GoJobTypes = []string{"health.noop", "webhook.deliver", "notification.deliver"}

// Handler runs one claimed job.
type Handler func(ctx context.Context, job Job) error

// Lane is one claim loop with its own goroutine pool, so slow report
// rendering can never starve webhook delivery and vice versa.
type Lane struct {
	Name        string
	Filter      TypeFilter
	Concurrency int
	Handle      Handler
}

// Dispatcher polls PostgreSQL and runs claimed jobs on goroutines.
type Dispatcher struct {
	Pool  *pgxpool.Pool
	Lanes []Lane
	// Poll is the idle wait between empty claims; a lane that finds work
	// claims again immediately as soon as a goroutine frees up.
	Poll time.Duration
	// Daily enqueues scheduled work once a day at DailyAt in Location.
	Daily    func(ctx context.Context, now time.Time) error
	DailyAt  [2]int // hour, minute
	Location *time.Location
}

// Run blocks until ctx is cancelled, then waits for in-flight jobs.
func (d *Dispatcher) Run(ctx context.Context) {
	var group sync.WaitGroup
	for _, lane := range d.Lanes {
		group.Add(1)
		go func() {
			defer group.Done()
			d.runLane(ctx, lane)
		}()
	}
	if d.Daily != nil {
		group.Add(1)
		go func() {
			defer group.Done()
			d.runDaily(ctx)
		}()
	}
	group.Wait()
}

func (d *Dispatcher) runLane(ctx context.Context, lane Lane) {
	slots := make(chan struct{}, lane.Concurrency)
	var running sync.WaitGroup
	defer running.Wait()
	for {
		free := lane.Concurrency - len(slots)
		claimed, err := Claim(ctx, d.Pool, lane.Filter, free)
		if err != nil && ctx.Err() == nil {
			Log("error", "job.claim_failed", map[string]any{"lane": lane.Name, "errorMessage": err.Error()})
		}
		for _, job := range claimed {
			slots <- struct{}{}
			running.Add(1)
			go func() {
				defer func() { <-slots; running.Done() }()
				d.process(lane, job)
			}()
		}
		// Claim again immediately when the lane is saturated with work;
		// otherwise wait for the poll interval or a finished job.
		wait := d.Poll
		if len(claimed) > 0 && len(claimed) == free {
			wait = 50 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// process runs a job to completion even if the dispatcher is stopping, so a
// claimed job is never abandoned mid-delivery (its lease would otherwise
// block retries for JOB_LEASE_SECONDS).
func (d *Dispatcher) process(lane Lane, job Job) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(LeaseSeconds())*time.Second)
	defer cancel()
	started := time.Now()
	err := func() (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = fmt.Errorf("job panicked: %v", recovered)
			}
		}()
		return lane.Handle(ctx, job)
	}()
	duration := time.Since(started).Milliseconds()
	if err == nil {
		applied, completeErr := Complete(ctx, d.Pool, job)
		level := "info"
		if !applied {
			level = "warn"
		}
		if completeErr != nil {
			level = "error"
		}
		Log(level, "job.completed", map[string]any{
			"jobId": job.ID, "jobType": job.Type, "attempt": job.Attempts,
			"fenced": !applied, "durationMs": duration, "lane": lane.Name,
		})
		return
	}
	terminal, applied, failErr := Fail(ctx, d.Pool, job, err.Error())
	level := "warn"
	if terminal || failErr != nil {
		level = "error"
	}
	Log(level, "job.failed", map[string]any{
		"jobId": job.ID, "jobType": job.Type, "attempt": job.Attempts, "terminal": terminal,
		"fenced": !applied, "errorType": fmt.Sprintf("%T", err), "durationMs": duration, "lane": lane.Name,
	})
}

func (d *Dispatcher) runDaily(ctx context.Context) {
	location := d.Location
	if location == nil {
		location = time.UTC
	}
	for {
		now := time.Now().In(location)
		next := time.Date(now.Year(), now.Month(), now.Day(), d.DailyAt[0], d.DailyAt[1], 0, 0, location)
		if !next.After(now) {
			next = next.AddDate(0, 0, 1)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		if err := d.Daily(ctx, time.Now()); err != nil && ctx.Err() == nil {
			Log("error", "job.daily_failed", map[string]any{"errorMessage": err.Error()})
		}
	}
}

// EnqueueScheduledRetention queues one idempotent retention job per
// organisation per day (enqueueScheduledRetention in retention.ts).
func EnqueueScheduledRetention(ctx context.Context, pool *pgxpool.Pool, asOf time.Time) error {
	asOf = asOf.UTC()
	_, err := pool.Exec(ctx, `
		insert into background_jobs (organisation_id, type, payload, idempotency_key)
		select id, 'retention.process',
		  jsonb_build_object('organisationId', id::text, 'asOf', $1::text),
		  'retention:' || id::text || ':' || $2
		from organisations
		on conflict do nothing`, isoMillis(asOf), asOf.Format("2006-01-02"))
	return err
}

// NodeCallback hands a claimed job to the Node.js runtime over the app's own
// loopback HTTP endpoint. The request is authenticated with a token derived
// from the auth secret, which both processes read from their environment.
type NodeCallback struct {
	URL    string
	Token  string
	Client *http.Client
}

// InternalJobToken derives the shared token; must match internal-token.ts.
func InternalJobToken(secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("dingodocs:internal-jobs:v1"))
	return hex.EncodeToString(mac.Sum(nil))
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
