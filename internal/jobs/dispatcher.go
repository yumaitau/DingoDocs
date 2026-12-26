package jobs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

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
	concurrency := max(1, lane.Concurrency)
	poll := d.Poll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	slots := make(chan struct{}, concurrency)
	var running sync.WaitGroup
	defer running.Wait()
	for {
		free := concurrency - len(slots)
		claimed, err := Claim(ctx, d.Pool, lane.Filter, free)
		if err != nil && ctx.Err() == nil {
			Log("error", "job.claim_failed", map[string]any{"lane": lane.Name, "errorType": fmt.Sprintf("%T", err)})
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
		wait := poll
		if len(claimed) > 0 && len(claimed) == free {
			wait = 50 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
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
				err = fmt.Errorf("job panicked (%T)", recovered)
			}
		}()
		return lane.Handle(ctx, job)
	}()
	duration := time.Since(started).Milliseconds()
	// Use a fresh context for recording completion/failure so a job that hit
	// its lease deadline still transitions cleanly instead of failing the DB
	// write with context.DeadlineExceeded.
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer writeCancel()
	if err == nil {
		applied, completeErr := Complete(writeCtx, d.Pool, job)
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
	terminal, applied, failErr := Fail(writeCtx, d.Pool, job, err.Error())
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
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if err := d.Daily(ctx, time.Now()); err != nil && ctx.Err() == nil {
			Log("error", "job.daily_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		}
	}
}

// EnqueueScheduledRetention queues one idempotent retention job per
// organisation per day (enqueueScheduledRetention in retention.ts).
//
// The organisation rows are locked FOR KEY SHARE: an organisation deleted
// after the statement's snapshot is skipped (READ COMMITTED re-check)
// instead of failing the whole insert on the background_jobs foreign key,
// and a delete that starts mid-enqueue waits until the jobs are committed
// (they are then removed by the ON DELETE CASCADE).
func EnqueueScheduledRetention(ctx context.Context, pool *pgxpool.Pool, asOf time.Time) error {
	asOf = asOf.UTC()
	_, err := pool.Exec(ctx, `
		insert into background_jobs (organisation_id, type, payload, idempotency_key)
		select id, 'retention.process',
		  jsonb_build_object('organisationId', id::text, 'asOf', $1::text),
		  'retention:' || id::text || ':' || $2
		from organisations
		where deleted_at is null
		for key share
		on conflict do nothing`, isoMillis(asOf), asOf.Format("2006-01-02"))
	return err
}

// InternalJobToken derives the token internal-token.ts used for the
// Go<->Node job routes (kept for /api/internal/jobs/* compatibility).
func InternalJobToken(secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("dingodocs:internal-jobs:v1"))
	return hex.EncodeToString(mac.Sum(nil))
}
