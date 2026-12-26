// Package jobs runs the PostgreSQL background-job queue from Go goroutines.
// Claims use FOR UPDATE SKIP LOCKED with a lease, and completion writes are
// fenced by the claimed locked_at, so several processes or replicas can poll
// the same table safely.
package jobs

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Job is a claimed background_jobs row.
type Job struct {
	ID string
	// OrganisationID is background_jobs.organisation_id ("" when null).
	OrganisationID string
	Type           string
	Payload        map[string]any
	Attempts       int
	MaxAttempts    int
	// LockToken is the claimed locked_at as full-precision text; it fences
	// completion writes against a newer claim.
	LockToken string
}

// TypeFilter selects the job types a lane claims: exactly Types, or every
// type except Types when Exclude is set.
type TypeFilter struct {
	Types   []string
	Exclude bool
}

func (f TypeFilter) sql() string {
	if f.Exclude {
		return "type <> all($1)"
	}
	return "type = any($1)"
}

// LeaseSeconds is how long a running claim is trusted before another worker
// may reclaim it (JOB_LEASE_SECONDS, clamped to 60..86400s, default 30 minutes).
func LeaseSeconds() int {
	const (
		minLeaseSeconds     = 60
		defaultLeaseSeconds = 30 * 60
		maxLeaseSeconds     = 24 * 60 * 60
	)
	value, err := strconv.Atoi(os.Getenv("JOB_LEASE_SECONDS"))
	if err != nil || value <= 0 {
		value = defaultLeaseSeconds
	}
	return min(maxLeaseSeconds, max(minLeaseSeconds, value))
}

// Claim marks up to limit ready jobs matching filter as running. Expired
// claims that already used their final attempt are dead-lettered first.
func Claim(ctx context.Context, pool *pgxpool.Pool, filter TypeFilter, limit int) ([]Job, error) {
	lease := LeaseSeconds()
	if _, err := pool.Exec(ctx, `
		update background_jobs set
		  status = 'dead_letter', failed_at = now(), locked_at = null,
		  last_error = 'Job lease expired after final attempt'
		where status = 'running' and attempts >= max_attempts
		  and `+filter.sql()+`
		  and locked_at < now() - ($2 * interval '1 second')`, filter.Types, lease); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	rows, err := pool.Query(ctx, `
		update background_jobs
		set status = 'running', locked_at = now(), attempts = attempts + 1
		where id in (
		  select id from background_jobs
		  where `+filter.sql()+` and (
		    (status in ('queued', 'retrying') and available_at <= now())
		    or (status = 'running' and attempts < max_attempts
		      and locked_at < now() - ($2 * interval '1 second')))
		  order by created_at, id
		  for update skip locked
		  limit $3
		)
		returning id::text, coalesce(organisation_id::text, ''), type, payload, attempts, max_attempts, locked_at::text`,
		filter.Types, lease, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Job, error) {
		var job Job
		var payload []byte
		if err := row.Scan(&job.ID, &job.OrganisationID, &job.Type, &payload, &job.Attempts, &job.MaxAttempts, &job.LockToken); err != nil {
			return job, err
		}
		if err := json.Unmarshal(payload, &job.Payload); err != nil || job.Payload == nil {
			job.Payload = map[string]any{}
		}
		return job, nil
	})
}

// Complete is fenced: it reports false if a newer claim owns the job.
func Complete(ctx context.Context, pool *pgxpool.Pool, job Job) (bool, error) {
	tag, err := pool.Exec(ctx, `
		update background_jobs set status = 'completed', completed_at = now(), locked_at = null
		where id = $1 and status = 'running' and locked_at = $2::timestamptz`, job.ID, job.LockToken)
	return tag.RowsAffected() > 0, err
}

// RetryDelay is the backoff after a failed attempt: min(3600, 2^attempts*15)s.
func RetryDelay(attempts int) time.Duration {
	return time.Duration(math.Min(3600, math.Pow(2, float64(attempts))*15)) * time.Second
}

// Fail records a retry, or a dead letter after the final attempt. Fenced like
// Complete; applied is false when a newer claim owns the job.
func Fail(ctx context.Context, pool *pgxpool.Pool, job Job, message string) (terminal bool, applied bool, err error) {
	terminal = job.Attempts >= job.MaxAttempts
	status := "retrying"
	if terminal {
		status = "dead_letter"
	}
	tag, err := pool.Exec(ctx, `
		update background_jobs set
		  status = $3,
		  failed_at = case when $4 then now() else null end,
		  available_at = now() + ($5 * interval '1 second'),
		  last_error = $6, locked_at = null
		where id = $1 and status = 'running' and locked_at = $2::timestamptz`,
		job.ID, job.LockToken, status, terminal, int(RetryDelay(job.Attempts)/time.Second), truncate(message, 2000))
	return terminal, tag.RowsAffected() > 0, err
}

// truncate cuts s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return s[:n]
}
