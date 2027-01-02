package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/db"
	"dingodocs/internal/logx"
	"dingodocs/internal/outbound"
)

const (
	siemRequestTimeout       = 10 * time.Second
	siemLeaseTimeout         = 2 * time.Minute
	siemDefaultBatchSize     = 10
	siemMaxBatchSize         = 10
	siemDefaultPollInterval  = 2 * time.Second
	siemBaseBackoff          = 5 * time.Second
	siemMaxBackoff           = time.Hour
	siemShutdownWriteTimeout = 5 * time.Second
	// siemRejectedAttempts ends the retries of an event that the receiver
	// answers but refuses for its content. Everything else, above all a
	// receiver that is down, is tried up to max_attempts (migration 0026: 200),
	// at the longest interval more than 7 days. Attempts are counted instead of
	// days, so a server that was itself switched off does not use them up.
	siemRejectedAttempts = 10
)

// siemRefusedContent reports an answer that is about the event itself, so that
// sending the same event again will hardly change it.
func siemRefusedContent(err error) bool {
	var answer *outbound.HTTPError
	if !errors.As(err, &answer) {
		return false
	}
	switch answer.Status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// siemGivesUp decides after a failed attempt whether the event is set aside
// (dead_letter). It is kept and ResendSIEM can queue it again. Only refusals of
// the content count towards their limit, not the attempts of an outage before.
func siemGivesUp(err error, row siemDeliveryRow) bool {
	return row.Attempts >= row.MaxAttempts || siemRefusedContent(err) && row.ContentRefusals+1 >= siemRejectedAttempts
}

// SIEMStatus reports the current state of durable SIEM audit delivery.
type SIEMStatus struct {
	Configured              bool    `json:"configured"`
	Waiting                 int     `json:"waiting"`
	DeadLetter              int     `json:"deadLetter"`
	LastConfirmedDeliveryAt *string `json:"lastConfirmedDeliveryAt"`
	LastFailureAt           *string `json:"lastFailureAt"`
	LastError               *string `json:"lastError"`
}

// SIEMWorker runs the background SIEM delivery polling loop.
type SIEMWorker struct {
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// Stop stops the SIEM delivery worker and waits up to timeout for any in-flight
// batch to finish.
func (w *SIEMWorker) Stop(timeout time.Duration) {
	if w == nil {
		return
	}
	w.once.Do(func() {
		w.cancel()
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		select {
		case <-w.done:
		case <-time.After(timeout):
		}
	})
}

func siemBackoff(attempts int) time.Duration {
	if attempts <= 1 {
		return siemBaseBackoff
	}
	delay := siemBaseBackoff
	for i := 1; i < attempts; i++ {
		if delay >= siemMaxBackoff/2 {
			return siemMaxBackoff
		}
		delay *= 2
	}
	if delay > siemMaxBackoff {
		return siemMaxBackoff
	}
	return delay
}

type siemDeliveryRow struct {
	ID           string
	AuditEventID string
	Payload      []byte
	Attempts     int
	MaxAttempts  int
	// ContentRefusals counts the earlier answers about the event itself.
	ContentRefusals int
	LockedAt        time.Time
}

// StartSIEMWorker launches a background goroutine that drains siem_deliveries
// until ctx is cancelled or Stop is called. Returns nil when SIEMWebhookURL is
// not configured.
func (l *Logger) StartSIEMWorker(ctx context.Context) *SIEMWorker {
	if l == nil || l.DB == nil || strings.TrimSpace(l.SIEMWebhookURL) == "" {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(siemDefaultPollInterval)
		defer ticker.Stop()
		for {
			for {
				if runCtx.Err() != nil {
					return
				}
				processed, err := l.ProcessSIEMOnce(runCtx, siemDefaultBatchSize)
				if err != nil {
					if runCtx.Err() != nil {
						return
					}
					logx.Warn("audit.siem.poll_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
					break
				}
				if processed < siemDefaultBatchSize {
					break
				}
			}
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return &SIEMWorker{cancel: cancel, done: done}
}

// ProcessSIEMOnce claims up to limit (capped at siemMaxBatchSize = 10) due or
// lease-expired SIEM deliveries using FOR UPDATE SKIP LOCKED, attempts delivery
// to SIEMWebhookURL, and updates each row to delivered, retrying (with
// exponential backoff) or dead_letter fenced on status, locked_at and attempts.
// When ctx is cancelled mid-batch, unattempted or shutdown-cancelled rows are
// released cleanly using a detached timeout context instead of stranding leases
// or burning retry attempts. Exported for deterministic testing and worker
// polling.
func (l *Logger) ProcessSIEMOnce(ctx context.Context, limit int) (int, error) {
	if l == nil || l.DB == nil || strings.TrimSpace(l.SIEMWebhookURL) == "" {
		return 0, nil
	}
	if limit <= 0 || limit > siemMaxBatchSize {
		limit = siemMaxBatchSize
	}
	useTestClock := l.Now != nil

	var claimed []siemDeliveryRow
	err := l.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		var (
			query string
			args  []any
		)
		if useTestClock {
			now := l.Now().UTC()
			staleBefore := now.Add(-siemLeaseTimeout)
			query = `with due as (
  select id from siem_deliveries
  where (status in ('queued', 'retrying') and available_at <= $1)
     or (status = 'running' and locked_at <= $2)
  order by available_at asc, created_at asc
  limit $3
  for update skip locked
)
update siem_deliveries s
set status = 'running',
    attempts = s.attempts + 1,
    locked_at = $1
from due
where s.id = due.id
returning s.id, s.audit_event_id, s.payload, s.attempts, s.max_attempts, s.locked_at, s.content_refusals`
			args = []any{now, staleBefore, limit}
		} else {
			query = `with due as (
  select id from siem_deliveries
  where (status in ('queued', 'retrying') and available_at <= now())
     or (status = 'running' and locked_at <= now() - interval '2 minutes')
  order by available_at asc, created_at asc
  limit $1
  for update skip locked
)
update siem_deliveries s
set status = 'running',
    attempts = s.attempts + 1,
    locked_at = now()
from due
where s.id = due.id
returning s.id, s.audit_event_id, s.payload, s.attempts, s.max_attempts, s.locked_at, s.content_refusals`
			args = []any{limit}
		}
		rows, err := l.DB.Q(ctx).Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r siemDeliveryRow
			if err := rows.Scan(&r.ID, &r.AuditEventID, &r.Payload, &r.Attempts, &r.MaxAttempts, &r.LockedAt, &r.ContentRefusals); err != nil {
				return err
			}
			claimed = append(claimed, r)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	if len(claimed) == 0 {
		return 0, nil
	}

	targetURL, urlErr := outbound.AssertOperatorHTTPURL(l.SIEMWebhookURL, !l.Production)
	if urlErr != nil {
		logx.Error("audit.siem.invalid_url", map[string]any{"reason": urlErr.Error()})
	}

	for _, row := range claimed {
		if ctx.Err() != nil {
			if err := l.releaseSIEMRow(ctx, row, useTestClock); err != nil {
				return len(claimed), err
			}
			continue
		}

		deliverErr := urlErr
		if deliverErr == nil {
			deliverErr = l.deliverOne(ctx, targetURL.String(), row)
		}

		if deliverErr != nil && ctx.Err() != nil {
			if err := l.releaseSIEMRow(ctx, row, useTestClock); err != nil {
				return len(claimed), err
			}
			continue
		}

		dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(ctx), siemShutdownWriteTimeout)
		if deliverErr == nil {
			var (
				query string
				args  []any
			)
			if useTestClock {
				doneAt := l.Now().UTC()
				query = `update siem_deliveries
set status = 'delivered',
    delivered_at = $4,
    locked_at = null,
    failed_at = null,
    last_error = null
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
				args = []any{row.ID, row.LockedAt, row.Attempts, doneAt}
			} else {
				query = `update siem_deliveries
set status = 'delivered',
    delivered_at = now(),
    locked_at = null,
    failed_at = null,
    last_error = null
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
				args = []any{row.ID, row.LockedAt, row.Attempts}
			}
			tag, err := l.DB.System().Exec(dbCtx, query, args...)
			dbCancel()
			if err != nil {
				return len(claimed), err
			}
			if tag.RowsAffected() == 0 {
				logx.Warn("audit.siem.lease_lost", map[string]any{
					"deliveryId":   row.ID,
					"auditEventId": row.AuditEventID,
					"attempts":     row.Attempts,
					"outcome":      "delivered",
				})
			}
			continue
		}

		errText := classifySIEMError(deliverErr)
		refusals := row.ContentRefusals
		if siemRefusedContent(deliverErr) {
			refusals++
		}
		if siemGivesUp(deliverErr, row) {
			var (
				query string
				args  []any
			)
			if useTestClock {
				doneAt := l.Now().UTC()
				query = `update siem_deliveries
set status = 'dead_letter',
    failed_at = $4,
    locked_at = null,
    last_error = $5
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
				args = []any{row.ID, row.LockedAt, row.Attempts, doneAt, errText}
			} else {
				query = `update siem_deliveries
set status = 'dead_letter',
    failed_at = now(),
    locked_at = null,
    last_error = $4
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
				args = []any{row.ID, row.LockedAt, row.Attempts, errText}
			}
			tag, err := l.DB.System().Exec(dbCtx, query, args...)
			dbCancel()
			if err != nil {
				return len(claimed), err
			}
			if tag.RowsAffected() == 0 {
				logx.Warn("audit.siem.lease_lost", map[string]any{
					"deliveryId":   row.ID,
					"auditEventId": row.AuditEventID,
					"attempts":     row.Attempts,
					"outcome":      "dead_letter",
				})
				continue
			}
			logx.Error("audit.siem.dead_letter", map[string]any{
				"deliveryId":   row.ID,
				"auditEventId": row.AuditEventID,
				"attempts":     row.Attempts,
				"maxAttempts":  row.MaxAttempts,
				"error":        errText,
			})
			continue
		}

		backoff := siemBackoff(row.Attempts)
		var (
			query  string
			args   []any
			nextAt time.Time
		)
		if useTestClock {
			doneAt := l.Now().UTC()
			nextAt = doneAt.Add(backoff)
			query = `update siem_deliveries
set status = 'retrying',
    available_at = $4,
    failed_at = $5,
    locked_at = null,
    last_error = $6,
    content_refusals = $7
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
			args = []any{row.ID, row.LockedAt, row.Attempts, nextAt, doneAt, errText, refusals}
		} else {
			nextAt = time.Now().UTC().Add(backoff)
			query = `update siem_deliveries
set status = 'retrying',
    available_at = now() + ($4 * interval '1 second'),
    failed_at = now(),
    locked_at = null,
    last_error = $5,
    content_refusals = $6
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
			args = []any{row.ID, row.LockedAt, row.Attempts, int(backoff / time.Second), errText, refusals}
		}
		tag, err := l.DB.System().Exec(dbCtx, query, args...)
		dbCancel()
		if err != nil {
			return len(claimed), err
		}
		if tag.RowsAffected() == 0 {
			logx.Warn("audit.siem.lease_lost", map[string]any{
				"deliveryId":   row.ID,
				"auditEventId": row.AuditEventID,
				"attempts":     row.Attempts,
				"outcome":      "retrying",
			})
			continue
		}
		logx.Warn("audit.siem.retry", map[string]any{
			"deliveryId":    row.ID,
			"auditEventId":  row.AuditEventID,
			"attempts":      row.Attempts,
			"maxAttempts":   row.MaxAttempts,
			"nextAttemptAt": nextAt.Format(time.RFC3339),
			"error":         errText,
		})
	}
	return len(claimed), nil
}

func (l *Logger) releaseSIEMRow(ctx context.Context, row siemDeliveryRow, useTestClock bool) error {
	dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(ctx), siemShutdownWriteTimeout)
	defer dbCancel()
	var (
		query string
		args  []any
	)
	if useTestClock {
		now := l.Now().UTC()
		query = `update siem_deliveries
set status = case when attempts <= 1 then 'queued' else 'retrying' end,
    attempts = greatest(attempts - 1, 0),
    locked_at = null,
    available_at = $4
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
		args = []any{row.ID, row.LockedAt, row.Attempts, now}
	} else {
		query = `update siem_deliveries
set status = case when attempts <= 1 then 'queued' else 'retrying' end,
    attempts = greatest(attempts - 1, 0),
    locked_at = null,
    available_at = now()
where id = $1 and status = 'running' and locked_at = $2 and attempts = $3`
		args = []any{row.ID, row.LockedAt, row.Attempts}
	}
	tag, err := l.DB.System().Exec(dbCtx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		logx.Warn("audit.siem.lease_lost", map[string]any{
			"deliveryId":   row.ID,
			"auditEventId": row.AuditEventID,
			"attempts":     row.Attempts,
			"outcome":      "released",
		})
	}
	return nil
}

func (l *Logger) deliverOne(ctx context.Context, target string, row siemDeliveryRow) error {
	reqCtx, cancel := context.WithTimeout(ctx, siemRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(row.Payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "DingoDocs-SIEM/1.0")
	req.Header.Set("X-DingoDocs-Delivery-Id", row.ID)
	req.Header.Set("X-DingoDocs-Event-Id", row.AuditEventID)
	resp, err := l.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &outbound.HTTPError{Status: resp.StatusCode, Message: fmt.Sprintf("SIEM endpoint returned HTTP %d", resp.StatusCode)}
	}
	return nil
}

func classifySIEMError(err error) string {
	var urlErr *outbound.URLError
	if errors.As(err, &urlErr) && urlErr.Message != "" {
		return urlErr.Message
	}
	return outbound.ErrorCategory(err)
}

// SIEMStatus returns global aggregate delivery health for /api/ready using
// partial-index-backed queries.
func (l *Logger) SIEMStatus(ctx context.Context) (SIEMStatus, error) {
	return l.siemStatus(ctx, "")
}

// SIEMStatusForOrganisation returns delivery health scoped to a single
// organisation for /audit so one tenant never observes another tenant's SIEM
// backlog or failure details.
func (l *Logger) SIEMStatusForOrganisation(ctx context.Context, organisationID string) (SIEMStatus, error) {
	if !db.IsUUID(organisationID) {
		return SIEMStatus{Configured: l != nil && strings.TrimSpace(l.SIEMWebhookURL) != ""}, nil
	}
	return l.siemStatus(ctx, organisationID)
}

func (l *Logger) siemStatus(ctx context.Context, organisationID string) (SIEMStatus, error) {
	status := SIEMStatus{Configured: l != nil && strings.TrimSpace(l.SIEMWebhookURL) != ""}
	if l == nil || l.DB == nil {
		return status, nil
	}
	// siem_deliveries has no RLS (system path; org filter applied explicitly when scoped).
	sys := l.DB.System()
	if organisationID == "" {
		if err := sys.QueryRow(ctx, `select count(*)::int from siem_deliveries where status in ('queued', 'running', 'retrying')`).Scan(&status.Waiting); err != nil {
			return status, err
		}
		if err := sys.QueryRow(ctx, `select count(*)::int from siem_deliveries where status = 'dead_letter'`).Scan(&status.DeadLetter); err != nil {
			return status, err
		}
		var lastDelivered *time.Time
		if err := sys.QueryRow(ctx, `select delivered_at from siem_deliveries where status = 'delivered' order by delivered_at desc limit 1`).Scan(&lastDelivered); err != nil && !db.IsNoRows(err) {
			return status, err
		}
		if lastDelivered != nil {
			s := lastDelivered.UTC().Format("2006-01-02T15:04:05.000Z")
			status.LastConfirmedDeliveryAt = &s
		}
		var (
			lastFailed *time.Time
			lastErr    *string
		)
		if err := sys.QueryRow(ctx, `select failed_at, last_error
from siem_deliveries
where status in ('retrying', 'dead_letter') and failed_at is not null
order by failed_at desc, id desc
limit 1`).Scan(&lastFailed, &lastErr); err != nil && !db.IsNoRows(err) {
			return status, err
		}
		if lastFailed != nil {
			s := lastFailed.UTC().Format("2006-01-02T15:04:05.000Z")
			status.LastFailureAt = &s
		}
		if lastErr != nil && *lastErr != "" {
			status.LastError = lastErr
		}
		return status, nil
	}

	if err := sys.QueryRow(ctx, `select count(*)::int from siem_deliveries where organisation_id = $1 and status in ('queued', 'running', 'retrying')`, organisationID).Scan(&status.Waiting); err != nil {
		return status, err
	}
	if err := sys.QueryRow(ctx, `select count(*)::int from siem_deliveries where organisation_id = $1 and status = 'dead_letter'`, organisationID).Scan(&status.DeadLetter); err != nil {
		return status, err
	}
	var lastDelivered *time.Time
	if err := sys.QueryRow(ctx, `select delivered_at from siem_deliveries where organisation_id = $1 and status = 'delivered' order by delivered_at desc limit 1`, organisationID).Scan(&lastDelivered); err != nil && !db.IsNoRows(err) {
		return status, err
	}
	if lastDelivered != nil {
		s := lastDelivered.UTC().Format("2006-01-02T15:04:05.000Z")
		status.LastConfirmedDeliveryAt = &s
	}
	var (
		lastFailed *time.Time
		lastErr    *string
	)
	if err := sys.QueryRow(ctx, `select failed_at, last_error
from siem_deliveries
where organisation_id = $1 and status in ('retrying', 'dead_letter') and failed_at is not null
order by failed_at desc, id desc
limit 1`, organisationID).Scan(&lastFailed, &lastErr); err != nil && !db.IsNoRows(err) {
		return status, err
	}
	if lastFailed != nil {
		s := lastFailed.UTC().Format("2006-01-02T15:04:05.000Z")
		status.LastFailureAt = &s
	}
	if lastErr != nil && *lastErr != "" {
		status.LastError = lastErr
	}
	return status, nil
}
