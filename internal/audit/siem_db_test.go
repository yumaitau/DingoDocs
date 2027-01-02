package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/db"
	"dingodocs/internal/db/migrate"
	"dingodocs/internal/db/migrations"
)

func openTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return db.New(pool)
}

func cleanupOrgAudit(t *testing.T, database *db.DB, orgID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		tx, err := database.Pool.Begin(ctx)
		if err != nil {
			return
		}
		defer tx.Rollback(ctx)
		_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = $1::uuid`, orgID)
		_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
		_, _ = tx.Exec(ctx, `delete from organisations where id = $1::uuid`, orgID)
		_ = tx.Commit(ctx)
	})
}

func seedTestOrg(t *testing.T, database *db.DB) string {
	t.Helper()
	orgID := uuid.NewString()
	slug := "audit-test-" + orgID[:8]
	if _, err := database.Pool.Exec(context.Background(), `insert into organisations (id, name, slug) values ($1, 'Audit Test Org', $2)`, orgID, slug); err != nil {
		t.Fatal(err)
	}
	cleanupOrgAudit(t, database, orgID)
	return orgID
}

func TestSIEMDeliveryQueueSuccessAndStatus(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	var mu sync.Mutex
	var received []map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		mu.Lock()
		received = append(received, payload)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer receiver.Close()

	logger := &Logger{DB: database, SIEMWebhookURL: receiver.URL, Production: false}
	reqCtx := WithRequestMeta(ctx, RequestMeta{
		IPAddress: "203.0.113.42",
		UserAgent: "SIEMTest/1.0",
		RequestID: "req-siem-1",
	})
	if err := logger.Record(reqCtx, RequestMeta{}, Event{
		OrganisationID: orgID,
		Action:         "finding.created",
		TargetType:     "finding",
		TargetID:       "finding-1",
		Metadata:       map[string]any{"jiraKey": "SEC-9", "apiKey": "secret-val"},
	}); err != nil {
		t.Fatal(err)
	}
	// Authentication events must also flow through Record and enqueue SIEM rows.
	if err := logger.RecordAuthentication(reqCtx, RequestMeta{}, "", Event{
		Action:     "authentication.failed",
		TargetType: "authentication",
		TargetID:   "hash-siem-auth-" + orgID[:8],
		Metadata:   map[string]any{"status": 401},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tx, err := database.Pool.Begin(context.Background())
		if err != nil {
			return
		}
		defer tx.Rollback(context.Background())
		_, _ = tx.Exec(context.Background(), `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(context.Background(), `delete from audit_events where target_id = $1`, "hash-siem-auth-"+orgID[:8])
		_, _ = tx.Exec(context.Background(), `alter table audit_events enable trigger audit_events_append_only`)
		_ = tx.Commit(context.Background())
	})

	before, err := logger.SIEMStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !before.Configured || before.Waiting < 2 {
		t.Fatalf("expected >=2 waiting SIEM deliveries before drain, got %+v", before)
	}

	processed, err := logger.ProcessSIEMOnce(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if processed < 2 {
		t.Fatalf("processed = %d, want >= 2", processed)
	}

	mu.Lock()
	var foundFinding, foundAuth bool
	for _, p := range received {
		if p["action"] == "finding.created" && p["organisationId"] == orgID {
			foundFinding = true
			if p["ipAddress"] != "203.0.113.42" || p["userAgent"] != "SIEMTest/1.0" || p["requestId"] != "req-siem-1" {
				t.Errorf("missing request meta in SIEM payload: %#v", p)
			}
			meta := p["metadata"].(map[string]any)
			if meta["jiraKey"] != "SEC-9" || meta["apiKey"] != "[REDACTED]" {
				t.Errorf("redaction mismatch in SIEM payload: %#v", meta)
			}
		}
		if p["action"] == "authentication.failed" && p["targetId"] == "hash-siem-auth-"+orgID[:8] {
			foundAuth = true
		}
	}
	mu.Unlock()
	if !foundFinding || !foundAuth {
		t.Fatalf("expected both finding and auth events delivered to SIEM (finding=%v auth=%v)", foundFinding, foundAuth)
	}

	after, err := logger.SIEMStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.LastConfirmedDeliveryAt == nil {
		t.Fatalf("expected lastConfirmedDeliveryAt after delivery, got %+v", after)
	}
}

func TestSIEMDeliveryRetryBackoffLeaseAndDeadLetter(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer receiver.Close()

	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	logger := &Logger{
		DB:             database,
		SIEMWebhookURL: receiver.URL,
		Production:     false,
		Now:            func() time.Time { return now },
	}
	if err := logger.Record(ctx, RequestMeta{}, Event{
		OrganisationID: orgID,
		Action:         "siem.retry.test",
		TargetType:     "organisation",
		TargetID:       orgID,
	}); err != nil {
		t.Fatal(err)
	}
	// Limit max_attempts to 3 for fast deterministic dead-letter verification.
	var deliveryID string
	if err := database.Pool.QueryRow(ctx, `update siem_deliveries set max_attempts = 3, available_at = $2 where organisation_id = $1 returning id`, orgID, now).Scan(&deliveryID); err != nil {
		t.Fatal(err)
	}

	// Attempt 1 -> retrying with backoff (5s).
	if _, err := logger.ProcessSIEMOnce(ctx, 10); err != nil {
		t.Fatal(err)
	}
	var status, lastErr string
	var attempts int
	var availableAt time.Time
	if err := database.Pool.QueryRow(ctx, `select status, attempts, available_at, coalesce(last_error, '') from siem_deliveries where id = $1`, deliveryID).Scan(&status, &attempts, &availableAt, &lastErr); err != nil {
		t.Fatal(err)
	}
	if status != "retrying" || attempts != 1 || lastErr != "HTTP 500" || !availableAt.Equal(now.Add(5*time.Second)) {
		t.Fatalf("after attempt 1: status=%s attempts=%d availableAt=%v lastErr=%q", status, attempts, availableAt, lastErr)
	}
	st, err := logger.SIEMStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastError == nil || *st.LastError != "HTTP 500" || st.LastFailureAt == nil {
		t.Fatalf("expected visible failure status while retrying, got %+v", st)
	}

	// Before backoff expires, row is not reclaimed.
	now = now.Add(2 * time.Second)
	if n, err := logger.ProcessSIEMOnce(ctx, 10); err != nil || n != 0 {
		t.Fatalf("expected 0 claimed before backoff, got n=%d err=%v", n, err)
	}

	// Simulate lease expiry on a stuck running row: advance past backoff + lease.
	now = now.Add(10 * time.Second)
	if _, err := database.Pool.Exec(ctx, `update siem_deliveries set status = 'running', locked_at = $2 where id = $1`, deliveryID, now.Add(-3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Attempt 2 reclaims expired lease -> retrying with 10s backoff.
	if _, err := logger.ProcessSIEMOnce(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `select status, attempts, available_at from siem_deliveries where id = $1`, deliveryID).Scan(&status, &attempts, &availableAt); err != nil {
		t.Fatal(err)
	}
	if status != "retrying" || attempts != 2 || !availableAt.Equal(now.Add(10*time.Second)) {
		t.Fatalf("after attempt 2 (lease recovery): status=%s attempts=%d availableAt=%v", status, attempts, availableAt)
	}

	// Attempt 3 hits max_attempts -> dead_letter.
	now = now.Add(15 * time.Second)
	if _, err := logger.ProcessSIEMOnce(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `select status, attempts from siem_deliveries where id = $1`, deliveryID).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "dead_letter" || attempts != 3 {
		t.Fatalf("after attempt 3: status=%s attempts=%d", status, attempts)
	}
	st, err = logger.SIEMStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.DeadLetter < 1 || st.LastError == nil || *st.LastError != "HTTP 500" {
		t.Fatalf("expected dead_letter reflected in SIEMStatus, got %+v", st)
	}
	if hits.Load() != 3 {
		t.Fatalf("receiver hits = %d, want 3", hits.Load())
	}
}

func TestSIEMDeliveryLeaseFencingPreventsStaleOverwrite(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()

	cases := []struct {
		name              string
		maxAttempts       int
		worker1StatusCode int
		worker2StatusCode int
		wantFinalStatus   string
		wantDelivered     bool
		wantLastError     string
	}{
		{
			name:              "stale_retry_cannot_overwrite_delivered",
			maxAttempts:       5,
			worker1StatusCode: http.StatusInternalServerError,
			worker2StatusCode: http.StatusAccepted,
			wantFinalStatus:   "delivered",
			wantDelivered:     true,
			wantLastError:     "",
		},
		{
			name:              "stale_dead_letter_cannot_overwrite_delivered",
			maxAttempts:       1,
			worker1StatusCode: http.StatusInternalServerError,
			worker2StatusCode: http.StatusAccepted,
			wantFinalStatus:   "delivered",
			wantDelivered:     true,
			wantLastError:     "",
		},
		{
			name:              "stale_delivered_cannot_overwrite_newer_retrying",
			maxAttempts:       5,
			worker1StatusCode: http.StatusAccepted,
			worker2StatusCode: http.StatusInternalServerError,
			wantFinalStatus:   "retrying",
			wantDelivered:     false,
			wantLastError:     "HTTP 500",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orgID := seedTestOrg(t, database)

			w1Started := make(chan struct{})
			releaseW1 := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseW1) }) }

			var reqCount atomic.Int32
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if reqCount.Add(1) == 1 {
					close(w1Started)
					<-releaseW1
					w.WriteHeader(tc.worker1StatusCode)
					return
				}
				w.WriteHeader(tc.worker2StatusCode)
			}))
			t.Cleanup(receiver.Close)
			t.Cleanup(release)

			t0 := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)
			worker1 := &Logger{
				DB:             database,
				SIEMWebhookURL: receiver.URL,
				Production:     false,
				Now:            func() time.Time { return t0 },
			}
			worker2 := &Logger{
				DB:             database,
				SIEMWebhookURL: receiver.URL,
				Production:     false,
				Now:            func() time.Time { return t0.Add(siemLeaseTimeout + time.Minute) },
			}

			if err := worker1.Record(ctx, RequestMeta{}, Event{
				OrganisationID: orgID,
				Action:         "siem.lease.fence." + tc.name,
				TargetType:     "organisation",
				TargetID:       orgID,
			}); err != nil {
				t.Fatal(err)
			}
			var deliveryID string
			if err := database.Pool.QueryRow(ctx, `update siem_deliveries set max_attempts = $2, available_at = $3 where organisation_id = $1 returning id`,
				orgID, tc.maxAttempts, t0).Scan(&deliveryID); err != nil {
				t.Fatal(err)
			}

			w1Done := make(chan error, 1)
			go func() {
				_, err := worker1.ProcessSIEMOnce(ctx, 10)
				w1Done <- err
			}()
			t.Cleanup(func() {
				release()
				select {
				case <-w1Done:
				case <-time.After(5 * time.Second):
				}
			})

			select {
			case <-w1Started:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for worker 1 to claim delivery")
			}

			var status string
			var attempts int
			if err := database.Pool.QueryRow(ctx, `select status, attempts from siem_deliveries where id = $1`, deliveryID).Scan(&status, &attempts); err != nil {
				t.Fatal(err)
			}
			if status != "running" || attempts != 1 {
				t.Fatalf("while worker 1 in flight: status=%s attempts=%d, want running/1", status, attempts)
			}

			// Worker 2 reclaims the expired lease and finishes attempt 2.
			processed, err := worker2.ProcessSIEMOnce(ctx, 10)
			if err != nil {
				t.Fatalf("worker 2 ProcessSIEMOnce: %v", err)
			}
			if processed != 1 {
				t.Fatalf("worker 2 processed = %d, want 1", processed)
			}

			// Unblock stale worker 1 so it attempts its fenced state update.
			release()
			select {
			case err := <-w1Done:
				if err != nil {
					t.Fatalf("worker 1 ProcessSIEMOnce returned unexpected error on lost lease: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for worker 1 to finish")
			}

			var (
				deliveredAt *time.Time
				failedAt    *time.Time
				lastErr     string
			)
			if err := database.Pool.QueryRow(ctx, `select status, attempts, delivered_at, failed_at, coalesce(last_error, '') from siem_deliveries where id = $1`,
				deliveryID).Scan(&status, &attempts, &deliveredAt, &failedAt, &lastErr); err != nil {
				t.Fatal(err)
			}
			if status != tc.wantFinalStatus || attempts != 2 || (deliveredAt != nil) != tc.wantDelivered || lastErr != tc.wantLastError {
				t.Fatalf("after stale worker 1 completed: status=%s attempts=%d deliveredAt=%v failedAt=%v lastErr=%q; want status=%s attempts=2 delivered=%v lastErr=%q",
					status, attempts, deliveredAt, failedAt, lastErr, tc.wantFinalStatus, tc.wantDelivered, tc.wantLastError)
			}
			if tc.wantDelivered && failedAt != nil {
				t.Fatalf("stale worker 1 wrote failed_at=%v onto delivered row", failedAt)
			}
		})
	}
}

func TestSIEMBatchSizeClampedToTen(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer receiver.Close()

	logger := &Logger{DB: database, SIEMWebhookURL: receiver.URL, Production: false}
	for i := 0; i < 15; i++ {
		if err := logger.Record(ctx, RequestMeta{}, Event{
			OrganisationID: orgID,
			Action:         fmt.Sprintf("siem.batch.cap.%d", i),
			TargetType:     "organisation",
			TargetID:       orgID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	processed, err := logger.ProcessSIEMOnce(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if processed != siemMaxBatchSize || hits.Load() != siemMaxBatchSize {
		t.Fatalf("processed=%d hits=%d, want clamped cap %d", processed, hits.Load(), siemMaxBatchSize)
	}
	var remaining int
	if err := database.Pool.QueryRow(ctx, `select count(*) from siem_deliveries where organisation_id = $1 and status = 'queued'`, orgID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 5 {
		t.Fatalf("remaining queued = %d, want 5", remaining)
	}
}

func TestSIEMLockedAtFencingPreventsOverwriteWithSameAttempt(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	w1Started := make(chan struct{})
	releaseW1 := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseW1) }) }

	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(w1Started)
		<-releaseW1
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(receiver.Close)
	t.Cleanup(release)

	t0 := time.Date(2027, 1, 2, 2, 0, 0, 0, time.UTC)
	worker := &Logger{
		DB:             database,
		SIEMWebhookURL: receiver.URL,
		Production:     false,
		Now:            func() time.Time { return t0 },
	}
	if err := worker.Record(ctx, RequestMeta{}, Event{
		OrganisationID: orgID,
		Action:         "siem.locked_at.fence",
		TargetType:     "organisation",
		TargetID:       orgID,
	}); err != nil {
		t.Fatal(err)
	}
	var deliveryID string
	if err := database.Pool.QueryRow(ctx, `update siem_deliveries set available_at = $2 where organisation_id = $1 returning id`, orgID, t0).Scan(&deliveryID); err != nil {
		t.Fatal(err)
	}

	w1Done := make(chan error, 1)
	go func() {
		_, err := worker.ProcessSIEMOnce(ctx, 10)
		w1Done <- err
	}()
	t.Cleanup(func() {
		release()
		select {
		case <-w1Done:
		case <-time.After(5 * time.Second):
		}
	})

	<-w1Started
	// Change locked_at while keeping status='running' and attempts=1 to prove
	// the lease token itself (locked_at) is fenced.
	newLock := t0.Add(30 * time.Second)
	if _, err := database.Pool.Exec(ctx, `update siem_deliveries set locked_at = $2 where id = $1`, deliveryID, newLock); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-w1Done; err != nil {
		t.Fatalf("ProcessSIEMOnce: %v", err)
	}

	var status string
	var lockedAt *time.Time
	if err := database.Pool.QueryRow(ctx, `select status, locked_at from siem_deliveries where id = $1`, deliveryID).Scan(&status, &lockedAt); err != nil {
		t.Fatal(err)
	}
	if status != "running" || lockedAt == nil || !lockedAt.Equal(newLock) {
		t.Fatalf("stale worker bypassed locked_at fence: status=%s lockedAt=%v, want running/%v", status, lockedAt, newLock)
	}
}

func TestSIEMGracefulShutdownReleasesAndPersists(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()

	t.Run("cancelled_in_flight_and_unattempted_rows_released_without_burning_attempts", func(t *testing.T) {
		orgID := seedTestOrg(t, database)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var hits atomic.Int32
		handlerDone := make(chan struct{})
		receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			cancel()
			select {
			case <-r.Context().Done():
			case <-handlerDone:
			}
		}))
		defer receiver.Close()
		defer close(handlerDone)

		logger := &Logger{DB: database, SIEMWebhookURL: receiver.URL, Production: false}
		for i := 0; i < 2; i++ {
			if err := logger.Record(ctx, RequestMeta{}, Event{
				OrganisationID: orgID,
				Action:         fmt.Sprintf("siem.shutdown.release.%d", i),
				TargetType:     "organisation",
				TargetID:       orgID,
			}); err != nil {
				t.Fatal(err)
			}
		}
		// Seed a third row that previously failed once (attempts=1, status='retrying')
		// to verify shutdown release restores status='retrying' and attempts=1.
		if err := logger.Record(ctx, RequestMeta{}, Event{
			OrganisationID: orgID,
			Action:         "siem.shutdown.release.retry",
			TargetType:     "organisation",
			TargetID:       orgID,
		}); err != nil {
			t.Fatal(err)
		}
		var retryID string
		if err := database.Pool.QueryRow(ctx, `update siem_deliveries set status = 'retrying', attempts = 1, available_at = now() - interval '1 second'
where organisation_id = $1 and payload->>'action' = 'siem.shutdown.release.retry' returning id`, orgID).Scan(&retryID); err != nil {
			t.Fatal(err)
		}

		if _, err := logger.ProcessSIEMOnce(runCtx, 10); err != nil {
			t.Fatalf("ProcessSIEMOnce on shutdown: %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1 (unattempted rows should not be sent after cancel)", hits.Load())
		}

		var freshQueued int
		if err := database.Pool.QueryRow(ctx, `select count(*) from siem_deliveries
where organisation_id = $1 and id <> $2 and status = 'queued' and attempts = 0 and locked_at is null`, orgID, retryID).Scan(&freshQueued); err != nil {
			t.Fatal(err)
		}
		if freshQueued != 2 {
			t.Fatalf("released fresh queued rows = %d, want 2", freshQueued)
		}
		var rStatus string
		var rAttempts int
		var rLocked *time.Time
		if err := database.Pool.QueryRow(ctx, `select status, attempts, locked_at from siem_deliveries where id = $1`, retryID).Scan(&rStatus, &rAttempts, &rLocked); err != nil {
			t.Fatal(err)
		}
		if rStatus != "retrying" || rAttempts != 1 || rLocked != nil {
			t.Fatalf("released retrying row: status=%s attempts=%d locked_at=%v, want retrying/1/nil", rStatus, rAttempts, rLocked)
		}
	})

	t.Run("completed_delivery_persists_even_after_ctx_cancelled", func(t *testing.T) {
		orgID := seedTestOrg(t, database)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var hits atomic.Int32
		client := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				hits.Add(1)
				// Simulate shutdown arriving right as HTTP delivery succeeds so
				// deliverOne returns nil while ctx.Err() == context.Canceled.
				cancel()
				return &http.Response{
					StatusCode: http.StatusAccepted,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}),
		}

		logger := &Logger{
			DB:             database,
			SIEMWebhookURL: "http://127.0.0.1:9999/ingest",
			Production:     false,
			SIEMClient:     client,
		}
		for i := 0; i < 2; i++ {
			if err := logger.Record(ctx, RequestMeta{}, Event{
				OrganisationID: orgID,
				Action:         fmt.Sprintf("siem.shutdown.persist.%d", i),
				TargetType:     "organisation",
				TargetID:       orgID,
			}); err != nil {
				t.Fatal(err)
			}
		}

		if _, err := logger.ProcessSIEMOnce(runCtx, 10); err != nil {
			t.Fatalf("ProcessSIEMOnce on post-delivery cancel: %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hits.Load())
		}
		var delivered, queued int
		if err := database.Pool.QueryRow(ctx, `select
  count(*) filter (where status = 'delivered' and locked_at is null),
  count(*) filter (where status = 'queued' and attempts = 0 and locked_at is null)
from siem_deliveries where organisation_id = $1`, orgID).Scan(&delivered, &queued); err != nil {
			t.Fatal(err)
		}
		if delivered != 1 || queued != 1 {
			t.Fatalf("after post-delivery cancel: delivered=%d queued=%d, want 1/1", delivered, queued)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStandaloneRecordAtomicityAndRecordAuthenticationUsesQ(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	// 1. Standalone Record (outside tx) with SIEM enabled must be atomic: if
	// siem_deliveries insert fails, audit_events must roll back too.
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	role := "dingodocs_atomic_test_" + hex.EncodeToString(suffix[:])
	password := "pw_" + hex.EncodeToString(suffix[:])
	if _, err := database.Pool.Exec(ctx, fmt.Sprintf(`create role %s login password '%s' nosuperuser nocreatedb nocreaterole`, role, password)); err != nil {
		t.Skipf("cannot create role: %v", err)
	}
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`revoke all on table audit_events from %s`, role))
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`revoke usage on schema public from %s`, role))
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`drop role if exists %s`, role))
	})
	for _, stmt := range []string{
		fmt.Sprintf(`grant usage on schema public to %s`, role),
		fmt.Sprintf(`grant select, insert on table audit_events to %s`, role),
	} {
		if _, err := database.Pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, password)
	limitedDB, err := db.Open(ctx, u.String(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer limitedDB.Close()

	atomicLogger := &Logger{DB: limitedDB, SIEMWebhookURL: "http://127.0.0.1:9999/unused"}
	if err := atomicLogger.Record(ctx, RequestMeta{}, Event{
		OrganisationID: orgID,
		Action:         "standalone.atomic.must_rollback",
		TargetType:     "organisation",
		TargetID:       orgID,
	}); err == nil {
		t.Fatal("expected Record to fail when siem_deliveries INSERT is denied")
	}
	var leaked int
	if err := database.Pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and action = 'standalone.atomic.must_rollback'`, orgID).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("standalone Record leaked %d audit_events rows after siem_deliveries insert failed", leaked)
	}

	// 2. RecordAuthentication must query organisation_members via Q(ctx) so
	// uncommitted membership changes inside a transaction are visible.
	userID := uuid.NewString()
	if _, err := database.Pool.Exec(ctx, `insert into users (id, name, email) values ($1, 'Auth Q User', $2)`, userID, "authq-"+userID[:8]+"@test.invalid"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(context.Background(), `delete from organisation_members where user_id = $1::uuid`, userID)
		_, _ = database.Pool.Exec(context.Background(), `delete from users where id = $1::uuid`, userID)
	})
	authLogger := &Logger{DB: database}
	if err := database.Tx(ctx, func(txCtx context.Context) error {
		if _, err := database.Q(txCtx).Exec(txCtx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, orgID, userID); err != nil {
			return err
		}
		return authLogger.RecordAuthentication(txCtx, RequestMeta{}, userID, Event{
			ActorID:    userID,
			Action:     "authentication.tx_visible.test",
			TargetType: "authentication",
			TargetID:   userID,
		})
	}); err != nil {
		t.Fatal(err)
	}
	var orgScopedCount int
	if err := database.Pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and actor_id = $2 and action = 'authentication.tx_visible.test'`, orgID, userID).Scan(&orgScopedCount); err != nil {
		t.Fatal(err)
	}
	if orgScopedCount != 1 {
		t.Fatalf("RecordAuthentication org-scoped count = %d, want 1 (must read uncommitted membership via Q(ctx))", orgScopedCount)
	}
}

func TestSIEMDeliveryRollbackAtomicity(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	logger := &Logger{DB: database, SIEMWebhookURL: "http://127.0.0.1:9999/unused"}
	errBoom := errors.New("intentional rollback")
	err := database.WithTenant(ctx, orgID, func(txCtx context.Context) error {
		if err := logger.Record(txCtx, RequestMeta{}, Event{
			OrganisationID: orgID,
			Action:         "finding.rolled_back",
			TargetType:     "finding",
			TargetID:       "rb-1",
		}); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("expected rollback error, got %v", err)
	}
	var auditCount, siemCount int
	if err := database.Pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and action = 'finding.rolled_back'`, orgID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `select count(*) from siem_deliveries where organisation_id = $1`, orgID).Scan(&siemCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 0 || siemCount != 0 {
		t.Fatalf("rolled-back tx left auditCount=%d siemCount=%d, want 0/0", auditCount, siemCount)
	}
}

func TestSIEMDeliveryProductionRefusesHTTP(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	logger := &Logger{DB: database, SIEMWebhookURL: srv.URL, Production: true}
	if err := logger.Record(ctx, RequestMeta{}, Event{
		OrganisationID: orgID,
		Action:         "siem.prod.http",
		TargetType:     "organisation",
		TargetID:       orgID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := logger.ProcessSIEMOnce(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("production SIEM worker must not send to plain HTTP URL, hits=%d", hits.Load())
	}
	var status, lastErr string
	if err := database.Pool.QueryRow(ctx, `select status, coalesce(last_error, '') from siem_deliveries where organisation_id = $1 order by created_at desc limit 1`, orgID).Scan(&status, &lastErr); err != nil {
		t.Fatal(err)
	}
	if status != "retrying" || !strings.Contains(lastErr, "HTTPS") {
		t.Fatalf("status=%s lastErr=%q, want retrying with HTTPS error", status, lastErr)
	}
}

func TestAuditEventsTruncateRefusedAndNonOwnerRole(t *testing.T) {
	database := openTestDB(t)
	ctx := context.Background()
	orgID := seedTestOrg(t, database)

	// 1. Even the table owner / superuser is blocked from TRUNCATE (and TRUNCATE CASCADE) by the trigger.
	if _, err := database.Pool.Exec(ctx, `truncate table audit_events`); err == nil {
		t.Fatalf("expected TRUNCATE audit_events to be refused")
	}
	if _, err := database.Pool.Exec(ctx, `truncate table audit_events cascade`); err == nil || !strings.Contains(err.Error(), "audit_events is append-only") {
		t.Fatalf("expected TRUNCATE audit_events CASCADE to be refused by trigger, got %v", err)
	}

	// Owner/superuser pool is flagged by CheckAuditTablePrivilege.
	_, isSuper, isOwner, hasMutable, err := database.CheckAuditTablePrivilege(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !isSuper && !isOwner && !hasMutable {
		t.Fatalf("expected test pool to be flagged as superuser, owner, or mutable-privilege holder")
	}

	// 2. Provision a real non-owner runtime role (matching docs/deployment.md).
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	role := "dingodocs_app_test_" + hex.EncodeToString(suffix[:])
	password := "pw_" + hex.EncodeToString(suffix[:])

	if _, err := database.Pool.Exec(ctx, fmt.Sprintf(`create role %s login password '%s' nosuperuser bypassrls nocreatedb nocreaterole`, role, password)); err != nil {
		t.Skipf("cannot create non-owner test role: %v", err)
	}
	t.Cleanup(func() {
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`revoke all on all tables in schema public from %s`, role))
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`revoke all on all sequences in schema public from %s`, role))
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`revoke usage on schema public from %s`, role))
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`revoke dingodocs_tenant from %s`, role))
		_, _ = database.Pool.Exec(context.Background(), fmt.Sprintf(`drop role if exists %s`, role))
	})

	for _, stmt := range []string{
		fmt.Sprintf(`grant dingodocs_tenant to %s`, role),
		fmt.Sprintf(`grant usage on schema public to %s`, role),
		fmt.Sprintf(`grant select, insert, update, delete on all tables in schema public to %s`, role),
		fmt.Sprintf(`grant usage, select on all sequences in schema public to %s`, role),
		fmt.Sprintf(`revoke update, delete, truncate on table audit_events from %s`, role),
		fmt.Sprintf(`grant select, insert on table audit_events to %s`, role),
		fmt.Sprintf(`revoke all on table siem_deliveries from %s`, role),
		fmt.Sprintf(`grant select, insert, update on table siem_deliveries to %s`, role),
	} {
		if _, err := database.Pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, password)
	appDB, err := db.Open(ctx, u.String(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer appDB.Close()

	roleName, appSuper, appOwner, appMutable, err := appDB.CheckAuditTablePrivilege(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if roleName != role || appSuper || appOwner || appMutable {
		t.Fatalf("non-owner role check: role=%q super=%v owner=%v mutable=%v", roleName, appSuper, appOwner, appMutable)
	}

	// Direct UPDATE or DELETE privileges on audit_events must be detected by CheckAuditTablePrivilege.
	for _, priv := range []string{"UPDATE", "DELETE"} {
		if _, err := database.Pool.Exec(ctx, fmt.Sprintf(`grant %s on table audit_events to %s`, priv, role)); err != nil {
			t.Fatal(err)
		}
		_, s, o, m, err := appDB.CheckAuditTablePrivilege(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s || o || !m {
			t.Fatalf("after GRANT %s: super=%v owner=%v mutable=%v, want false/false/true", priv, s, o, m)
		}
		if _, err := database.Pool.Exec(ctx, fmt.Sprintf(`revoke %s on table audit_events from %s`, priv, role)); err != nil {
			t.Fatal(err)
		}
	}

	var deliveredHits atomic.Int32
	siemSink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deliveredHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer siemSink.Close()

	// Non-owner role can write audit rows + SIEM queue inside WithTenant (as dingodocs_tenant),
	// while dingodocs_tenant CANNOT SELECT, UPDATE, or DELETE siem_deliveries.
	appLogger := &Logger{DB: appDB, SIEMWebhookURL: siemSink.URL, Production: false}
	if err := appDB.WithTenant(ctx, orgID, func(txCtx context.Context) error {
		if err := appLogger.Record(txCtx, RequestMeta{}, Event{
			OrganisationID: orgID,
			Action:         "nonowner.audit.write.tenant",
			TargetType:     "organisation",
			TargetID:       orgID,
		}); err != nil {
			return err
		}
		for op, stmt := range map[string]string{
			"SELECT": `select count(*) from siem_deliveries`,
			"UPDATE": `update siem_deliveries set status = 'delivered'`,
			"DELETE": `delete from siem_deliveries`,
		} {
			opErr := appDB.SavepointIfScoped(txCtx, func(spCtx context.Context) error {
				_, e := appDB.Q(spCtx).Exec(spCtx, stmt)
				return e
			})
			if opErr == nil {
				t.Errorf("dingodocs_tenant must be refused %s on siem_deliveries", op)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("non-owner role tenant audit write failed: %v", err)
	}
	if err := appLogger.Record(ctx, RequestMeta{}, Event{
		OrganisationID: orgID,
		Action:         "nonowner.audit.write.system",
		TargetType:     "organisation",
		TargetID:       orgID,
	}); err != nil {
		t.Fatalf("non-owner role direct audit write failed: %v", err)
	}
	processed, err := appLogger.ProcessSIEMOnce(ctx, 50)
	if err != nil {
		t.Fatalf("non-owner role ProcessSIEMOnce failed: %v", err)
	}
	if processed < 2 || deliveredHits.Load() < 2 {
		t.Fatalf("non-owner role SIEM delivery: processed=%d hits=%d, want >=2", processed, deliveredHits.Load())
	}
	var deliveredCount int
	if err := appDB.Pool.QueryRow(ctx, `select count(*) from siem_deliveries where organisation_id = $1 and status = 'delivered'`, orgID).Scan(&deliveredCount); err != nil {
		t.Fatalf("non-owner role query siem_deliveries: %v", err)
	}
	if deliveredCount != 2 {
		t.Fatalf("non-owner role delivered siem_deliveries count = %d, want 2", deliveredCount)
	}
	st, err := appLogger.SIEMStatus(ctx)
	if err != nil {
		t.Fatalf("non-owner role SIEMStatus failed: %v", err)
	}
	if !st.Configured || st.LastConfirmedDeliveryAt == nil {
		t.Fatalf("non-owner role SIEMStatus = %+v, want configured with lastConfirmedDeliveryAt", st)
	}

	// Non-owner role CANNOT UPDATE, DELETE, TRUNCATE, or disable triggers on audit_events.
	for name, sqlStmt := range map[string]string{
		"UPDATE":          `update audit_events set action = 'tampered' where organisation_id = $1`,
		"DELETE":          `delete from audit_events where organisation_id = $1`,
		"TRUNCATE":        `truncate table audit_events`,
		"DISABLE TRIGGER": `alter table audit_events disable trigger audit_events_append_only`,
	} {
		var execErr error
		if strings.Contains(sqlStmt, "$1") {
			_, execErr = appDB.Pool.Exec(ctx, sqlStmt, orgID)
		} else {
			_, execErr = appDB.Pool.Exec(ctx, sqlStmt)
		}
		if execErr == nil {
			t.Errorf("non-owner role must be refused %s on audit_events", name)
		}
	}
}

func TestMigration0025To0026UpgradeAndRollbackCompatibility(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminURL, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	tempDB := "dingodocs_upg0026_" + hex.EncodeToString(suffix[:]) + "_e2e"

	adminPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()

	if _, err := adminPool.Exec(ctx, `create database `+tempDB); err != nil {
		t.Skipf("cannot create disposable upgrade test database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = adminPool.Exec(context.Background(), `select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()`, tempDB)
		_, _ = adminPool.Exec(context.Background(), `drop database if exists `+tempDB)
	})

	u := *adminURL
	u.Path = "/" + tempDB
	upgPool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer upgPool.Close()

	// Build a pre-0026 migration FS (entries 0..25 only).
	journalBytes, err := migrations.FS.ReadFile("meta/_journal.json")
	if err != nil {
		t.Fatal(err)
	}
	var journal struct {
		Version string `json:"version"`
		Dialect string `json:"dialect"`
		Entries []struct {
			Idx         int    `json:"idx"`
			Version     string `json:"version"`
			When        int64  `json:"when"`
			Tag         string `json:"tag"`
			Breakpoints bool   `json:"breakpoints"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(journalBytes, &journal); err != nil {
		t.Fatal(err)
	}
	preFS := fstest.MapFS{}
	preJournal := journal
	preJournal.Entries = nil
	for _, e := range journal.Entries {
		if e.Idx >= 26 {
			continue
		}
		preJournal.Entries = append(preJournal.Entries, e)
		sqlBytes, err := migrations.FS.ReadFile(e.Tag + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		preFS[e.Tag+".sql"] = &fstest.MapFile{Data: sqlBytes}
	}
	preJournalBytes, _ := json.Marshal(preJournal)
	preFS["meta/_journal.json"] = &fstest.MapFile{Data: preJournalBytes}

	// 1. Apply 0000..0025 and seed pre-upgrade data.
	resPre, err := migrate.Run(ctx, upgPool, preFS)
	if err != nil {
		t.Fatalf("migrate 0000..0025: %v", err)
	}
	if len(resPre.Applied) != 26 {
		t.Fatalf("expected 26 migrations applied (0000..0025), got %d", len(resPre.Applied))
	}
	orgID := uuid.NewString()
	if _, err := upgPool.Exec(ctx, `insert into organisations (id, name, slug) values ($1, 'Pre0026 Org', 'pre0026')`, orgID); err != nil {
		t.Fatal(err)
	}
	var preAuditID string
	if err := upgPool.QueryRow(ctx, `insert into audit_events (organisation_id, action, target_type, target_id, metadata) values ($1::uuid, 'pre.upgrade.event', 'organisation', $1::text, '{"ok":true}') returning id`, orgID).Scan(&preAuditID); err != nil {
		t.Fatal(err)
	}

	// 2. Apply the rest: 0026 and everything after it.
	resPost, err := migrate.Run(ctx, upgPool, migrations.FS)
	if err != nil {
		t.Fatalf("migrate to 0026: %v", err)
	}
	if len(resPost.Applied) != len(journal.Entries)-26 || resPost.Applied[0] != "0026_audit_siem_and_hardening" {
		t.Fatalf("expected 0026 and later applied, got %v", resPost.Applied)
	}

	// 3. Verify pre-existing data survived intact, TRUNCATE CASCADE is now refused, and
	// older-binary-style inserts into audit_events (rollback compatibility) still succeed.
	var action string
	if err := upgPool.QueryRow(ctx, `select action from audit_events where id = $1`, preAuditID).Scan(&action); err != nil || action != "pre.upgrade.event" {
		t.Fatalf("pre-upgrade audit row: action=%q err=%v", action, err)
	}
	if _, err := upgPool.Exec(ctx, `truncate table audit_events cascade`); err == nil || !strings.Contains(err.Error(), "audit_events is append-only") {
		t.Fatalf("expected TRUNCATE CASCADE refused after 0026, got %v", err)
	}
	// Rollback compatibility: an older binary writing only to audit_events (ignoring siem_deliveries) works cleanly.
	if _, err := upgPool.Exec(ctx, `insert into audit_events (organisation_id, action, target_type, target_id, metadata) values ($1::uuid, 'rollback.compat.event', 'organisation', $1::text, '{}')`, orgID); err != nil {
		t.Fatalf("older-binary audit_events insert failed after 0026: %v", err)
	}
	var siemTableExists bool
	if err := upgPool.QueryRow(ctx, `select to_regclass('public.siem_deliveries') is not null`).Scan(&siemTableExists); err != nil || !siemTableExists {
		t.Fatalf("siem_deliveries table missing: exists=%v err=%v", siemTableExists, err)
	}

	// 4. Verify CheckAuditTablePrivilege detects inherited non-superuser ownership
	// via pg_has_role(current_user, c.relowner, 'MEMBER').
	var roleSuffix [4]byte
	_, _ = rand.Read(roleSuffix[:])
	ownerRole := "dd_own_" + hex.EncodeToString(roleSuffix[:])
	memberRole := "dd_mem_" + hex.EncodeToString(roleSuffix[:])
	memberPW := "pw_" + hex.EncodeToString(roleSuffix[:])
	if _, err := upgPool.Exec(ctx, fmt.Sprintf(`create role %s nologin nosuperuser`, ownerRole)); err != nil {
		t.Skipf("cannot create roles for inherited ownership test: %v", err)
	}
	for _, stmt := range []string{
		fmt.Sprintf(`create role %s login password '%s' nosuperuser nocreatedb nocreaterole`, memberRole, memberPW),
		fmt.Sprintf(`alter table audit_events owner to %s`, ownerRole),
		fmt.Sprintf(`grant %s to %s`, ownerRole, memberRole),
		fmt.Sprintf(`grant usage on schema public to %s`, memberRole),
	} {
		if _, err := upgPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	memURL := u
	memURL.User = url.UserPassword(memberRole, memberPW)
	memDB, err := db.Open(ctx, memURL.String(), false)
	if err != nil {
		t.Fatal(err)
	}
	gotRole, isSuper, isOwner, _, err := memDB.CheckAuditTablePrivilege(ctx)
	memDB.Close()
	_, _ = upgPool.Exec(context.Background(), `alter table audit_events owner to current_user`)
	_, _ = upgPool.Exec(context.Background(), fmt.Sprintf(`revoke usage on schema public from %s`, memberRole))
	_, _ = upgPool.Exec(context.Background(), fmt.Sprintf(`revoke %s from %s`, ownerRole, memberRole))
	_, _ = adminPool.Exec(context.Background(), fmt.Sprintf(`drop role if exists %s`, memberRole))
	_, _ = adminPool.Exec(context.Background(), fmt.Sprintf(`drop role if exists %s`, ownerRole))
	if err != nil {
		t.Fatal(err)
	}
	if gotRole != memberRole || isSuper || !isOwner {
		t.Fatalf("inherited ownership check: role=%q super=%v owner=%v, want %q/false/true", gotRole, isSuper, isOwner, memberRole)
	}
}
