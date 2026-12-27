package jobs

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/outbound"
)

// These run against TEST_DATABASE_URL (a migrated, disposable database), like
// the *.integration.test.ts suites, and are skipped without it.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func uuid(t *testing.T, pool *pgxpool.Pool) string {
	var id string
	if err := pool.QueryRow(context.Background(), "select gen_random_uuid()::text").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// Distinct type per test keeps claims away from other suites' rows.
func testType(t *testing.T) string {
	return "test.go." + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "."))
}

func TestClaimReclaimsExpiredLeaseAndFencesOriginal(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	kind := testType(t)
	id := uuid(t, pool)
	t.Cleanup(func() { pool.Exec(ctx, "delete from background_jobs where type = $1", kind) })
	if _, err := pool.Exec(ctx, `
		insert into background_jobs (id, type, status, payload, attempts, max_attempts, locked_at)
		values ($1, $2, 'running', '{}', 1, 3, now() - interval '2 hours')`, id, kind); err != nil {
		t.Fatal(err)
	}
	var token string
	pool.QueryRow(ctx, "select locked_at::text from background_jobs where id = $1", id).Scan(&token)
	original := Job{ID: id, Type: kind, Attempts: 1, MaxAttempts: 3, LockToken: token}

	filter := TypeFilter{Types: []string{kind}}
	claimed, err := Claim(ctx, pool, filter, 5)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 2 || claimed[0].LockToken == token {
		t.Fatalf("reclaim failed: %+v %v", claimed, err)
	}
	if again, _ := Claim(ctx, pool, filter, 5); len(again) != 0 {
		t.Fatal("fresh lease was stolen")
	}
	if ok, _ := Complete(ctx, pool, original); ok {
		t.Fatal("late original completed a reclaimed job")
	}
	if _, applied, _ := Fail(ctx, pool, original, "late"); applied {
		t.Fatal("late original failed a reclaimed job")
	}
	if ok, err := Complete(ctx, pool, claimed[0]); !ok || err != nil {
		t.Fatalf("new claim could not complete: %v", err)
	}
	var status string
	pool.QueryRow(ctx, "select status from background_jobs where id = $1", id).Scan(&status)
	if status != "completed" {
		t.Fatalf("status %s", status)
	}
}

func TestClaimDeadLettersExpiredFinalAttempt(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	kind := testType(t)
	id := uuid(t, pool)
	t.Cleanup(func() { pool.Exec(ctx, "delete from background_jobs where type = $1", kind) })
	pool.Exec(ctx, `
		insert into background_jobs (id, type, status, payload, attempts, max_attempts, locked_at)
		values ($1, $2, 'running', '{}', 3, 3, now() - interval '2 hours')`, id, kind)
	if _, err := Claim(ctx, pool, TypeFilter{Types: []string{kind}}, 0); err != nil {
		t.Fatal(err)
	}
	var status string
	pool.QueryRow(ctx, "select status from background_jobs where id = $1", id).Scan(&status)
	if status != "dead_letter" {
		t.Fatalf("status %s", status)
	}
}

func TestFailBacksOffThenDeadLetters(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	kind := testType(t)
	t.Cleanup(func() { pool.Exec(ctx, "delete from background_jobs where type = $1", kind) })
	pool.Exec(ctx, `insert into background_jobs (type, payload, max_attempts) values ($1, '{}', 2)`, kind)
	filter := TypeFilter{Types: []string{kind}}
	claimed, _ := Claim(ctx, pool, filter, 1)
	terminal, applied, err := Fail(ctx, pool, claimed[0], strings.Repeat("é", 1500))
	if terminal || !applied || err != nil {
		t.Fatalf("first failure: %v %v %v", terminal, applied, err)
	}
	var lastError string
	var delay float64
	pool.QueryRow(ctx, `select last_error, extract(epoch from available_at - now()) from background_jobs where type = $1`, kind).Scan(&lastError, &delay)
	if len(lastError) > 2000 || !strings.HasPrefix(lastError, "é") || strings.ContainsRune(lastError, '�') {
		t.Fatalf("last_error not truncated on a rune boundary: %d bytes", len(lastError))
	}
	if delay < 25 || delay > 31 { // 2^1 * 15 = 30s
		t.Fatalf("backoff %.1fs", delay)
	}
	pool.Exec(ctx, "update background_jobs set available_at = now() where type = $1", kind)
	claimed, _ = Claim(ctx, pool, filter, 1)
	if terminal, _, _ := Fail(ctx, pool, claimed[0], "again"); !terminal {
		t.Fatal("final attempt was not terminal")
	}
}

// Lanes claim disjoint types and run jobs concurrently on goroutines.
func TestDispatcherRunsLanesConcurrently(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	kind := testType(t)
	slow := kind + ".slow"
	t.Cleanup(func() { pool.Exec(ctx, "delete from background_jobs where type like $1", kind+"%") })
	for i := 0; i < 8; i++ {
		pool.Exec(ctx, `insert into background_jobs (type, payload) values ($1, '{}')`, kind)
	}
	pool.Exec(ctx, `insert into background_jobs (type, payload) values ($1, '{}')`, slow)

	var inFlight, peak, fast atomic.Int32
	release := make(chan struct{})
	var slowRan atomic.Bool
	dispatcher := &Dispatcher{
		Pool: pool,
		Poll: 20 * time.Millisecond,
		Lanes: []Lane{
			{Name: "fast", Filter: TypeFilter{Types: []string{kind}}, Concurrency: 8, Handle: func(context.Context, Job) error {
				n := inFlight.Add(1)
				for {
					p := peak.Load()
					if n <= p || peak.CompareAndSwap(p, n) {
						break
					}
				}
				time.Sleep(100 * time.Millisecond)
				inFlight.Add(-1)
				fast.Add(1)
				return nil
			}},
			{Name: "slow", Filter: TypeFilter{Types: []string{slow}}, Concurrency: 1, Handle: func(context.Context, Job) error {
				slowRan.Store(true)
				<-release
				return nil
			}},
		},
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { dispatcher.Run(runCtx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for fast.Load() < 8 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fast.Load() != 8 {
		t.Fatalf("fast lane completed %d/8 while the slow lane was blocked", fast.Load())
	}
	if peak.Load() < 4 {
		t.Fatalf("peak concurrency %d; jobs ran serially", peak.Load())
	}
	if !slowRan.Load() {
		t.Fatal("slow lane never ran")
	}
	close(release)
	cancel()
	<-done
	var remaining int
	pool.QueryRow(ctx, `select count(*) from background_jobs where type like $1 and status <> 'completed'`, kind+"%").Scan(&remaining)
	if remaining != 0 {
		t.Fatalf("%d jobs not completed after shutdown drain", remaining)
	}
}

// The registry replaces the Node callback: registered handlers run
// in-process and unknown types fail like runJob's final throw.
func TestRegistryRunsHandlersAndRejectsUnknownTypes(t *testing.T) {
	registry := NewRegistry()
	if err := registry.Handle(context.Background(), Job{Type: "health.noop"}); err != nil {
		t.Fatal(err)
	}
	err := registry.Handle(context.Background(), Job{Type: "report.generate"})
	if err == nil || err.Error() != "No handler registered for job type report.generate" {
		t.Fatalf("got %v", err)
	}
	var got Job
	registry.Register("report.generate", func(_ context.Context, job Job) error {
		got = job
		return errors.New("Report generation job payload is invalid")
	})
	err = registry.Handle(context.Background(), Job{ID: "id-1", Type: "report.generate", Attempts: 2})
	if err == nil || err.Error() != "Report generation job payload is invalid" || got.ID != "id-1" {
		t.Fatalf("got %v %+v", err, got)
	}
}

func TestInternalJobTokenMatchesTypeScript(t *testing.T) {
	// internalJobToken("development-secret-change-before-production") in TS;
	// internal-token.test.ts asserts the same vector.
	want := "3b6f760cc9e0228a4a69699c54e6b0ebd33e3482b862dfdb13aa0e58fcd9f114"
	if got := InternalJobToken("development-secret-change-before-production"); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestSignatureMatchesTypeScript(t *testing.T) {
	// signWebhookPayload("whsec_vector-secret", 1700000000, '{"a":1}') in TS.
	want := "v1=327a11963d2db3e7d726213572eb8b3d7ab47e53659879ec03873cc9416f8dff"
	if got := SignWebhookPayload("whsec_vector-secret", 1700000000, []byte(`{"a":1}`)); got != want {
		t.Fatalf("got %s", got)
	}
}

// --- delivery against PostgreSQL ---

type fixture struct {
	pool         *pgxpool.Pool
	organisation string
	user         string
	key          []byte
}

func newFixture(t *testing.T) *fixture {
	pool := testPool(t)
	ctx := context.Background()
	f := &fixture{pool: pool, organisation: uuid(t, pool), user: uuid(t, pool)}
	sum := sha256.Sum256([]byte("go-integration-key"))
	f.key = sum[:]
	mustExec(t, pool, `insert into users (id, name, email, email_verified) values ($1::uuid, 'Go Delivery', $1::text || '@test.invalid', true)`, f.user)
	mustExec(t, pool, `insert into organisations (id, slug, name) values ($1::uuid, 'go-' || $1::text, 'Go Delivery Tenant')`, f.organisation)
	mustExec(t, pool, `insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'organisation_owner', now())`, f.organisation, f.user)
	t.Cleanup(func() {
		pool.Exec(ctx, "delete from organisations where id = $1", f.organisation)
		pool.Exec(ctx, "delete from users where id = $1", f.user)
	})
	return f
}

func mustExec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// encrypt produces the TS wire format so the Go decryptor is exercised.
func (f *fixture) encrypt(t *testing.T, plaintext string) string {
	block, _ := aes.NewCipher(f.key)
	gcm, _ := cipher.NewGCM(block)
	iv := make([]byte, 12)
	rand.Read(iv)
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	body, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	enc := base64.RawURLEncoding.EncodeToString
	return strings.Join([]string{"v1", enc(iv), enc(tag), enc(body)}, ".")
}

func (f *fixture) delivery(server *httptest.Server) *Delivery {
	return &Delivery{
		Pool: f.pool,
		// The test server listens on loopback; resolve the fake public
		// hostname to it while keeping every other check active.
		Outbound: outbound.Options{AllowHTTP: true, AllowLoopback: true, Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}},
		Decrypt:  func(value string) (string, error) { return integrationcrypto.DecryptWithKey(f.key, value) },
		SendMail: func(context.Context, string, string, string) error { return errors.New("smtp disabled in tests") },
		Now:      time.Now,
	}
}

func hookURL(server *httptest.Server, path string) string {
	_, port, _ := strings.Cut(strings.TrimPrefix(server.URL, "http://"), ":")
	return "http://hooks.example.test:" + port + path
}

func TestDeliverWebhookSignsAndRecords(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var mu sync.Mutex
	var body []byte
	var headers http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ = io.ReadAll(r.Body)
		headers = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	webhook, delivery, previous := uuid(t, f.pool), uuid(t, f.pool), "whsec_previous"
	mustExec(t, f.pool, `
		insert into webhooks (id, organisation_id, name, url, secret_encrypted, previous_secret_encrypted, previous_secret_expires_at, events)
		values ($1, $2, 'Go hook', $3, $4, $5, now() + interval '1 day', '{finding.published}')`,
		webhook, f.organisation, hookURL(server, "/hook"), f.encrypt(t, "whsec_current"), f.encrypt(t, previous))
	mustExec(t, f.pool, `
		insert into webhook_deliveries (id, organisation_id, webhook_id, event_id, event_type, payload)
		values ($1, $2, $3, gen_random_uuid(), 'finding.published', '{"findingId":"f-1","password":"[REDACTED]","html":"<b>&</b>"}')`,
		delivery, f.organisation, webhook)

	if err := f.delivery(server).DeliverWebhook(ctx, delivery); err != nil {
		t.Fatal(err)
	}
	timestamp, _ := strconv.ParseInt(headers.Get("X-Dingodocs-Timestamp"), 10, 64)
	if headers.Get("X-Dingodocs-Signature") != SignWebhookPayload("whsec_current", timestamp, body) {
		t.Fatal("current signature does not verify")
	}
	if headers.Get("X-Dingodocs-Signature-Previous") != SignWebhookPayload(previous, timestamp, body) {
		t.Fatal("previous signature does not verify")
	}
	var envelope map[string]any
	if err := json.Unmarshal(body, &envelope); err != nil || envelope["type"] != "finding.published" {
		t.Fatalf("body %s", body)
	}
	if !strings.Contains(string(body), `"<b>&</b>"`) {
		t.Fatal("body is HTML-escaped; receivers verify the raw bytes JSON.stringify would send")
	}
	var status string
	var attempts int
	var responseStatus *string
	f.pool.QueryRow(ctx, `select status, attempts, response_status from webhook_deliveries where id = $1`, delivery).Scan(&status, &attempts, &responseStatus)
	if status != "delivered" || attempts != 1 || responseStatus == nil || *responseStatus != "204" {
		t.Fatalf("recorded %s %d %v", status, attempts, responseStatus)
	}
}

func TestDeliverWebhookRecordsGenericFailure(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	webhook, delivery := uuid(t, f.pool), uuid(t, f.pool)
	// A literal private address is refused before any connection.
	mustExec(t, f.pool, `
		insert into webhooks (id, organisation_id, name, url, secret_encrypted, events)
		values ($1, $2, 'Blocked', 'https://10.0.0.5/hook', $3, '{*}')`, webhook, f.organisation, f.encrypt(t, "s"))
	mustExec(t, f.pool, `
		insert into webhook_deliveries (id, organisation_id, webhook_id, event_id, event_type, payload)
		values ($1, $2, $3, gen_random_uuid(), 'x.y', '{}')`, delivery, f.organisation, webhook)
	d := f.delivery(nil)
	d.Outbound = outbound.Options{}
	if err := d.DeliverWebhook(ctx, delivery); err == nil {
		t.Fatal("private destination was delivered")
	}
	var status, lastError string
	var next *time.Time
	f.pool.QueryRow(ctx, `select status, last_error, next_attempt_at from webhook_deliveries where id = $1`, delivery).Scan(&status, &lastError, &next)
	if status != "retrying" || lastError != "Destination blocked" || next == nil {
		t.Fatalf("recorded %s %q %v", status, lastError, next)
	}
}

func TestDeliverNotificationProviders(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	d := f.delivery(server)

	queue := func(provider string, configuration map[string]string) string {
		raw, _ := json.Marshal(configuration)
		channel, delivery := uuid(t, f.pool), uuid(t, f.pool)
		mustExec(t, f.pool, `insert into notification_channels (id, organisation_id, name, provider, configuration_encrypted) values ($1, $2, $3::text, $3::text, $4)`,
			channel, f.organisation, provider, f.encrypt(t, string(raw)))
		mustExec(t, f.pool, `insert into notification_deliveries (id, organisation_id, channel_id, event_type, title, action_url) values ($1, $2, $3, 'report.published', 'A report is ready', '/reports/example')`,
			delivery, f.organisation, channel)
		return delivery
	}

	if err := d.DeliverNotification(ctx, queue("slack", map[string]string{"url": hookURL(server, "/slack")})); err != nil {
		t.Fatal(err)
	}
	if body != `{"text":"A report is ready\n/reports/example"}` {
		t.Fatalf("slack body %s", body)
	}
	if err := d.DeliverNotification(ctx, queue("webhook", map[string]string{"url": hookURL(server, "/generic")})); err != nil {
		t.Fatal(err)
	}
	if body != `{"type":"report.published","title":"A report is ready","actionUrl":"/reports/example"}` {
		t.Fatalf("generic body %s", body)
	}

	inApp := queue("in_app", map[string]string{"userId": f.user})
	if err := d.DeliverNotification(ctx, inApp); err != nil {
		t.Fatal(err)
	}
	var count int
	f.pool.QueryRow(ctx, `select count(*) from notifications where organisation_id = $1 and user_id = $2`, f.organisation, f.user).Scan(&count)
	if count != 1 {
		t.Fatalf("in-app rows %d", count)
	}

	outsider := queue("in_app", map[string]string{"userId": uuid(t, f.pool)})
	if err := d.DeliverNotification(ctx, outsider); err == nil {
		t.Fatal("delivered an in-app notification to a non-member")
	}
	var status, lastError string
	var attempts int
	f.pool.QueryRow(ctx, `select status, attempts, last_error from notification_deliveries where id = $1`, outsider).Scan(&status, &attempts, &lastError)
	if status != "retrying" || attempts != 1 || lastError != "Connection failed" {
		t.Fatalf("recorded %s %d %q", status, attempts, lastError)
	}

	// Disabled or banned org members must not receive in-app deliveries either.
	disabledUser := uuid(t, f.pool)
	mustExec(t, f.pool, `insert into users (id, name, email, email_verified, disabled_at) values ($1::uuid, 'Disabled Member', $1::text || '@test.invalid', true, now())`, disabledUser)
	mustExec(t, f.pool, `insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'consultant', now())`, f.organisation, disabledUser)
	t.Cleanup(func() { f.pool.Exec(ctx, "delete from users where id = $1", disabledUser) })
	disabledDelivery := queue("in_app", map[string]string{"userId": disabledUser})
	if err := d.DeliverNotification(ctx, disabledDelivery); err == nil {
		t.Fatal("delivered an in-app notification to a disabled member")
	}
	var disabledCount int
	f.pool.QueryRow(ctx, `select count(*) from notifications where organisation_id = $1 and user_id = $2`, f.organisation, disabledUser).Scan(&disabledCount)
	if disabledCount != 0 {
		t.Fatalf("expected 0 notifications for disabled member, got %d", disabledCount)
	}

	// Members whose temporary ban has expired remain eligible for in-app delivery.
	expiredBanUser := uuid(t, f.pool)
	mustExec(t, f.pool, `insert into users (id, name, email, email_verified, banned, ban_expires) values ($1::uuid, 'Expired Ban Member', $1::text || '@test.invalid', true, true, now() - interval '1 hour')`, expiredBanUser)
	mustExec(t, f.pool, `insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'consultant', now())`, f.organisation, expiredBanUser)
	t.Cleanup(func() { f.pool.Exec(ctx, "delete from users where id = $1", expiredBanUser) })
	expiredDelivery := queue("in_app", map[string]string{"userId": expiredBanUser})
	if err := d.DeliverNotification(ctx, expiredDelivery); err != nil {
		t.Fatalf("expired-ban member in-app delivery failed: %v", err)
	}
	var expiredCount int
	f.pool.QueryRow(ctx, `select count(*) from notifications where organisation_id = $1 and user_id = $2`, f.organisation, expiredBanUser).Scan(&expiredCount)
	if expiredCount != 1 {
		t.Fatalf("expected 1 notification for expired-ban member, got %d", expiredCount)
	}
}

func TestEnqueueScheduledRetentionIsIdempotent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	t.Cleanup(func() { f.pool.Exec(ctx, "delete from background_jobs where organisation_id = $1", f.organisation) })
	at := time.Date(2026, 12, 6, 2, 15, 0, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if err := EnqueueScheduledRetention(ctx, f.pool, at); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	var payload map[string]any
	f.pool.QueryRow(ctx, `select count(*) over (), payload from background_jobs where organisation_id = $1 and type = 'retention.process'`, f.organisation).Scan(&count, &payload)
	if count != 1 || payload["organisationId"] != f.organisation || payload["asOf"] != "2026-12-06T02:15:00.000Z" {
		t.Fatalf("count %d payload %+v", count, payload)
	}

	// Soft-deleted organisations must not receive new scheduled retention jobs.
	deletedOrg := uuid(t, f.pool)
	mustExec(t, f.pool, `insert into organisations (id, slug, name, deleted_at) values ($1, $2, 'Deleted Org', now())`, deletedOrg, "del-"+deletedOrg[:8])
	t.Cleanup(func() {
		f.pool.Exec(ctx, "delete from background_jobs where organisation_id = $1", deletedOrg)
		f.pool.Exec(ctx, "delete from organisations where id = $1", deletedOrg)
	})
	if err := EnqueueScheduledRetention(ctx, f.pool, at.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var deletedCount int
	_ = f.pool.QueryRow(ctx, `select count(*) from background_jobs where organisation_id = $1 and type = 'retention.process'`, deletedOrg).Scan(&deletedCount)
	if deletedCount != 0 {
		t.Fatalf("soft-deleted org received %d retention jobs", deletedCount)
	}
}

func TestDispatcherPanicRedactsSecretPayload(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	jobID := uuid(t, f.pool)
	mustExec(t, f.pool, `insert into background_jobs (id, organisation_id, type, payload, max_attempts) values ($1, $2, 'test.panic', '{}'::jsonb, 1)`, jobID, f.organisation)
	t.Cleanup(func() { f.pool.Exec(ctx, "delete from background_jobs where id = $1", jobID) })
	claimed, err := Claim(ctx, f.pool, TypeFilter{Types: []string{"test.panic"}}, 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim = %v %v", claimed, err)
	}
	d := &Dispatcher{Pool: f.pool}
	d.process(Lane{
		Name: "test",
		Handle: func(context.Context, Job) error {
			panic("super-secret-bearer-token-12345")
		},
	}, claimed[0])
	var status, lastErr string
	if err := f.pool.QueryRow(ctx, `select status, last_error from background_jobs where id = $1`, jobID).Scan(&status, &lastErr); err != nil {
		t.Fatal(err)
	}
	if status != "dead_letter" || strings.Contains(lastErr, "super-secret-bearer-token") || lastErr != "job panicked (string)" {
		t.Fatalf("status=%q last_error=%q", status, lastErr)
	}
}

func TestDeliverWebhookAndNotificationReplayIsIdempotent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var webhookHits, notifHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/hook") {
			webhookHits.Add(1)
		} else {
			notifHits.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	d := f.delivery(server)

	webhookID, webhookDeliveryID := uuid(t, f.pool), uuid(t, f.pool)
	mustExec(t, f.pool, `
		insert into webhooks (id, organisation_id, name, url, secret_encrypted, events)
		values ($1, $2, 'Replay hook', $3, $4, '{*}')`,
		webhookID, f.organisation, hookURL(server, "/hook"), f.encrypt(t, "whsec_replay"))
	mustExec(t, f.pool, `
		insert into webhook_deliveries (id, organisation_id, webhook_id, event_id, event_type, payload)
		values ($1, $2, $3, gen_random_uuid(), 'finding.published', '{}')`,
		webhookDeliveryID, f.organisation, webhookID)

	if err := d.DeliverWebhook(ctx, webhookDeliveryID); err != nil {
		t.Fatalf("first webhook delivery: %v", err)
	}
	if err := d.DeliverWebhook(ctx, webhookDeliveryID); err != nil {
		t.Fatalf("replayed webhook delivery: %v", err)
	}
	var whAttempts int
	f.pool.QueryRow(ctx, `select attempts from webhook_deliveries where id = $1`, webhookDeliveryID).Scan(&whAttempts)
	if webhookHits.Load() != 1 || whAttempts != 1 {
		t.Fatalf("expected 1 webhook hit and 1 attempt, got hits=%d attempts=%d", webhookHits.Load(), whAttempts)
	}

	channelID, notifDeliveryID := uuid(t, f.pool), uuid(t, f.pool)
	cfg, _ := json.Marshal(map[string]string{"url": hookURL(server, "/slack")})
	mustExec(t, f.pool, `
		insert into notification_channels (id, organisation_id, name, provider, configuration_encrypted)
		values ($1, $2, 'Replay slack', 'slack', $3)`,
		channelID, f.organisation, f.encrypt(t, string(cfg)))
	mustExec(t, f.pool, `
		insert into notification_deliveries (id, organisation_id, channel_id, event_type, title)
		values ($1, $2, $3, 'report.published', 'Report ready')`,
		notifDeliveryID, f.organisation, channelID)

	if err := d.DeliverNotification(ctx, notifDeliveryID); err != nil {
		t.Fatalf("first notification delivery: %v", err)
	}
	if err := d.DeliverNotification(ctx, notifDeliveryID); err != nil {
		t.Fatalf("replayed notification delivery: %v", err)
	}
	var notifAttempts int
	f.pool.QueryRow(ctx, `select attempts from notification_deliveries where id = $1`, notifDeliveryID).Scan(&notifAttempts)
	if notifHits.Load() != 1 || notifAttempts != 1 {
		t.Fatalf("expected 1 notification hit and 1 attempt, got hits=%d attempts=%d", notifHits.Load(), notifAttempts)
	}
}
