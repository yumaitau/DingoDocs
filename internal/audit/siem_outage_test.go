package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// siemReceiver answers with status until it is 0, then accepts and counts
// every event by its ID. down refuses the connection instead.
type siemReceiver struct {
	mu       sync.Mutex
	status   int
	down     bool
	accepted map[string]int
	tries    int
}

func (r *siemReceiver) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tries++
	if r.down {
		return nil, &http.ProtocolError{ErrorString: "connection refused"}
	}
	rec := httptest.NewRecorder()
	if r.status != 0 {
		rec.WriteHeader(r.status)
		return rec.Result(), nil
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		return nil, err
	}
	r.accepted[body.ID]++
	rec.WriteHeader(http.StatusAccepted)
	return rec.Result(), nil
}

// outage is a logger with a clock of its own, in 2020, so that it never claims
// the deliveries of other tests, and with three waiting events.
type outage struct {
	t        *testing.T
	logger   *Logger
	receiver *siemReceiver
	org      string
	now      time.Time
}

func newOutage(t *testing.T) *outage {
	t.Helper()
	database := openTestDB(t)
	o := &outage{t: t, org: seedTestOrg(t, database), receiver: &siemReceiver{accepted: map[string]int{}}, now: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}
	o.logger = &Logger{DB: database, SIEMWebhookURL: "http://127.0.0.1:9/ingest", SIEMClient: &http.Client{Transport: o.receiver}, Now: func() time.Time { return o.now }}
	for range 3 {
		if err := o.logger.Record(context.Background(), RequestMeta{}, Event{OrganisationID: o.org, Action: "siem.outage.test", TargetType: "organisation", TargetID: o.org}); err != nil {
			t.Fatal(err)
		}
	}
	o.makeDue()
	return o
}

func (o *outage) makeDue() {
	o.t.Helper()
	if _, err := o.logger.DB.Pool.Exec(context.Background(), `update siem_deliveries set available_at = $2 where organisation_id = $1 and status = 'queued'`, o.org, o.now); err != nil {
		o.t.Fatal(err)
	}
}

func (o *outage) count(status string) int {
	o.t.Helper()
	var n int
	if err := o.logger.DB.Pool.QueryRow(context.Background(), `select count(*) from siem_deliveries where organisation_id = $1 and status = $2`, o.org, status).Scan(&n); err != nil {
		o.t.Fatal(err)
	}
	return n
}

// runUntil delivers what is due and moves the clock to the next attempt, until
// the given moment or until nothing waits any more.
func (o *outage) runUntil(end time.Time) {
	o.t.Helper()
	for {
		if _, err := o.logger.ProcessSIEMOnce(context.Background(), 10); err != nil {
			o.t.Fatal(err)
		}
		var next *time.Time
		if err := o.logger.DB.Pool.QueryRow(context.Background(), `select min(available_at) from siem_deliveries where organisation_id = $1 and status in ('queued', 'retrying')`, o.org).Scan(&next); err != nil {
			o.t.Fatal(err)
		}
		if next == nil {
			return
		}
		if next.After(end) {
			o.now = end
			return
		}
		if next.After(o.now) {
			o.now = *next
		}
	}
}

func (o *outage) wantEachOnce() {
	o.t.Helper()
	if len(o.receiver.accepted) != 3 || o.count("delivered") != 3 {
		o.t.Fatalf("%d of 3 events arrived, %d delivered", len(o.receiver.accepted), o.count("delivered"))
	}
	for id, n := range o.receiver.accepted {
		if n != 1 {
			o.t.Errorf("event %s arrived %d times", id, n)
		}
	}
}

func TestSIEMOutageLosesNothing(t *testing.T) {
	for name, fail := range map[string]func(*siemReceiver){
		"cannot be reached":   func(r *siemReceiver) { r.down = true },
		"server error":        func(r *siemReceiver) { r.status = 503 },
		"too many requests":   func(r *siemReceiver) { r.status = 429 },
		"credentials expired": func(r *siemReceiver) { r.status = 401 },
		"wrong address":       func(r *siemReceiver) { r.status = 404 },
	} {
		for _, length := range []time.Duration{24 * time.Hour, 7 * 24 * time.Hour} {
			t.Run(name+" for "+length.String(), func(t *testing.T) {
				o := newOutage(t)
				fail(o.receiver)
				o.runUntil(o.now.Add(length))
				if given := o.count("dead_letter"); given != 0 {
					t.Fatalf("%d events were given up during the outage", given)
				}
				o.receiver.down, o.receiver.status = false, 0
				back := o.now
				o.runUntil(o.now.Add(2 * time.Hour))
				o.wantEachOnce()
				if waited := o.now.Sub(back); waited > siemMaxBackoff {
					t.Errorf("the events arrived %v after the receiver was back", waited)
				}
			})
		}
	}
}

// A receiver that is just starting may refuse a good event once or twice.
func TestSIEMRefusalAfterAnOutageIsNotTheEnd(t *testing.T) {
	o := newOutage(t)
	o.receiver.status = 503
	o.runUntil(o.now.Add(24 * time.Hour))
	o.receiver.status, o.receiver.tries = http.StatusBadRequest, 0
	for o.receiver.tries < 3*(siemRejectedAttempts-1) {
		o.runUntil(o.now.Add(time.Hour))
	}
	if given := o.count("dead_letter"); given != 0 {
		t.Fatalf("%d events were given up after %d refusals each", given, siemRejectedAttempts-1)
	}
	o.receiver.status = 0
	o.runUntil(o.now.Add(2 * time.Hour))
	o.wantEachOnce()
}

func TestSIEMGivenUpEventsCanBeSentAgain(t *testing.T) {
	o := newOutage(t)
	other := seedTestOrg(t, o.logger.DB)
	ctx := context.Background()

	// An event the receiver refuses for its content is set aside after ten
	// attempts and does not go on for a week.
	o.receiver.status = http.StatusBadRequest
	o.runUntil(o.now.Add(24 * time.Hour))
	if o.count("dead_letter") != 3 || o.receiver.tries != 3*siemRejectedAttempts {
		t.Fatalf("given up %d after %d tries", o.count("dead_letter"), o.receiver.tries)
	}

	resend := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := RunResendSIEM(ctx, o.logger, args, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if got := resend("--organisation", o.org, "--dry-run"); !strings.HasPrefix(got, "3 given-up") || o.count("dead_letter") != 3 {
		t.Fatalf("dry run: %q, %d given up", got, o.count("dead_letter"))
	}
	if got := resend("--organisation", other); !strings.HasPrefix(got, "0 ") || o.count("dead_letter") != 3 {
		t.Fatalf("another organisation: %q", got)
	}
	if got := resend("--organisation", strings.ToUpper(o.org)); !strings.HasPrefix(got, "3 event(s) queued") {
		t.Fatalf("resend: %q", got)
	}
	var events int
	if err := o.logger.DB.Pool.QueryRow(ctx, `select (metadata->>'events')::int from audit_events where organisation_id = $1 and action = 'siem.events_resent'`, o.org).Scan(&events); err != nil || events != 3 {
		t.Fatalf("audit entry: %d %v", events, err)
	}
	// The audit entry itself is the fourth event.
	if _, err := o.logger.DB.Pool.Exec(ctx, `delete from siem_deliveries where organisation_id = $1 and payload->>'action' = 'siem.events_resent'`, o.org); err != nil {
		t.Fatal(err)
	}
	o.receiver.status = 0
	o.makeDue()
	o.runUntil(o.now.Add(time.Hour))
	o.wantEachOnce()
	// Delivered events are never sent again.
	if got := resend("--organisation", o.org); !strings.HasPrefix(got, "0 ") {
		t.Fatalf("resend after delivery: %q", got)
	}
}

func TestResendSIEMArguments(t *testing.T) {
	for _, args := range [][]string{{"--organisation", "all"}, {"--organisation", ""}, {"everything"}, {"--force"}} {
		if err := RunResendSIEM(context.Background(), nil, args, &bytes.Buffer{}); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}

// Whatever a client sends, the entry is written.
func TestRecordStoresTextPostgreSQLWouldRefuse(t *testing.T) {
	database := openTestDB(t)
	org := seedTestOrg(t, database)
	ctx := context.Background()
	logger := &Logger{DB: database, SIEMWebhookURL: "http://127.0.0.1:9/ingest"}
	type named string
	for name, bad := range map[string]string{"invalid UTF-8": "a\xffb", "NUL": "a\x00b"} {
		t.Run(name, func(t *testing.T) {
			id := uuid.NewString()
			err := logger.Record(ctx, RequestMeta{IPAddress: bad, UserAgent: bad, RequestID: bad}, Event{
				OrganisationID: org, Action: "text.test", TargetType: bad, TargetID: id + bad,
				Metadata: map[string]any{
					"text": bad, bad: 1, "list": []string{bad}, "map": map[string]string{"x": bad}, "named": named(bad),
					"deep": []any{map[string]any{"y": bad}}, "struct": struct{ Title string }{bad},
				},
				PreviousValues: map[string]any{"title": bad}, NewValues: map[string]any{"title": bad},
			})
			if err != nil {
				t.Fatal(err)
			}
			var row string
			if err := database.Pool.QueryRow(ctx, `select row_to_json(a)::text from audit_events a where target_id like $1 || '%'`, id).Scan(&row); err != nil {
				t.Fatal(err)
			}
			// 5 columns, 7 in the metadata, the old and the new title.
			if n := strings.Count(row, "a\uFFFDb"); n != 14 {
				t.Errorf("%d of 14 texts were kept: %s", n, row)
			}
		})
	}
	long := strings.Repeat("é", 50_000)
	// Varied text, which the index can't compress.
	var varied strings.Builder
	for i := range 4_000 {
		varied.WriteRune(rune(0x4e00 + (i*7919+i*i*31)%20_000))
	}
	if err := logger.Record(ctx, RequestMeta{}, Event{OrganisationID: org, Action: "varied.test", TargetType: "t", TargetID: varied.String()}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Record(ctx, RequestMeta{UserAgent: long}, Event{OrganisationID: org, Action: "long.test", TargetType: "t", TargetID: long, Metadata: map[string]any{"text": long}}); err != nil {
		t.Fatal(err)
	}
	var target, text int
	if err := database.Pool.QueryRow(ctx, `select octet_length(target_id), length(metadata->>'text') from audit_events where organisation_id = $1 and action = 'long.test'`, org).Scan(&target, &text); err != nil || target > maxColumnBytes || target < maxColumnBytes-4 || text != maxMetadataText {
		t.Errorf("lengths %d and %d, %v", target, text, err)
	}
}

// An organisation with a large backlog does not hold up the others.
func TestSIEMDeliversOrganisationsInTurn(t *testing.T) {
	o := newOutage(t)
	ctx := context.Background()
	busy, quiet := o.org, seedTestOrg(t, o.logger.DB)
	for range 60 {
		if err := o.logger.Record(ctx, RequestMeta{}, Event{OrganisationID: busy, Action: "busy.test", TargetType: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	// The quiet organisation's event, and one without an organisation, are the
	// newest of all. The latter belongs to nobody's clean-up.
	t.Cleanup(func() {
		if _, err := o.logger.DB.Pool.Exec(context.Background(), `delete from siem_deliveries where organisation_id is null and payload->>'action' = 'late.test'`); err != nil {
			t.Error(err)
		}
	})
	for _, org := range []string{quiet, ""} {
		if err := o.logger.Record(ctx, RequestMeta{}, Event{OrganisationID: org, Action: "late.test", TargetType: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.logger.DB.Pool.Exec(ctx, `update siem_deliveries set available_at = case payload->>'action' when 'late.test' then $1::timestamptz else $1::timestamptz - interval '1 hour' end where status = 'queued'`, o.now); err != nil {
		t.Fatal(err)
	}
	if n, err := o.logger.ProcessSIEMOnce(ctx, 10); err != nil || n != 10 {
		t.Fatal(n, err)
	}
	var late, early int
	if err := o.logger.DB.Pool.QueryRow(ctx, `select count(*) filter (where payload->>'action' = 'late.test'), count(*) filter (where organisation_id = $1) from siem_deliveries where status = 'delivered'`, busy).Scan(&late, &early); err != nil {
		t.Fatal(err)
	}
	if late != 2 || early != 8 {
		t.Errorf("first round: %d of 2 late events and %d of the busy organisation, want 2 and 8", late, early)
	}
	// Two servers at once share the rest and send nothing twice.
	done := make(chan error, 2)
	for range 2 {
		go func() {
			for {
				n, err := o.logger.ProcessSIEMOnce(ctx, 10)
				if err != nil || n == 0 {
					done <- err
					return
				}
			}
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	for id, n := range o.receiver.accepted {
		if n != 1 {
			t.Errorf("event %s arrived %d times", id, n)
		}
	}
	if len(o.receiver.accepted) != 65 {
		t.Errorf("%d of 65 events arrived", len(o.receiver.accepted))
	}
}

// A server that picked an event just before another one put it back for later
// must not send it early. The advisory lock holds the query at that point.
func TestSIEMClaimChecksAgainWhatAnotherServerChanged(t *testing.T) {
	o := newOutage(t)
	ctx := context.Background()
	pool := o.logger.DB.Pool
	query := strings.Replace(siemClaimQuery, "), due as (", "), held as materialized (\n  select pg_advisory_xact_lock(7291)::text\n), due as (", 1)
	query = strings.Replace(query, "join picked p on p.id = s.id", "join picked p on p.id = s.id cross join held", 1)
	if strings.Count(query, "held") != 2 {
		t.Fatal("the claim query has changed; adapt this test")
	}
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	if _, err := holder.Exec(ctx, `select pg_advisory_lock(7291)`); err != nil {
		t.Fatal(err)
	}
	defer holder.Exec(ctx, `select pg_advisory_unlock_all()`)

	type result struct {
		claimed int64
		err     error
	}
	done := make(chan result, 1)
	go func() {
		tag, err := pool.Exec(ctx, query, o.now.Add(time.Minute), 10, 120)
		done <- result{tag.RowsAffected(), err}
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting bool
		if err := holder.QueryRow(ctx, `select exists (select 1 from pg_locks where locktype = 'advisory' and objid = 7291 and not granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the claim never reached the lock")
		}
	}
	tag, err := holder.Exec(ctx, `update siem_deliveries set status = 'retrying', attempts = 1, available_at = $1 where status = 'queued'`, o.now.Add(time.Hour))
	if err != nil || tag.RowsAffected() == 0 {
		t.Fatal(tag, err)
	}
	if _, err := holder.Exec(ctx, `select pg_advisory_unlock(7291)`); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.err != nil || got.claimed != 0 {
		t.Errorf("%d events claimed although they wait for a later retry, %v", got.claimed, got.err)
	}
}

func TestSIEMForgetsOldConfirmedDeliveries(t *testing.T) {
	o := newOutage(t)
	ctx := context.Background()
	o.runUntil(o.now.Add(time.Minute))
	o.wantEachOnce()
	waiting := seedTestOrg(t, o.logger.DB)
	if err := o.logger.Record(ctx, RequestMeta{}, Event{OrganisationID: waiting, Action: "still.waiting", TargetType: "t"}); err != nil {
		t.Fatal(err)
	}
	forget := func() int64 {
		t.Helper()
		n, err := o.logger.ForgetDeliveredSIEM(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	o.now = o.now.Add(29 * 24 * time.Hour)
	if n := forget(); n != 0 {
		t.Errorf("%d removed after 29 days", n)
	}
	o.now = o.now.Add(2 * 24 * time.Hour)
	if n := forget(); n != 2 || o.count("delivered") != 1 {
		t.Errorf("%d removed after 31 days, %d left; the latest one stays for the status", n, o.count("delivered"))
	}
	var audits, queued int
	if err := o.logger.DB.Pool.QueryRow(ctx, `select (select count(*) from audit_events where organisation_id = $1), (select count(*) from siem_deliveries where organisation_id = $2 and status = 'queued')`, o.org, waiting).Scan(&audits, &queued); err != nil || audits != 3 || queued != 1 {
		t.Errorf("%d audit entries and %d waiting events left, %v", audits, queued, err)
	}
}
