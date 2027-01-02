package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/app/authfederation"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
	"dingodocs/internal/storage"
)

// DB-backed ports of analytics.integration.test.ts and
// security-retention.integration.test.ts, plus HTTP checks of the platform
// endpoints. Needs TEST_DATABASE_URL (a migrated *_e2e database).

type fixture struct {
	t    *testing.T
	pool *pgxpool.Pool
	d    *app.Deps
	h    *handler
	orgs []string
	usrs []string

	txtMu      sync.Mutex
	txtRecords map[string][]string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	cfg, err := config.FromEnv(func(k string) string {
		return map[string]string{"BETTER_AUTH_SECRET": "platform-test-secret-platform-test-secret", "BETTER_AUTH_URL": "http://localhost:3000"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	sessions := &session.Store{DB: database, Secret: cfg.AuthSecret, Names: session.Names(false)}
	checker := &authz.Checker{DB: database}
	d := &app.Deps{
		Config: cfg, DB: database, Sessions: sessions, Checker: checker,
		Auth:  &authz.Resolver{DB: database, Sessions: sessions, Checker: checker},
		Audit: &audit.Logger{DB: database}, Events: &events.Recorder{}, Email: email.Noop{}, Services: &app.Services{},
	}
	// The SCIM services are auth-federation's (app.ScimAdmin), as wired by
	// internal/server; txtRecords stands in for DNS.
	f := &fixture{t: t, pool: pool, d: d, h: &handler{d: d}, txtRecords: map[string][]string{}}
	d.Services.SetScimAdmin(authfederation.NewScimAdmin(d, func(_ context.Context, name string) ([][]string, error) {
		f.txtMu.Lock()
		defer f.txtMu.Unlock()
		var out [][]string
		for _, v := range f.txtRecords[name] {
			out = append(out, []string{v})
		}
		return out, nil
	}))
	t.Cleanup(f.cleanup)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) org(name string) string {
	id := httpx.NewUUID()
	f.exec(`insert into organisations (id, slug, name) values ($1, $2, $3)`, id, "platform-"+id, name)
	f.orgs = append(f.orgs, id)
	return id
}

func (f *fixture) user(name string) string {
	id := httpx.NewUUID()
	f.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, id, name, id+"@test.invalid")
	f.usrs = append(f.usrs, id)
	return id
}

func (f *fixture) member(org, user, role string) {
	f.exec(`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, $3, now())`, org, user, role)
}

func (f *fixture) cleanup() {
	ctx := context.Background()
	if len(f.orgs) > 0 {
		tx, err := f.pool.Begin(ctx)
		if err == nil {
			_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
			_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1::uuid[])`, f.orgs)
			_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
			_ = tx.Commit(ctx)
		}
		_, _ = f.pool.Exec(ctx, `delete from background_jobs where organisation_id = any($1::uuid[])`, f.orgs)
		_, _ = f.pool.Exec(ctx, `delete from organisations where id = any($1::uuid[])`, f.orgs)
	}
	if len(f.usrs) > 0 {
		_, _ = f.pool.Exec(ctx, `delete from users where id = any($1::uuid[])`, f.usrs)
	}
	f.pool.Close()
}

func ownerActor(org string) authz.Actor {
	return authz.Actor{OrganisationID: org, Role: "organisation_owner", TimeZone: "UTC"}
}

// ---- analytics.integration.test.ts ----

func TestRiskAnalyticsWithPostgres(t *testing.T) {
	f := newFixture(t)
	orgA, orgB := f.org("Analytics A"), f.org("Analytics B")
	clientA, clientB, clientOther := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	f.exec(`insert into clients (id, organisation_id, name) values ($1,$2,'Alpha Client'),($3,$2,'Beta Client'),($4,$5,'Other Client')`, clientA, orgA, clientB, clientOther, orgB)
	engA, engB, engOther := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values
($1,$2,$3,'Alpha assessment','AN-A','Web application'),($4,$2,$5,'Beta assessment','AN-B','API'),($6,$7,$8,'Other assessment','AN-X','Cloud')`,
		engA, orgA, clientA, engB, clientB, engOther, orgB, clientOther)
	insert := func(org, eng, identifier, title, severity, status string, due *string, created string) {
		f.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, status, due_at, created_at)
values ($1,$2,$3,$4,$5::severity,$6::finding_status,$7::timestamptz,$8::timestamptz)`, org, eng, identifier, title, severity, status, due, created)
	}
	due1, dueX := "2026-08-01T00:00:00Z", "2026-01-01T00:00:00Z"
	insert(orgA, engA, "AN-001", "Critical open issue", "critical", "published", &due1, "2026-08-13T00:00:00Z")
	insert(orgA, engA, "AN-002", "Resolved low issue", "low", "resolved", nil, "2026-05-25T00:00:00Z")
	insert(orgA, engA, "AN-003", "Accepted medium issue", "medium", "risk_accepted", nil, "2026-02-14T00:00:00Z")
	insert(orgA, engB, "AN-004", "Long-running high issue", "high", "remediation_in_progress", nil, "2025-07-29T00:00:00Z")
	insert(orgA, engA, "AN-005", "Draft informational issue", "informational", "draft", nil, "2025-01-10T00:00:00Z")
	insert(orgA, engB, "AN-006", "Medium issue under review", "medium", "ready_for_review", nil, "2025-02-10T00:00:00Z")
	insert(orgB, engOther, "AN-X01", "Other tenant critical issue", "critical", "published", &dueX, "2026-08-20T00:00:00Z")
	now := mustTime(t, "2026-09-02T00:00:00Z")
	run := func(filters RiskAnalyticsFilters) RiskAnalytics {
		var out RiskAnalytics
		err := f.d.DB.WithTenant(context.Background(), orgA, func(ctx context.Context) error {
			var err error
			out, err = GetRiskAnalytics(ctx, f.d.DB.Q(ctx), ownerActor(orgA), filters, now)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	t.Run("aggregates all workflow states without crossing tenant boundaries", func(t *testing.T) {
		r := run(RiskAnalyticsFilters{Period: "all", Severity: "all", Status: "all"})
		if r.Summary != (analyticsSummary{Total: 6, HighRisk: 2, PastDue: 1, Remediated: 1}) {
			t.Fatal(r.Summary)
		}
		b, _ := json.Marshal(r.SeverityCounts)
		if string(b) != `[{"key":"informational","label":"Informational","value":1},{"key":"low","label":"Low","value":1},{"key":"medium","label":"Medium","value":2},{"key":"high","label":"High","value":1},{"key":"critical","label":"Critical","value":1}]` {
			t.Fatal(string(b))
		}
		b, _ = json.Marshal(r.WorkflowCounts)
		if string(b) != `[{"key":"authoring","label":"Authoring","value":1},{"key":"review","label":"Review and QA","value":1},{"key":"remediation","label":"Remediation","value":2},{"key":"risk_accepted","label":"Risk accepted","value":1},{"key":"closed","label":"Resolved or closed","value":1}]` {
			t.Fatal(string(b))
		}
		if len(r.Clients) != 2 || r.Clients[0].Name != "Alpha Client" || r.Clients[1].Name != "Beta Client" {
			t.Fatal(r.Clients)
		}
		for _, f := range r.Findings {
			if f.Title == "Other tenant critical issue" {
				t.Fatal("crossed tenant boundary")
			}
		}
	})

	t.Run("applies time, workflow, severity, and client filters", func(t *testing.T) {
		recent := run(ParseRiskAnalyticsFilters(map[string][]string{"period": {"180"}}))
		if len(recent.Findings) != 1 || recent.Findings[0].Identifier != "AN-001" {
			t.Fatal(recent.Findings)
		}
		client := run(RiskAnalyticsFilters{Period: "all", Severity: "high", Status: "open", ClientID: clientB})
		if client.Summary.Total != 1 || len(client.Clients) != 1 || client.Clients[0].Name != "Beta Client" || client.Clients[0].HighRisk != 1 {
			t.Fatal(client.Summary, client.Clients)
		}
		empty := run(RiskAnalyticsFilters{Period: "all", Severity: "all", Status: "all", ClientID: httpx.NewUUID()})
		if empty.Summary.Total != 0 || empty.Metrics.MeanRemediationDays != nil {
			t.Fatalf("empty filter result = %+v %+v", empty.Summary, empty.Metrics)
		}
	})

	t.Run("buckets monthly counts in UTC under non-UTC Postgres timezone and uses earliest resolution transition", func(t *testing.T) {
		tzClient, tzEng, tzFinding := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
		f.exec(`insert into clients (id, organisation_id, name) values ($1,$2,'UTC Boundary Client')`, tzClient, orgA)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1,$2,$3,'UTC boundary assessment','AN-TZ','Web application')`, tzEng, orgA, tzClient)
		// 2026-08-31T20:00:00Z is 2026-09-01 06:00:00+10 in Australia/Sydney.
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, published_at, created_at)
values ($1,$2,$3,'AN-TZ1','Month boundary finding','medium','closed','2026-08-31T20:00:00Z'::timestamptz,'2026-08-31T20:00:00Z'::timestamptz)`, tzFinding, orgA, tzEng)
		f.exec(`insert into finding_transitions (organisation_id, finding_id, from_status, to_status, finding_version, created_at) values
($1,$2,'published','resolved',2,'2026-09-01T20:00:00Z'::timestamptz),
($1,$2,'resolved','closed',3,'2026-09-05T20:00:00Z'::timestamptz)`, orgA, tzFinding)

		var out RiskAnalytics
		if err := f.d.DB.WithTenant(context.Background(), orgA, func(ctx context.Context) error {
			if _, err := f.d.DB.Q(ctx).Exec(ctx, `set local timezone = 'Australia/Sydney'`); err != nil {
				return err
			}
			var err error
			out, err = GetRiskAnalytics(ctx, f.d.DB.Q(ctx), ownerActor(orgA), RiskAnalyticsFilters{
				Period: "all", Severity: "all", Status: "all", ClientID: tzClient,
			}, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if out.Metrics.MeanRemediationDays == nil || *out.Metrics.MeanRemediationDays != 1.0 {
			t.Fatalf("MeanRemediationDays = %v, want 1.0 from earliest resolution transition", out.Metrics.MeanRemediationDays)
		}
		months := map[string]int{}
		for _, m := range out.MonthlyCounts {
			months[m.Month] = m.Value
		}
		// orgA now has AN-001 (2026-08-13Z) + AN-TZ1 (2026-08-31T20:00:00Z) in 2026-08 and 0 in 2026-09.
		if months["2026-08"] != 2 || months["2026-09"] != 0 {
			t.Fatalf("UTC monthly counts under Australia/Sydney session = %+v, want 2026-08=2 and 2026-09=0", out.MonthlyCounts)
		}
	})
}

// ---- security-retention.integration.test.ts ----

type memStorage struct{ deleted []string }

func (m *memStorage) Name() string { return "test" }
func (m *memStorage) Put(context.Context, storage.PutInput) (storage.StoredObject, error) {
	return storage.StoredObject{}, errors.New("not used")
}
func (m *memStorage) Get(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}
func (m *memStorage) Delete(_ context.Context, key string) error {
	m.deleted = append(m.deleted, key)
	return nil
}
func (m *memStorage) Exists(context.Context, string) (bool, error) { return true, nil }
func (m *memStorage) HealthCheck(context.Context) error            { return nil }

func TestSecurityAndRetentionWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("Security Test")
	actorID, invitedID := f.user("Security Admin"), f.user("Invited User")
	f.member(org, actorID, "organisation_owner")
	client, engagement, evidenceID := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	f.exec(`insert into clients (id, organisation_id, name) values ($1,$2,'Retention Client')`, client, org)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1,$2,$3,'Retention Test',$4,'Web')`, engagement, org, client, "RET-"+engagement[:8])
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, retention_until, uploaded_by)
values ($1,$2,$3,$4,'expired.txt','test',$5,'text/plain',7,$6,now() - interval '1 minute',$7)`, evidenceID, org, client, engagement, "retention/"+evidenceID, strings.Repeat("a", 64), actorID)
	f.exec(`insert into sessions (id, user_id, token, expires_at) values ($1,$2,$3,now() + interval '1 hour')`, httpx.NewUUID(), invitedID, httpx.NewUUID())
	actor := SecurityActor{OrganisationID: org, UserID: actorID}
	ctx := context.Background()
	inTenant := func(fn func(ctx context.Context) error) error { return f.d.DB.WithTenant(ctx, org, fn) }

	t.Run("excludes active legal holds and requires an exact purge confirmation", func(t *testing.T) {
		count := func() int {
			var n int
			_ = inTenant(func(ctx context.Context) error {
				c, err := f.h.PreviewRetention(ctx, org, time.Now(), "UTC")
				n = len(c)
				return err
			})
			return n
		}
		if count() != 1 {
			t.Fatal("preview should list one item")
		}
		var hold LegalHold
		if err := inTenant(func(ctx context.Context) (err error) {
			hold, err = f.h.PlaceLegalHold(ctx, actor, evidenceID, "Regulatory preservation")
			return
		}); err != nil {
			t.Fatal(err)
		}
		if count() != 0 {
			t.Fatal("held evidence must be excluded")
		}
		if err := inTenant(func(ctx context.Context) error { _, err := f.h.ReleaseLegalHold(ctx, actor, hold.ID); return err }); err != nil {
			t.Fatal(err)
		}
		provider := &memStorage{}
		yes := "yes"
		err := inTenant(func(ctx context.Context) error {
			_, err := f.h.PurgeExpiredEvidence(ctx, org, PurgeOptions{ActorID: actorID, Confirmation: &yes, Provider: provider})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "PURGE 1") {
			t.Fatal(err)
		}
		confirm := "PURGE 1"
		var res PurgeResult
		if err := inTenant(func(ctx context.Context) (err error) {
			res, err = f.h.PurgeExpiredEvidence(ctx, org, PurgeOptions{ActorID: actorID, Confirmation: &confirm, Provider: provider})
			return
		}); err != nil {
			t.Fatal(err)
		}
		if res != (PurgeResult{Eligible: 1, Destroyed: 1}) || len(provider.deleted) != 1 || provider.deleted[0] != "retention/"+evidenceID {
			t.Fatal(res, provider.deleted)
		}
		var audits int
		_ = f.pool.QueryRow(ctx, `select count(*) from audit_events where action = 'retention.evidence.destroyed' and target_id = $1`, evidenceID).Scan(&audits)
		if audits != 1 {
			t.Fatal(audits)
		}
	})

	t.Run("keeps findings, reports, and engagements whose evidence is under legal hold", func(t *testing.T) {
		heldEng, freeEng := httpx.NewUUID(), httpx.NewUUID()
		linked, same, free, held := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
		heldRep, freeRep := httpx.NewUUID(), httpx.NewUUID()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, retain_until) values
($1,$2,$3,'Held engagement',$4,'Web',now() - interval '1 minute'),($5,$2,$3,'Expired engagement',$6,'Web',now() - interval '1 minute')`,
			heldEng, org, client, "HOLD-"+heldEng[:8], freeEng, "FREE-"+freeEng[:8])
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, retain_until) values
($1,$2,$3,'HOLD-LINKED','Linked to held evidence','low',now() - interval '1 minute'),
($4,$2,$5,'HOLD-ENG','In an engagement with held evidence','low',now() - interval '1 minute'),
($6,$2,$7,'FREE-1','No hold','low',now() - interval '1 minute')`, linked, org, engagement, same, heldEng, free, freeEng)
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, retain_until) values
($1,$2,$3,$4,'Held report',now() - interval '1 minute'),
($5,$2,$3,$6,'Expired report',now() - interval '1 minute')`, heldRep, org, client, heldEng, freeRep, freeEng)
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by)
values ($1,$2,$3,$4,'held.txt','test',$5,'text/plain',4,$6,$7)`, held, org, client, heldEng, "retention/"+held, strings.Repeat("b", 64), actorID)
		f.exec(`insert into evidence_findings (organisation_id, evidence_id, finding_id) values ($1,$2,$3)`, org, held, linked)
		var hold LegalHold
		if err := inTenant(func(ctx context.Context) (err error) {
			hold, err = f.h.PlaceLegalHold(ctx, actor, held, "Litigation preservation")
			return
		}); err != nil {
			t.Fatal(err)
		}
		apply := func() {
			if err := inTenant(func(ctx context.Context) error { _, err := f.h.ApplyRetention(ctx, org, time.Now()); return err }); err != nil {
				t.Fatal(err)
			}
		}
		state := func() map[string]bool {
			out := map[string]bool{}
			rows, err := f.pool.Query(ctx, `select id::text, deleted_at is not null from findings where id = any($1::uuid[])
union all select id::text, deleted_at is not null from engagements where id = any($2::uuid[])
union all select id::text, status = 'archived' from reports where id = any($3::uuid[])`, []string{linked, same, free}, []string{heldEng, freeEng}, []string{heldRep, freeRep})
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				var deleted bool
				_ = rows.Scan(&id, &deleted)
				out[id] = deleted
			}
			return out
		}
		apply()
		got := state()
		want := map[string]bool{linked: false, same: false, free: true, heldEng: false, freeEng: true, heldRep: false, freeRep: true}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("%s: %v (all %v)", k, got[k], got)
			}
		}
		if err := inTenant(func(ctx context.Context) error { _, err := f.h.ReleaseLegalHold(ctx, actor, hold.ID); return err }); err != nil {
			t.Fatal(err)
		}
		apply()
		for k, v := range state() {
			if !v {
				t.Fatalf("%s should be deleted or archived after release", k)
			}
		}
	})

	invitedEmail := invitedID + "@test.invalid"
	invite := func(role, token string) string {
		var id string
		if err := f.pool.QueryRow(ctx, `insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at)
values ($1,$2,$3,$4,$5,now() + interval '1 minute') returning id`, org, invitedEmail, role, hashOf(token), actorID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("does not grant membership when an invitation is revoked before consumption", func(t *testing.T) {
		token := httpx.NewUUID() + httpx.NewUUID()
		id := invite("organisation_administrator", token)
		if err := f.h.RevokeSecureInvitation(ctx, actor, id); err != nil {
			t.Fatal(err)
		}
		// Lower-privileged administrator cannot revoke an invitation for an organisation owner.
		adminID := f.user("Org Admin")
		f.member(org, adminID, "organisation_administrator")
		ownerInvID := invite("organisation_owner", httpx.NewUUID()+httpx.NewUUID())
		if err := f.h.RevokeSecureInvitation(ctx, SecurityActor{OrganisationID: org, UserID: adminID}, ownerInvID); err == nil || !strings.Contains(err.Error(), "more privileged role") {
			t.Fatalf("admin revoking owner invitation = %v", err)
		}
		if err := f.h.RevokeSecureInvitation(ctx, actor, ownerInvID); err != nil {
			t.Fatalf("owner revoking owner invitation = %v", err)
		}
		if _, err := f.h.AcceptSecureInvitation(ctx, invitedID, invitedEmail, token); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatal(err)
		}
		var n int
		_ = f.pool.QueryRow(ctx, `select count(*) from organisation_members where organisation_id = $1 and user_id = $2`, org, invitedID).Scan(&n)
		if n != 0 {
			t.Fatal("membership granted")
		}
	})

	t.Run("accepts single-use invitations and allows administrator forced logout", func(t *testing.T) {
		id, err := f.h.CreateSecureInvitation(ctx, actor, invitedEmail, "consultant")
		if err != nil {
			t.Fatal(err)
		}
		var stored string
		_ = f.pool.QueryRow(ctx, `select token_hash from organisation_invitations where id = $1`, id).Scan(&stored)
		if len(stored) != 64 || strings.Contains(stored, invitedID) {
			t.Fatal(stored)
		}
		if _, err := f.h.RevokeOrganisationUserSessions(ctx, actor, invitedID); err == nil || !strings.Contains(err.Error(), "active organisation member") {
			t.Fatal(err)
		}
		token := httpx.NewUUID() + httpx.NewUUID()
		invite("consultant", token)
		got, err := f.h.AcceptSecureInvitation(ctx, invitedID, invitedEmail, token)
		if err != nil || got != org {
			t.Fatal(got, err)
		}
		if _, err := f.h.AcceptSecureInvitation(ctx, invitedID, invitedEmail, token); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatal(err)
		}
		n, err := f.h.RevokeOrganisationUserSessions(ctx, actor, invitedID)
		if err != nil || n != 1 {
			t.Fatal(n, err)
		}
		rec := f.d.Events.(*events.Recorder)
		if len(rec.Events) == 0 || rec.Events[0].EventType != "invitation.sent" {
			t.Fatal(rec.Events)
		}
	})

	t.Run("blocks invitation privilege escalation and membership overwrite", func(t *testing.T) {
		adminID := f.user("Org Admin")
		f.member(org, adminID, "organisation_administrator")
		admin := SecurityActor{OrganisationID: org, UserID: adminID}
		for _, role := range []string{"organisation_owner", "platform_administrator"} {
			if _, err := f.h.CreateSecureInvitation(ctx, admin, "escalate@test.invalid", role); err == nil || !strings.Contains(err.Error(), "more privileged") {
				t.Fatal(role, err)
			}
		}
		token := httpx.NewUUID() + httpx.NewUUID()
		invite("organisation_owner", token)
		if _, err := f.h.AcceptSecureInvitation(ctx, invitedID, invitedEmail, token); err == nil || !strings.Contains(err.Error(), "already a member") {
			t.Fatal(err)
		}
	})

	t.Run("protects impersonated sessions, disabled inviters, and last active owner", func(t *testing.T) {
		owner2 := f.user("Second Owner")
		f.member(org, owner2, "organisation_owner")
		platAdmin := f.user("Platform Admin")
		f.member(org, platAdmin, "platform_administrator")

		// Impersonated session cannot be revoked via RevokeOwnSession.
		var impID string
		if err := f.pool.QueryRow(ctx, `insert into sessions (user_id, token, expires_at, impersonated_by)
values ($1, $2, now() + interval '1 hour', $3) returning id::text`, actorID, "plat-imp-"+httpx.NewUUID(), platAdmin).Scan(&impID); err != nil {
			t.Fatal(err)
		}
		if err := f.h.RevokeOwnSession(ctx, actor, impID); err == nil || !strings.Contains(err.Error(), "Session was not found") {
			t.Fatalf("expected Session was not found for impersonated session, got %v", err)
		}

		// Disable second owner: invitations sent by them fail, and demoting the sole active owner fails.
		newInviteeEmail := "disabled-inviter-" + httpx.NewUUID()[:8] + "@test.invalid"
		newInviteeID := f.user("Disabled Invitee")
		f.exec(`update users set email = $1 where id = $2`, newInviteeEmail, newInviteeID)
		tok := httpx.NewUUID() + httpx.NewUUID()
		f.exec(`insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at)
values ($1, $2, 'consultant', $3, $4, now() + interval '1 day')`, org, newInviteeEmail, hashOf(tok), owner2)
		f.exec(`update users set disabled_at = now() where id = $1`, owner2)

		if _, err := f.h.AcceptSecureInvitation(ctx, newInviteeID, newInviteeEmail, tok); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("expected disabled inviter invitation to fail, got %v", err)
		}
		if err := f.h.UpdateOrganisationMemberRole(ctx, SecurityActor{OrganisationID: org, UserID: platAdmin}, actorID, "consultant"); err == nil || !strings.Contains(err.Error(), "last organisation owner") {
			t.Fatalf("expected last-owner refusal while second owner is disabled, got %v", err)
		}
		if err := f.h.UpdateOrganisationMemberRole(ctx, actor, owner2, "consultant"); err != nil {
			t.Fatalf("expected demoting disabled second owner to succeed, got %v", err)
		}
	})
}

func hashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ---- HTTP: notifications, search, audit export, time zone, settings ----

type client struct {
	t      *testing.T
	srv    *httptest.Server
	cookie string
}

func (f *fixture) signedIn(userID string) *client {
	f.t.Helper()
	sess, err := f.d.Sessions.Create(context.Background(), userID, "127.0.0.1", "go-test", false)
	if err != nil {
		f.t.Fatal(err)
	}
	r := chiRouter()
	if err := Register(app.Router{Root: r, App: r}, f.d); err != nil {
		f.t.Fatal(err)
	}
	srv := httptest.NewServer(authz.CacheMiddleware(r))
	f.t.Cleanup(srv.Close)
	return &client{t: f.t, srv: srv, cookie: f.d.Sessions.Names.SessionToken + "=" + session.SignCookieValue(sess.Token, f.d.Config.AuthSecret)}
}

func (c *client) do(method, path string, body any) (*http.Response, []byte) {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.srv.URL+path, reader)
	req.Header.Set("Cookie", c.cookie)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func TestPlatformHTTPWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("HTTP Org")
	owner, other := f.user("Owner Person"), f.user("Other Person")
	f.member(org, owner, "organisation_owner")
	f.member(org, other, "consultant")
	clientID := httpx.NewUUID()
	f.exec(`insert into clients (id, organisation_id, name, industry) values ($1,$2,'Searchable Northwind','Financial services')`, clientID, org)
	n1, n2 := httpx.NewUUID(), httpx.NewUUID()
	f.exec(`insert into notifications (id, organisation_id, user_id, event_type, title, action_url) values
($1,$3,$4,'testerarmy.shell','Army navigation notification','/clients'),($2,$3,$4,'testerarmy.shell','Army bulk notification',null)`, n1, n2, org, owner)
	c := f.signedIn(owner)

	t.Run("notifications list and mark read", func(t *testing.T) {
		resp, body := c.do("GET", "/api/notifications", nil)
		if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal(resp.StatusCode, string(body))
		}
		var inbox inbox
		_ = json.Unmarshal(body, &inbox)
		if inbox.UnreadCount != 2 || len(inbox.Notifications) != 2 {
			t.Fatal(string(body))
		}
		if !strings.HasPrefix(string(body), `{"notifications":[{"id":`) || !strings.Contains(string(body), `"readAt":null`) {
			t.Fatal(string(body))
		}
		resp, body = c.do("POST", "/api/notifications", map[string]any{"id": n1})
		_ = json.Unmarshal(body, &inbox)
		if resp.StatusCode != 200 || inbox.UnreadCount != 1 {
			t.Fatal(string(body))
		}
		resp, body = c.do("POST", "/api/notifications", map[string]any{"all": true})
		_ = json.Unmarshal(body, &inbox)
		if resp.StatusCode != 200 || inbox.UnreadCount != 0 {
			t.Fatal(string(body))
		}
		resp, body = c.do("POST", "/api/notifications", map[string]any{})
		if resp.StatusCode != 400 || !strings.Contains(string(body), "validation_error") {
			t.Fatal(resp.StatusCode, string(body))
		}
	})

	t.Run("clients get links they can open", func(t *testing.T) {
		contact, engagement, report, unsharedReport, archivedReport := f.user("Portal Person"), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
		contactRec := httpx.NewUUID()
		f.member(org, contact, "client_user")
		f.exec(`insert into client_contacts (id, organisation_id, client_id, name, email, user_id) values ($1,$2,$3,'Portal Person','portal-links@example.test',$4)`, contactRec, org, clientID, contact)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1,$2,$3,'Portal links','LINKS-1','Web')`, engagement, org, clientID)
		f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level) values ($1,$2,$3,'standard')`, org, engagement, contactRec)
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status, created_by) values
($1,$4,$5,$6,'Final report','published',$7),
($2,$4,$5,$6,'Unshared draft report','draft',$7),
($3,$4,$5,$6,'Archived shared report','archived',$7)`, report, unsharedReport, archivedReport, org, clientID, engagement, owner)
		f.exec(`insert into report_versions (organisation_id, report_id, version, status, content, client_visible, created_by) values
($1,$2,1,'published','{}'::jsonb,true,$5),
($1,$3,1,'draft','{}'::jsonb,false,$5),
($1,$4,1,'published','{}'::jsonb,true,$5)`, org, report, unsharedReport, archivedReport, owner)
		page := "/portal/engagements/" + engagement
		for title, url := range map[string]any{
			"finding":  "/engagements/" + engagement + "?view=findings",
			"report":   "/reports/" + report,
			"portal":   page,
			"unshared": "/reports/" + unsharedReport,
			"archived": "/reports/" + archivedReport,
			"gone":     "/reports/" + httpx.NewUUID(),
			"staff":    "/team",
			"none":     nil,
		} {
			f.exec(`insert into notifications (organisation_id, user_id, event_type, title, action_url) values ($1,$2,'report.published',$3,$4)`, org, contact, title, url)
		}
		var inbox inbox
		resp, body := f.signedIn(contact).do("GET", "/api/notifications", nil)
		if err := json.Unmarshal(body, &inbox); err != nil || resp.StatusCode != 200 || len(inbox.Notifications) != 4 || inbox.UnreadCount != 4 {
			t.Fatal(resp.StatusCode, string(body), err)
		}
		want := map[string]string{"finding": page, "report": page, "portal": page, "none": "/portal"}
		for _, n := range inbox.Notifications {
			if n.ActionURL == nil || *n.ActionURL != want[n.Title] {
				t.Errorf("%s: %v, want %s", n.Title, n.ActionURL, want[n.Title])
			}
		}
	})

	t.Run("notifications respect post-removal engagement and portal access", func(t *testing.T) {
		engA, engB := httpx.NewUUID(), httpx.NewUUID()
		repA := httpx.NewUUID()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values
($1,$3,$4,'Engagement Alpha','ENG-A','Web'),($2,$3,$4,'Engagement Beta','ENG-B','Web')`, engA, engB, org, clientID)
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status, created_by) values ($1,$2,$3,$4,'Alpha Report','published',$5)`, repA, org, clientID, engA, owner)
		f.exec(`insert into report_versions (organisation_id, report_id, version, status, content, client_visible, created_by) values ($1,$2,1,'published','{}'::jsonb,true,$3)`, org, repA, owner)

		// Assign consultant 'other' to engA and insert notifications for engA, repA, and org-level /team.
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'consultant')`, org, engA, other)
		nEng, nRep, nTeam := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
		f.exec(`insert into notifications (id, organisation_id, user_id, event_type, title, action_url) values
($1,$4,$5,'finding.transitioned','Alpha finding published',$6),
($2,$4,$5,'report.published','Alpha report ready',$7),
($3,$4,$5,'invitation.sent','Team update','/team')`,
			nEng, nRep, nTeam, org, other, "/engagements/"+engA+"?view=findings", "/reports/"+repA)

		otherClient := f.signedIn(other)
		var box inbox
		resp, body := otherClient.do("GET", "/api/notifications", nil)
		if err := json.Unmarshal(body, &box); err != nil || resp.StatusCode != 200 || box.UnreadCount != 3 || len(box.Notifications) != 3 {
			t.Fatalf("active member expected 3 notifications, got %d %s", resp.StatusCode, string(body))
		}

		// Remove consultant from engA while keeping org membership.
		f.exec(`update engagement_members set deleted_at = now() where organisation_id = $1 and engagement_id = $2 and user_id = $3`, org, engA, other)
		resp, body = otherClient.do("GET", "/api/notifications", nil)
		if err := json.Unmarshal(body, &box); err != nil || resp.StatusCode != 200 || box.UnreadCount != 1 || len(box.Notifications) != 1 || box.Notifications[0].ID != nTeam {
			t.Fatalf("removed member leaked engagement notifications: %d %s", resp.StatusCode, string(body))
		}

		// Marking all read only updates visible notifications and leaves hidden engagement notifications untouched.
		resp, body = otherClient.do("POST", "/api/notifications", map[string]any{"all": true})
		if err := json.Unmarshal(body, &box); err != nil || resp.StatusCode != 200 || box.UnreadCount != 0 {
			t.Fatalf("mark all read failed: %d %s", resp.StatusCode, string(body))
		}
		var stillUnread int
		if err := f.pool.QueryRow(context.Background(), `select count(*)::int from notifications where id in ($1, $2) and read_at is null`, nEng, nRep).Scan(&stillUnread); err != nil || stillUnread != 2 {
			t.Fatalf("expected hidden notifications to stay unread, got %d (err=%v)", stillUnread, err)
		}

		// Revoking a client contact's portal grant or unsharing a report immediately hides those notifications.
		portalUser, portalContact := f.user("Revoked Portal Contact"), httpx.NewUUID()
		f.member(org, portalUser, "client_user")
		f.exec(`insert into client_contacts (id, organisation_id, client_id, name, email, user_id) values ($1,$2,$3,'Revoked Portal Contact','revoked-portal@example.test',$4)`, portalContact, org, clientID, portalUser)
		f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level) values ($1,$2,$3,'standard')`, org, engA, portalContact)
		f.exec(`insert into notifications (organisation_id, user_id, event_type, title, action_url) values
($1,$2,'finding.published','Alpha client finding',$3),
($1,$2,'report.published','Alpha client report',$4),
($1,$2,'finding.published','Beta ungranted finding',$5)`,
			org, portalUser, "/engagements/"+engA+"?view=findings", "/reports/"+repA, "/engagements/"+engB+"?view=findings")

		portalClient := f.signedIn(portalUser)
		resp, body = portalClient.do("GET", "/api/notifications", nil)
		if err := json.Unmarshal(body, &box); err != nil || resp.StatusCode != 200 || box.UnreadCount != 2 || len(box.Notifications) != 2 {
			t.Fatalf("portal contact expected 2 granted notifications, got %d %s", resp.StatusCode, string(body))
		}

		// Unsharing repA immediately hides the report notification while keeping the engagement notification.
		f.exec(`update report_versions set client_visible = false where organisation_id = $1 and report_id = $2`, org, repA)
		resp, body = portalClient.do("GET", "/api/notifications", nil)
		if err := json.Unmarshal(body, &box); err != nil || resp.StatusCode != 200 || box.UnreadCount != 1 || len(box.Notifications) != 1 {
			t.Fatalf("unshared report notification still visible to client: %d %s", resp.StatusCode, string(body))
		}

		f.exec(`delete from engagement_contacts where organisation_id = $1 and engagement_id = $2 and contact_id = $3`, org, engA, portalContact)
		resp, body = portalClient.do("GET", "/api/notifications", nil)
		if err := json.Unmarshal(body, &box); err != nil || resp.StatusCode != 200 || box.UnreadCount != 0 || len(box.Notifications) != 0 {
			t.Fatalf("revoked portal contact still saw notifications: %d %s", resp.StatusCode, string(body))
		}

		// Force logout on a client-role account writes a /portal/security
		// notice that must remain visible in /api/notifications after sign-in.
		resp, body = c.do("POST", "/api/app/platform/revoke-user-sessions", map[string]any{"userId": portalUser})
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"ok":true`) {
			t.Fatalf("revoke-user-sessions on client => %d %s", resp.StatusCode, string(body))
		}
		portalClientAfter := f.signedIn(portalUser)
		resp, body = portalClientAfter.do("GET", "/api/notifications", nil)
		if err := json.Unmarshal(body, &box); err != nil || resp.StatusCode != 200 || box.UnreadCount != 1 || len(box.Notifications) != 1 {
			t.Fatalf("client security notice missing from /api/notifications: %d %s", resp.StatusCode, string(body))
		}
		if box.Notifications[0].EventType != "authentication.sessions.admin_revoked" || box.Notifications[0].ActionURL == nil || *box.Notifications[0].ActionURL != "/portal/security" {
			t.Fatalf("unexpected client security notice: %+v", box.Notifications[0])
		}
	})

	t.Run("unauthenticated requests get 401 envelope", func(t *testing.T) {
		anon := &client{t: t, srv: c.srv}
		for _, p := range []string{"/api/notifications", "/api/search?q=ab", "/api/exports/audit?format=csv"} {
			resp, body := anon.do("GET", p, nil)
			if resp.StatusCode != 401 || !strings.Contains(string(body), "authentication_required") {
				t.Fatal(p, resp.StatusCode, string(body))
			}
		}
	})

	t.Run("global search finds clients and people", func(t *testing.T) {
		resp, body := c.do("GET", "/api/search?q=Searchable+Northwind", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"type":"client"`) || !strings.Contains(string(body), "/clients/"+clientID) {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("GET", "/api/search?q=Other+Person", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"type":"person"`) {
			t.Fatal(string(body))
		}
		resp, body = c.do("GET", "/api/search?q=a", nil)
		if string(body) != `{"results":[]}`+"\n" && string(body) != `{"results":[]}` {
			t.Fatal(string(body))
		}
		resp, _ = c.do("GET", "/api/search?q="+strings.Repeat("x", 201), nil)
		if resp.StatusCode != 400 {
			t.Fatal(resp.StatusCode)
		}
	})

	t.Run("time zone action persists and audits", func(t *testing.T) {
		resp, body := c.do("POST", "/api/app/platform/update-time-zone", map[string]any{"timeZone": "Pacific/Auckland"})
		if resp.StatusCode != 200 || !strings.Contains(string(body), "Time zone saved: Pacific/Auckland") {
			t.Fatal(string(body))
		}
		_, body = c.do("GET", "/api/app/platform/preferences", nil)
		if !strings.Contains(string(body), `"timeZone":"Pacific/Auckland"`) {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/update-time-zone", map[string]any{"timeZone": "+10:00"})
		if !strings.Contains(string(body), "Select a supported IANA time zone") {
			t.Fatal(string(body))
		}
	})

	t.Run("audit page and CSV export", func(t *testing.T) {
		resp, body := c.do("GET", "/api/exports/audit", nil)
		if resp.StatusCode != 400 || string(body) != "format=csv is required" {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("GET", "/api/exports/audit?format=csv&action=user.time_zone.updated", nil)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Disposition") != `attachment; filename="audit-events.csv"` ||
			resp.Header.Get("X-Audit-Export-Truncated") != "false" ||
			resp.Header.Get("X-Audit-Export-Limit") != "10000" ||
			resp.Header.Get("X-Audit-Export-Row-Count") != "1" ||
			resp.Header.Get("X-Audit-Export-Total-Count") != "1" ||
			!strings.HasPrefix(string(body), auditCSVHeader+"\r\nuser.time_zone.updated,user,"+owner) {
			t.Fatal(resp.StatusCode, resp.Header, string(body))
		}
		// Audit export itself is audited after loading rows.
		var exportAuditCount int
		if err := f.pool.QueryRow(context.Background(), `select count(*) from audit_events where organisation_id = $1 and action = 'audit.exported' and actor_id = $2`, org, owner).Scan(&exportAuditCount); err != nil || exportAuditCount != 1 {
			t.Fatalf("audit.exported count = %d, err = %v", exportAuditCount, err)
		}
		resp, body = c.do("GET", "/api/app/platform/audit?q=time_zone", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"action":"user.time_zone.updated"`) || !strings.Contains(string(body), `"actorName":`) {
			t.Fatal(string(body))
		}
		// Seed 60 audit events and verify pagination beyond page 1 plus actor search.
		for i := 1; i <= 60; i++ {
			f.exec(`insert into audit_events (organisation_id, actor_id, action, target_type, target_id, created_at)
values ($1, $2, 'audit.scale.test', 'engagement', $3, now() - ($4 * interval '1 minute'))`, org, owner, fmt.Sprintf("eng-%02d", i), i)
		}
		resp, body = c.do("GET", "/api/app/platform/audit?action=audit.scale.test", nil)
		var ap struct {
			Rows       []auditRow    `json:"rows"`
			Pagination auditPageMeta `json:"pagination"`
		}
		_ = json.Unmarshal(body, &ap)
		if resp.StatusCode != 200 || len(ap.Rows) != 50 || ap.Pagination.Total != 60 || ap.Pagination.Page != 1 {
			t.Fatalf("audit page 1: status=%d len=%d meta=%+v", resp.StatusCode, len(ap.Rows), ap.Pagination)
		}
		resp, body = c.do("GET", "/api/app/platform/audit?action=audit.scale.test&page=2", nil)
		ap = struct {
			Rows       []auditRow    `json:"rows"`
			Pagination auditPageMeta `json:"pagination"`
		}{}
		_ = json.Unmarshal(body, &ap)
		if resp.StatusCode != 200 || len(ap.Rows) != 10 || ap.Pagination.Page != 2 {
			t.Fatalf("audit page 2: status=%d len=%d meta=%+v", resp.StatusCode, len(ap.Rows), ap.Pagination)
		}
		consultant := f.signedIn(other)
		resp, body = consultant.do("GET", "/api/app/platform/audit", nil)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "permission_denied") {
			t.Fatal(resp.StatusCode, string(body))
		}
	})

	t.Run("settings data, MFA policy, data region, member roles", func(t *testing.T) {
		resp, body := c.do("GET", "/api/app/platform/settings", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"dataRegion":"ap-southeast-2"`) || !strings.Contains(string(body), "/api/auth/sso/saml/platform-"+org+"/acs") {
			t.Fatal(resp.StatusCode, string(body))
		}
		var initialSettings struct {
			OrganisationUpdatedAt string `json:"organisationUpdatedAt"`
		}
		if err := json.Unmarshal(body, &initialSettings); err != nil || initialSettings.OrganisationUpdatedAt == "" {
			t.Fatalf("settings missing organisationUpdatedAt: %v %s", err, string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-mfa-policy", map[string]any{"mfaMode": "admin_required", "mfaGracePeriodDays": "7", "expectedUpdatedAt": initialSettings.OrganisationUpdatedAt})
		if !strings.Contains(string(body), "MFA requirement saved.") {
			t.Fatal(string(body))
		}
		// Reusing the stale organisationUpdatedAt is refused on MFA, data region, and SSO policy saves.
		_, body = c.do("POST", "/api/app/platform/save-mfa-policy", map[string]any{"mfaMode": "optional", "mfaGracePeriodDays": "0", "expectedUpdatedAt": initialSettings.OrganisationUpdatedAt})
		if !strings.Contains(string(body), "Organisation settings changed in another window") {
			t.Fatalf("stale save-mfa-policy was not refused: %s", string(body))
		}
		resp, body = c.do("POST", "/api/app/platform/update-data-region", map[string]any{"dataRegion": "us-east-1", "expectedUpdatedAt": initialSettings.OrganisationUpdatedAt})
		if resp.StatusCode != 409 || !strings.Contains(string(body), "Organisation settings changed in another window") {
			t.Fatalf("stale update-data-region => %d %s, want 409", resp.StatusCode, string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{"protocol": "oidc", "issuer": "https://stale.example", "clientId": "stale", "expectedUpdatedAt": initialSettings.OrganisationUpdatedAt})
		if !strings.Contains(string(body), "Organisation settings changed in another window") {
			t.Fatalf("stale save-sso-policy was not refused: %s", string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-mfa-policy", map[string]any{"mfaMode": "admin_required", "mfaGracePeriodDays": "45"})
		if !strings.Contains(string(body), "Grace period must be between 0 and 30 days") {
			t.Fatal(string(body))
		}
		var policy string
		_ = f.pool.QueryRow(context.Background(), `select security_policy::text from organisations where id = $1`, org).Scan(&policy)
		if !strings.Contains(policy, `"mfaMode": "admin_required"`) || !strings.Contains(policy, `"mfaGracePeriodDays": 7`) {
			t.Fatal(policy)
		}
		resp, _ = c.do("POST", "/api/app/platform/update-data-region", map[string]any{"dataRegion": "eu-west-1"})
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
		resp, body = c.do("POST", "/api/app/platform/update-member-role", map[string]any{"userId": other, "role": "lead_consultant"})
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("POST", "/api/app/platform/update-member-role", map[string]any{"userId": owner, "role": "consultant"})
		if resp.StatusCode != 422 || !strings.Contains(string(body), "Cannot change your own role") {
			t.Fatal(resp.StatusCode, string(body))
		}
		var actions []string
		rows, _ := f.pool.Query(context.Background(), `select action from audit_events where organisation_id = $1 order by created_at`, org)
		for rows.Next() {
			var a string
			_ = rows.Scan(&a)
			actions = append(actions, a)
		}
		rows.Close()
		joined := strings.Join(actions, ",")
		for _, want := range []string{"organisation.mfa_policy.updated", "organisation.data_region.updated", "organisation.member.role_changed"} {
			if !strings.Contains(joined, want) {
				t.Fatal(want, joined)
			}
		}
		resp, body = c.do("POST", "/api/app/platform/add-scim-domain", map[string]any{"domain": "gmail.com"})
		if !strings.Contains(string(body), "gmail.com is a shared email provider") {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/add-scim-domain", map[string]any{"domain": "platform-test.example"})
		if !strings.Contains(string(body), "Create a TXT record _dingodocs-verification.platform-test.example with value dingodocs-domain-verification=") {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/remove-scim-domain", map[string]any{"domain": "platform-test.example"})
		if !strings.Contains(string(body), "SCIM domain removed.") {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/create-scim-token", map[string]any{})
		if !strings.Contains(string(body), `"secret":"scim_`) {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{"protocol": "saml", "issuer": "https://idp.example", "clientId": "dd"})
		if !strings.Contains(string(body), "SAML needs the IdP entry point (SSO URL) and signing certificate") {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{
			"protocol":        "oidc",
			"issuer":          "https://idp.example",
			"clientId":        "dd",
			"entryPoint":      "https://idp.example/authorize",
			"scimGroupRoles":  `{"engineers":"consultant"}`,
			"groupRoles":      `{"admins":"organisation_administrator"}`,
			"jitProvisioning": "on",
		})
		if !strings.Contains(string(body), "Per-org OIDC config stored.") {
			t.Fatal(string(body))
		}
		// Explicitly submitting blank scimGroupRoles, groupRoles, and entryPoint clears them.
		_, body = c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{
			"protocol":        "oidc",
			"issuer":          "https://idp.example",
			"clientId":        "dd",
			"entryPoint":      "",
			"scimGroupRoles":  "",
			"groupRoles":      "",
			"jitProvisioning": "on",
		})
		if !strings.Contains(string(body), "Per-org OIDC config stored.") {
			t.Fatal(string(body))
		}
		_, settingsBody := c.do("GET", "/api/app/platform/settings", nil)
		if strings.Contains(string(settingsBody), `"entryPoint":"https://idp.example/authorize"`) ||
			strings.Contains(string(settingsBody), `engineers`) ||
			strings.Contains(string(settingsBody), `admins`) {
			t.Fatalf("clearing SSO mappings/entryPoint left stale values: %s", string(settingsBody))
		}
	})

	t.Run("dashboard and analytics page data", func(t *testing.T) {
		resp, body := c.do("GET", "/api/app/platform/dashboard", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"greeting":"Good `) || !strings.Contains(string(body), `"metrics":{"activeEngagements":0`) {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("GET", "/api/app/platform/analytics?severity=high&status=all", nil)
		if resp.StatusCode != 200 || !strings.HasPrefix(string(body), `{"filters":{"period":"all","severity":"high","status":"all"}`) {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("GET", "/api/app/platform/analytics?severity=high_risk&status=open", nil)
		if resp.StatusCode != 200 || !strings.HasPrefix(string(body), `{"filters":{"period":"all","severity":"high_risk","status":"open"}`) {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("GET", "/api/app/platform/team", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), "Other Person") {
			t.Fatal(string(body))
		}
	})

	t.Run("requireActorRole refuses soft-deleted organisations", func(t *testing.T) {
		deletedOrg := f.org("Deleted Security Org")
		f.member(deletedOrg, owner, "organisation_owner")
		_, err := f.pool.Exec(context.Background(), `update organisations set deleted_at = now() where id = $1`, deletedOrg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.requireActorRole(context.Background(), SecurityActor{OrganisationID: deletedOrg, UserID: owner}); err == nil {
			t.Fatal("expected soft-deleted organisation to be rejected by requireActorRole")
		}
	})

	t.Run("client GlobalSearch excludes draft findings and analytics/dashboard exclude soft-deleted clients", func(t *testing.T) {
		clientUser := f.user("Portal Search Client")
		f.member(org, clientUser, "client_user")
		clientID := httpx.NewUUID()
		contactID := httpx.NewUUID()
		engID := httpx.NewUUID()
		draftFindingID := httpx.NewUUID()
		f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Search Client')`, clientID, org)
		f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values ($1, $2, $3, $4, 'Portal Search Client', $5)`,
			contactID, org, clientID, clientUser, clientUser+"@test.invalid")
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, start_date) values ($1, $2, $3, 'Search Eng', $4, 'Web', current_date + 2)`,
			engID, org, clientID, "SRCH-"+engID[:8])
		f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level) values ($1, $2, $3, 'standard')`,
			org, engID, contactID)
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'S-01', 'PlatformDraftSearchNeedle99', 'draft', 'high', true, now())`, draftFindingID, org, engID)

		clientActor := authz.Actor{OrganisationID: org, UserID: clientUser, Role: "client_user", TimeZone: "UTC"}
		var results []SearchResult
		if err := f.d.Auth.RunInOrganisation(context.Background(), clientActor, func(ctx context.Context) (err error) {
			results, err = f.h.GlobalSearch(ctx, clientActor, "PlatformDraftSearchNeedle99", 30)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(results) != 0 {
			t.Fatalf("draft finding leaked into platform clientSearch: %+v", results)
		}

		// Soft-deleting the client excludes its engagement/time/retests/monthly findings from dashboard & analytics.
		f.exec(`insert into retest_attempts (organisation_id, finding_id, requested_by, status, outcome, original_finding_version, original_snapshot, remediation_snapshot)
values ($1, $2, $3, 'completed', 'fixed', 1, '{}', '{}')`, org, draftFindingID, clientUser)
		f.exec(`insert into time_entries (organisation_id, engagement_id, user_id, category, hours, started_at, billable)
values ($1, $2, $3, 'Testing', 4.5, now(), true)`, org, engID, owner)
		f.exec(`update clients set deleted_at = now() where id = $1`, clientID)

		ownerActor := authz.Actor{OrganisationID: org, UserID: owner, Role: "organisation_owner", TimeZone: "UTC"}
		var dash dashboardData
		var anal RiskAnalytics
		if err := f.d.Auth.RunInOrganisation(context.Background(), ownerActor, func(ctx context.Context) error {
			var err error
			if dash, err = f.h.dashboardData(ctx, ownerActor, time.Now()); err != nil {
				return err
			}
			anal, err = GetRiskAnalytics(ctx, f.d.DB.Q(ctx), ownerActor, RiskAnalyticsFilters{Period: "all", Severity: "all", Status: "all"}, time.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, u := range dash.Upcoming {
			if u.ID == engID {
				t.Fatalf("soft-deleted client engagement appeared in dashboard Upcoming: %+v", u)
			}
		}
		if anal.Metrics.RetestTotal != 0 || len(anal.TimeByEngagement) != 0 {
			t.Fatalf("soft-deleted client data leaked into analytics: retests=%d time=%+v", anal.Metrics.RetestTotal, anal.TimeByEngagement)
		}
		for _, m := range anal.MonthlyCounts {
			if m.Value != 0 {
				t.Fatalf("soft-deleted client finding leaked into analytics MonthlyCounts: %+v", anal.MonthlyCounts)
			}
		}
	})

	t.Run("dashboard and internal GlobalSearch exclude soft-deleted clients and superseded templates", func(t *testing.T) {
		softClientID := httpx.NewUUID()
		softEngID := httpx.NewUUID()
		softFindingID := httpx.NewUUID()
		softReportID := httpx.NewUUID()
		softTaskID := httpx.NewUUID()
		supersededTplID := httpx.NewUUID()
		activeTplID := httpx.NewUUID()

		f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'SoftDelClientNeedle88')`, softClientID, org)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status, start_date)
values ($1, $2, $3, 'SoftDelEngNeedle88', $4, 'Web', 'testing', current_date + 1)`,
			softEngID, org, softClientID, "SDEL-"+softEngID[:8])
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'SD-01', 'SoftDelFindingNeedle88', 'published', 'critical', true, now())`,
			softFindingID, org, softEngID)
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status)
values ($1, $2, $3, $4, 'SoftDelReportNeedle88', 'internal_review')`,
			softReportID, org, softClientID, softEngID)
		f.exec(`insert into tasks (id, organisation_id, engagement_id, title, status, priority, due_at)
values ($1, $2, $3, 'SoftDelTaskNeedle88', 'todo', 'high', now() - interval '2 hours')`,
			softTaskID, org, softEngID)
		f.exec(`insert into finding_templates (id, organisation_id, stable_key, version, title, summary, technical_description, severity, remediation, superseded_at) values
($1, $3, 'tpl-search-needle', 1, 'SupersededTplNeedle88', 'old summary', 'old tech', 'medium', 'old fix', now()),
($2, $3, 'tpl-search-needle', 2, 'ActiveTplNeedle88', 'new summary', 'new tech', 'medium', 'new fix', null)`,
			supersededTplID, activeTplID, org)

		ownerActor := authz.Actor{OrganisationID: org, UserID: owner, Role: "organisation_owner", TimeZone: "UTC"}
		// Soft-delete the client; none of its engagements, reports, findings, or tasks should remain in dashboard or GlobalSearch.
		f.exec(`update clients set deleted_at = now() where id = $1`, softClientID)

		var dash dashboardData
		var softSearch, tplSearch []SearchResult
		if err := f.d.Auth.RunInOrganisation(context.Background(), ownerActor, func(ctx context.Context) error {
			var err error
			if dash, err = f.h.dashboardData(ctx, ownerActor, time.Now()); err != nil {
				return err
			}
			if softSearch, err = f.h.GlobalSearch(ctx, ownerActor, "SoftDelEngNeedle88 OR SoftDelFindingNeedle88 OR SoftDelReportNeedle88 OR SoftDelTaskNeedle88", 30); err != nil {
				return err
			}
			tplSearch, err = f.h.GlobalSearch(ctx, ownerActor, "SupersededTplNeedle88 OR ActiveTplNeedle88", 30)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if dash.Metrics.ActiveEngagements != 0 || dash.Metrics.ReportsInReview != 0 || dash.Metrics.HighRiskFindings != 0 || dash.Metrics.OverdueTasks != 0 {
			t.Fatalf("soft-deleted client metrics leaked into dashboard: %+v", dash.Metrics)
		}
		for _, rf := range dash.RecentFindings {
			if rf.ID == softFindingID {
				t.Fatalf("soft-deleted client finding leaked into dashboard RecentFindings: %+v", rf)
			}
		}
		for _, tk := range dash.AssignedTasks {
			if tk.ID == softTaskID {
				t.Fatalf("soft-deleted client task leaked into dashboard AssignedTasks: %+v", tk)
			}
		}
		if len(softSearch) != 0 {
			t.Fatalf("soft-deleted client records leaked into GlobalSearch: %+v", softSearch)
		}
		if len(tplSearch) != 1 || tplSearch[0].ID != activeTplID {
			t.Fatalf("expected only active template in GlobalSearch, got %+v", tplSearch)
		}
		resp, body := c.do("GET", "/api/app/platform/engagements/"+softEngID+"/audit", nil)
		if resp.StatusCode != 404 {
			t.Fatalf("engagementAudit for soft-deleted client => %d %s, want 404", resp.StatusCode, string(body))
		}

		// Jira and SSO settings reject control characters in credentials and identifiers.
		resp, body = c.do("POST", "/api/app/platform/save-jira-connection", map[string]any{
			"baseUrl": "https://jira.example.test", "email": "bot@example.test", "apiToken": "jira-secret\r\nheader",
		})
		if resp.StatusCode != 200 || !strings.Contains(string(body), "control characters") {
			t.Fatalf("Jira control-char rejection => %d %s", resp.StatusCode, string(body))
		}
		resp, body = c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{
			"protocol": "oidc", "issuer": "https://idp.example.test", "clientId": "cid\r\nmid",
		})
		if resp.StatusCode != 200 || !strings.Contains(string(body), "control characters") {
			t.Fatalf("SSO control-char rejection => %d %s", resp.StatusCode, string(body))
		}
	})

	t.Run("team directory and GlobalSearch exclude disabled and actively banned members", func(t *testing.T) {
		disabledUser := f.user("DisabledTeamNeedle91")
		bannedUser := f.user("BannedTeamNeedle91")
		expiredBanUser := f.user("ExpiredBanTeamNeedle91")
		f.member(org, disabledUser, "consultant")
		f.member(org, bannedUser, "consultant")
		f.member(org, expiredBanUser, "consultant")
		f.exec(`update users set disabled_at = now() where id = $1`, disabledUser)
		f.exec(`update users set banned = true, ban_expires = now() + interval '1 day' where id = $1`, bannedUser)
		f.exec(`update users set banned = true, ban_expires = now() - interval '1 hour' where id = $1`, expiredBanUser)

		resp, body := c.do("GET", "/api/app/platform/team", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"canManageUsers":true`) {
			t.Fatalf("team => %d %s", resp.StatusCode, string(body))
		}
		consID := f.user("Team Consultant Role Check")
		f.member(org, consID, "consultant")
		consClient := f.signedIn(consID)
		if consResp, consBody := consClient.do("GET", "/api/app/platform/team", nil); consResp.StatusCode != 200 || !strings.Contains(string(consBody), `"canManageUsers":false`) {
			t.Fatalf("consultant team => %d %s, want canManageUsers=false", consResp.StatusCode, string(consBody))
		}
		if strings.Contains(string(body), "DisabledTeamNeedle91") || strings.Contains(string(body), "BannedTeamNeedle91") {
			t.Fatalf("disabled or actively banned member leaked into /team: %s", string(body))
		}
		if !strings.Contains(string(body), "ExpiredBanTeamNeedle91") {
			t.Fatalf("member with expired ban missing from /team: %s", string(body))
		}

		// Settings still lists disabled/banned accounts so administrators can manage them.
		resp, body = c.do("GET", "/api/app/platform/settings", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), "DisabledTeamNeedle91") || !strings.Contains(string(body), "BannedTeamNeedle91") {
			t.Fatalf("expected disabled/banned members to remain visible in /settings: %d %s", resp.StatusCode, string(body))
		}

		ownerActor := authz.Actor{OrganisationID: org, UserID: owner, Role: "organisation_owner"}
		var found []SearchResult
		if err := f.h.d.DB.WithTenant(context.Background(), org, func(ctx context.Context) error {
			var err error
			found, err = f.h.GlobalSearch(ctx, ownerActor, "DisabledTeamNeedle91 OR BannedTeamNeedle91 OR ExpiredBanTeamNeedle91", 30)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(found) != 1 || found[0].ID != expiredBanUser {
			t.Fatalf("expected only expired-ban member in GlobalSearch person results, got %+v", found)
		}
	})

	t.Run("security state actions return HTTP 401/mfa_required, reject SAML entryPoint CRLF, and dashboard skips cancelled upcoming engagements", func(t *testing.T) {
		// Unauthenticated calls to security state actions return HTTP 401 instead of 200 action state.
		anon := &client{t: t, srv: c.srv}
		for _, path := range []string{
			"/api/app/platform/save-mfa-policy",
			"/api/app/platform/save-jira-connection",
			"/api/app/platform/test-jira-connection",
			"/api/app/platform/create-scim-token",
			"/api/app/platform/add-scim-domain",
			"/api/app/platform/verify-scim-domain",
			"/api/app/platform/remove-scim-domain",
			"/api/app/platform/save-sso-policy",
		} {
			resp, body := anon.do("POST", path, map[string]any{})
			if resp.StatusCode != 401 {
				t.Fatalf("anon POST %s => %d %s, want 401", path, resp.StatusCode, string(body))
			}
		}

		// SAML entryPoint rejects CRLF / NUL control characters.
		resp, body := c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{
			"protocol": "saml", "issuer": "https://idp.example.test", "clientId": "dd",
			"entryPoint": "https://idp.example.test/sso\r\nX-Injected: 1",
		})
		if resp.StatusCode != 200 || !strings.Contains(string(body), "control characters") {
			t.Fatalf("SAML entryPoint CRLF rejection => %d %s", resp.StatusCode, string(body))
		}

		// MFA-blocked admins receive HTTP 403 mfa_required on security state actions.
		mfaOrg := f.org("mfa-state-org")
		mfaOwner := f.user("MFA Blocked Owner")
		f.member(mfaOrg, mfaOwner, "organisation_owner")
		f.exec(`update organisations set security_policy = '{"mfaMode":"all_users_required","mfaGracePeriodDays":0}'::jsonb where id = $1`, mfaOrg)
		mfaClient := f.signedIn(mfaOwner)
		resp, body = mfaClient.do("POST", "/api/app/platform/save-sso-policy", map[string]any{"protocol": "oidc", "issuer": "https://idp.example.test", "clientId": "dd"})
		if resp.StatusCode != 403 || !strings.Contains(string(body), `"mfa_required"`) {
			t.Fatalf("MFA-blocked save-sso-policy => %d %s, want 403 mfa_required", resp.StatusCode, string(body))
		}

		// Dashboard upcoming engagements excludes cancelled and archived engagements,
		// and excludes tasks linked to soft-deleted engagements.
		dashClient := httpx.NewUUID()
		f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Dash Client')`, dashClient, org)
		tomorrow := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02")
		cancelledEng, activeUpcoming, deletedEng := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status, start_date, deleted_at) values
($1,$4,$5,'Cancelled Upcoming 99','ENG-CAN-99','Web application','cancelled',$6::date,null),
($2,$4,$5,'Active Upcoming 99','ENG-ACT-99','Web application','ready',$6::date,null),
($3,$4,$5,'Deleted Task Eng 99','ENG-DEL-99','Web application','testing',$6::date,now())`,
			cancelledEng, activeUpcoming, deletedEng, org, dashClient, tomorrow)
		deletedTaskID, activeTaskID, activeFindingID := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
		f.exec(`insert into tasks (id, organisation_id, engagement_id, assignee_id, title, status, due_at) values
($1,$2,$3,$4,'Hidden Deleted Eng Task 99','todo',now() - interval '1 day'),
($5,$2,$6,$4,'Visible Active Eng Task 99','todo',now() + interval '1 day'),
($7,$2,$6,$4,'My Late Task 99','todo',now() - interval '1 day'),
($8,$2,$6,null,'Unassigned Late Task 99','todo',now() - interval '1 day'),
($9,$2,$6,$10,'Colleague Late Task 99','todo',now() - interval '1 day')`,
			deletedTaskID, org, deletedEng, owner, activeTaskID, activeUpcoming, httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), f.user("Dashboard Colleague"))
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, author_id) values
($1,$2,$3,'DASH-099','Dashboard Context Finding','high','draft',$4)`,
			activeFindingID, org, activeUpcoming, owner)
		resp, body = c.do("GET", "/api/app/platform/dashboard", nil)
		if resp.StatusCode != 200 {
			t.Fatalf("dashboard => %d %s", resp.StatusCode, string(body))
		}
		if strings.Contains(string(body), "Cancelled Upcoming 99") || !strings.Contains(string(body), "Active Upcoming 99") {
			t.Fatalf("dashboard upcoming leaked cancelled engagement or missed active upcoming: %s", string(body))
		}
		if strings.Contains(string(body), "Hidden Deleted Eng Task 99") {
			t.Fatalf("dashboard tasks leaked task belonging to soft-deleted engagement: %s", string(body))
		}
		var dashResp dashboardData
		if err := json.Unmarshal(body, &dashResp); err != nil {
			t.Fatalf("decode dashboard: %v", err)
		}
		if !dashResp.CanCreateEngagement {
			t.Fatalf("owner dashboard canCreateEngagement = false, want true")
		}
		dashCons := f.user("Dashboard Consultant Perm Check")
		f.member(org, dashCons, "consultant")
		orgTaskCons := httpx.NewUUID()
		orgTaskOther := httpx.NewUUID()
		f.exec(`insert into tasks (id, organisation_id, engagement_id, assignee_id, title, status, due_at) values
($1,$2,null,$3,'Consultant Org Task','todo',now() - interval '1 day'),
($4,$2,null,$5,'Owner Org Task','todo',now() - interval '1 day')`,
			orgTaskCons, org, dashCons, orgTaskOther, owner)
		dashConsClient := f.signedIn(dashCons)
		consDashResp, consDashBody := dashConsClient.do("GET", "/api/app/platform/dashboard", nil)
		if consDashResp.StatusCode != 200 {
			t.Fatalf("consultant dashboard => %d %s", consDashResp.StatusCode, string(consDashBody))
		}
		var consDash dashboardData
		if err := json.Unmarshal(consDashBody, &consDash); err != nil {
			t.Fatalf("decode consultant dashboard: %v", err)
		}
		if consDash.CanCreateEngagement {
			t.Fatalf("consultant dashboard canCreateEngagement = true, want false")
		}
		if consDash.Metrics.OverdueTasks != 1 || len(consDash.AssignedTasks) != 1 || consDash.AssignedTasks[0].ID != orgTaskCons {
			t.Fatalf("consultant dashboard should include own overdue org-level task only: overdue=%d assigned=%+v", consDash.Metrics.OverdueTasks, consDash.AssignedTasks)
		}
		var sawTaskContext, sawFindingContext bool
		for _, tk := range dashResp.AssignedTasks {
			if tk.ID == activeTaskID && tk.EngagementID != nil && *tk.EngagementID == activeUpcoming && tk.EngagementName != nil && *tk.EngagementName == "Active Upcoming 99" {
				sawTaskContext = true
			}
		}
		for _, rf := range dashResp.RecentFindings {
			if rf.ID == activeFindingID && rf.EngagementName == "Active Upcoming 99" && rf.ClientName == "Dash Client" {
				sawFindingContext = true
			}
		}
		// "Your task queue" is the caller's own tasks, with late ones flagged.
		overdue := map[string]bool{}
		for _, tk := range dashResp.AssignedTasks {
			overdue[tk.Title] = tk.Overdue
		}
		_, sawUnassigned := overdue["Unassigned Late Task 99"]
		_, sawColleague := overdue["Colleague Late Task 99"]
		if !overdue["My Late Task 99"] || overdue["Visible Active Eng Task 99"] || sawUnassigned || sawColleague {
			t.Fatalf("task queue = %+v", dashResp.AssignedTasks)
		}
		if !sawTaskContext || !sawFindingContext {
			t.Fatalf("expected engagement context on dashboard tasks and findings: tasks=%+v findings=%+v", dashResp.AssignedTasks, dashResp.RecentFindings)
		}

		// Platform acceptInvitation refuses disabled invitees and sets active-org cookie on accept.
		invOrg := f.org("Invite Cookie Org")
		invOwner := f.user("Invite Cookie Owner")
		f.member(invOrg, invOwner, "organisation_owner")
		disabledInvitee := f.user("Disabled Platform Invitee")
		var disabledInviteeEmail string
		if err := f.pool.QueryRow(context.Background(), `select email from users where id = $1`, disabledInvitee).Scan(&disabledInviteeEmail); err != nil {
			t.Fatal(err)
		}
		tokDisabled := "platform-disabled-invite-token-12345"
		f.exec(`insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at) values ($1, $2, 'consultant', $3, $4, now() + interval '1 day')`,
			invOrg, disabledInviteeEmail, hashOf(tokDisabled), invOwner)
		f.exec(`update users set disabled_at = now() where id = $1`, disabledInvitee)
		if _, err := f.h.AcceptSecureInvitation(context.Background(), disabledInvitee, disabledInviteeEmail, tokDisabled); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("expected disabled invitee refusal, got %v", err)
		}
		activeInvitee := f.user("Active Platform Invitee")
		var activeInviteeEmail string
		if err := f.pool.QueryRow(context.Background(), `select email from users where id = $1`, activeInvitee).Scan(&activeInviteeEmail); err != nil {
			t.Fatal(err)
		}
		tokActive := "platform-active-invite-token-123456"
		f.exec(`insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at) values ($1, $2, 'consultant', $3, $4, now() + interval '1 day')`,
			invOrg, activeInviteeEmail, hashOf(tokActive), invOwner)
		invClient := f.signedIn(activeInvitee)
		resp, body = invClient.do("POST", "/api/app/platform/invitations/"+tokActive+"/accept", nil)
		if resp.StatusCode != 200 {
			t.Fatalf("platform accept invitation => %d %s", resp.StatusCode, string(body))
		}
		hasCookie := false
		for _, sc := range resp.Header.Values("Set-Cookie") {
			if strings.HasPrefix(sc, authz.ActiveOrganisationCookie+"="+invOrg+";") {
				hasCookie = true
				break
			}
		}
		if !hasCookie {
			t.Fatalf("expected %s=%s Set-Cookie on platform acceptInvitation, got %v", authz.ActiveOrganisationCookie, invOrg, resp.Header.Values("Set-Cookie"))
		}
	})

	t.Run("client GlobalSearch uses issued report title and status, hiding redacted or draft revision titles", func(t *testing.T) {
		clientUser := f.user("Platform Search Report Client")
		f.member(org, clientUser, "client_user")
		clientID := httpx.NewUUID()
		contactID := httpx.NewUUID()
		engID := httpx.NewUUID()
		tplID := httpx.NewUUID()
		reportID := httpx.NewUUID()
		v1ID := httpx.NewUUID()
		v2ID := httpx.NewUUID()
		f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Search Report Co')`, clientID, org)
		f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values ($1, $2, $3, $4, 'Client Contact', $5)`,
			contactID, org, clientID, clientUser, "sr-contact-"+clientUser+"@test.invalid")
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Search Report Eng', $4, 'Web', 'testing')`,
			engID, org, clientID, "SR-"+engID[:8])
		f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level) values ($1, $2, $3, 'standard')`,
			org, engID, contactID)
		f.exec(`insert into report_templates (id, organisation_id, name, definition) values ($1, $2, 'SR Tpl', '{}'::jsonb)`, tplID, org)
		// Publish v1 with a redacted/issued title, then start an unpublished draft v2 that renames reports.title.
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, template_id, title, status, current_version, created_by)
values ($1, $2, $3, $4, $5, 'SecretDraftTitle97', 'draft', 2, $6)`, reportID, org, clientID, engID, tplID, owner)
		f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, immutable, client_visible, published_at, created_by)
values ($1, $2, $3, 1, 'superseded', '{"title":"IssuedRedactedTitle97"}'::jsonb, true, true, now(), $4)`, v1ID, org, reportID, owner)
		f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, immutable, client_visible, created_by)
values ($1, $2, $3, 2, 'draft', '{"title":"SecretDraftTitle97"}'::jsonb, false, false, $4)`, v2ID, org, reportID, owner)

		clientActor := authz.Actor{OrganisationID: org, UserID: clientUser, Role: "client_user", TimeZone: "UTC"}
		var draftHits, issuedHits []SearchResult
		if err := f.d.Auth.RunInOrganisation(context.Background(), clientActor, func(ctx context.Context) error {
			var err error
			if draftHits, err = f.h.GlobalSearch(ctx, clientActor, "SecretDraftTitle97", 30); err != nil {
				return err
			}
			issuedHits, err = f.h.GlobalSearch(ctx, clientActor, "IssuedRedactedTitle97", 30)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(draftHits) != 0 {
			t.Fatalf("draft/unredacted report title leaked into client GlobalSearch: %+v", draftHits)
		}
		if len(issuedHits) != 1 || issuedHits[0].ID != v1ID || issuedHits[0].Title == nil || *issuedHits[0].Title != "IssuedRedactedTitle97" || issuedHits[0].Subtitle == nil || *issuedHits[0].Subtitle != "published" {
			t.Fatalf("expected issued report hit with published subtitle, got %+v", issuedHits)
		}

		// Client scope search must only match the latest approved scope_version.
		sv1, sv2 := httpx.NewUUID(), httpx.NewUUID()
		f.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, approved_at, created_by) values
($1, $3, $4, 1, 'approved', now() - interval '1 hour', $5),
($2, $3, $4, 2, 'approved', now(), $5)`, sv1, sv2, org, engID, owner)
		f.exec(`insert into scope_items (id, organisation_id, engagement_id, scope_version_id, type, name, value, scope_status) values
($1, $3, $4, $5, 'domain', 'SupersededScopeNeedle97', 'old.example.invalid', 'in_scope'),
($2, $3, $4, $6, 'domain', 'CurrentScopeNeedle97', 'new.example.invalid', 'in_scope')`,
			httpx.NewUUID(), httpx.NewUUID(), org, engID, sv1, sv2)
		var oldScopeHits, curScopeHits []SearchResult
		if err := f.d.Auth.RunInOrganisation(context.Background(), clientActor, func(ctx context.Context) error {
			var err error
			if oldScopeHits, err = f.h.GlobalSearch(ctx, clientActor, "SupersededScopeNeedle97", 30); err != nil {
				return err
			}
			curScopeHits, err = f.h.GlobalSearch(ctx, clientActor, "CurrentScopeNeedle97", 30)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(oldScopeHits) != 0 {
			t.Fatalf("superseded approved scope item leaked into platform client GlobalSearch: %+v", oldScopeHits)
		}
		if len(curScopeHits) != 1 || curScopeHits[0].Type != "scope" {
			t.Fatalf("expected latest approved scope item in platform client GlobalSearch, got %+v", curScopeHits)
		}
	})

	t.Run("UpdateOrganisationMemberRole cascades to engagement_members and personal api_keys", func(t *testing.T) {
		tester := f.user("Platform Role Cascade Tester")
		f.member(org, tester, "consultant")
		clientID := httpx.NewUUID()
		engID := httpx.NewUUID()
		keyID := httpx.NewUUID()
		f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Cascade Client')`, clientID, org)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Cascade Eng', $4, 'Web', 'testing')`,
			engID, org, clientID, "CSC-"+engID[:8])
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, org, engID, tester)
		f.exec(`insert into api_keys (id, organisation_id, kind, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'personal', $3, $3, 'Cascade PAT', 'dd_pat_csc', $4, array['findings:write'])`, keyID, org, tester, strings.Repeat("c", 64))

		actor := SecurityActor{OrganisationID: org, UserID: owner}
		if err := f.h.UpdateOrganisationMemberRole(context.Background(), actor, tester, "read_only"); err != nil {
			t.Fatal(err)
		}
		var engRole string
		var engDeleted, keyRevoked bool
		if err := f.pool.QueryRow(context.Background(), `select role::text, deleted_at is not null from engagement_members where organisation_id = $1 and engagement_id = $2 and user_id = $3`, org, engID, tester).Scan(&engRole, &engDeleted); err != nil {
			t.Fatal(err)
		}
		if engRole != "read_only" || engDeleted {
			t.Fatalf("after read_only demotion: engagement role=%q deleted=%v, want read_only/false", engRole, engDeleted)
		}
		if err := f.h.UpdateOrganisationMemberRole(context.Background(), actor, tester, "client_user"); err != nil {
			t.Fatal(err)
		}
		if err := f.pool.QueryRow(context.Background(), `select deleted_at is not null from engagement_members where organisation_id = $1 and engagement_id = $2 and user_id = $3`, org, engID, tester).Scan(&engDeleted); err != nil {
			t.Fatal(err)
		}
		if err := f.pool.QueryRow(context.Background(), `select revoked_at is not null from api_keys where id = $1`, keyID).Scan(&keyRevoked); err != nil {
			t.Fatal(err)
		}
		if !engDeleted || !keyRevoked {
			t.Fatalf("after client_user conversion: engDeleted=%v keyRevoked=%v, want true/true", engDeleted, keyRevoked)
		}
	})
}

func chiRouter() chi.Router { return chi.NewRouter() }
