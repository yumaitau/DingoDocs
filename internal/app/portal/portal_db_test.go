package portal

// Port of src/server/services/client-portal.integration.test.ts. Runs only
// with TEST_DATABASE_URL (a migrated, disposable *_e2e database). Service
// calls run inside Auth.RunInOrganisation exactly like the HTTP handlers,
// so tenant RLS is exercised.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

type fixture struct {
	t        *testing.T
	ctx      context.Context
	d        *app.Deps
	svc      *Service
	recorder *events.Recorder
	ids      map[string]string
	client   authz.Actor
	tester   authz.Actor
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// fakeReports implements app.Reports.CreateRevision with the
// createReportRevision side effects the portal test relies on (supersede the
// current version, insert a draft revision). The real port is reports'.
type fakeReports struct{ d *app.Deps }

func (f fakeReports) CreateRevision(ctx context.Context, a authz.Actor, reportID string) (string, error) {
	var id string
	err := f.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := f.d.DB.Q(ctx)
		var current int
		if err := q.QueryRow(ctx, `select current_version from reports where id = $1 for update`, reportID).Scan(&current); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update report_versions set status = 'superseded' where report_id = $1 and version = $2`, reportID, current); err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `insert into report_versions (organisation_id, report_id, version, status, content, created_by)
select organisation_id, id, current_version + 1, 'draft', '{}'::jsonb, $2 from reports where id = $1 returning id`, reportID, a.UserID).Scan(&id); err != nil {
			return err
		}
		_, err := q.Exec(ctx, `update reports set current_version = current_version + 1, status = 'draft', updated_at = now() where id = $1`, reportID)
		return err
	})
	return id, err
}

func (fakeReports) RenderClientVersion(context.Context, string, []byte, string) ([]byte, string, error) {
	return []byte("<html>rendered</html>"), "text/html; charset=utf-8", nil
}

func setup(t *testing.T) *fixture {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	checker := &authz.Checker{DB: database}
	recorder := &events.Recorder{}
	d := &app.Deps{
		DB: database, Checker: checker, Auth: &authz.Resolver{DB: database, Checker: checker},
		Audit: &audit.Logger{DB: database}, Events: recorder, Services: &app.Services{},
	}
	d.Services.SetReports(fakeReports{d})
	f := &fixture{t: t, ctx: ctx, d: d, svc: &Service{D: d}, recorder: recorder, ids: map[string]string{}}
	for _, k := range []string{"orgA", "orgB", "clientUser", "tester", "outsider", "clientA", "clientB", "clientOtherOrg",
		"engagementA", "engagementB", "engagementOtherOrg", "contactA", "contactB", "scopeApproved", "scopeDraft",
		"findingVisible", "findingHidden", "findingDraft", "evidenceVisible", "evidenceInternal", "evidenceRestricted",
		"reportTemplate", "reportReview", "reportReviewVersion", "reportPublished", "reportPublishedVersion",
		"reportInternal", "reportInternalVersion"} {
		f.ids[k] = newID()
	}
	f.client = authz.Actor{OrganisationID: f.ids["orgA"], UserID: f.ids["clientUser"], Role: "client_user", TimeZone: "UTC"}
	f.tester = authz.Actor{OrganisationID: f.ids["orgA"], UserID: f.ids["tester"], Role: "engagement_manager", TimeZone: "UTC"}
	f.seed()
	t.Cleanup(func() {
		f.cleanup()
		pool.Close()
	})
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.d.DB.System().Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatalf("%v\n%s", err, sql)
	}
}

func (f *fixture) evidenceRow(id, filename, classification string, extra string) {
	f.t.Helper()
	sha := strings.ReplaceAll(id, "-", "")
	sha = (sha + strings.Repeat("0", 64))[:64]
	restrictions := "{}"
	scan := "clean"
	switch extra {
	case "named":
		restrictions = `{"userIds":["` + f.ids["tester"] + `"]}`
	case "own":
		restrictions = `{"userIds":["` + f.ids["clientUser"] + `"]}`
	case "pending", "infected":
		scan = extra
	}
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key,
media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status, restrictions)
values ($1, $2, $3, $4, $5, 'local', $6, 'text/plain', 10, $7, $8, $9, $10, $11::jsonb)`,
		id, f.ids["orgA"], f.ids["clientA"], f.ids["engagementA"], filename, f.ids["orgA"]+"/"+f.ids["engagementA"]+"/"+id,
		sha, f.ids["tester"], classification, scan, restrictions)
}

func (f *fixture) seed() {
	ids := f.ids
	for _, u := range [][2]string{{ids["clientUser"], "Portal Client"}, {ids["tester"], "Retest Consultant"}, {ids["outsider"], "Other Tenant User"}} {
		f.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, u[0], u[1], u[0]+"@test.invalid")
	}
	f.exec(`insert into organisations (id, slug, name) values ($1, $2, 'Portal Tenant'), ($3, $4, 'Other Tenant')`,
		ids["orgA"], "portal-"+ids["orgA"], ids["orgB"], "portal-"+ids["orgB"])
	f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'client_user'), ($1, $3, 'engagement_manager'), ($4, $5, 'client_user')`,
		ids["orgA"], ids["clientUser"], ids["tester"], ids["orgB"], ids["outsider"])
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Authorised Client'), ($3, $2, 'Sibling Client'), ($4, $5, 'Other Organisation Client')`,
		ids["clientA"], ids["orgA"], ids["clientB"], ids["clientOtherOrg"], ids["orgB"])
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values
($1, $2, $3, 'Authorised assessment', $4, 'Web application'),
($5, $2, $6, 'Sibling client assessment', $7, 'Cloud'),
($8, $9, $10, 'Other organisation assessment', $11, 'API')`,
		ids["engagementA"], ids["orgA"], ids["clientA"], "CPA-"+ids["engagementA"][:8],
		ids["engagementB"], ids["clientB"], "CPB-"+ids["engagementB"][:8],
		ids["engagementOtherOrg"], ids["orgB"], ids["clientOtherOrg"], "CPO-"+ids["engagementOtherOrg"][:8])
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'engagement_manager')`,
		ids["orgA"], ids["engagementA"], ids["tester"])
	f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values
($1, $2, $3, $4, 'Portal Client', $5), ($6, $2, $7, $8, 'Sibling Client User', $9)`,
		ids["contactA"], ids["orgA"], ids["clientA"], ids["clientUser"], ids["clientUser"]+"@test.invalid",
		ids["contactB"], ids["clientB"], ids["outsider"], ids["outsider"]+"@test.invalid")
	f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id) values ($1, $2, $3)`, ids["orgA"], ids["engagementA"], ids["contactA"])
	f.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, approved_by, approved_at, created_by) values
($1, $2, $3, 1, 'approved', $4, now(), $4), ($5, $2, $3, 2, 'draft', null, null, $4)`,
		ids["scopeApproved"], ids["orgA"], ids["engagementA"], ids["tester"], ids["scopeDraft"])
	f.exec(`insert into scope_items (organisation_id, engagement_id, scope_version_id, name, type, value) values
($1, $2, $3, 'Published target', 'application', 'portal.example.test'),
($1, $2, $4, 'Draft secret target', 'host', 'internal-only.example.test')`,
		ids["orgA"], ids["engagementA"], ids["scopeApproved"], ids["scopeDraft"])
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, executive_summary, technical_detail, remediation, author_id, client_visible, published_at)
values ($1, $2, $3, 'F-001', 'Published portal finding', 'published', 'high', 'A client-safe summary.', 'Internal exploit detail must not be selected.', 'Apply object-level authorisation.', $4, true, now())`,
		ids["findingVisible"], ids["orgA"], ids["engagementA"], ids["tester"])
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at) values
($1, $2, $3, 'F-002', 'Published but withheld finding', 'published', 'critical', false, now()),
($4, $2, $3, 'F-003', 'Draft accidentally flagged visible', 'draft', 'medium', true, null)`,
		ids["findingHidden"], ids["orgA"], ids["engagementA"], ids["findingDraft"])
	f.evidenceRow(ids["evidenceVisible"], "shared.txt", "client_visible", "")
	f.evidenceRow(ids["evidenceInternal"], "internal.txt", "internal", "")
	f.evidenceRow(ids["evidenceRestricted"], "restricted.txt", "restricted", "")
	f.exec(`insert into comments (organisation_id, target_type, target_id, body, visibility, author_id) values
($1, 'finding', $2, 'Safe client comment', 'client', $3), ($1, 'finding', $2, 'Internal QA comment', 'team', $4)`,
		ids["orgA"], ids["findingVisible"], ids["clientUser"], ids["tester"])
	f.exec(`insert into report_templates (id, organisation_id, client_id, name, definition, created_by) values ($1, $2, $3, 'Portal report template', $4::jsonb, $5)`,
		ids["reportTemplate"], ids["orgA"], ids["clientA"], `{"sections":[{"id":"findings","type":"findings","title":"Findings"}],"reusableContent":{},"variables":{},"branding":{"primaryColour":"#174b6b","accentColour":"#d59b2d"},"typography":{"bodyFont":"Arial","headingFont":"Arial","bodySize":11},"header":{},"footer":{"showPageNumbers":true},"classification":"Confidential"}`, ids["tester"])
	f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, template_id, template_version, title, status, current_version, created_by) values
($1, $4, $5, $6, $7, 1, 'Client review draft', 'client_review', 1, $8),
($2, $4, $5, $6, $7, 1, 'Published report', 'published', 1, $8),
($3, $4, $5, $6, $7, 1, 'Internal report', 'internal_review', 1, $8)`,
		ids["reportReview"], ids["reportPublished"], ids["reportInternal"], ids["orgA"], ids["clientA"], ids["engagementA"], ids["reportTemplate"], ids["tester"])
	f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, immutable, client_visible, published_at, created_by) values
($1, $4, $5, 1, 'client_review', '{"classification":"client review"}', false, true, null, $8),
($2, $4, $6, 1, 'published', '{"classification":"published"}', true, true, now(), $8),
($3, $4, $7, 1, 'internal_review', '{"secret":"internal QA"}', false, false, null, $8)`,
		ids["reportReviewVersion"], ids["reportPublishedVersion"], ids["reportInternalVersion"], ids["orgA"],
		ids["reportReview"], ids["reportPublished"], ids["reportInternal"], ids["tester"])
}

func (f *fixture) cleanup() {
	ctx := f.ctx
	orgs := []string{f.ids["orgA"], f.ids["orgB"]}
	must := func(err error) {
		if err != nil {
			f.t.Errorf("cleanup: %v", err)
		}
	}
	tx, err := f.d.DB.Pool.Begin(ctx)
	must(err)
	if err == nil {
		_, err = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
		must(err)
		_, err = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1::uuid[])`, orgs)
		must(err)
		_, err = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
		must(err)
		must(tx.Commit(ctx))
	}
	_, err = f.d.DB.System().Exec(ctx, `delete from organisations where id = any($1::uuid[])`, orgs)
	must(err)
	_, err = f.d.DB.System().Exec(ctx, `delete from users where id = any($1::uuid[])`, []string{f.ids["clientUser"], f.ids["tester"], f.ids["outsider"]})
	must(err)
}

func (f *fixture) in(a authz.Actor, fn func(ctx context.Context) error) error {
	return f.d.Auth.RunInOrganisation(f.ctx, a, fn)
}

func (f *fixture) portal(a authz.Actor, engagementID string) (*EngagementData, error) {
	var out *EngagementData
	err := f.in(a, func(ctx context.Context) error {
		var err error
		out, err = f.svc.GetEngagement(ctx, actorOf(a), engagementID)
		return err
	})
	return out, err
}

func (f *fixture) mustPortal(a authz.Actor, engagementID string) *EngagementData {
	f.t.Helper()
	p, err := f.portal(a, engagementID)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func requireName(t *testing.T, err error, name string) {
	t.Helper()
	var e *apperr.Error
	if !errors.As(err, &e) || e.Name != name {
		t.Fatalf("expected %s, got %#v", name, err)
	}
}

func TestPortalLifecycle(t *testing.T) {
	f := setup(t)
	ids := f.ids
	var attemptID string

	t.Run("returns only explicitly authorised and published client-safe records", func(t *testing.T) {
		var list []authz.PortalGrant
		if err := f.in(f.client, func(ctx context.Context) (err error) {
			list, err = f.svc.ListEngagements(ctx, actorOf(f.client))
			return
		}); err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].ID != ids["engagementA"] {
			t.Fatalf("list = %+v", list)
		}
		p := f.mustPortal(f.client, ids["engagementA"])
		if len(p.Scope) != 1 || p.Scope[0].Value != "portal.example.test" {
			t.Fatalf("scope = %+v", p.Scope)
		}
		if len(p.Findings) != 1 || p.Findings[0].ID != ids["findingVisible"] {
			t.Fatalf("findings = %+v", p.Findings)
		}
		raw, _ := json.Marshal(p.Findings[0])
		if strings.Contains(string(raw), "technicalDetail") {
			t.Fatal("technicalDetail leaked")
		}
		if len(p.Evidence) != 1 || p.Evidence[0].ID != ids["evidenceVisible"] {
			t.Fatalf("evidence = %+v", p.Evidence)
		}
		if len(p.Comments) != 1 || p.Comments[0].Body != "Safe client comment" {
			t.Fatalf("comments = %+v", p.Comments)
		}
		var reportIDs []string
		for _, r := range p.Reports {
			reportIDs = append(reportIDs, r.ID)
		}
		if !slices.Contains(reportIDs, ids["reportReview"]) || !slices.Contains(reportIDs, ids["reportPublished"]) || slices.Contains(reportIDs, ids["reportInternal"]) {
			t.Fatalf("reports = %v", reportIDs)
		}
	})

	t.Run("withdraws all portal reads when the parent report is archived", func(t *testing.T) {
		// TS ran applyRetention (platform) which archives the report; the
		// portal-side contract is that an archived parent report disappears.
		// TODO(platform): run the Go retention job here once it exists.
		f.exec(`update reports set status = 'archived' where id = $1`, ids["reportPublished"])
		defer f.exec(`update reports set status = 'published', retain_until = null where id = $1`, ids["reportPublished"])
		p := f.mustPortal(f.client, ids["engagementA"])
		for _, r := range p.Reports {
			if r.ID == ids["reportPublished"] {
				t.Fatal("archived report still listed")
			}
		}
		err := f.in(f.client, func(ctx context.Context) error {
			_, err := f.svc.GetReportVersion(ctx, actorOf(f.client), ids["reportPublishedVersion"])
			return err
		})
		requireName(t, err, "PortalNotFoundError")
		var results []SearchResult
		if err := f.in(f.client, func(ctx context.Context) (err error) {
			results, err = f.svc.ClientSearch(ctx, actorOf(f.client), "Published report")
			return
		}); err != nil {
			t.Fatal(err)
		}
		for _, r := range results {
			if r.ID == ids["reportPublishedVersion"] {
				t.Fatal("archived report version found by search")
			}
		}
	})

	t.Run("uses the same not-found response for random, cross-client, and cross-organisation identifiers", func(t *testing.T) {
		for _, id := range []string{newID(), ids["engagementB"], ids["engagementOtherOrg"]} {
			_, err := f.portal(f.client, id)
			requireName(t, err, "PortalNotFoundError")
			if err.Error() != "The requested portal resource was not found" {
				t.Fatal(err)
			}
		}
		err := f.in(f.client, func(ctx context.Context) error {
			_, _, err := f.svc.SubmitRemediation(ctx, audit.RequestMeta{}, actorOf(f.client), RemediationInput{FindingID: ids["findingHidden"], Status: "in_progress"})
			return err
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.client, func(ctx context.Context) error {
			_, err := f.svc.GetReportVersion(ctx, actorOf(f.client), ids["reportInternalVersion"])
			return err
		})
		requireName(t, err, "PortalNotFoundError")
	})

	t.Run("rejects client-owned API keys at the shared REST authentication boundary", func(t *testing.T) {
		token := "dd_pat_" + strings.ReplaceAll(newID()+newID(), "-", "")
		keyID := newID()
		f.exec(`insert into api_keys (id, organisation_id, name, kind, user_id, key_prefix, key_hash, scopes, created_by, expires_at)
values ($1, $2, 'Client key must not bypass portal policy', 'personal', $3, $4, $5, $6, $3, now() + interval '1 day')`,
			keyID, ids["orgA"], ids["clientUser"], token[:12], authz.TokenHash(token), []string{"findings:read"})
		defer f.exec(`delete from api_keys where id = $1`, keyID)
		req := httptest.NewRequest("GET", "https://dingodocs.test/api/v1/findings", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		_, err := authz.AuthenticateAPIKey(f.ctx, f.d.DB, req, "findings:read")
		var e *apperr.Error
		if !errors.As(err, &e) || e.Status != 403 || e.Code != "client_portal_required" {
			t.Fatalf("err = %#v", err)
		}
	})

	t.Run("enforces read-only grants across every portal mutation", func(t *testing.T) {
		f.exec(`update engagement_contacts set access_level = 'read_only' where contact_id = $1`, ids["contactA"])
		defer f.exec(`update engagement_contacts set access_level = 'standard' where contact_id = $1`, ids["contactA"])
		if len(f.mustPortal(f.client, ids["engagementA"]).Findings) == 0 {
			t.Fatal("read-only grant must still read findings")
		}
		ca := actorOf(f.client)
		ops := []func(ctx context.Context) error{
			func(ctx context.Context) error {
				_, _, err := f.svc.AddComment(ctx, ca, CommentInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "forbidden"})
				return err
			},
			func(ctx context.Context) error {
				_, _, err := f.svc.AddComment(ctx, ca, CommentInput{TargetType: "report", TargetID: ids["reportReview"], Body: "forbidden"})
				return err
			},
			func(ctx context.Context) error {
				_, _, err := f.svc.SubmitRemediation(ctx, audit.RequestMeta{}, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "risk_accepted"})
				return err
			},
			func(ctx context.Context) error {
				_, _, err := f.svc.RequestRetest(ctx, audit.RequestMeta{}, ca, ids["findingVisible"], "")
				return err
			},
			func(ctx context.Context) error {
				_, err := f.svc.ApproveReport(ctx, audit.RequestMeta{}, ca, ids["reportReview"], ApproveExpected{EngagementID: ids["engagementA"], VersionID: ids["reportReviewVersion"], Revision: "initial"})
				return err
			},
		}
		for i, op := range ops {
			err := f.in(f.client, op)
			if !isPortalNotFound(err) {
				t.Fatalf("op %d: %v", i, err)
			}
		}
		// The evidence upload/annotation half of this TS case belongs to the
		// findings Evidence port. TODO(findings).
	})

	t.Run("revokes portal grants and restores them", func(t *testing.T) {
		// TS checked evidence access through getEvidenceForAccess (findings);
		// the portal-side behaviour is that revoking the grant removes every
		// portal read, then grantPortalAccess restores it.
		var grantID string
		if err := f.d.DB.System().QueryRow(f.ctx, `select id from engagement_contacts where contact_id = $1`, ids["contactA"]).Scan(&grantID); err != nil {
			t.Fatal(err)
		}
		if err := f.in(f.tester, func(ctx context.Context) error {
			_, err := f.svc.RevokeAccess(ctx, actorOf(f.tester), ids["engagementA"], grantID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		_, err := f.portal(f.client, ids["engagementA"])
		requireName(t, err, "PortalNotFoundError")
		if err := f.in(f.tester, func(ctx context.Context) error {
			_, err := f.svc.GrantAccess(ctx, actorOf(f.tester), ids["engagementA"], ids["contactA"], "standard")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(f.mustPortal(f.client, ids["engagementA"]).Evidence) == 0 {
			t.Fatal("grant restore failed")
		}
		var actions []string
		rows, _ := f.d.DB.System().Query(f.ctx, `select action from audit_events where organisation_id = $1 and action like 'portal.access_%' order by created_at`, ids["orgA"])
		for rows.Next() {
			var a string
			_ = rows.Scan(&a)
			actions = append(actions, a)
		}
		rows.Close()
		if !slices.Equal(actions, []string{"portal.access_revoked", "portal.access_granted"}) {
			t.Fatalf("audit = %v", actions)
		}
	})

	t.Run("records client comments, explicit remediation states, report approval, and immutable retest requests", func(t *testing.T) {
		ca := actorOf(f.client)
		f.recorder.Events = nil
		err := f.in(f.client, func(ctx context.Context) error {
			if _, evs, err := f.svc.AddComment(ctx, ca, CommentInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "Deployment is complete."}); err != nil {
				return err
			} else if len(evs) != 1 || evs[0].EventType != "comment.created" || evs[0].Title != "Comment on F-001" {
				t.Fatalf("events = %+v", evs)
			}
			if _, _, err := f.svc.SubmitRemediation(ctx, audit.RequestMeta{}, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "partially_remediated", Owner: "Security Engineering", Note: "Primary endpoint fixed; legacy endpoint remains."}); err != nil {
				return err
			}
			_, evs, err := f.svc.SubmitRemediation(ctx, audit.RequestMeta{}, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "remediated", Owner: "Security Engineering", Note: "Legacy endpoint removed."})
			if err == nil && (len(evs) != 1 || evs[0].EventType != "remediation.submitted") {
				t.Fatalf("events = %+v", evs)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		var attempt RetestAttempt
		if err := f.in(f.client, func(ctx context.Context) (err error) {
			attempt, _, err = f.svc.RequestRetest(ctx, audit.RequestMeta{}, ca, ids["findingVisible"], "Please verify both endpoints.")
			return
		}); err != nil {
			t.Fatal(err)
		}
		attemptID = attempt.ID
		var remediation, original map[string]any
		_ = json.Unmarshal(attempt.RemediationSnapshot, &remediation)
		_ = json.Unmarshal(attempt.OriginalSnapshot, &original)
		if attempt.OriginalFindingVersion != 1 || remediation["status"] != "remediated" {
			t.Fatalf("attempt = %+v %v", attempt, remediation)
		}
		if original["id"] != ids["findingVisible"] || original["title"] != "Published portal finding" || original["version"] != float64(1) {
			t.Fatalf("original snapshot = %v", original)
		}
		for _, stale := range []ApproveExpected{
			{EngagementID: ids["engagementA"], VersionID: newID(), Revision: "initial"},
			{EngagementID: ids["engagementA"], VersionID: ids["reportReviewVersion"], Revision: newID()},
		} {
			err := f.in(f.client, func(ctx context.Context) error {
				_, err := f.svc.ApproveReport(ctx, audit.RequestMeta{}, ca, ids["reportReview"], stale)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "Report changed") {
				t.Fatalf("stale approval err = %v", err)
			}
		}
		var approved ApprovedVersion
		if err := f.in(f.client, func(ctx context.Context) (err error) {
			approved, err = f.svc.ApproveReport(ctx, audit.RequestMeta{}, ca, ids["reportReview"], ApproveExpected{EngagementID: ids["engagementA"], VersionID: ids["reportReviewVersion"], Revision: "initial"})
			return
		}); err != nil {
			t.Fatal(err)
		}
		if approved.Status != "approved" || approved.ClientApprovedBy == nil || *approved.ClientApprovedBy != ids["clientUser"] {
			t.Fatalf("approved = %+v", approved)
		}
		var decision string
		if err := f.d.DB.System().QueryRow(f.ctx, `select decision from report_reviews where report_version_id = $1`, ids["reportReviewVersion"]).Scan(&decision); err != nil || decision != "client_approved" {
			t.Fatalf("decision %q %v", decision, err)
		}
		var status, retest string
		_ = f.d.DB.System().QueryRow(f.ctx, `select status::text, retest_status from findings where id = $1`, ids["findingVisible"]).Scan(&status, &retest)
		if status != "ready_for_retest" || retest != "requested_by_client" {
			t.Fatalf("finding %s %s", status, retest)
		}
	})

	t.Run("schedules, assigns, evidences, compares, completes, and revises the published report without rewriting history", func(t *testing.T) {
		if attemptID == "" {
			t.Skip("depends on previous case")
		}
		ta := actorOf(f.tester)
		err := f.in(f.tester, func(ctx context.Context) error {
			if _, _, err := f.svc.ScheduleRetest(ctx, ta, ScheduleInput{AttemptID: attemptID, AssignedTo: ids["tester"], ScheduledFor: time.Date(2026, 8, 1, 1, 0, 0, 0, time.UTC)}); err != nil {
				return err
			}
			if _, err := f.svc.AddRetestNote(ctx, ta, attemptID, "Use the regression account.", "internal"); err != nil {
				return err
			}
			if _, err := f.svc.AddRetestNote(ctx, ta, attemptID, "Retest is scheduled.", "client"); err != nil {
				return err
			}
			return f.svc.AttachRetestEvidence(ctx, ta, attemptID, ids["evidenceInternal"])
		})
		if err != nil {
			t.Fatal(err)
		}
		var completed InternalRetest
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			completed, _, err = f.svc.CompleteRetest(ctx, f.tester, CompleteInput{AttemptID: attemptID, Outcome: "partially_remediated",
				Notes: "The legacy path is fixed; one alternate path remains.", Comparison: map[string]any{"original": "Both paths vulnerable", "current": "One alternate path remains"}})
			return
		}); err != nil {
			t.Fatal(err)
		}
		if completed.Attempt.Status != "completed" || completed.Attempt.Outcome == nil || *completed.Attempt.Outcome != "partially_remediated" || completed.Attempt.OriginalFindingVersion != 1 {
			t.Fatalf("attempt = %+v", completed.Attempt)
		}
		if completed.Attempt.UpdatedReportVersionID == nil {
			t.Fatal("no report revision recorded")
		}
		if completed.Finding.Status != "retested" || completed.Finding.Version != 2 {
			t.Fatalf("finding = %+v", completed.Finding)
		}
		var ver int
		var status string
		var immutable, visible bool
		_ = f.d.DB.System().QueryRow(f.ctx, `select version, status::text, immutable, client_visible from report_versions where id = $1`, ids["reportPublishedVersion"]).Scan(&ver, &status, &immutable, &visible)
		if ver != 1 || status != "superseded" || !immutable || !visible {
			t.Fatalf("original version %d %s %v %v", ver, status, immutable, visible)
		}
		_ = f.d.DB.System().QueryRow(f.ctx, `select version, status::text, client_visible from report_versions where id = $1`, *completed.Attempt.UpdatedReportVersionID).Scan(&ver, &status, &visible)
		if ver != 2 || status != "draft" || visible {
			t.Fatalf("revision %d %s %v", ver, status, visible)
		}
		var snapshot map[string]any
		var raw []byte
		_ = f.d.DB.System().QueryRow(f.ctx, `select snapshot from finding_versions where finding_id = $1 and version = 2`, ids["findingVisible"]).Scan(&raw)
		_ = json.Unmarshal(raw, &snapshot)
		if snapshot["status"] != "retested" || snapshot["retestStatus"] != "partially_remediated" || snapshot["version"] != float64(2) {
			t.Fatalf("snapshot = %v", snapshot)
		}
		p := f.mustPortal(f.client, ids["engagementA"])
		var bodies []string
		for _, n := range p.RetestNotes {
			bodies = append(bodies, n.Body)
		}
		if !slices.Equal(bodies, []string{"Retest is scheduled."}) {
			t.Fatalf("client notes = %v", bodies)
		}
	})

	t.Run("refuses to complete a finished retest, reopen a closed finding, or assign a client", func(t *testing.T) {
		if attemptID == "" {
			t.Skip("depends on previous case")
		}
		ta := actorOf(f.tester)
		err := f.in(f.tester, func(ctx context.Context) error {
			_, _, err := f.svc.CompleteRetest(ctx, f.tester, CompleteInput{AttemptID: attemptID, Outcome: "fixed"})
			return err
		})
		requireName(t, err, "WorkspaceTransitionError")
		err = f.in(f.tester, func(ctx context.Context) error {
			_, _, err := f.svc.ScheduleRetest(ctx, ta, ScheduleInput{AttemptID: attemptID, AssignedTo: ids["tester"], ScheduledFor: time.Now()})
			return err
		})
		requireName(t, err, "WorkspaceTransitionError")

		closedID := newID()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'F-CLOSED', 'Closed finding', 'closed', 'low', true, now())`, closedID, ids["orgA"], ids["engagementA"])
		var closedAttempt string
		_ = f.d.DB.System().QueryRow(f.ctx, `insert into retest_attempts (organisation_id, finding_id, requested_by) values ($1, $2, $3) returning id`, ids["orgA"], closedID, ids["clientUser"]).Scan(&closedAttempt)
		err = f.in(f.tester, func(ctx context.Context) error {
			_, _, err := f.svc.CompleteRetest(ctx, f.tester, CompleteInput{AttemptID: closedAttempt, Outcome: "not_remediated"})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "closed finding") {
			t.Fatalf("closed err = %v", err)
		}
		var status string
		var version int
		_ = f.d.DB.System().QueryRow(f.ctx, `select status::text, version from findings where id = $1`, closedID).Scan(&status, &version)
		if status != "closed" || version != 1 {
			t.Fatalf("closed finding changed: %s %d", status, version)
		}

		raceID := newID()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'F-RACE', 'Raced retest finding', 'ready_for_retest', 'medium', true, now())`, raceID, ids["orgA"], ids["engagementA"])
		var raceAttempt string
		_ = f.d.DB.System().QueryRow(f.ctx, `insert into retest_attempts (organisation_id, finding_id, requested_by) values ($1, $2, $3) returning id`, ids["orgA"], raceID, ids["clientUser"]).Scan(&raceAttempt)
		err = f.in(f.tester, func(ctx context.Context) error {
			_, _, err := f.svc.ScheduleRetest(ctx, ta, ScheduleInput{AttemptID: raceAttempt, AssignedTo: ids["clientUser"], ScheduledFor: time.Now()})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "active internal members") {
			t.Fatalf("assign client err = %v", err)
		}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i := range errs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				errs[i] = f.in(f.tester, func(ctx context.Context) error {
					_, _, err := f.svc.CompleteRetest(ctx, f.tester, CompleteInput{AttemptID: raceAttempt, Outcome: "fixed"})
					return err
				})
			}(i)
		}
		wg.Wait()
		ok := 0
		for _, e := range errs {
			if e == nil {
				ok++
			} else {
				requireName(t, e, "WorkspaceTransitionError")
			}
		}
		if ok != 1 {
			t.Fatalf("race results = %v", errs)
		}
		_ = f.d.DB.System().QueryRow(f.ctx, `select status::text, version from findings where id = $1`, raceID).Scan(&status, &version)
		if status != "resolved" || version != 2 {
			t.Fatalf("raced = %s %d", status, version)
		}
		var pairs []string
		rows, _ := f.d.DB.System().Query(f.ctx, `select from_status::text||'>'||to_status::text, override_reason is null from finding_transitions where finding_id = $1`, raceID)
		for rows.Next() {
			var p string
			var noOverride bool
			_ = rows.Scan(&p, &noOverride)
			if !noOverride {
				t.Fatal("override reason set")
			}
			pairs = append(pairs, p)
		}
		rows.Close()
		slices.Sort(pairs)
		if !slices.Equal(pairs, []string{"ready_for_retest>retested", "retested>resolved"}) {
			t.Fatalf("transitions = %v", pairs)
		}
	})

	for _, tc := range []struct {
		from, outcome, to string
		path              []string
	}{
		{"published", "not_remediated", "retested", []string{"published>ready_for_retest", "ready_for_retest>retested"}},
		{"resolved", "fixed", "resolved", []string{"ready_for_retest>retested", "resolved>ready_for_retest", "retested>resolved"}},
	} {
		t.Run("completes a retest on a "+tc.from+" finding through the legal workflow path", func(t *testing.T) {
			findingID := newID()
			f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, $4, $5, $6, 'medium', true, now())`, findingID, ids["orgA"], ids["engagementA"], "F-"+strings.ToUpper(tc.from), "Retest from "+tc.from, tc.from)
			var attempt string
			_ = f.d.DB.System().QueryRow(f.ctx, `insert into retest_attempts (organisation_id, finding_id, requested_by) values ($1, $2, $3) returning id`, ids["orgA"], findingID, ids["clientUser"]).Scan(&attempt)
			var completed InternalRetest
			if err := f.in(f.tester, func(ctx context.Context) (err error) {
				completed, _, err = f.svc.CompleteRetest(ctx, f.tester, CompleteInput{AttemptID: attempt, Outcome: tc.outcome})
				return
			}); err != nil {
				t.Fatal(err)
			}
			if completed.Attempt.Status != "completed" || *completed.Attempt.Outcome != tc.outcome || completed.Finding.Status != tc.to || completed.Finding.Version != 2 {
				t.Fatalf("completed = %+v", completed)
			}
			var pairs []string
			rows, _ := f.d.DB.System().Query(f.ctx, `select from_status::text||'>'||to_status::text from finding_transitions where finding_id = $1 and override_reason is null`, findingID)
			for rows.Next() {
				var p string
				_ = rows.Scan(&p)
				pairs = append(pairs, p)
			}
			rows.Close()
			slices.Sort(pairs)
			if !slices.Equal(pairs, tc.path) {
				t.Fatalf("path = %v", pairs)
			}
		})
	}

	t.Run("rejects portal writes on a cancelled engagement", func(t *testing.T) {
		f.exec(`update engagements set status = 'cancelled' where id = $1`, ids["engagementA"])
		defer f.exec(`update engagements set status = 'proposed' where id = $1`, ids["engagementA"])
		ca := actorOf(f.client)
		err := f.in(f.client, func(ctx context.Context) error {
			_, _, err := f.svc.AddComment(ctx, ca, CommentInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "Late comment"})
			return err
		})
		requireName(t, err, "EngagementReadOnlyError")
		err = f.in(f.client, func(ctx context.Context) error {
			_, _, err := f.svc.SubmitRemediation(ctx, audit.RequestMeta{}, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "in_progress"})
			return err
		})
		requireName(t, err, "EngagementReadOnlyError")
	})

	t.Run("hides named-user, infected and unscanned evidence from the portal", func(t *testing.T) {
		named, own, pending, infected := newID(), newID(), newID(), newID()
		f.evidenceRow(named, "named.txt", "client_visible", "named")
		f.evidenceRow(own, "own.txt", "client_visible", "own")
		f.evidenceRow(pending, "pending.txt", "client_visible", "pending")
		f.evidenceRow(infected, "infected.txt", "client_visible", "infected")
		defer f.exec(`delete from evidence where id = any($1::uuid[])`, []string{named, own, pending, infected})
		var visible []string
		for _, e := range f.mustPortal(f.client, ids["engagementA"]).Evidence {
			visible = append(visible, e.ID)
		}
		if !slices.Contains(visible, ids["evidenceVisible"]) || !slices.Contains(visible, own) ||
			slices.Contains(visible, named) || slices.Contains(visible, pending) || slices.Contains(visible, infected) {
			t.Fatalf("visible = %v", visible)
		}
	})
}
