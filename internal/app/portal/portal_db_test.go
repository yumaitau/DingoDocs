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
	"dingodocs/internal/integrationcrypto"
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
	// users created by individual tests; deleted after the audit purge
	// (audit_events is append-only and references actor ids).
	users []string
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

func (fakeReports) CheckClientApproval([]byte) error { return nil }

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
	_, err = f.d.DB.System().Exec(ctx, `delete from users where id = any($1::uuid[])`, append([]string{f.ids["clientUser"], f.ids["tester"], f.ids["outsider"]}, f.users...))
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
			_, _, err := f.svc.SubmitRemediation(ctx, actorOf(f.client), RemediationInput{FindingID: ids["findingHidden"], Status: "in_progress"})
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
				_, _, err := f.svc.SubmitRemediation(ctx, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "risk_accepted"})
				return err
			},
			func(ctx context.Context) error {
				_, _, err := f.svc.RequestRetest(ctx, ca, ids["findingVisible"], "")
				return err
			},
			func(ctx context.Context) error {
				_, err := f.svc.ApproveReport(ctx, ca, ids["reportReview"], ApproveExpected{EngagementID: ids["engagementA"], VersionID: ids["reportReviewVersion"], Revision: "initial"})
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
		// The address in the contact book can differ from the account that signs in.
		f.exec(`update client_contacts set email='alias@example.test' where id=$1`, ids["contactA"])
		if err := f.in(f.tester, func(ctx context.Context) error {
			admin, err := f.svc.GetAdministration(ctx, ids["orgA"], ids["engagementA"])
			if err != nil {
				return err
			}
			if len(admin.Grants) != 1 || admin.Grants[0].Email != ids["clientUser"]+"@test.invalid" {
				t.Fatalf("authorised account = %+v", admin.Grants)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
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
		rows, _ := f.d.DB.System().Query(f.ctx, `select action from audit_events where organisation_id = $1 and action like 'portal.access_%' and metadata->>'portalUserId'=$2 order by created_at`, ids["orgA"], ids["clientUser"])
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
			_, _, err := f.svc.SubmitRemediation(ctx, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "partially_remediated", Owner: "Security Engineering", Note: "Primary endpoint fixed; legacy endpoint remains."})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		// Separate request/transaction, as in TS: created_at = now() is the
		// transaction timestamp, so two updates in one tx would tie.
		err = f.in(f.client, func(ctx context.Context) error {
			_, evs, err := f.svc.SubmitRemediation(ctx, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "remediated", Owner: "Security Engineering", Note: "Legacy endpoint removed."})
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
			attempt, _, err = f.svc.RequestRetest(ctx, ca, ids["findingVisible"], "Please verify both endpoints.")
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
				_, err := f.svc.ApproveReport(ctx, ca, ids["reportReview"], stale)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "Report changed") {
				t.Fatalf("stale approval err = %v", err)
			}
		}
		var approved ApprovedVersion
		if err := f.in(f.client, func(ctx context.Context) (err error) {
			approved, err = f.svc.ApproveReport(ctx, ca, ids["reportReview"], ApproveExpected{EngagementID: ids["engagementA"], VersionID: ids["reportReviewVersion"], Revision: "initial"})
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
		completed, evs, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: attemptID, Outcome: "partially_remediated",
			Notes: "The legacy path is fixed; one alternate path remains.", Comparison: map[string]any{"original": "Both paths vulnerable", "current": "One alternate path remains"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) != 1 || evs[0].EventType != "retest.completed" {
			t.Fatalf("events = %+v", evs)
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
		_, _, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: attemptID, Outcome: "fixed"})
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
		_, _, err = f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: closedAttempt, Outcome: "not_remediated"})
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
				_, _, errs[i] = f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: raceAttempt, Outcome: "fixed"})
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
			completed, _, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: attempt, Outcome: tc.outcome})
			if err != nil {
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
			_, _, err := f.svc.SubmitRemediation(ctx, ca, RemediationInput{FindingID: ids["findingVisible"], Status: "in_progress"})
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

// failingReports fails CreateRevision (stand-in for any reports error).
type failingReports struct{ err error }

func (f failingReports) CreateRevision(context.Context, authz.Actor, string) (string, error) {
	return "", f.err
}

func (failingReports) CheckClientApproval([]byte) error { return nil }

func (failingReports) RenderClientVersion(context.Context, string, []byte, string) ([]byte, string, error) {
	return nil, "", errors.New("unused")
}

// swapReports replaces the Reports port for one test (the registry
// refuses a second Set, so swap the whole Services value).
func (f *fixture) swapReports(t *testing.T, r app.Reports) {
	t.Helper()
	old := f.d.Services
	f.d.Services = &app.Services{}
	if r != nil {
		f.d.Services.SetReports(r)
	}
	t.Cleanup(func() { f.d.Services = old })
}

func (f *fixture) newRetest(identifier, status string) (findingID, attemptID string) {
	f.t.Helper()
	findingID = newID()
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, technical_detail, proof_of_concept,
reproduction_steps, source_provenance, author_id, reviewer_id, client_visible, published_at)
values ($1, $2, $3, $4, 'Snapshot finding', $5, 'high', 'INTERNAL-TECH-DETAIL', 'INTERNAL-POC', 'INTERNAL-REPRO',
'{"jiraKey":"SEC-INTERNAL"}'::jsonb, $6, $6, true, now())`,
		findingID, f.ids["orgA"], f.ids["engagementA"], identifier, status, f.ids["tester"])
	if err := f.d.DB.System().QueryRow(f.ctx, `insert into retest_attempts (organisation_id, finding_id, requested_by) values ($1, $2, $3) returning id`,
		f.ids["orgA"], findingID, f.ids["clientUser"]).Scan(&attemptID); err != nil {
		f.t.Fatal(err)
	}
	return findingID, attemptID
}

func TestPortalPageDataIsClientSafe(t *testing.T) {
	f := setup(t)
	ids := f.ids
	ca := actorOf(f.client)
	// A client retest request stores the full finding (technical detail,
	// provenance, author/reviewer ids) in original_snapshot; the tester then
	// adds internal notes, a comparison, an assignee and an internal note.
	f.exec(`update findings set proof_of_concept = 'INTERNAL-POC', reproduction_steps = 'INTERNAL-REPRO',
source_provenance = '{"jiraKey":"SEC-INTERNAL"}'::jsonb, reviewer_id = $2 where id = $1`, ids["findingVisible"], ids["tester"])
	for name, deleted := range map[string]string{"node 10": "null", "node 9": "null", "node 8": "now()"} {
		id := newID()
		f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier, notes, deleted_at) values ($1, $2, $3, $4, 'host', $4, 'INTERNAL-ASSET-NOTE', `+deleted+`)`,
			id, ids["orgA"], ids["engagementA"], name)
		f.exec(`insert into finding_assets (organisation_id, finding_id, asset_id) values ($1, $2, $3)`, ids["orgA"], ids["findingVisible"], id)
	}
	var attempt RetestAttempt
	if err := f.in(f.client, func(ctx context.Context) (err error) {
		attempt, _, err = f.svc.RequestRetest(ctx, ca, ids["findingVisible"], "please")
		return
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(attempt.OriginalSnapshot), "Internal exploit detail") {
		t.Fatal("fixture: the stored snapshot should carry the technical detail")
	}
	if err := f.in(f.tester, func(ctx context.Context) error {
		_, _, err := f.svc.ScheduleRetest(ctx, actorOf(f.tester), ScheduleInput{AttemptID: attempt.ID, AssignedTo: ids["tester"], ScheduledFor: time.Now().Add(time.Hour)})
		if err != nil {
			return err
		}
		if _, err := f.svc.AddRetestNote(ctx, actorOf(f.tester), attempt.ID, "INTERNAL-RETEST-NOTE", "internal"); err != nil {
			return err
		}
		_, err = f.svc.AddRetestNote(ctx, actorOf(f.tester), attempt.ID, "Shared retest note", "client")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`update retest_attempts set notes = 'INTERNAL-COMPLETION-NOTES', comparison = '{"summary":"INTERNAL-COMPARISON"}'::jsonb where id = $1`, attempt.ID)
	// A client-visible comment that mentions an internal member.
	f.exec(`insert into comments (organisation_id, target_type, target_id, body, visibility, author_id, mentions) values
($1, 'finding', $2, 'Ping @tester', 'client', $3, $4)`, ids["orgA"], ids["findingVisible"], ids["tester"], []string{ids["tester"] + "@test.invalid"})
	f.exec(`insert into remediation_updates (organisation_id, finding_id, submitted_by, status) values ($1, $2, $3, 'in_progress')`,
		ids["orgA"], ids["findingVisible"], ids["clientUser"])

	p := f.mustPortal(f.client, ids["engagementA"])
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, forbidden := range []string{
		// finding snapshot content and keys
		"Internal exploit detail", "INTERNAL-POC", "INTERNAL-REPRO", "SEC-INTERNAL",
		"technicalDetail", "proofOfConcept", "reproductionSteps", "technicalImpact", "templateSnapshot", "sourceProvenance",
		"originalSnapshot", "remediationSnapshot", "comparison", "INTERNAL-COMPARISON",
		// tester-only attempt fields and notes
		"assignedTo", "requestedBy", "INTERNAL-COMPLETION-NOTES", "INTERNAL-RETEST-NOTE", "updatedReportVersionId",
		// internal user ids / emails
		"authorId", "reviewerId", "mentions", "submittedBy", "createdBy", "approvedBy",
		ids["tester"],
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("portal payload exposes %q", forbidden)
		}
	}
	// Affected assets are names only, in natural order, without removed ones.
	if len(p.Findings) != 1 || strings.Join(p.Findings[0].AffectedAssets, ",") != "node 9,node 10" || strings.Contains(body, "INTERNAL-ASSET-NOTE") {
		t.Errorf("affected assets = %v", p.Findings)
	}
	// The client's own contacts are named; staff are not.
	names := map[string]*string{}
	for _, c := range p.Comments {
		names[c.Body] = c.ContactName
	}
	if own := names["Safe client comment"]; own == nil || *own == "" {
		t.Errorf("contact name = %v", own)
	}
	if staff, ok := names["Ping @tester"]; !ok || staff != nil {
		t.Errorf("staff name reached the client: %v (comment present %t)", staff, ok)
	}
	if len(p.RetestAttempts) != 1 || p.RetestAttempts[0].Status != "scheduled" || p.RetestAttempts[0].ScheduledFor == nil {
		t.Fatalf("attempts = %+v", p.RetestAttempts)
	}
	if len(p.RetestNotes) != 1 || p.RetestNotes[0].Body != "Shared retest note" {
		t.Fatalf("notes = %+v", p.RetestNotes)
	}
	if p.ApprovedScope == nil || p.ApprovedScope.Version != 1 || p.ApprovedScope.ApprovedAt == nil {
		t.Fatalf("approvedScope = %+v", p.ApprovedScope)
	}
	if len(p.RemediationUpdates) != 1 || p.RemediationUpdates[0].Status != "in_progress" {
		t.Fatalf("updates = %+v", p.RemediationUpdates)
	}
}

// Ports review-guards.integration.test.ts "authorises retest work against
// the attempt's engagement" and "keeps client remediation updates inside the
// finding workflow" (portal service functions tested in a findings file).
func TestReviewGuards(t *testing.T) {
	f := setup(t)
	ids := f.ids
	// member: consultant org-wide; lead_consultant on engagement A
	// (finding:approve), consultant on engagement C (no finding:approve).
	member := newID()
	engagementC := newID()
	f.exec(`insert into users (id, name, email, email_verified) values ($1, 'Guard Member', $2, true)`, member, member+"@test.invalid")
	f.users = append(f.users, member)
	f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, ids["orgA"], member)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Guard engagement C', $4, 'Web application')`,
		engagementC, ids["orgA"], ids["clientA"], "CPC-"+engagementC[:8])
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'lead_consultant'), ($1, $4, $3, 'consultant')`,
		ids["orgA"], ids["engagementA"], member, engagementC)
	findingC := newID()
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'F-C1', 'Retest on C', 'ready_for_retest', 'medium', true, now())`, findingC, ids["orgA"], engagementC)
	var attemptC string
	if err := f.d.DB.System().QueryRow(f.ctx, `insert into retest_attempts (organisation_id, finding_id, requested_by) values ($1, $2, $3) returning id`,
		ids["orgA"], findingC, ids["tester"]).Scan(&attemptC); err != nil {
		t.Fatal(err)
	}
	memberActor := authz.Actor{OrganisationID: ids["orgA"], UserID: member, Role: "consultant", TimeZone: "UTC"}
	ma := actorOf(memberActor)

	t.Run("authorises retest work against the attempt's engagement", func(t *testing.T) {
		err := f.in(memberActor, func(ctx context.Context) error {
			_, _, err := f.svc.ScheduleRetest(ctx, ma, ScheduleInput{AttemptID: attemptC, AssignedTo: member, ScheduledFor: time.Now()})
			return err
		})
		requireName(t, err, "PermissionDeniedError")
		err = f.in(memberActor, func(ctx context.Context) error {
			_, err := f.svc.AddRetestNote(ctx, ma, attemptC, "Cross-engagement note", "internal")
			return err
		})
		requireName(t, err, "PermissionDeniedError")
		err = f.in(memberActor, func(ctx context.Context) error {
			return f.svc.AttachRetestEvidence(ctx, ma, attemptC, ids["evidenceVisible"])
		})
		requireName(t, err, "PermissionDeniedError")
		_, _, err = f.svc.CompleteRetestFlow(f.ctx, memberActor, CompleteInput{AttemptID: attemptC, Outcome: "fixed"})
		requireName(t, err, "PermissionDeniedError")
		var status string
		_ = f.d.DB.System().QueryRow(f.ctx, `select status from retest_attempts where id = $1`, attemptC).Scan(&status)
		if status != "requested" {
			t.Fatalf("cross-engagement attempt changed: %s", status)
		}
		// Same engagement: allowed.
		_, attemptA := f.newRetest("F-GA1", "ready_for_retest")
		var note RetestNote
		if err := f.in(memberActor, func(ctx context.Context) (err error) {
			note, err = f.svc.AddRetestNote(ctx, ma, attemptA, "Same-engagement note", "internal")
			return
		}); err != nil {
			t.Fatal(err)
		}
		if note.RetestAttemptID != attemptA {
			t.Fatalf("note = %+v", note)
		}
	})

	t.Run("keeps client remediation updates inside the finding workflow", func(t *testing.T) {
		for _, closedStatus := range []string{"closed", "resolved"} {
			closedID := newID()
			f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, $4, 'Closed finding', $5, 'low', true, now())`, closedID, ids["orgA"], ids["engagementA"], "F-"+strings.ToUpper(closedStatus), closedStatus)
			err := f.in(f.client, func(ctx context.Context) error {
				_, _, err := f.svc.SubmitRemediation(ctx, actorOf(f.client), RemediationInput{FindingID: closedID, Status: "in_progress"})
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "cannot be reopened from the portal") {
				t.Fatalf("%s: err = %v", closedStatus, err)
			}
			var status string
			var updates int
			_ = f.d.DB.System().QueryRow(f.ctx, `select status::text, (select count(*) from remediation_updates where finding_id = $1) from findings where id = $1`, closedID).Scan(&status, &updates)
			if status != closedStatus || updates != 0 {
				t.Fatalf("%s finding changed: %s, %d updates", closedStatus, status, updates)
			}
			// "open" must also be refused so closed/resolved findings cannot be marked open in analytics.
			if err := f.in(f.client, func(ctx context.Context) error {
				_, _, err := f.svc.SubmitRemediation(ctx, actorOf(f.client), RemediationInput{FindingID: closedID, Status: "open"})
				return err
			}); err == nil || !strings.Contains(err.Error(), "cannot be reopened from the portal") {
				t.Fatalf("%s open update: err = %v, want cannot be reopened", closedStatus, err)
			}
		}
	})

	t.Run("deduplicates multi-contact grants in ListEngagements and resolves highest access deterministically", func(t *testing.T) {
		multiUser := newID()
		f.exec(`insert into users (id, email, name, email_verified) values ($1, $2, 'Multi Contact', true)`, multiUser, "multi-"+multiUser+"@example.test")
		f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'client_user')`, ids["orgA"], multiUser)
		// Insert a read_only contact with a lexicographically smaller UUID than the standard contact.
		roContact := "00000000-0000-4000-8000-000000000001"
		stdContact := "ffffffff-ffff-4fff-8fff-ffffffffffff"
		f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values
($1, $2, $3, $4, 'Multi RO', 'multi-ro@example.test'),
($5, $2, $3, $4, 'Multi Std', 'multi-std@example.test')`, roContact, ids["orgA"], ids["clientA"], multiUser, stdContact)
		f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level) values
($1, $2, $3, 'read_only'),
($1, $2, $4, 'standard')`, ids["orgA"], ids["engagementA"], roContact, stdContact)

		multiAuth := authz.Actor{OrganisationID: ids["orgA"], UserID: multiUser, Role: "client_user"}
		multiActor := actorOf(multiAuth)
		var list []authz.PortalGrant
		if err := f.in(multiAuth, func(ctx context.Context) error {
			var err error
			list, err = f.svc.ListEngagements(ctx, multiActor)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].ID != ids["engagementA"] || list[0].AccessLevel != "standard" {
			t.Fatalf("multi-contact ListEngagements = %+v, want 1 engagement with standard access", list)
		}
		multiFindingID := newID()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'F-MULTI', 'Multi-contact finding', 'published', 'low', true, now())`, multiFindingID, ids["orgA"], ids["engagementA"])
		if err := f.in(multiAuth, func(ctx context.Context) error {
			_, _, err := f.svc.AddComment(ctx, multiActor, CommentInput{
				TargetType:           "finding",
				TargetID:             multiFindingID,
				Body:                 "Comment via standard grant",
				ExpectedEngagementID: ids["engagementA"],
			})
			return err
		}); err != nil {
			t.Fatalf("multi-contact AddComment should resolve standard grant over read_only: %v", err)
		}
	})
}

func TestCompleteRetestRevisionBoundary(t *testing.T) {
	f := setup(t)
	ids := f.ids

	t.Run("a failing report revision keeps the completion committed and emitted", func(t *testing.T) {
		f.swapReports(t, failingReports{err: apperr.Domain("Report revision failed")})
		findingID, attemptID := f.newRetest("F-REV1", "ready_for_retest")
		f.recorder.Events = nil
		_, _, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: attemptID, Outcome: "fixed"})
		if err == nil || err.Error() != "Report revision failed" {
			t.Fatalf("err = %v", err)
		}
		var attemptStatus, findingStatus string
		var version, audits int
		if err := f.d.DB.System().QueryRow(f.ctx, `select ra.status, f.status::text, f.version,
(select count(*)::int from audit_events where action = 'retest.completed' and target_id = ra.id::text)
from retest_attempts ra join findings f on f.id = ra.finding_id where ra.id = $1`, attemptID).Scan(&attemptStatus, &findingStatus, &version, &audits); err != nil {
			t.Fatal(err)
		}
		if attemptStatus != "completed" || findingStatus != "resolved" || version != 2 || audits != 1 {
			t.Fatalf("completion rolled back: %s %s v%d audits=%d", attemptStatus, findingStatus, version, audits)
		}
		var emitted bool
		for _, e := range f.recorder.Events {
			if e.EventType == "retest.completed" && e.Payload["findingId"] == findingID {
				emitted = true
			}
		}
		if !emitted {
			t.Fatalf("retest.completed not emitted: %+v", f.recorder.Events)
		}
	})

	t.Run("an unregistered Reports port still keeps the completion", func(t *testing.T) {
		f.swapReports(t, nil)
		_, attemptID := f.newRetest("F-REV2", "ready_for_retest")
		_, _, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: attemptID, Outcome: "not_remediated"})
		if err == nil || err.Error() != "Report service is not available" {
			t.Fatalf("err = %v", err)
		}
		var status string
		_ = f.d.DB.System().QueryRow(f.ctx, `select status from retest_attempts where id = $1`, attemptID).Scan(&status)
		if status != "completed" {
			t.Fatalf("status = %s", status)
		}
	})

	t.Run("a permission-denied revision is swallowed", func(t *testing.T) {
		f.swapReports(t, failingReports{err: apperr.PermissionDenied("report:publish", "denied by reports")})
		_, attemptID := f.newRetest("F-REV3", "ready_for_retest")
		result, _, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: attemptID, Outcome: "fixed"})
		if err != nil {
			t.Fatal(err)
		}
		if result.Attempt.Status != "completed" || result.Attempt.UpdatedReportVersionID != nil {
			t.Fatalf("attempt = %+v", result.Attempt)
		}
	})

	t.Run("no revision without report:publish", func(t *testing.T) {
		// lead_consultant holds finding:approve but not report:publish.
		lead := newID()
		f.exec(`insert into users (id, name, email, email_verified) values ($1, 'Lead', $2, true)`, lead, lead+"@test.invalid")
		f.users = append(f.users, lead)
		f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, ids["orgA"], lead)
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'lead_consultant')`, ids["orgA"], ids["engagementA"], lead)
		f.swapReports(t, failingReports{err: errors.New("must not be called")})
		_, attemptID := f.newRetest("F-REV4", "ready_for_retest")
		leadActor := authz.Actor{OrganisationID: ids["orgA"], UserID: lead, Role: "consultant", TimeZone: "UTC"}
		result, _, err := f.svc.CompleteRetestFlow(f.ctx, leadActor, CompleteInput{AttemptID: attemptID, Outcome: "fixed"})
		if err != nil {
			t.Fatal(err)
		}
		if result.Attempt.UpdatedReportVersionID != nil {
			t.Fatal("revision created without report:publish")
		}
	})
}

func TestPortalAuditRowsUseUnifiedWriter(t *testing.T) {
	f := setup(t)
	ids := f.ids
	// Unified writer queues into siem_deliveries in the same transaction without
	// making synchronous HTTP calls, preserves safe identifier keys (jiraKey),
	// and fills request metadata from context.
	f.d.Audit = &audit.Logger{DB: f.d.DB, SIEMWebhookURL: "https://siem.invalid/hook"}
	reqCtx := audit.WithRequestMeta(f.ctx, audit.RequestMeta{
		IPAddress: "203.0.113.55",
		UserAgent: "PortalTest/1.0",
		RequestID: "req-portal-jira-1",
	})
	if err := f.d.Auth.RunInOrganisation(reqCtx, f.client, func(ctx context.Context) error {
		return f.svc.recordJiraIssue(ctx, actorOf(f.client), jiraFinding{ID: ids["findingVisible"]}, "SEC-42")
	}); err != nil {
		t.Fatal(err)
	}
	var auditID string
	var metadata, provenance []byte
	var ip, ua, rid *string
	if err := f.d.DB.System().QueryRow(f.ctx, `select id, metadata, ip_address, user_agent, request_id from audit_events
where organisation_id = $1 and action = 'integration.jira.issue_created'`, ids["orgA"]).Scan(&auditID, &metadata, &ip, &ua, &rid); err != nil {
		t.Fatal(err)
	}
	if string(metadata) != `{"jiraKey": "SEC-42"}` || ip == nil || *ip != "203.0.113.55" || ua == nil || *ua != "PortalTest/1.0" || rid == nil || *rid != "req-portal-jira-1" {
		t.Fatalf("metadata = %s ip=%v ua=%v rid=%v", metadata, ip, ua, rid)
	}
	var queued int
	if err := f.d.DB.System().QueryRow(f.ctx, `select count(*) from siem_deliveries where audit_event_id = $1 and status = 'queued'`, auditID).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("siem_deliveries queued = %d, err = %v", queued, err)
	}
	_ = f.d.DB.System().QueryRow(f.ctx, `select source_provenance from findings where id = $1`, ids["findingVisible"]).Scan(&provenance)
	if !strings.Contains(string(provenance), `"jiraKey": "SEC-42"`) {
		t.Fatalf("provenance = %s", provenance)
	}
	// A JSON null provenance must become an object, not the array [null, {...}].
	if _, err := f.d.DB.System().Exec(f.ctx, `update findings set source_provenance = 'null'::jsonb where id = $1`, ids["findingVisible"]); err != nil {
		t.Fatal(err)
	}
	if err := f.in(f.client, func(ctx context.Context) error {
		return f.svc.recordJiraIssue(ctx, actorOf(f.client), jiraFinding{ID: ids["findingVisible"]}, "SEC-43")
	}); err != nil {
		t.Fatal(err)
	}
	var key *string
	if err := f.d.DB.System().QueryRow(f.ctx, `select source_provenance->>'jiraKey' from findings where id = $1`, ids["findingVisible"]).Scan(&key); err != nil {
		t.Fatal(err)
	}
	if key == nil || *key != "SEC-43" {
		t.Fatalf("jiraKey after null provenance = %v", key)
	}
	// previous/new values are stored unredacted too (e.g. clientOwner).
	if err := f.in(f.client, func(ctx context.Context) error {
		_, _, err := f.svc.SubmitRemediation(ctx, actorOf(f.client), RemediationInput{FindingID: ids["findingVisible"], Status: "in_progress", Owner: "Token Team"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var newValues []byte
	_ = f.d.DB.System().QueryRow(f.ctx, `select new_values from audit_events where organisation_id = $1 and action = 'portal.remediation_updated'`, ids["orgA"]).Scan(&newValues)
	var nv map[string]any
	_ = json.Unmarshal(newValues, &nv)
	if nv["clientOwner"] != "Token Team" || nv["remediationStatus"] != "in_progress" {
		t.Fatalf("new_values = %s", newValues)
	}
}

// Ports the replyComment behaviour exercised through addPortalComment
// (src/server/services/comments.ts): replies attach to the thread root,
// must stay on the same target, and only client threads fan out to clients.
func TestPortalCommentReplies(t *testing.T) {
	f := setup(t)
	ids := f.ids
	ca := actorOf(f.client)
	var root CommentRecord
	if err := f.in(f.client, func(ctx context.Context) (err error) {
		root, _, err = f.svc.AddComment(ctx, ca, CommentInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "Root question @" + ids["tester"] + "@test.invalid"})
		return
	}); err != nil {
		t.Fatal(err)
	}
	if root.Visibility != "client" || len(root.Mentions) != 1 || root.Mentions[0] != ids["tester"]+"@test.invalid" {
		t.Fatalf("root = %+v", root)
	}

	var reply, nested CommentRecord
	var evs []events.Event
	if err := f.in(f.client, func(ctx context.Context) (err error) {
		reply, evs, err = f.svc.AddComment(ctx, ca, CommentInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "  First reply  ", ParentID: root.ID})
		return
	}); err != nil {
		t.Fatal(err)
	}
	if reply.ParentID == nil || *reply.ParentID != root.ID || reply.Body != "First reply" || reply.Visibility != "client" {
		t.Fatalf("reply = %+v", reply)
	}
	if len(evs) != 2 || evs[0].EventType != "comment.created" || evs[1].EventType != "comment.replied" ||
		evs[1].ClientSafe == nil || !*evs[1].ClientSafe || evs[1].Title != "Comment on F-001" ||
		evs[1].Payload["parentId"] != root.ID || evs[1].EngagementID != ids["engagementA"] {
		t.Fatalf("events = %+v", evs)
	}
	// Replying to a reply attaches to the thread root.
	if err := f.in(f.client, func(ctx context.Context) (err error) {
		nested, _, err = f.svc.AddComment(ctx, ca, CommentInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "Nested", ParentID: reply.ID})
		return
	}); err != nil {
		t.Fatal(err)
	}
	if nested.ParentID == nil || *nested.ParentID != root.ID {
		t.Fatalf("nested parent = %v, want root %s", nested.ParentID, root.ID)
	}
	p := f.mustPortal(f.client, ids["engagementA"])
	var replies int
	for _, c := range p.Comments {
		if c.ParentID != nil && *c.ParentID == root.ID {
			replies++
		}
	}
	if replies != 2 {
		t.Fatalf("portal replies = %d", replies)
	}

	t.Run("a reply on another target or an unknown parent is a portal not-found", func(t *testing.T) {
		for _, in := range []CommentInput{
			{TargetType: "report", TargetID: ids["reportReview"], Body: "Wrong target", ParentID: root.ID},
			{TargetType: "finding", TargetID: ids["findingVisible"], Body: "Missing parent", ParentID: newID()},
		} {
			err := f.in(f.client, func(ctx context.Context) error {
				_, _, err := f.svc.AddComment(ctx, ca, in)
				return err
			})
			requireName(t, err, "PortalNotFoundError")
		}
		var n int
		_ = f.d.DB.System().QueryRow(f.ctx, `select count(*)::int from comments where body in ('Wrong target', 'Missing parent')`).Scan(&n)
		if n != 0 {
			t.Fatal("rejected reply was stored")
		}
	})

	t.Run("replies to a team thread are never client-safe", func(t *testing.T) {
		c := &Comments{D: f.d}
		var teamRoot string
		if err := f.d.DB.System().QueryRow(f.ctx, `select id from comments where body = 'Internal QA comment'`).Scan(&teamRoot); err != nil {
			t.Fatal(err)
		}
		var evs []events.Event
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			_, evs, err = c.ReplyComment(ctx, actorOf(f.tester), ReplyInput{ParentID: teamRoot, Body: "Team reply"})
			return
		}); err != nil {
			t.Fatal(err)
		}
		if len(evs) != 2 || evs[1].ClientSafe == nil || *evs[1].ClientSafe {
			t.Fatalf("events = %+v", evs)
		}
		// Private replies are author-only: no events at all.
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			_, evs, err = c.ReplyComment(ctx, actorOf(f.tester), ReplyInput{ParentID: teamRoot, Body: "Private reply", Visibility: "private"})
			return
		}); err != nil {
			t.Fatal(err)
		}
		if len(evs) != 0 {
			t.Fatalf("private reply events = %+v", evs)
		}
	})
}

func TestPortalSoftDeleteAndCommentEditGuards(t *testing.T) {
	f := setup(t)
	ids := f.ids
	ta := actorOf(f.tester)

	t.Run("rejects retest notes and evidence on soft-deleted findings and hides deleted attachments", func(t *testing.T) {
		findingID, attemptID := f.newRetest("F-SOFTDEL", "ready_for_retest")
		if err := f.in(f.tester, func(ctx context.Context) error {
			return f.svc.AttachRetestEvidence(ctx, ta, attemptID, ids["evidenceInternal"])
		}); err != nil {
			t.Fatal(err)
		}
		// Quarantining evidence removes it from GetEngagementRetests attachments.
		f.exec(`update evidence set quarantined_at = now() where id = $1`, ids["evidenceInternal"])
		var retests *EngagementRetests
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			retests, err = f.svc.GetEngagementRetests(ctx, ids["orgA"], ids["engagementA"])
			return
		}); err != nil {
			t.Fatal(err)
		}
		for _, att := range retests.Attachments {
			if att.EvidenceID == ids["evidenceInternal"] {
				t.Fatalf("quarantined evidence leaked in retest attachments: %+v", att)
			}
		}
		f.exec(`update evidence set quarantined_at = null where id = $1`, ids["evidenceInternal"])

		// Soft-deleting the finding blocks AddRetestNote and AttachRetestEvidence.
		f.exec(`update findings set deleted_at = now() where id = $1`, findingID)
		err := f.in(f.tester, func(ctx context.Context) error {
			_, err := f.svc.AddRetestNote(ctx, ta, attemptID, "Should fail", "internal")
			return err
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.tester, func(ctx context.Context) error {
			return f.svc.AttachRetestEvidence(ctx, ta, attemptID, ids["evidenceVisible"])
		})
		requireName(t, err, "PortalNotFoundError")
	})

	t.Run("edits comments atomically with revision history and rejects soft-deleted comments", func(t *testing.T) {
		c := &Comments{D: f.d}
		var created CommentRecord
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			created, _, err = c.CreateComment(ctx, ta, CreateInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "Original body", Visibility: "team"})
			return
		}); err != nil {
			t.Fatal(err)
		}
		change := func(body *string) error {
			return f.in(f.tester, func(ctx context.Context) error { return f.svc.ChangeComment(ctx, f.tester, created.ID, body) })
		}
		updated := "Updated body"
		if err := change(&updated); err != nil {
			t.Fatal(err)
		}
		var body, revBody string
		if err := f.d.DB.System().QueryRow(f.ctx, `select c.body, r.body from comments c join comment_revisions r on r.comment_id = c.id
where c.id = $1 and c.edited_at is not null`, created.ID).Scan(&body, &revBody); err != nil || body != updated || revBody != "Original body" {
			t.Fatalf("body = %q revision body = %q err=%v", body, revBody, err)
		}
		if err := change(nil); err != nil {
			t.Fatal(err)
		}
		requireName(t, change(&updated), "NotFoundError")
	})

	t.Run("rejects visibility toggles on soft-deleted engagements", func(t *testing.T) {
		delEng := newID()
		delFinding := newID()
		delReport := newID()
		delVer := newID()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, deleted_at)
values ($1, $2, $3, 'Deleted eng', $4, 'Web', now())`, delEng, ids["orgA"], ids["clientA"], "DEL-"+delEng[:8])
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'F-DEL-E', 'On deleted eng', 'published', 'medium', false, now())`, delFinding, ids["orgA"], delEng)
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, template_id, template_version, title, status, current_version, created_by)
values ($1, $2, $3, $4, $5, 1, 'On deleted eng', 'published', 1, $6)`, delReport, ids["orgA"], ids["clientA"], delEng, ids["reportTemplate"], ids["tester"])
		f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, immutable, client_visible, published_at, created_by)
values ($1, $2, $3, 1, 'published', '{}', true, false, now(), $4)`, delVer, ids["orgA"], delReport, ids["tester"])

		err := f.in(f.tester, func(ctx context.Context) error {
			return f.svc.SetFindingVisibility(ctx, ta, delEng, delFinding, true)
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.tester, func(ctx context.Context) error {
			_, err := f.svc.SetReportVisibility(ctx, ta, delEng, delVer, true)
			return err
		})
		requireName(t, err, "PortalNotFoundError")
	})

	t.Run("excludes infected and pending evidence from retests and draft findings from ClientSearch", func(t *testing.T) {
		attemptID := newID()
		f.exec(`insert into retest_attempts (id, organisation_id, finding_id, requested_by, status, original_finding_version, original_snapshot, remediation_snapshot)
values ($1, $2, $3, $4, 'requested', 1, '{}', '{}')`, attemptID, ids["orgA"], ids["findingVisible"], ids["clientUser"])
		t.Cleanup(func() {
			f.exec(`delete from retest_attempts where id = $1`, attemptID)
		})

		infectedID, pendingID := newID(), newID()
		f.evidenceRow(infectedID, "infected-retest.txt", "internal", "infected")
		f.evidenceRow(pendingID, "pending-retest.txt", "internal", "pending")
		t.Cleanup(func() {
			f.exec(`delete from evidence where id in ($1, $2)`, infectedID, pendingID)
		})

		for _, evID := range []string{infectedID, pendingID} {
			err := f.in(f.tester, func(ctx context.Context) error {
				return f.svc.AttachRetestEvidence(ctx, ta, attemptID, evID)
			})
			requireName(t, err, "PortalNotFoundError")
		}

		var retests *EngagementRetests
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			retests, err = f.svc.GetEngagementRetests(ctx, ids["orgA"], ids["engagementA"])
			return
		}); err != nil {
			t.Fatal(err)
		}
		for _, opt := range retests.AvailableEvidence {
			if opt.ID == infectedID || opt.ID == pendingID {
				t.Fatalf("infected/pending evidence %s appeared in AvailableEvidence", opt.ID)
			}
		}

		// A finding marked client_visible with a non-null published_at but still in
		// a non-published status must not appear in ClientSearch.
		draftID := newID()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'F-DRF-9', 'UniqueDraftNeedleXYZ', 'draft', 'medium', true, now())`, draftID, ids["orgA"], ids["engagementA"])
		t.Cleanup(func() {
			f.exec(`delete from findings where id = $1`, draftID)
		})
		var results []SearchResult
		if err := f.in(f.client, func(ctx context.Context) (err error) {
			results, err = f.svc.ClientSearch(ctx, actorOf(f.client), "UniqueDraftNeedleXYZ")
			return
		}); err != nil {
			t.Fatal(err)
		}
		if len(results) != 0 {
			t.Fatalf("draft finding leaked into ClientSearch: %+v", results)
		}

		// loadJira rejects findings on archived engagements.
		enc, err := integrationcrypto.Encrypt(`{"baseUrl":"https://acme.atlassian.net","email":"bot@acme.io","apiToken":"jira-token-123","projectKey":"SEC"}`)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`insert into integration_connections (organisation_id, provider, configuration_encrypted, enabled)
values ($1, 'jira', $2, true) on conflict (organisation_id, provider) do update set configuration_encrypted = excluded.configuration_encrypted, enabled = true`, ids["orgA"], enc)
		t.Cleanup(func() {
			f.exec(`delete from integration_connections where organisation_id = $1 and provider = 'jira'`, ids["orgA"])
		})
		archEng := newID()
		archFinding := newID()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, archived_at)
values ($1, $2, $3, 'Archived Jira Eng', $4, 'Web', now())`, archEng, ids["orgA"], ids["clientA"], "AJ-"+archEng[:8])
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at)
values ($1, $2, $3, 'F-ARC-1', 'Archived Jira Finding', 'published', 'high', true, now())`, archFinding, ids["orgA"], archEng)
		t.Cleanup(func() {
			f.exec(`delete from findings where id = $1`, archFinding)
			f.exec(`delete from engagements where id = $1`, archEng)
		})
		err = f.in(f.tester, func(ctx context.Context) error {
			_, _, err := f.svc.loadJira(ctx, ta, archFinding)
			return err
		})
		requireName(t, err, "EngagementReadOnlyError")
	})

	t.Run("enforces restricted and named-user evidence visibility in retests and blocks grants on soft-deleted clients", func(t *testing.T) {
		consultantID := newID()
		f.exec(`insert into users (id, name, email, email_verified) values ($1, 'Retest Consultant', $2, true)`, consultantID, consultantID+"@test.invalid")
		f.users = append(f.users, consultantID)
		f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, ids["orgA"], consultantID)
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`,
			ids["orgA"], ids["engagementA"], consultantID)
		consultantActor := authz.Actor{OrganisationID: ids["orgA"], UserID: consultantID, Role: "consultant", TimeZone: "UTC"}

		attemptID := newID()
		f.exec(`insert into retest_attempts (id, organisation_id, finding_id, requested_by, status, original_finding_version, original_snapshot, remediation_snapshot)
values ($1, $2, $3, $4, 'requested', 1, '{}', '{}')`, attemptID, ids["orgA"], ids["findingVisible"], ids["clientUser"])
		t.Cleanup(func() {
			f.exec(`delete from retest_evidence where retest_attempt_id = $1`, attemptID)
			f.exec(`delete from retest_attempts where id = $1`, attemptID)
		})

		restrictedID := newID()
		namedOnlyID := newID()
		f.evidenceRow(restrictedID, "secret-restricted-retest.txt", "restricted", "clean")
		f.evidenceRow(namedOnlyID, "named-only-retest.txt", "internal", "clean")
		// Named-user restriction belongs to consultantID (not f.tester) so f.tester cannot see or attach it.
		f.exec(`update evidence set uploaded_by = $2::uuid, restrictions = jsonb_build_object('userIds', jsonb_build_array($3::text)) where id = $1`, namedOnlyID, consultantID, consultantID)
		f.exec(`insert into retest_evidence (organisation_id, retest_attempt_id, evidence_id) values ($1, $2, $3), ($1, $2, $4)`,
			ids["orgA"], attemptID, restrictedID, namedOnlyID)
		t.Cleanup(func() {
			f.exec(`delete from evidence where id in ($1, $2)`, restrictedID, namedOnlyID)
		})

		// Consultant lacks evidence:view_restricted: cannot see restrictedID in AvailableEvidence or Attachments,
		// but CAN see namedOnlyID (they are the uploader and in userIds).
		var cRetests *EngagementRetests
		if err := f.in(consultantActor, func(ctx context.Context) (err error) {
			cRetests, err = f.svc.GetEngagementRetestsForActor(ctx, consultantActor, ids["engagementA"])
			return
		}); err != nil {
			t.Fatal(err)
		}
		for _, opt := range cRetests.AvailableEvidence {
			if opt.ID == restrictedID {
				t.Fatalf("restricted evidence leaked into consultant AvailableEvidence")
			}
		}
		for _, att := range cRetests.Attachments {
			if att.EvidenceID == restrictedID {
				t.Fatalf("restricted evidence leaked into consultant Attachments")
			}
		}

		// Engagement manager (f.tester) holds evidence:view_restricted, so they see restrictedID,
		// but must NOT see or attach namedOnlyID because restrictions->'userIds' excludes them.
		var mRetests *EngagementRetests
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			mRetests, err = f.svc.GetEngagementRetestsForActor(ctx, f.tester, ids["engagementA"])
			return
		}); err != nil {
			t.Fatal(err)
		}
		sawRestricted := false
		for _, opt := range mRetests.AvailableEvidence {
			if opt.ID == restrictedID {
				sawRestricted = true
			}
			if opt.ID == namedOnlyID {
				t.Fatalf("named-user restricted evidence leaked into excluded manager AvailableEvidence")
			}
		}
		if !sawRestricted {
			t.Fatal("expected manager with evidence:view_restricted to see restricted evidence")
		}
		for _, att := range mRetests.Attachments {
			if att.EvidenceID == namedOnlyID {
				t.Fatalf("named-user restricted evidence leaked into excluded manager Attachments")
			}
		}
		err := f.in(f.tester, func(ctx context.Context) error {
			return f.svc.AttachRetestEvidence(ctx, ta, attemptID, namedOnlyID)
		})
		requireName(t, err, "PortalNotFoundError")

		// GrantAccess, visibility toggles, retest mutations, retest listings, and comment target routing
		// must reject or hide engagements whose client has been soft-deleted.
		delClient := newID()
		delEng := newID()
		delContact := newID()
		delFinding := newID()
		delAttempt := newID()
		delReport := newID()
		delVersion := newID()
		f.exec(`insert into clients (id, organisation_id, name, deleted_at) values ($1, $2, 'Soft Deleted Client', now())`, delClient, ids["orgA"])
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Orphaned Eng', $4, 'Web')`,
			delEng, ids["orgA"], delClient, "ORPH-"+delEng[:8])
		f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values ($1, $2, $3, $4, 'Orphan Contact', $5)`,
			delContact, ids["orgA"], delClient, ids["clientUser"], delContact+"@test.invalid")
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, published_at) values
($1, $2, $3, 'ORPH-1', 'Orphaned Published Finding', 'published', 'high', now())`, delFinding, ids["orgA"], delEng)
		f.exec(`insert into retest_attempts (id, organisation_id, finding_id, requested_by, status, original_finding_version, original_snapshot, remediation_snapshot) values
($1, $2, $3, $4, 'requested', 1, '{}', '{}')`, delAttempt, ids["orgA"], delFinding, ids["clientUser"])
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status, current_version) values
($1, $2, $3, $4, 'Orphaned Report', 'published', 1)`, delReport, ids["orgA"], delClient, delEng)
		f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, client_visible) values
($1, $2, $3, 1, 'published', '{}', false)`, delVersion, ids["orgA"], delReport)
		t.Cleanup(func() {
			f.exec(`delete from report_versions where id = $1`, delVersion)
			f.exec(`delete from reports where id = $1`, delReport)
			f.exec(`delete from retest_attempts where id = $1`, delAttempt)
			f.exec(`delete from findings where id = $1`, delFinding)
			f.exec(`delete from client_contacts where id = $1`, delContact)
			f.exec(`delete from engagements where id = $1`, delEng)
			f.exec(`delete from clients where id = $1`, delClient)
		})
		err = f.in(f.tester, func(ctx context.Context) error {
			_, err := f.svc.GrantAccess(ctx, ta, delEng, delContact, "standard")
			return err
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.tester, func(ctx context.Context) error {
			return f.svc.SetFindingVisibility(ctx, ta, delEng, delFinding, true)
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.tester, func(ctx context.Context) error {
			_, err := f.svc.SetReportVisibility(ctx, ta, delEng, delVersion, true)
			return err
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.tester, func(ctx context.Context) error {
			_, _, err := f.svc.ScheduleRetest(ctx, ta, ScheduleInput{AttemptID: delAttempt, AssignedTo: f.tester.UserID, ScheduledFor: time.Now().Add(time.Hour)})
			return err
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.tester, func(ctx context.Context) error {
			_, err := f.svc.AddRetestNote(ctx, ta, delAttempt, "Should fail", "internal")
			return err
		})
		requireName(t, err, "PortalNotFoundError")
		err = f.in(f.tester, func(ctx context.Context) error {
			return f.svc.requireWritableInternalEngagement(ctx, ids["orgA"], delEng)
		})
		requireName(t, err, "PortalNotFoundError")
		var orphanRetests *EngagementRetests
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			orphanRetests, err = f.svc.GetEngagementRetests(ctx, ids["orgA"], delEng)
			return
		}); err != nil {
			t.Fatal(err)
		}
		if len(orphanRetests.Attempts) != 0 || len(orphanRetests.AvailableEvidence) != 0 || len(orphanRetests.Members) != 0 {
			t.Fatalf("expected empty retests for soft-deleted client, got %+v", orphanRetests)
		}
		if err := f.in(f.tester, func(ctx context.Context) error {
			c := &Comments{D: f.svc.D}
			if eid, err := c.targetEngagementID(ctx, ids["orgA"], "finding", delFinding); err != nil || eid != "" {
				t.Fatalf("targetEngagementID(finding) = (%q, %v), want (\"\", nil)", eid, err)
			}
			if eid, err := c.targetEngagementID(ctx, ids["orgA"], "report", delReport); err != nil || eid != "" {
				t.Fatalf("targetEngagementID(report) = (%q, %v), want (\"\", nil)", eid, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("isolates private comments, filters disabled mentions/members, and skips revisions on archived engagements", func(t *testing.T) {
		c := &Comments{D: f.d}
		otherInternal := newID()
		disabledMember := newID()
		bannedMember := newID()
		for _, u := range [][2]string{{otherInternal, "Other Tester"}, {disabledMember, "Disabled Tester"}, {bannedMember, "Banned Tester"}} {
			f.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, u[0], u[1], u[0]+"@test.invalid")
			f.users = append(f.users, u[0])
			f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, ids["orgA"], u[0])
			f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, ids["orgA"], ids["engagementA"], u[0])
		}
		f.exec(`update users set disabled_at = now() where id = $1`, disabledMember)
		f.exec(`update users set banned = true where id = $1`, bannedMember)
		// Also attach the client user to engagement_members to confirm retest assignee list filters client roles.
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'client_user') on conflict do nothing`, ids["orgA"], ids["engagementA"], ids["clientUser"])
		t.Cleanup(func() {
			f.exec(`delete from engagement_members where engagement_id = $1 and user_id = any($2::uuid[])`, ids["engagementA"], []string{otherInternal, disabledMember, bannedMember, ids["clientUser"]})
			f.exec(`delete from organisation_members where organisation_id = $1 and user_id = any($2::uuid[])`, ids["orgA"], []string{otherInternal, disabledMember, bannedMember})
		})

		// Disabled and banned org members must not resolve as mentions.
		var created CommentRecord
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			created, _, err = c.CreateComment(ctx, ta, CreateInput{
				TargetType: "finding", TargetID: ids["findingVisible"], Visibility: "private",
				Body: "Private note @" + otherInternal + "@test.invalid @" + disabledMember + "@test.invalid @" + bannedMember + "@test.invalid",
			})
			return
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.exec(`delete from comments where id = $1`, created.ID) })
		if !slices.Equal(created.Mentions, []string{otherInternal + "@test.invalid"}) {
			t.Fatalf("expected only active mention, got %v", created.Mentions)
		}

		// Author sees own private comment; another internal user and empty UserID do not.
		var authorList, otherList, anonList []ThreadedComment
		otherActor := authz.Actor{OrganisationID: ids["orgA"], UserID: otherInternal, Role: "consultant", TimeZone: "UTC"}
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			authorList, err = c.ListComments(ctx, ta, "finding", ids["findingVisible"], []string{"team", "private"})
			return
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.in(otherActor, func(ctx context.Context) (err error) {
			otherList, err = c.ListComments(ctx, actorOf(otherActor), "finding", ids["findingVisible"], []string{"team", "private"})
			return
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			anonList, err = c.ListComments(ctx, Actor{OrganisationID: ids["orgA"]}, "finding", ids["findingVisible"], nil)
			return
		}); err != nil {
			t.Fatal(err)
		}
		containsComment := func(list []ThreadedComment, id string) bool {
			for _, tc := range list {
				if tc.ID == id {
					return true
				}
			}
			return false
		}
		if !containsComment(authorList, created.ID) {
			t.Fatal("author did not see own private comment")
		}
		if containsComment(otherList, created.ID) {
			t.Fatal("another user saw author's private comment")
		}
		if containsComment(anonList, created.ID) {
			t.Fatal("empty actor saw private comment")
		}

		// Retest assignee dropdown excludes disabled, banned, and client members.
		var retests *EngagementRetests
		if err := f.in(f.tester, func(ctx context.Context) (err error) {
			retests, err = f.svc.GetEngagementRetests(ctx, ids["orgA"], ids["engagementA"])
			return
		}); err != nil {
			t.Fatal(err)
		}
		for _, m := range retests.Members {
			if m.UserID == disabledMember || m.UserID == bannedMember || m.UserID == ids["clientUser"] {
				t.Fatalf("ineligible member %+v leaked into retest assignees", m)
			}
		}

		// ReviseReportAfterRetest skips creating a revision when the engagement is archived.
		f.swapReports(t, failingReports{err: errors.New("must not be called on archived engagement")})
		_, archAttempt := f.newRetest("F-ARCH-REV", "ready_for_retest")
		f.exec(`update engagements set archived_at = now() where id = $1`, ids["engagementA"])
		defer f.exec(`update engagements set archived_at = null where id = $1`, ids["engagementA"])
		if err := f.in(f.tester, func(ctx context.Context) error {
			res, err := f.svc.ReviseReportAfterRetest(ctx, f.tester, archAttempt, ids["engagementA"])
			if err != nil {
				return err
			}
			if res.Attempt.UpdatedReportVersionID != nil {
				t.Fatalf("expected no report revision on archived engagement, got %v", *res.Attempt.UpdatedReportVersionID)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("blocks archived admin mutations, filters disabled contacts, and honours expired bans", func(t *testing.T) {
		ta := actorOf(f.tester)

		// Disabled contact is excluded from GetAdministration Contacts and cannot be granted portal access.
		disabledContactUser := NewID()
		disabledContactID := NewID()
		f.exec(`insert into users (id, email, name, disabled_at) values ($1, $2, 'Disabled Contact', now())`,
			disabledContactUser, "disabled-contact-"+disabledContactUser[:8]+"@test.invalid")
		f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values ($1, $2, $3, $4, 'Disabled Contact', $5)`,
			disabledContactID, ids["orgA"], ids["clientA"], disabledContactUser, "disabled-contact-"+disabledContactUser[:8]+"@test.invalid")

		// Expired-ban internal member remains assignable and mentionable.
		expiredBanUser := NewID()
		expiredBanEmail := "expired-ban-" + expiredBanUser[:8] + "@test.invalid"
		f.exec(`insert into users (id, email, name, banned, ban_expires) values ($1, $2, 'Expired Ban Member', true, now() - interval '1 hour')`,
			expiredBanUser, expiredBanEmail)
		f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, ids["orgA"], expiredBanUser)
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`,
			ids["orgA"], ids["engagementA"], expiredBanUser)

		var admin *Administration
		var retests *EngagementRetests
		if err := f.in(f.tester, func(ctx context.Context) error {
			var err error
			if admin, err = f.svc.GetAdministration(ctx, ids["orgA"], ids["engagementA"]); err != nil {
				return err
			}
			if _, err := f.svc.GrantAccess(ctx, ta, ids["engagementA"], disabledContactID, "standard"); !isPortalNotFound(err) {
				t.Fatalf("GrantAccess for disabled contact = %v, want PortalNotFound", err)
			}
			if retests, err = f.svc.GetEngagementRetests(ctx, ids["orgA"], ids["engagementA"]); err != nil {
				return err
			}
			comments := &Comments{D: f.d}
			rec, _, err := comments.CreateComment(ctx, ta, CreateInput{
				TargetType: "finding", TargetID: ids["findingVisible"], Visibility: "internal",
				Body: "Re-enabled @" + expiredBanEmail,
			})
			if err != nil {
				return err
			}
			if !slices.Contains(rec.Mentions, expiredBanEmail) {
				t.Fatalf("expected expired-ban member to be resolved in mentions, got %+v", rec.Mentions)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, c := range admin.Contacts {
			if c.ID == disabledContactID {
				t.Fatalf("disabled contact leaked into GetAdministration Contacts: %+v", c)
			}
		}
		foundExpired := false
		for _, m := range retests.Members {
			if m.UserID == expiredBanUser {
				foundExpired = true
			}
		}
		if !foundExpired {
			t.Fatalf("expired-ban member missing from retest assignees: %+v", retests.Members)
		}

		// Archived engagement rejects GrantAccess, SetFindingVisibility, and SetReportVisibility.
		f.exec(`update engagements set archived_at = now() where id = $1`, ids["engagementA"])
		defer f.exec(`update engagements set archived_at = null where id = $1`, ids["engagementA"])
		if err := f.in(f.tester, func(ctx context.Context) error {
			if _, err := f.svc.GrantAccess(ctx, ta, ids["engagementA"], ids["contactA"], "standard"); err == nil || !strings.Contains(err.Error(), "read-only") {
				t.Fatalf("archived GrantAccess = %v, want EngagementReadOnly", err)
			}
			if err := f.svc.SetFindingVisibility(ctx, ta, ids["engagementA"], ids["findingVisible"], false); err == nil || !strings.Contains(err.Error(), "read-only") {
				t.Fatalf("archived SetFindingVisibility = %v, want EngagementReadOnly", err)
			}
			if err := f.svc.SetFindingVisibility(ctx, ta, ids["engagementA"], ids["findingDraft"], true); !isPortalNotFound(err) {
				t.Fatalf("archived unpublished SetFindingVisibility = %v, want PortalNotFound", err)
			}
			if _, err := f.svc.SetReportVisibility(ctx, ta, ids["engagementA"], ids["reportPublishedVersion"], false); err == nil || !strings.Contains(err.Error(), "read-only") {
				t.Fatalf("archived SetReportVisibility = %v, want EngagementReadOnly", err)
			}
			if _, err := f.svc.SetReportVisibility(ctx, ta, ids["engagementA"], newID(), true); !isPortalNotFound(err) {
				t.Fatalf("archived missing version SetReportVisibility = %v, want PortalNotFound", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Cancelled engagement refuses portal comments with EngagementReadOnly.
		f.exec(`update engagements set archived_at = null, status = 'cancelled' where id = $1`, ids["engagementA"])
		defer f.exec(`update engagements set status = 'proposed' where id = $1`, ids["engagementA"])
		if err := f.in(f.client, func(ctx context.Context) error {
			ca := actorOf(f.client)
			if _, _, err := f.svc.AddComment(ctx, ca, CommentInput{TargetType: "finding", TargetID: ids["findingVisible"], Body: "cancelled comment", ExpectedEngagementID: ids["engagementA"]}); err == nil || !strings.Contains(err.Error(), "read-only") {
				t.Fatalf("cancelled finding AddComment = %v, want EngagementReadOnly", err)
			}
			if _, _, err := f.svc.AddComment(ctx, ca, CommentInput{TargetType: "report", TargetID: ids["reportReview"], Body: "cancelled report comment", ExpectedEngagementID: ids["engagementA"]}); err == nil || !strings.Contains(err.Error(), "read-only") {
				t.Fatalf("cancelled report AddComment = %v, want EngagementReadOnly", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.exec(`update engagements set status = 'proposed' where id = $1`, ids["engagementA"])

		// Sharing an archived report version is refused even on an active engagement,
		// while GetAdministration still returns the reportStatus and keeps shared/shareable superseded versions visible alongside newer drafts.
		f.exec(`update engagements set archived_at = null where id = $1`, ids["engagementA"])
		f.exec(`update reports set status = 'archived' where id = $1`, ids["reportPublished"])
		defer f.exec(`update reports set status = 'published' where id = $1`, ids["reportPublished"])
		if err := f.in(f.tester, func(ctx context.Context) error {
			if _, err := f.svc.SetReportVisibility(ctx, ta, ids["engagementA"], ids["reportPublishedVersion"], true); !isPortalNotFound(err) {
				t.Fatalf("SetReportVisibility on archived report = %v, want PortalNotFound", err)
			}
			admin, err := f.svc.GetAdministration(ctx, ids["orgA"], ids["engagementA"])
			if err != nil {
				return err
			}
			foundArchived := false
			for _, rep := range admin.Reports {
				if rep.VersionID == ids["reportPublishedVersion"] && rep.ReportStatus == "archived" {
					foundArchived = true
				}
			}
			if !foundArchived {
				t.Fatalf("archived report missing reportStatus in GetAdministration: %+v", admin.Reports)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// When a shared published report gets a new draft v2 (superseding v1), GetAdministration must keep v1 visible so staff can still hide it.
		f.exec(`update reports set status = 'draft', current_version = 2 where id = $1`, ids["reportPublished"])
		f.exec(`update report_versions set status = 'superseded', client_visible = true where id = $1`, ids["reportPublishedVersion"])
		v2ID := NewID()
		f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, client_visible)
select $1, organisation_id, report_id, 2, 'draft', content, false from report_versions where id = $2`, v2ID, ids["reportPublishedVersion"])
		defer func() {
			f.exec(`delete from report_versions where id = $1`, v2ID)
			f.exec(`update report_versions set status = 'published', client_visible = true where id = $1`, ids["reportPublishedVersion"])
			f.exec(`update reports set status = 'published', current_version = 1 where id = $1`, ids["reportPublished"])
		}()
		if err := f.in(f.tester, func(ctx context.Context) error {
			admin, err := f.svc.GetAdministration(ctx, ids["orgA"], ids["engagementA"])
			if err != nil {
				return err
			}
			var sawV1, sawV2 bool
			for _, rep := range admin.Reports {
				if rep.VersionID == ids["reportPublishedVersion"] && rep.Version == 1 && rep.VersionStatus == "superseded" && rep.ClientVisible {
					sawV1 = true
				}
				if rep.VersionID == v2ID && rep.Version == 2 && rep.VersionStatus == "draft" && !rep.ClientVisible {
					sawV2 = true
				}
			}
			if !sawV1 || !sawV2 {
				t.Fatalf("expected both superseded shared v1 and draft v2 in GetAdministration, got %+v", admin.Reports)
			}
			// Staff can hide v1, and v1 remains listed as shareable superseded while v2 is draft.
			if _, err := f.svc.SetReportVisibility(ctx, ta, ids["engagementA"], ids["reportPublishedVersion"], false); err != nil {
				return err
			}
			admin, err = f.svc.GetAdministration(ctx, ids["orgA"], ids["engagementA"])
			if err != nil {
				return err
			}
			sawV1Hidden := false
			for _, rep := range admin.Reports {
				if rep.VersionID == ids["reportPublishedVersion"] && !rep.ClientVisible {
					sawV1Hidden = true
				}
			}
			if !sawV1Hidden {
				t.Fatalf("expected hidden superseded v1 to remain manageable in GetAdministration, got %+v", admin.Reports)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestPortalRetestRequestIsNotDuplicated(t *testing.T) {
	f := setup(t)
	ids := f.ids
	ca := actorOf(f.client)
	request := func() error {
		return f.in(f.client, func(ctx context.Context) error {
			_, _, err := f.svc.RequestRetest(ctx, ca, ids["findingVisible"], "please")
			return err
		})
	}
	// Two requests at once open one retest.
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- request() }()
	}
	var opened, refused int
	for range 2 {
		var e *apperr.Error
		switch err := <-errs; {
		case err == nil:
			opened++
		case errors.As(err, &e) && e.Message == "A retest is already open for this finding":
			refused++
		default:
			t.Fatal(err)
		}
	}
	if opened != 1 || refused != 1 {
		t.Fatalf("opened %d, refused %d", opened, refused)
	}
	// A completed retest does not block the next one.
	f.exec(`update retest_attempts set status = 'completed', outcome = 'not_remediated', completed_at = now() where finding_id = $1`, ids["findingVisible"])
	if err := request(); err != nil {
		t.Fatal(err)
	}
	// Staff could not complete a retest of a closed finding, so none is opened.
	f.exec(`update retest_attempts set status = 'completed', outcome = 'fixed', completed_at = now() where finding_id = $1`, ids["findingVisible"])
	f.exec(`update findings set status = 'closed' where id = $1`, ids["findingVisible"])
	var e *apperr.Error
	if err := request(); !errors.As(err, &e) || e.Message != "A retest cannot be requested for a closed finding" {
		t.Fatal(err)
	}
}

// Work on a revision must not show in the portal until it is issued.
func TestPortalShowsReportsAsTheyWereIssued(t *testing.T) {
	f := setup(t)
	ids := f.ids
	v1, report := ids["reportPublishedVersion"], ids["reportPublished"]
	f.exec(`update report_versions set content = content || '{"title":"Harbour review"}', client_visible = true, published_at = now() where id = $1`, v1)
	seen := func() (title, status string) {
		t.Helper()
		for _, r := range f.mustPortal(f.client, ids["engagementA"]).Reports {
			if r.VersionID == v1 {
				return r.Title, r.VersionStatus
			}
		}
		t.Fatal("the issued version is not listed")
		return
	}
	search := func(query string) (hits int) {
		t.Helper()
		if err := f.in(f.client, func(ctx context.Context) error {
			results, err := f.svc.ClientSearch(ctx, actorOf(f.client), query)
			for _, r := range results {
				if r.Type == "report" && r.ID == v1 {
					hits++
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return hits
	}
	// Staff start a revision and rename it.
	v2 := newID()
	f.exec(`update report_versions set status = 'superseded' where id = $1`, v1)
	f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, created_by)
select $1, organisation_id, report_id, version + 1, 'draft', content || '{"title":"Unannounced rename"}', created_by from report_versions where id = $2`, v2, v1)
	f.exec(`update reports set title = 'Unannounced rename', status = 'draft', current_version = current_version + 1 where id = $1`, report)
	if title, status := seen(); title != "Harbour review" || status != "published" {
		t.Fatalf("the client sees %q, %s", title, status)
	}
	if search("harbour") != 1 || search("unannounced") != 0 {
		t.Fatal("search uses the draft's title")
	}
	// Once the revision is issued, the old version really is superseded.
	f.exec(`update report_versions set status = 'published', immutable = true, client_visible = true, published_at = now() where id = $1`, v2)
	f.exec(`update reports set status = 'published' where id = $1`, report)
	if title, status := seen(); title != "Harbour review" || status != "superseded" {
		t.Fatalf("after issue the client sees %q, %s", title, status)
	}
}

func TestRetestNotificationsRespectFindingClientVisibility(t *testing.T) {
	f := setup(t)
	ids := f.ids
	hiddenFinding := ids["findingHidden"]
	visibleFinding := ids["findingVisible"]
	// Make hiddenFinding published-but-not-client-visible so retests can run on it.
	f.exec(`update findings set status = 'published', published_at = now(), client_visible = false where id = $1`, hiddenFinding)

	newAttempt := func(findingID string) string {
		id := newID()
		f.exec(`insert into retest_attempts (id, organisation_id, finding_id, requested_by, status, original_finding_version)
values ($1, $2, $3, $4, 'requested', 1)`, id, ids["orgA"], findingID, ids["tester"])
		return id
	}

	// CancelRetest on an unshared finding must not notify clients.
	hiddenCancel := newAttempt(hiddenFinding)
	var cancelEvs []events.Event
	if err := f.in(f.tester, func(ctx context.Context) error {
		var err error
		cancelEvs, err = f.svc.CancelRetest(ctx, f.tester, ids["engagementA"], hiddenCancel, "Not needed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(cancelEvs) != 1 || cancelEvs[0].Audience == events.AudienceAll || cancelEvs[0].ClientSafe == nil || *cancelEvs[0].ClientSafe {
		t.Fatalf("unshared cancel leaked to client audience: %+v", cancelEvs)
	}

	// CompleteRetest on an unshared finding must explicitly set ClientSafe=false.
	hiddenComplete := newAttempt(hiddenFinding)
	_, completeEvs, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: hiddenComplete, Outcome: "fixed"})
	if err != nil {
		t.Fatal(err)
	}
	if len(completeEvs) != 1 || completeEvs[0].Audience == events.AudienceAll || completeEvs[0].ClientSafe == nil || *completeEvs[0].ClientSafe {
		t.Fatalf("unshared complete leaked to client audience: %+v", completeEvs)
	}

	// CancelRetest and CompleteRetest on a shared finding still notify clients.
	visibleCancel := newAttempt(visibleFinding)
	if err := f.in(f.tester, func(ctx context.Context) error {
		var err error
		cancelEvs, err = f.svc.CancelRetest(ctx, f.tester, ids["engagementA"], visibleCancel, "Rescheduling")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(cancelEvs) != 1 || cancelEvs[0].Audience != events.AudienceAll || cancelEvs[0].ClientSafe == nil || !*cancelEvs[0].ClientSafe {
		t.Fatalf("shared cancel should notify clients: %+v", cancelEvs)
	}
	visibleComplete := newAttempt(visibleFinding)
	_, visibleCompleteEvs, err := f.svc.CompleteRetestFlow(f.ctx, f.tester, CompleteInput{AttemptID: visibleComplete, Outcome: "not_remediated"})
	if err != nil {
		t.Fatal(err)
	}
	if len(visibleCompleteEvs) != 1 || visibleCompleteEvs[0].Audience != events.AudienceAll || visibleCompleteEvs[0].ClientSafe == nil || !*visibleCompleteEvs[0].ClientSafe {
		t.Fatalf("shared complete should notify clients: %+v", visibleCompleteEvs)
	}
}

func TestReportCommentsKeepNotifyingClientsDuringDraftRevision(t *testing.T) {
	f := setup(t)
	ids := f.ids
	v1, report := ids["reportPublishedVersion"], ids["reportPublished"]
	f.exec(`update report_versions set content = content || '{"title":"Issued Q1 Report"}', client_visible = true, published_at = now() where id = $1`, v1)
	// Start an unpublished draft revision v2 that renames reports.title.
	v2 := newID()
	f.exec(`update report_versions set status = 'superseded' where id = $1`, v1)
	f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, created_by)
select $1, organisation_id, report_id, version + 1, 'draft', content || '{"title":"Internal Draft v2"}', created_by from report_versions where id = $2`, v2, v1)
	f.exec(`update reports set title = 'Internal Draft v2', status = 'draft', current_version = current_version + 1 where id = $1`, report)

	var commentEvs, replyEvs, archivedEvs []events.Event
	var created CommentRecord
	comments := &Comments{D: f.d}
	if err := f.in(f.tester, func(ctx context.Context) error {
		var err error
		created, commentEvs, err = comments.CreateComment(ctx, actorOf(f.tester), CreateInput{
			TargetType: "report", TargetID: report, Body: "Please review section 2", Visibility: "client",
			Title: "Comment on Internal Draft v2",
		})
		if err != nil {
			return err
		}
		_, replyEvs, err = comments.ReplyComment(ctx, actorOf(f.tester), ReplyInput{
			ParentID: created.ID, Body: "Updated table reference", Visibility: "client",
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	hasClientEvent := func(evs []events.Event, eventType string) bool {
		for _, e := range evs {
			if e.EventType == eventType && !e.WebhookOnly && e.ClientSafe != nil && *e.ClientSafe &&
				strings.Contains(e.Title, "Issued Q1 Report") && !strings.Contains(e.Title, "Internal Draft v2") {
				return true
			}
		}
		return false
	}
	if !hasClientEvent(commentEvs, "comment.created") {
		t.Fatalf("expected client-safe comment.created with issued v1 title, got %+v", commentEvs)
	}
	if !hasClientEvent(replyEvs, "comment.replied") {
		t.Fatalf("expected client-safe comment.replied with issued v1 title, got %+v", replyEvs)
	}

	// Archiving the report withdraws it from the portal, so subsequent comments stay internal.
	f.exec(`update reports set status = 'archived' where id = $1`, report)
	if err := f.in(f.tester, func(ctx context.Context) error {
		var err error
		_, archivedEvs, err = comments.ReplyComment(ctx, actorOf(f.tester), ReplyInput{
			ParentID: created.ID, Body: "Internal wrap-up", Visibility: "client",
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, e := range archivedEvs {
		if e.ClientSafe != nil && *e.ClientSafe {
			t.Fatalf("archived report reply should not be client-safe: %+v", archivedEvs)
		}
	}
}

func TestClientPortalCommentImmutabilityAfterClosureAcceptanceOrUnsharing(t *testing.T) {
	f := setup(t)
	ids := f.ids
	ca := actorOf(f.client)

	var findingComment, reportComment CommentRecord
	if err := f.in(f.client, func(ctx context.Context) error {
		var err error
		findingComment, _, err = f.svc.AddComment(ctx, ca, CommentInput{
			TargetType: "finding", TargetID: ids["findingVisible"], Body: "Initial remediation note", ExpectedEngagementID: ids["engagementA"],
		})
		if err != nil {
			return err
		}
		reportComment, _, err = f.svc.AddComment(ctx, ca, CommentInput{
			TargetType: "report", TargetID: ids["reportReview"], Body: "Initial review note", ExpectedEngagementID: ids["engagementA"],
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	edited := "Tampered text"
	// Unsharing the finding makes the client's comment unreachable for edit/removal.
	f.exec(`update findings set client_visible = false where id = $1`, ids["findingVisible"])
	for _, body := range []*string{&edited, nil} {
		err := f.in(f.client, func(ctx context.Context) error {
			return f.svc.ChangeComment(ctx, f.client, findingComment.ID, body)
		})
		requireName(t, err, "NotFoundError")
	}
	f.exec(`update findings set client_visible = true where id = $1`, ids["findingVisible"])

	// Closing or resolving the finding locks client edits and removals.
	for _, status := range []string{"resolved", "closed"} {
		f.exec(`update findings set status = $2 where id = $1`, ids["findingVisible"], status)
		for _, body := range []*string{&edited, nil} {
			err := f.in(f.client, func(ctx context.Context) error {
				return f.svc.ChangeComment(ctx, f.client, findingComment.ID, body)
			})
			if err == nil || !strings.Contains(err.Error(), "Comments cannot be changed on a "+status+" finding") {
				t.Fatalf("%s finding ChangeComment(%v) = %v", status, body != nil, err)
			}
		}
	}
	f.exec(`update findings set status = 'published' where id = $1`, ids["findingVisible"])

	// Moving a report out of client_review (approved or published) blocks both
	// new client comments and editing/removing existing client comments.
	for _, status := range []string{"approved", "published"} {
		f.exec(`update report_versions set status = $2 where id = $1`, ids["reportReviewVersion"], status)
		f.exec(`update reports set status = $2 where id = $1`, ids["reportReview"], status)
		err := f.in(f.client, func(ctx context.Context) error {
			_, _, err := f.svc.AddComment(ctx, ca, CommentInput{
				TargetType: "report", TargetID: ids["reportReview"], Body: "Late report comment", ExpectedEngagementID: ids["engagementA"],
			})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "Comments can only be added while a report is in client review") {
			t.Fatalf("%s report AddComment = %v", status, err)
		}
		for _, body := range []*string{&edited, nil} {
			err := f.in(f.client, func(ctx context.Context) error {
				return f.svc.ChangeComment(ctx, f.client, reportComment.ID, body)
			})
			if err == nil || !strings.Contains(err.Error(), "Comments cannot be changed after a report has left client review") {
				t.Fatalf("%s report ChangeComment(%v) = %v", status, body != nil, err)
			}
		}
	}

	// Sharing a later revision (v2) in client_review must NOT unlock comments
	// written on the already-published v1, while allowing edits to new v2 comments.
	v2ID := newID()
	f.exec(`update report_versions set status = 'superseded', immutable = true, published_at = now() - interval '1 minute', client_visible = true where id = $1`, ids["reportReviewVersion"])
	f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, client_visible, created_by, created_at)
select $1, organisation_id, report_id, 2, 'client_review', content, true, created_by, now() from report_versions where id = $2`, v2ID, ids["reportReviewVersion"])
	f.exec(`update reports set status = 'client_review', current_version = 2 where id = $1`, ids["reportReview"])

	for _, body := range []*string{&edited, nil} {
		err := f.in(f.client, func(ctx context.Context) error {
			return f.svc.ChangeComment(ctx, f.client, reportComment.ID, body)
		})
		if err == nil || !strings.Contains(err.Error(), "earlier accepted or published report version") {
			t.Fatalf("v2 client_review ChangeComment on v1 comment (%v) = %v", body != nil, err)
		}
	}

	var v2Comment CommentRecord
	if err := f.in(f.client, func(ctx context.Context) error {
		var err error
		v2Comment, _, err = f.svc.AddComment(ctx, ca, CommentInput{
			TargetType: "report", TargetID: ids["reportReview"], Body: "Comment on v2", ExpectedEngagementID: ids["engagementA"],
		})
		return err
	}); err != nil {
		t.Fatalf("AddComment on v2 client_review = %v", err)
	}
	v2Edited := "Updated comment on v2"
	if err := f.in(f.client, func(ctx context.Context) error {
		return f.svc.ChangeComment(ctx, f.client, v2Comment.ID, &v2Edited)
	}); err != nil {
		t.Fatalf("ChangeComment on new v2 comment = %v", err)
	}

	var page *EngagementData
	if err := f.in(f.client, func(ctx context.Context) error {
		var err error
		page, err = f.svc.GetEngagement(ctx, ca, ids["engagementA"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var seenV1, seenV2 bool
	for _, c := range page.Comments {
		if c.ID == reportComment.ID {
			seenV1 = true
			if c.CanEdit || c.CanRemove {
				t.Fatalf("v1 comment should expose CanEdit=false, CanRemove=false during v2 review: %+v", c)
			}
		}
		if c.ID == v2Comment.ID {
			seenV2 = true
			if !c.CanEdit || !c.CanRemove {
				t.Fatalf("new v2 comment should remain editable/removable during v2 review: %+v", c)
			}
		}
	}
	if !seenV1 || !seenV2 {
		t.Fatalf("expected both report comments in GetEngagement: seenV1=%v seenV2=%v", seenV1, seenV2)
	}

	// Unsharing the current report version returns NotFoundError on client ChangeComment.
	f.exec(`update report_versions set client_visible = false where id = $1`, v2ID)
	err := f.in(f.client, func(ctx context.Context) error {
		return f.svc.ChangeComment(ctx, f.client, v2Comment.ID, &edited)
	})
	requireName(t, err, "NotFoundError")
}

func TestPortalReportRevisionStatusAndLatestApprovedScopeSearch(t *testing.T) {
	f := setup(t)
	ids := f.ids
	ca := actorOf(f.client)

	// 1. An unshared v2 revision in internal_review must not leak r.status = "internal_review"
	//    on the issued published v1 row returned by GetEngagement.
	v2ID := newID()
	f.exec(`update report_versions set status = 'superseded', immutable = true, published_at = now() - interval '2 minutes', client_visible = true, content = '{"title":"Issued Published Report"}'::jsonb where id = $1`, ids["reportPublishedVersion"])
	f.exec(`insert into report_versions (id, organisation_id, report_id, version, status, content, client_visible, created_by, created_at)
select $1, organisation_id, report_id, 2, 'internal_review', '{"title":"Secret Internal Revision"}'::jsonb, false, created_by, now() from report_versions where id = $2`, v2ID, ids["reportPublishedVersion"])
	f.exec(`update reports set status = 'internal_review', current_version = 2, title = 'Secret Internal Revision' where id = $1`, ids["reportPublished"])

	page := f.mustPortal(f.client, ids["engagementA"])
	var foundPublished bool
	for _, r := range page.Reports {
		if r.ID == ids["reportPublished"] {
			foundPublished = true
			if r.ReportStatus != "published" || r.VersionStatus != "published" {
				t.Fatalf("issued v1 leaked unshared v2 workflow status: %+v", r)
			}
			if r.Title == "Secret Internal Revision" {
				t.Fatalf("issued v1 leaked unshared v2 title: %+v", r)
			}
		}
		if r.ID == ids["reportReview"] {
			if r.ReportStatus != "client_review" || r.VersionStatus != "client_review" {
				t.Fatalf("active client_review version must keep reportStatus=client_review: %+v", r)
			}
		}
	}
	if !foundPublished {
		t.Fatal("published report v1 missing from GetEngagement")
	}

	// 2. ClientSearch must search only the latest approved scope_version, never
	//    items removed from an earlier superseded approved scope_version.
	sv1, sv2 := newID(), newID()
	f.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, approved_at, created_by) values
($1, $3, $4, 10, 'approved', now() - interval '1 hour', $5),
($2, $3, $4, 11, 'approved', now(), $5)`, sv1, sv2, ids["orgA"], ids["engagementA"], ids["tester"])
	f.exec(`insert into scope_items (id, organisation_id, engagement_id, scope_version_id, type, name, value, scope_status) values
($1, $3, $4, $5, 'domain', 'SupersededLegacyHostV10', 'legacy.example.invalid', 'in_scope'),
($2, $3, $4, $6, 'domain', 'CurrentApprovedHostV11', 'current.example.invalid', 'in_scope')`,
		newID(), newID(), ids["orgA"], ids["engagementA"], sv1, sv2)

	var oldHits, newHits []SearchResult
	if err := f.in(f.client, func(ctx context.Context) error {
		var err error
		if oldHits, err = f.svc.ClientSearch(ctx, ca, "SupersededLegacyHostV10"); err != nil {
			return err
		}
		newHits, err = f.svc.ClientSearch(ctx, ca, "CurrentApprovedHostV11")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(oldHits) != 0 {
		t.Fatalf("superseded approved scope item leaked into portal ClientSearch: %+v", oldHits)
	}
	if len(newHits) != 1 || newHits[0].Type != "scope" || newHits[0].Title != "CurrentApprovedHostV11" {
		t.Fatalf("expected latest approved scope item in portal ClientSearch, got %+v", newHits)
	}
}
