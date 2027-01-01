package findings

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dingodocs/internal/authz"
	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/storage"
)

// HTTP-level tests for every /api/app/findings/* endpoint (the server-action
// replacements in src/server/actions/{findings,finding-assist,evidence}.ts
// and the page-data GETs). They run through the same SameOrigin middleware
// as server.New.

// act posts a same-origin SPA action (Origin + X-DingoDocs-Action).
func (f *fixture) act(path, cookie string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.do("POST", path, cookie, body, map[string]string{"Origin": "http://localhost:3000", "X-DingoDocs-Action": "1"})
}

func (f *fixture) get(path, cookie string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.do("GET", path, cookie, nil, nil)
}

type actionErr struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	RequestID string `json:"requestId"`
}

func wantAction(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	var e actionErr
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if rec.Code != status || e.Error.Code != code || (message != "" && e.Error.Message != message) {
		t.Fatalf("want %d %s %q, got %d %s", status, code, message, rec.Code, rec.Body.String())
	}
}

func wantOK(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"ok":true`) {
		t.Fatalf("want 200 {ok:true...}, got %d %s", rec.Code, rec.Body.String())
	}
}

func (f *fixture) count(sql string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fixture) scalar(sql string, args ...any) string {
	f.t.Helper()
	var s *string
	if err := f.pool.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		f.t.Fatal(sql, err)
	}
	return deref(s)
}

const approvedTemplateSQL = `insert into finding_templates (id, organisation_id, stable_key, version, title, summary, technical_description, severity, remediation, review_status, tags, mappings)
values ($1,$2,$3,1,$4,'Summary text.','Technical text.','high','Fix it.','approved','{web}','[{"framework":"CWE","reference":"CWE-79"}]')`

func TestFindingActionsHTTP(t *testing.T) {
	f := newFixture(t)
	org, otherOrg := f.org("Actions Tenant"), f.org("Other Actions Tenant")
	ownerID, consultantID, outsiderID, readOnlyID := f.user("Owner"), f.user("Consultant"), f.user("Outsider"), f.user("Read Only")
	f.member(org, ownerID, "organisation_owner")
	f.member(org, consultantID, "consultant")
	f.member(org, readOnlyID, "read_only")
	f.member(otherOrg, outsiderID, "organisation_owner")
	client := f.client(org)
	engagement, otherEngagement := f.engagement(org, client), f.engagement(org, client)
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'consultant')`, org, engagement, consultantID)
	owner, consultant, outsider, readOnly := f.session(ownerID), f.session(consultantID), f.session(outsiderID), f.session(readOnlyID)
	templateID := f.id()
	f.exec(approvedTemplateSQL, templateID, org, "xss-"+templateID[:8], "Reflected XSS")
	P := "/api/app/findings"

	t.Run("CSRF: mutations need same-origin and the action header", func(t *testing.T) {
		path := P + "/engagements/" + engagement + "/findings"
		body := map[string]any{"templateId": templateID, "identifier": "CSRF-1"}
		for name, headers := range map[string]map[string]string{
			"no header":    {"Origin": "http://localhost:3000"},
			"cross origin": {"Origin": "https://evil.example", "X-DingoDocs-Action": "1"},
			"no origin":    {"X-DingoDocs-Action": "1"},
		} {
			rec := f.do("POST", path, owner, body, headers)
			if rec.Code != 403 || !strings.Contains(rec.Body.String(), `"code":"csrf_failed"`) {
				t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
			}
		}
		// Sec-Fetch-Site: same-origin without Origin is accepted.
		rec := f.do("POST", path, owner, map[string]any{"templateId": templateID, "identifier": "CSRF-OK"},
			map[string]string{"Sec-Fetch-Site": "same-origin", "X-DingoDocs-Action": "1"})
		wantOK(t, rec)
		if f.count(`select count(*) from findings where engagement_id = $1 and identifier = 'CSRF-1'`, engagement) != 0 {
			t.Fatal("blocked request wrote a finding")
		}
		// GETs (page data) are not CSRF-gated.
		if rec := f.get(P+"/engagements/"+engagement+"/qa", owner); rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	var findingID string
	t.Run("createEngagementFindingAction", func(t *testing.T) {
		path := P + "/engagements/" + engagement + "/findings"
		// unauthenticated -> 401 before anything else
		wantAction(t, f.act(path, "", map[string]any{}), 401, "authentication_required", "")
		// bad bound id -> zod 400
		rec := f.act(P+"/engagements/not-a-uuid/findings", owner, map[string]any{})
		wantAction(t, rec, 400, "validation_error", "")
		// read_only member lacks finding:create -> 403 before the body is validated
		wantAction(t, f.act(path, readOnly, map[string]any{}), 403, "permission_denied", "")
		// cross-tenant member: not a member of this org -> 403/404, never 200
		if rec := f.act(path, outsider, map[string]any{"templateId": templateID, "identifier": "X-1"}); rec.Code < 400 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		// body validation
		wantAction(t, f.act(path, owner, map[string]any{"templateId": "nope", "identifier": "A-1"}), 400, "validation_error", "")
		wantAction(t, f.act(path, owner, map[string]any{"templateId": templateID, "identifier": "   "}), 400, "validation_error", "")
		// success: assets list honoured, response is exactly {"ok":true}
		asset := f.id()
		f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values ($1,$2,$3,'App','application','app.test')`, asset, org, engagement)
		rec = f.act(path, consultant, map[string]any{"templateId": templateID, "identifier": "XSS-1", "assetIds": []string{asset}})
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		findingID = f.scalar(`select id::text from findings where engagement_id = $1 and identifier = 'XSS-1'`, engagement)
		if f.count(`select count(*) from finding_assets where finding_id = $1 and asset_id = $2`, findingID, asset) != 1 {
			t.Fatal("asset link")
		}
		// duplicate identifier: the unique violation explains itself
		wantAction(t, f.act(path, owner, map[string]any{"templateId": templateID, "identifier": "XSS-1"}), 409, "conflict", "A finding with this identifier already exists on the engagement, or was removed from it. Use another identifier.")
		// unknown asset: FindingScopeError message reaches the user
		rec = f.act(path, owner, map[string]any{"templateId": templateID, "identifier": "XSS-2", "assetIds": []string{f.id()}})
		wantAction(t, rec, 422, "action_failed", "")
		if !strings.Contains(rec.Body.String(), "not available") {
			t.Fatal(rec.Body.String())
		}
		// non-UUID asset id: TS hit Postgres (22P02) -> fallback
		wantAction(t, f.act(path, owner, map[string]any{"templateId": templateID, "identifier": "XSS-3", "assetIds": []string{"zzz"}}),
			422, "action_failed", "Finding could not be created")
		// another org's template is invisible: scope error, not a leak
		foreignTemplate := f.id()
		f.exec(approvedTemplateSQL, foreignTemplate, otherOrg, "foreign-"+foreignTemplate[:8], "Foreign")
		rec = f.act(path, owner, map[string]any{"templateId": foreignTemplate, "identifier": "XSS-4"})
		wantAction(t, rec, 422, "action_failed", "")
	})

	t.Run("createCustomEngagementFinding", func(t *testing.T) {
		path := P + "/engagements/" + engagement + "/custom-finding"
		// unauthenticated -> 401
		wantAction(t, f.act(path, "", map[string]any{"identifier": "CUST-ANON", "title": "Nope", "severity": "low"}), 401, "authentication_required", "")
		// invalid engagement UUID -> 400
		wantAction(t, f.act(P+"/engagements/not-a-uuid/custom-finding", owner, map[string]any{"identifier": "CUST-BAD", "title": "Nope", "severity": "low"}), 400, "validation_error", "")
		// read_only lacks finding:create -> 403
		wantAction(t, f.act(path, readOnly, map[string]any{"identifier": "CUST-RO", "title": "Nope", "severity": "low"}), 403, "permission_denied", "")
		// cross-tenant member -> >=400
		if rec := f.act(path, outsider, map[string]any{"identifier": "CUST-OUT", "title": "Nope", "severity": "low"}); rec.Code < 400 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		// unassigned consultant on otherEngagement -> 403
		otherPath := P + "/engagements/" + otherEngagement + "/custom-finding"
		wantAction(t, f.act(otherPath, consultant, map[string]any{"identifier": "CUST-UN", "title": "Unassigned", "severity": "high"}), 403, "permission_denied", "")
		// validation failures
		wantAction(t, f.act(path, owner, map[string]any{"identifier": "   ", "title": "Valid title", "severity": "high"}), 400, "validation_error", "")
		wantAction(t, f.act(path, owner, map[string]any{"identifier": "CUST-1", "title": "x", "severity": "high"}), 400, "validation_error", "")
		wantAction(t, f.act(path, owner, map[string]any{"identifier": "CUST-1", "title": "Valid title", "severity": "bogus"}), 400, "validation_error", "")
		// unknown and non-UUID assetIds -> 422
		wantAction(t, f.act(path, owner, map[string]any{"identifier": "CUST-A1", "title": "Valid title", "severity": "low", "assetIds": []string{f.id()}}), 422, "action_failed", "")
		wantAction(t, f.act(path, owner, map[string]any{"identifier": "CUST-A2", "title": "Valid title", "severity": "low", "assetIds": []string{"zzz"}}), 422, "action_failed", "Finding could not be created")
		// success with linked asset and no template
		asset := f.id()
		f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values ($1,$2,$3,'Payment API','application','pay.test')`, asset, org, engagement)
		rec := f.act(path, consultant, map[string]any{
			"identifier": "CUST-1",
			"title":      "Business logic race in checkout",
			"severity":   "high",
			"assetIds":   []string{asset},
		})
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		customID := f.scalar(`select id::text from findings where engagement_id = $1 and identifier = 'CUST-1'`, engagement)
		if customID == "" {
			t.Fatal("custom finding not inserted")
		}
		if f.count(`select count(*) from findings where id = $1 and template_id is null and status = 'draft' and author_id = $2`, customID, consultantID) != 1 {
			t.Fatal("expected draft custom finding authored by consultant with null template_id")
		}
		if f.count(`select count(*) from finding_assets where finding_id = $1 and asset_id = $2`, customID, asset) != 1 {
			t.Fatal("custom finding asset link missing")
		}
		if f.count(`select count(*) from finding_versions where finding_id = $1 and version = 1`, customID) != 1 {
			t.Fatal("custom finding v1 snapshot missing")
		}
		// duplicate identifier returns 409 conflict
		wantAction(t, f.act(path, owner, map[string]any{"identifier": "CUST-1", "title": "Duplicate", "severity": "low"}), 409, "conflict", "")
	})

	t.Run("updateFindingNarrativeAction", func(t *testing.T) {
		path := P + "/findings/" + findingID + "/narrative"
		base := func() map[string]any {
			return map[string]any{"engagementId": engagement, "title": "Reflected XSS in search", "severity": "high",
				"changeSummary": "Narrative edit", "executiveSummary": "Attackers can run script.", "references": "https://a.example\nhttps://b.example",
				"mappings": "CWE | CWE-79 | Cross-site scripting", "attackTechniques": "T1059, T1189", "complianceTags": []string{"PCI DSS", "Bogus", "SOC 2"},
				"severityLocked": "on", "cvssScore": "6.1", "dueAt": "2031-03-04"}
		}
		// engagementId must be a UUID (bound arg parsed first)
		b := base()
		b["engagementId"] = "nope"
		wantAction(t, f.act(path, owner, b), 400, "validation_error", "")
		// finding in another engagement -> assertFindingEngagement scope error
		other := map[string]any{"engagementId": otherEngagement}
		for k, v := range base() {
			if k != "engagementId" {
				other[k] = v
			}
		}
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'consultant')`, org, otherEngagement, consultantID)
		wantAction(t, f.act(path, consultant, other), 422, "action_failed", "Finding record is not available in the active organisation")
		// validation after the guard
		b = base()
		b["changeSummary"] = "x"
		wantAction(t, f.act(path, owner, b), 400, "validation_error", "")
		b = base()
		b["cvssScore"] = "abc"
		wantAction(t, f.act(path, owner, b), 400, "validation_error", "")
		wantOK(t, f.act(path, consultant, base()))
		var title, severity, cvss, due, tags, refs, techniques, version string
		_ = f.pool.QueryRow(context.Background(), `select title, severity::text, cvss_score::text, to_char(due_at at time zone 'UTC','YYYY-MM-DD'),
array_to_string(compliance_tags, ','), array_to_string("references", ','), array_to_string(attack_techniques, ','), version::text from findings where id = $1`, findingID).
			Scan(&title, &severity, &cvss, &due, &tags, &refs, &techniques, &version)
		if title != "Reflected XSS in search" || severity != "high" || cvss != "6.1" || due != "2031-03-04" ||
			tags != "PCI DSS,SOC 2" || refs != "https://a.example,https://b.example" || techniques != "T1059,T1189" || version != "2" {
			t.Fatal(title, severity, cvss, due, tags, refs, techniques, version)
		}
	})

	t.Run("comments, evidence links and apply-template", func(t *testing.T) {
		comments := P + "/findings/" + findingID + "/comments"
		wantAction(t, f.act(comments, owner, map[string]any{"engagementId": engagement, "body": "", "visibility": "team"}), 400, "validation_error", "")
		wantAction(t, f.act(comments, owner, map[string]any{"engagementId": engagement, "body": "hi", "visibility": "public"}), 400, "validation_error", "")
		before := len(f.events.Events)
		wantOK(t, f.act(comments, owner, map[string]any{"engagementId": engagement, "body": "Team note", "visibility": "team"}))
		wantOK(t, f.act(comments, owner, map[string]any{"engagementId": engagement, "body": "Private note", "visibility": "private"}))
		if f.count(`select count(*) from comments where target_id = $1 and target_type = 'finding'`, findingID) != 2 {
			t.Fatal("comments not stored")
		}
		var emitted []string
		for _, e := range f.events.Events[before:] {
			emitted = append(emitted, e.EventType+":"+e.Payload["visibility"].(string))
			if e.ActionURL != "/engagements/"+engagement+"?view=findings&finding="+findingID || e.Title != "Comment on XSS-1" || e.EngagementID != engagement {
				t.Fatalf("%+v", e)
			}
		}
		if strings.Join(emitted, ",") != "comment.created:team" {
			t.Fatal("events", emitted)
		}
		// Client-visible comments require finding:approve; consultants cannot release them.
		wantAction(t, f.act(comments, consultant, map[string]any{"engagementId": engagement, "body": "Consultant client note", "visibility": "client"}), 403, "permission_denied", "")
		wantOK(t, f.act(comments, owner, map[string]any{"engagementId": engagement, "body": "Approved client note", "visibility": "client"}))

		links := P + "/findings/" + findingID + "/evidence-links"
		evidenceID := f.id()
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2,$3,$4,'shot.png','local',$5,'image/png',68,$6,$7,'internal','clean')`, evidenceID, org, client, engagement, org+"/x/shot.png", strings.Repeat("b", 64), ownerID)
		wantOK(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{evidenceID}}))
		wantOK(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{evidenceID}})) // idempotent
		if f.count(`select count(*) from evidence_findings where finding_id = $1`, findingID) != 1 {
			t.Fatal("link")
		}
		wantAction(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{f.id()}}), 422, "action_failed",
			"Finding record is not available in the active organisation")
		wantAction(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{"bad"}}), 422, "action_failed",
			"Evidence could not be linked")

		// Linking enforces restricted-evidence, named-user, and pending-scan access boundaries.
		restrictedEvID, namedEvID, pendingEvID := f.id(), f.id(), f.id()
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, restrictions, malware_scan_status)
values ($1,$2,$3,$4,'restricted.png','local',$5,'image/png',68,repeat('e',64),$6,'restricted','{}'::jsonb,'clean'),
       ($7,$2,$3,$4,'named.png','local',$8,'image/png',68,repeat('f',64),$6,'internal',jsonb_build_object('userIds',jsonb_build_array($6::text)),'clean'),
       ($9,$2,$3,$4,'pending.png','local',$10,'image/png',68,repeat('1',64),$6,'internal','{}'::jsonb,'pending')`,
			restrictedEvID, org, client, engagement, org+"/x/restricted.png", ownerID, namedEvID, org+"/x/named.png", pendingEvID, org+"/x/pending.png")
		for _, blockedID := range []string{restrictedEvID, namedEvID, pendingEvID} {
			wantAction(t, f.act(links, consultant, map[string]any{"engagementId": engagement, "evidenceIds": []string{blockedID}}), 422, "action_failed",
				"Finding record is not available in the active organisation")
		}
		wantAction(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{pendingEvID}}), 422, "action_failed",
			"Finding record is not available in the active organisation")
		wantOK(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{restrictedEvID, namedEvID}}))

		// Unticking a shown file removes it. A consultant who names files they
		// cannot open, or a form that did not show them, removes nothing.
		linked := func() int {
			return f.count(`select count(*) from evidence_findings where finding_id = $1`, findingID)
		}
		if linked() != 3 {
			t.Fatal(linked())
		}
		wantOK(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{}}))
		wantOK(t, f.act(links, consultant, map[string]any{"engagementId": engagement, "shownEvidenceIds": []string{restrictedEvID, namedEvID}}))
		if linked() != 3 {
			t.Fatal("links the caller could not see were removed", linked())
		}
		wantOK(t, f.act(links, consultant, map[string]any{"engagementId": engagement, "shownEvidenceIds": evidenceID}))
		if linked() != 2 || f.count(`select count(*) from evidence_findings where finding_id = $1 and evidence_id = $2`, findingID, evidenceID) != 0 ||
			f.count(`select count(*) from audit_events where action = 'finding.evidence_unlinked' and target_id = $1`, findingID) != 1 {
			t.Fatal("untick", linked())
		}
		wantOK(t, f.act(links, owner, map[string]any{"engagementId": engagement, "evidenceIds": []string{evidenceID}}))

		// Affected assets can be changed after the finding is created.
		assetsPath := P + "/findings/" + findingID + "/assets"
		hostA, hostB, hostC, elsewhere, otherEngagement := f.id(), f.id(), f.id(), f.id(), f.id()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1,$2,$3,'Elsewhere','ELSE-1','Web application')`, otherEngagement, org, client)
		f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values
($1,$5,$6,'Host A','host','a.test'), ($2,$5,$6,'Host B','host','b.test'), ($3,$5,$6,'Host C','host','c.test'), ($4,$5,$7,'Elsewhere','host','e.test')`,
			hostA, hostB, hostC, elsewhere, org, engagement, otherEngagement)
		assetsBefore := f.count(`select count(*) from finding_assets where finding_id = $1`, findingID)
		affects := func(id string) bool {
			return f.count(`select count(*) from finding_assets where finding_id = $1 and asset_id = $2`, findingID, id) == 1
		}
		wantOK(t, f.act(assetsPath, consultant, map[string]any{"engagementId": engagement, "assetIds": []string{hostA, hostB}}))
		if !affects(hostA) || !affects(hostB) {
			t.Fatal("assets not linked")
		}
		// Host C arrived from a colleague after this form was opened.
		f.exec(`insert into finding_assets (organisation_id, finding_id, asset_id) values ($1,$2,$3)`, org, findingID, hostC)
		wantOK(t, f.act(assetsPath, consultant, map[string]any{"engagementId": engagement, "assetIds": hostB, "shownAssetIds": []string{hostA, hostB}}))
		if affects(hostA) || !affects(hostB) || !affects(hostC) || f.count(`select count(*) from finding_assets where finding_id = $1`, findingID) != assetsBefore+2 {
			t.Fatal("asset links after an edit")
		}
		wantAction(t, f.act(assetsPath, consultant, map[string]any{"engagementId": engagement, "assetIds": []string{elsewhere}, "shownAssetIds": []string{hostB}}), 422, "action_failed",
			"Finding record is not available in the active organisation")
		if !affects(hostB) || affects(elsewhere) {
			t.Fatal("a refused save changed links")
		}
		if n := f.count(`select count(*) from audit_events where action = 'finding.assets_updated' and target_id = $1`, findingID); n != 2 {
			t.Fatal("asset audit", n)
		}

		apply := P + "/findings/" + findingID + "/apply-template"
		wantAction(t, f.act(apply, owner, map[string]any{"engagementId": engagement}), 422, "action_failed", "No newer approved template is available")
	})

	t.Run("transitionFindingAction: permission by target status and override", func(t *testing.T) {
		path := P + "/findings/" + findingID + "/transition"
		wantAction(t, f.act(path, consultant, map[string]any{"engagementId": engagement, "toStatus": "nope"}), 400, "validation_error", "")
		wantOK(t, f.act(path, consultant, map[string]any{"engagementId": engagement, "toStatus": "ready_for_review", "comment": "Ready"}))
		// peer_reviewed needs finding:approve: consultant is refused before any DB change
		wantAction(t, f.act(path, consultant, map[string]any{"engagementId": engagement, "toStatus": "peer_reviewed"}), 403, "permission_denied", "")
		// override="on" always needs finding:approve
		wantAction(t, f.act(path, consultant, map[string]any{"engagementId": engagement, "toStatus": "in_progress", "override": "on"}), 403, "permission_denied", "")
		// invalid workflow edge: plain Error message (422 action_failed)
		wantAction(t, f.act(path, owner, map[string]any{"engagementId": engagement, "toStatus": "published"}), 422, "action_failed", "")
		before := len(f.events.Events)
		wantOK(t, f.act(path, owner, map[string]any{"engagementId": engagement, "toStatus": "peer_reviewed"}))
		if got := f.scalar(`select status::text from findings where id = $1`, findingID); got != "peer_reviewed" {
			t.Fatal(got)
		}
		found := false
		for _, e := range f.events.Events[before:] {
			if e.EventType == "finding.transitioned" && e.Payload["status"] == "peer_reviewed" && e.Payload["findingId"] == findingID &&
				e.Title == "Finding XSS-1 transitioned to peer_reviewed" {
				found = true
			}
		}
		if !found {
			t.Fatal("finding.transitioned not emitted")
		}
		if f.count(`select count(*) from audit_events where target_id = $1 and action = 'finding.transitioned'`, findingID) < 2 {
			t.Fatal("audit")
		}
	})

	t.Run("bulkUpdateFindingsAction", func(t *testing.T) {
		path := P + "/engagements/" + engagement + "/bulk-update"
		draft := f.id()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, author_id) values ($1,$2,$3,'BULK-1','Bulk','low',$4)`, draft, org, engagement, ownerID)
		wantAction(t, f.act(path, owner, map[string]any{"status": "bogus", "ids": []string{draft}}), 400, "validation_error", "")
		// clientVisible needs finding:approve
		wantAction(t, f.act(path, consultant, map[string]any{"clientVisible": "true", "ids": []string{draft}}), 403, "permission_denied", "")
		// a finding from another engagement fails the per-id assert
		elsewhere := f.id()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity) values ($1,$2,$3,'ELSE-1','Else','low')`, elsewhere, org, otherEngagement)
		wantAction(t, f.act(path, owner, map[string]any{"severity": "medium", "ids": []string{draft, elsewhere}}), 422, "action_failed",
			"Finding record is not available in the active organisation")
		// non-UUID id: Postgres error in TS -> fallback
		wantAction(t, f.act(path, owner, map[string]any{"severity": "medium", "ids": []string{"x"}}), 422, "action_failed", "Bulk update failed")
		wantOK(t, f.act(path, consultant, map[string]any{"severity": "medium", "status": "", "clientVisible": "", "ids": []string{draft}}))
		if got := f.scalar(`select severity::text from findings where id = $1`, draft); got != "medium" {
			t.Fatal(got)
		}
	})

	t.Run("runFindingQaLintAction + LanguageTool", func(t *testing.T) {
		path := P + "/engagements/" + engagement + "/qa-lint"
		rec := f.act(path, consultant, map[string]any{})
		wantOK(t, rec)
		var out struct {
			OK   bool `json:"ok"`
			Data struct {
				Issues []QaLintIssue `json:"issues"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if !strings.HasPrefix(rec.Body.String(), `{"ok":true,"data":{"issues":[`) || len(out.Data.Issues) == 0 {
			t.Fatal(rec.Body.String())
		}
		// LanguageTool: matches become grammar issues.
		var calls atomic.Int32
		lt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("language") != "en-US" || r.Form.Get("text") == "" {
				w.WriteHeader(400)
				return
			}
			_, _ = io.WriteString(w, `{"matches":[{"message":"Possible typo"},{"message":""}]}`)
		}))
		defer lt.Close()
		f.env["LANGUAGE_TOOL_URL"] = lt.URL
		defer delete(f.env, "LANGUAGE_TOOL_URL")
		rec = f.act(path, consultant, map[string]any{})
		wantOK(t, rec)
		if !strings.Contains(rec.Body.String(), `"code":"grammar","message":"XSS-1: Possible typo"`) || calls.Load() == 0 || strings.Contains(rec.Body.String(), "ly_checked") || strings.Contains(rec.Body.String(), "not_checked") {
			t.Fatal(rec.Body.String())
		}
	})

	t.Run("page data GETs", func(t *testing.T) {
		rec := f.get(P+"/engagements/"+engagement+"/findings", consultant)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"findings":[`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		for _, key := range []string{`"templates":[`, `"evidence":[`, `"assets":[`, `"qaIssues":[`, `"captionImages":{}`, `"comparison":`} {
			if !strings.Contains(rec.Body.String(), key) {
				t.Fatal(key, rec.Body.String())
			}
		}
		// unknown, invalid and cross-tenant engagements are 404 not_found
		for _, path := range []string{"/engagements/" + f.id() + "/findings", "/engagements/not-a-uuid/evidence"} {
			if rec := f.get(P+path, owner); rec.Code != 404 {
				t.Fatal(path, rec.Code, rec.Body.String())
			}
		}
		if rec := f.get(P+"/engagements/"+engagement+"/qa", outsider); rec.Code != 404 && rec.Code != 403 {
			t.Fatal("outsider", rec.Code)
		}
		if rec := f.get(P+"/engagements/"+engagement+"/qa", ""); rec.Code != 401 {
			t.Fatal("anonymous", rec.Code)
		}
		rec = f.get(P+"/engagements/"+engagement+"/qa", owner)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"findings":[{"id":"`+findingID+`","identifier":"XSS-1"`) {
			t.Fatal(rec.Body.String())
		}
		// evidence page data carries only what EvidenceSection rendered
		rec = f.get(P+"/engagements/"+engagement+"/evidence", owner)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"evidence":[{"id":"`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		var ev struct {
			Evidence []map[string]any `json:"evidence"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &ev)
		allowed := map[string]bool{"id": true, "originalFilename": true, "mediaType": true, "classification": true,
			"malwareScanStatus": true, "version": true, "sizeBytes": true, "sha256": true, "classificationChoices": true,
			"canAnnotate": true}
		for _, row := range ev.Evidence {
			for k := range row {
				if !allowed[k] {
					t.Fatalf("evidence page data leaks %q", k)
				}
			}
		}
		for _, secret := range []string{"storageKey", "storageProvider", "restrictions", "encryptionMetadata", "malwareScanResult"} {
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatal("leak", secret)
			}
		}
		// library page data: struct key order, clients scoped to the org
		rec = f.get(P+"/library?severity=high&tag=web", owner)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"templates":[`) || !strings.Contains(rec.Body.String(), `"clients":[{"id":"`+client+`"`) ||
			!strings.Contains(rec.Body.String(), `"matrices":[],"timeZone":"`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if rec := f.get(P+"/library?severity=low", owner); !strings.HasPrefix(rec.Body.String(), `{"templates":[],`) {
			t.Fatal(rec.Body.String())
		}
	})

	t.Run("library pages reach every template", func(t *testing.T) {
		libOrg, libOwner := f.id(), f.id()
		f.exec(`insert into organisations (id, name, slug) values ($1::uuid, 'Large Library', 'library-' || $1::text)`, libOrg)
		f.exec(`insert into users (id, name, email, email_verified) values ($1::uuid, 'Library Owner', $1::text || '@example.invalid', true)`, libOwner)
		f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner')`, libOrg, libOwner)
		f.exec(`insert into finding_templates (organisation_id, stable_key, version, title, summary, technical_description, remediation, severity, tags, review_status, author_id)
select $1, 'bulk-' || n, 1, 'Template ' || lpad(n::text, 3, '0'), 'Summary', 'Detail', 'Fix', 'low', case when n > 225 then array['last'] else array['early'] end, 'approved', $2
from generate_series(1, 230) n`, libOrg, libOwner)
		cookie := f.session(libOwner)
		type library struct {
			Templates  []struct{ Title string }
			Pagination LibraryPagination
		}
		get := func(query string) library {
			t.Helper()
			rec := f.get(P+"/library"+query, cookie)
			var out library
			if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != 200 || err != nil {
				t.Fatal(query, rec.Code, err, rec.Body.String())
			}
			return out
		}
		if got := get(""); len(got.Templates) != 25 || got.Templates[0].Title != "Template 001" || got.Pagination != (LibraryPagination{1, 25, 230}) {
			t.Fatalf("first page: %d %+v", len(got.Templates), got.Pagination)
		}
		for _, page := range []string{"10", "99"} {
			if got := get("?page=" + page); len(got.Templates) != 5 || got.Templates[4].Title != "Template 230" || got.Pagination.Page != 10 {
				t.Fatalf("page %s: %d %+v", page, len(got.Templates), got.Pagination)
			}
		}
		// Filters look past the first 200 rows.
		if got := get("?tag=last"); len(got.Templates) != 5 || got.Pagination.Total != 5 {
			t.Fatalf("filter: %d %+v", len(got.Templates), got.Pagination)
		}
		f.exec(`update finding_templates set review_status = 'draft' where organisation_id = $1 and stable_key in ('bulk-229', 'bulk-230')`, libOrg)
		if got := get("?reviewStatus=draft"); len(got.Templates) != 2 || got.Pagination.Total != 2 {
			t.Fatalf("reviewStatus=draft: %d %+v", len(got.Templates), got.Pagination)
		}
		if got := get("?reviewStatus=approved"); got.Pagination.Total != 228 {
			t.Fatalf("reviewStatus=approved: %+v", got.Pagination)
		}
		f.exec(`update finding_templates set review_status = 'approved' where organisation_id = $1 and stable_key in ('bulk-229', 'bulk-230')`, libOrg)
		if rec := f.get(P+"/library?page=0", cookie); rec.Code != 400 {
			t.Fatal(rec.Code)
		}
		options, err := f.svc.approvedTemplateOptions(context.Background(), libOrg)
		if err != nil || len(options) != 230 || options[229].Title != "Template 230" {
			t.Fatalf("picker: %d options, err %v", len(options), err)
		}
	})

	t.Run("template and risk matrix actions", func(t *testing.T) {
		create := map[string]any{"stableKey": "sqli", "title": "SQL injection", "summary": "Queries are concatenated.", "technicalDescription": "Input reaches SQL.",
			"remediation": "Use bind parameters.", "severity": "critical", "tags": "web, injection", "assessmentTypes": "Web Application Assessment",
			"mappings": "CWE | CWE-89", "references": "https://owasp.org/sqli"}
		wantAction(t, f.act(P+"/templates", consultant, create), 403, "permission_denied", "")
		wantOK(t, f.act(P+"/templates", owner, create))
		tplID := f.scalar(`select id::text from finding_templates where organisation_id = $1 and stable_key = 'sqli'`, org)
		wantAction(t, f.act(P+"/templates", owner, create), 422, "action_failed", "A template with this stable key already exists")
		bad := map[string]any{"title": "x"}
		wantAction(t, f.act(P+"/templates", owner, bad), 400, "validation_error", "")
		wantAction(t, f.act(P+"/templates/not-a-uuid/revise", owner, create), 400, "validation_error", "")
		revise := map[string]any{}
		for k, v := range create {
			if k != "stableKey" {
				revise[k] = v
			}
		}
		revise["summary"] = "Queries are concatenated with user input."
		wantOK(t, f.act(P+"/templates/"+tplID+"/revise", owner, revise))
		wantAction(t, f.act(P+"/templates/"+tplID+"/review", owner, map[string]any{"toStatus": "in_review"}), 422, "action_failed", "Superseded template versions cannot be reviewed")
		revID := f.scalar(`select id::text from finding_templates where organisation_id = $1 and stable_key = 'sqli' and version = 2`, org)
		review := P + "/templates/" + revID + "/review"
		wantAction(t, f.act(review, owner, map[string]any{"toStatus": "published"}), 400, "validation_error", "")
		wantAction(t, f.act(review, owner, map[string]any{"toStatus": "changes_requested"}), 422, "action_failed", "")
		wantOK(t, f.act(review, owner, map[string]any{"toStatus": "in_review"}))
		wantAction(t, f.act(review, owner, map[string]any{"toStatus": "changes_requested"}), 422, "action_failed", "Requested changes require a reason")
		wantOK(t, f.act(review, owner, map[string]any{"toStatus": "approved"}))

		matrices := P + "/risk-matrices"
		good := `{"likelihood":[{"key":"likely","label":"Likely","order":1}],"impact":[{"key":"major","label":"Major","order":1}],"ratings":[{"likelihood":"likely","impact":"major","severity":"high","label":"High","colour":"#dc2626"}]}`
		wantAction(t, f.act(matrices, consultant, map[string]any{"name": "Org", "definition": good}), 403, "permission_denied", "")
		wantAction(t, f.act(matrices, owner, map[string]any{"name": "Org", "definition": good, "clientId": "x"}), 400, "validation_error", "")
		// JSON.parse SyntaxError text, exactly as V8 words it
		wantAction(t, f.act(matrices, owner, map[string]any{"name": "Org", "definition": "{bad"}), 422, "action_failed",
			"Expected property name or '}' in JSON at position 1 (line 1 column 2)")
		// validateRiskMatrix TypeError on a wrong shape
		wantAction(t, f.act(matrices, owner, map[string]any{"name": "Org", "definition": "{}"}), 422, "action_failed",
			"Cannot read properties of undefined (reading 'length')")
		wantAction(t, f.act(matrices, owner, map[string]any{"name": "Org", "definition": strings.Replace(good, `"label":"High"`, `"label":" "`, 1)}),
			422, "action_failed", "Risk ratings require a text label and six-digit colour")
		// a client from another org is unavailable
		foreignClient := f.client(otherOrg)
		wantAction(t, f.act(matrices, owner, map[string]any{"name": "Org", "definition": good, "clientId": foreignClient}), 422, "action_failed", "Client is unavailable")
		wantOK(t, f.act(matrices, owner, map[string]any{"name": "Org", "definition": good, "clientId": "", "isDefault": "on"}))
		wantOK(t, f.act(matrices, owner, map[string]any{"name": "Org", "definition": good, "clientId": client}))
		if got := f.scalar(`select string_agg(version::text || ':' || is_default::text || ':' || coalesce(client_id::text,'-'), ',' order by version) from risk_matrices where organisation_id = $1 and name = 'Org'`, org); got != "1:true:-,2:false:"+client {
			t.Fatal(got)
		}

		// Library page enforces ClientVisibility and omits soft-deleted clients and their risk matrices.
		hiddenClient := f.id()
		deletedClient := f.id()
		f.exec(`insert into clients (id, organisation_id, name) values ($1,$2,'Hidden Matrix Client'), ($3,$2,'Deleted Matrix Client')`, hiddenClient, org, deletedClient)
		wantOK(t, f.act(matrices, owner, map[string]any{"name": "Hidden Client Matrix", "definition": good, "clientId": hiddenClient}))
		wantOK(t, f.act(matrices, owner, map[string]any{"name": "Deleted Client Matrix", "definition": good, "clientId": deletedClient}))
		f.exec(`update clients set deleted_at = now() where id = $1`, deletedClient)

		consLib := f.get(P+"/library", consultant)
		if consLib.Code != 200 {
			t.Fatalf("consultant library: %d %s", consLib.Code, consLib.Body.String())
		}
		for _, forbidden := range []string{"Hidden Matrix Client", "Hidden Client Matrix", "Deleted Matrix Client", "Deleted Client Matrix"} {
			if strings.Contains(consLib.Body.String(), forbidden) {
				t.Fatalf("consultant library leaked %q: %s", forbidden, consLib.Body.String())
			}
		}
		if !strings.Contains(consLib.Body.String(), `"name":"Org"`) || !strings.Contains(consLib.Body.String(), client) {
			t.Fatalf("consultant library omitted visible matrix/client: %s", consLib.Body.String())
		}
		ownerLib := f.get(P+"/library", owner)
		if ownerLib.Code != 200 || strings.Contains(ownerLib.Body.String(), "Deleted Client Matrix") || strings.Contains(ownerLib.Body.String(), "Deleted Matrix Client") {
			t.Fatalf("owner library leaked deleted client data: %d %s", ownerLib.Code, ownerLib.Body.String())
		}

		// Infected evidence is omitted from findingsSection link options (but still shown in evidenceSection).
		infectedID := f.id()
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status, quarantined_at)
values ($1,$2,$3,$4,'bad.bin','local',$5,'application/octet-stream',10,$6,$7,'internal','infected',now())`, infectedID, org, client, engagement, org+"/x/bad.bin", strings.Repeat("d", 64), ownerID)
		sec := f.get(P+"/engagements/"+engagement+"/findings", owner)
		if sec.Code != 200 || strings.Contains(sec.Body.String(), infectedID) {
			t.Fatalf("findingsSection offered infected evidence as link option: %d %s", sec.Code, sec.Body.String())
		}
		evSec := f.get(P+"/engagements/"+engagement+"/evidence", owner)
		if evSec.Code != 200 || !strings.Contains(evSec.Body.String(), infectedID) || !strings.Contains(evSec.Body.String(), `"quarantinedAt":"`) {
			t.Fatalf("evidenceSection missing infected evidence or quarantinedAt: %d %s", evSec.Code, evSec.Body.String())
		}
	})

	t.Run("annotation action (staff only)", func(t *testing.T) {
		evidenceID := f.id()
		key := org + "/" + client + "/" + engagement + "/annotate-src.png"
		store := LocalStorage{Root: f.env["LOCAL_STORAGE_ROOT"]}
		if _, err := store.Put(context.Background(), storage.PutInput{Key: key, Body: bytes.NewReader(pngBytes()), MediaType: "image/png", ExpectedSize: 68}); err != nil {
			t.Fatal(err)
		}
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2,$3,$4,'annotate-src.png','local',$5,'image/png',68,$6,$7,'internal','clean')`, evidenceID, org, client, engagement, key, strings.Repeat("c", 64), ownerID)
		path := P + "/evidence/" + evidenceID + "/annotations"
		wantAction(t, f.act(path, owner, map[string]any{"engagementId": engagement, "type": "sparkle"}), 400, "validation_error", "")
		wantAction(t, f.act(path, readOnly, map[string]any{"engagementId": engagement, "type": "rectangle", "left": "0", "top": "0", "width": "1", "height": "1"}),
			403, "permission_denied", "")
		// out-of-bounds crop -> sharp's message surfaces
		wantAction(t, f.act(path, owner, map[string]any{"engagementId": engagement, "type": "crop", "left": "0", "top": "0", "width": "50", "height": "50"}),
			422, "action_failed", "extract_area: bad extract area")
		// another engagement's id in the body -> EvidenceScopeError message
		wantAction(t, f.act(path, owner, map[string]any{"engagementId": otherEngagement, "type": "rectangle", "left": "0", "top": "0", "width": "1", "height": "1"}),
			422, "action_failed", "Evidence belongs to another engagement")
		wantOK(t, f.act(path, owner, map[string]any{"engagementId": engagement, "type": "highlight", "left": "0", "top": "0", "width": "1", "height": "1", "colour": "#00ff00"}))
		if f.count(`select count(*) from evidence where parent_id = $1 and original_filename = 'annotate-src-annotated.png' and version = 2`, evidenceID) != 1 ||
			f.count(`select count(*) from evidence_annotations where source_evidence_id = $1`, evidenceID) != 1 {
			t.Fatal("annotated version not created")
		}
	})

	t.Run("unpublished findings can be removed", func(t *testing.T) {
		add := func(identifier, status string, published bool) string {
			id := f.id()
			f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, published_at)
values ($1,$2,$3,$4,'Scanner noise','low',$5::text::finding_status, case when $6 then now() end)`, id, org, engagement, identifier, status, published)
			return id
		}
		one, two, reviewed := add("NOISE-1", "draft", false), add("NOISE-2", "in_progress", false), add("NOISE-3", "ready_for_review", false)
		published, issued := add("NOISE-4", "published", true), add("NOISE-5", "qa_approved", false)
		report := f.id()
		f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, created_by) values ($1,$2,$3,$4,'Issued',$5)`, report, org, client, engagement, ownerID)
		f.exec(`insert into report_versions (organisation_id, report_id, version, content, immutable, created_by) values ($1,$2,1,'{"findings":[{"identifier":"NOISE-5"}]}',true,$3)`, org, report, ownerID)
		remove := func(cookie, eng string, body map[string]any) *httptest.ResponseRecorder {
			return f.act(P+"/engagements/"+eng+"/remove-findings", cookie, body)
		}
		live := func() int {
			return f.count(`select count(*) from findings where engagement_id = $1 and identifier like 'NOISE-%' and deleted_at is null`, engagement)
		}
		wantAction(t, remove(readOnly, engagement, map[string]any{"ids": one}), 403, "permission_denied", "")
		wantAction(t, remove(owner, engagement, map[string]any{}), 422, "action_failed", "Select at least one finding")
		wantAction(t, remove(owner, otherEngagement, map[string]any{"ids": one}), 422, "action_failed", "Finding record is not available in the active organisation")
		// One that must stay keeps the whole selection.
		wantAction(t, remove(owner, engagement, map[string]any{"ids": []string{one, published}}), 422, "action_failed", "NOISE-4 has been published, so it cannot be removed. Close it or hide it from the client instead.")
		wantAction(t, remove(owner, engagement, map[string]any{"ids": []string{one, issued}}), 422, "action_failed", "NOISE-5 is in a report that has been issued or shared, so it cannot be removed.")
		wantAction(t, remove(consultant, engagement, map[string]any{"ids": reviewed}), 422, "action_failed", "NOISE-3 is in review. Ask someone who can approve findings to remove it.")
		if live() != 5 {
			t.Fatal("a refused removal changed something", live())
		}
		wantOK(t, remove(consultant, engagement, map[string]any{"ids": []string{one, two}, "reason": " False positive "}))
		wantOK(t, remove(owner, engagement, map[string]any{"ids": reviewed}))
		var secData FindingsSectionData
		if err := json.Unmarshal(f.get(P+"/engagements/"+engagement+"/findings", owner).Body.Bytes(), &secData); err != nil {
			t.Fatal(err)
		}
		if live() != 2 {
			t.Fatal("removed findings are still live", live())
		}
		for _, row := range secData.Findings {
			if row.Identifier == "NOISE-1" || row.Identifier == "NOISE-2" || row.Identifier == "NOISE-3" {
				t.Fatalf("removed finding %s still in active findings list", row.Identifier)
			}
		}
		if len(secData.RemovedFindings) != 3 {
			t.Fatalf("expected 3 removed findings in findingsSection, got %d", len(secData.RemovedFindings))
		}
		if n := f.count(`select count(*) from audit_events where action = 'finding.removed' and target_id = any($1) and metadata->>'reason' = 'False positive'`, []string{one, two}); n != 2 {
			t.Fatal("audit", n)
		}
		wantAction(t, remove(owner, engagement, map[string]any{"ids": one}), 422, "action_failed", "Finding record is not available in the active organisation")

		// Accidentally removed findings can be restored (approver required for findings that were in review).
		restore := func(cookie, eng string, body map[string]any) *httptest.ResponseRecorder {
			return f.act(P+"/engagements/"+eng+"/restore-findings", cookie, body)
		}
		wantAction(t, restore(readOnly, engagement, map[string]any{"ids": one}), 403, "permission_denied", "")
		wantAction(t, restore(owner, otherEngagement, map[string]any{"ids": one}), 422, "action_failed", "Finding record is not available in the active organisation")
		wantAction(t, restore(consultant, engagement, map[string]any{"ids": reviewed}), 422, "action_failed", "NOISE-3 was in review when removed. Ask someone who can approve findings to restore it.")
		wantOK(t, restore(consultant, engagement, map[string]any{"ids": one}))
		wantOK(t, restore(owner, engagement, map[string]any{"ids": reviewed}))
		if live() != 4 {
			t.Fatalf("expected 4 live findings after restoring NOISE-1 and NOISE-3, got %d", live())
		}
		if n := f.count(`select count(*) from audit_events where action = 'finding.restored' and target_id = any($1)`, []string{one, reviewed}); n != 2 {
			t.Fatalf("expected 2 finding.restored audits, got %d", n)
		}
		// Retention-expired (draft or published) and import-undone findings are
		// neither listed under Removed findings nor restorable.
		expiredDraft := add("NOISE-RET-DRAFT", "draft", false)
		expiredPub := add("NOISE-RET-PUB", "published", true)
		undoneImport := add("IMP-1-undone-12345678", "draft", false)
		f.exec(`update findings set deleted_at = now(), retain_until = now() - interval '1 day' where id = any($1::uuid[])`, []string{expiredDraft, expiredPub})
		f.exec(`update findings set deleted_at = now() where id = $1`, undoneImport)
		var secAfter FindingsSectionData
		if err := json.Unmarshal(f.get(P+"/engagements/"+engagement+"/findings", owner).Body.Bytes(), &secAfter); err != nil {
			t.Fatal(err)
		}
		for _, r := range secAfter.RemovedFindings {
			if r.ID == expiredDraft || r.ID == expiredPub || r.ID == undoneImport {
				t.Fatalf("non-restorable finding %s (%s) leaked into RemovedFindings", r.ID, r.Identifier)
			}
		}
		for _, blockedID := range []string{expiredDraft, expiredPub, undoneImport} {
			wantAction(t, restore(owner, engagement, map[string]any{"ids": blockedID}), 422, "action_failed", "Finding record is not available in the active organisation")
		}
		// A custom finding whose identifier legitimately contains "-undone-" stays
		// restorable when manually removed, whereas a finding manually removed,
		// restored, and subsequently undone by import undo is not restorable.
		customNamed := add("F-undone-1", "draft", false)
		wantOK(t, remove(consultant, engagement, map[string]any{"ids": customNamed}))
		wantOK(t, restore(consultant, engagement, map[string]any{"ids": customNamed}))
		wantOK(t, remove(consultant, engagement, map[string]any{"ids": customNamed}))
		wantOK(t, restore(consultant, engagement, map[string]any{"ids": customNamed}))
		// Simulate subsequent import undo on customNamed after restoration.
		f.exec(`update findings set deleted_at = now() where id = $1`, customNamed)
		f.exec(`insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata) values ($1, $2, 'import.undone', 'import_run', $3, jsonb_build_object('removedFindingIds', jsonb_build_array($4::text)))`,
			org, ownerID, f.id(), customNamed)
		wantAction(t, restore(owner, engagement, map[string]any{"ids": customNamed}), 422, "action_failed", "Finding record is not available in the active organisation")

		// An assigned reviewer has FindingApprove without FindingCreate and can
		// restore an in-review finding that matches canRestore in ListRemoved.
		reviewerID := f.user("Reviewer")
		f.member(org, reviewerID, "read_only")
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'reviewer')`, org, engagement, reviewerID)
		reviewer := f.session(reviewerID)
		wantOK(t, remove(owner, engagement, map[string]any{"ids": reviewed}))
		wantOK(t, restore(reviewer, engagement, map[string]any{"ids": reviewed}))
		// Remove restored findings again so downstream test assertions see the original state.
		wantOK(t, remove(owner, engagement, map[string]any{"ids": []string{one, reviewed}}))
	})

	t.Run("a file's classification can be corrected", func(t *testing.T) {
		add := func(name, classification, scan string) string {
			id := f.id()
			f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2,$3,$4,$5,'local',$6,'text/plain',10,$7,$8,$9::text::evidence_classification,$10)`, id, org, client, engagement, name, org+"/x/"+name, strings.Repeat("9", 64), ownerID, classification, scan)
			return id
		}
		shared, pending := add("shared-by-mistake.txt", "client_visible", "clean"), add("waiting.txt", "client_visible", "pending")
		set := func(cookie, id, eng, classification string) *httptest.ResponseRecorder {
			return f.act(P+"/evidence/"+id+"/classification", cookie, map[string]any{"engagementId": eng, "classification": classification})
		}
		stored := func(id string) (out string) {
			t.Helper()
			if err := f.pool.QueryRow(context.Background(), `select classification::text from evidence where id = $1`, id).Scan(&out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		choices := func(cookie, id string) string {
			t.Helper()
			var page EvidenceSectionData
			if err := json.Unmarshal(f.get(P+"/engagements/"+engagement+"/evidence", cookie).Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			for _, row := range page.Evidence {
				if row.ID == id {
					return strings.Join(row.ClassificationChoices, ",")
				}
			}
			return "not listed"
		}
		if got := []string{choices(owner, shared), choices(consultant, shared), choices(readOnly, shared), choices(owner, pending)}; !slices.Equal(got, []string{"internal,client_visible,restricted", "internal", "not listed", ""}) {
			t.Fatalf("%q", got)
		}
		wantAction(t, set(owner, shared, engagement, "public"), 400, "validation_error", "")
		wantAction(t, set(readOnly, shared, engagement, "internal"), 403, "permission_denied", "")
		wantAction(t, set(owner, shared, otherEngagement, "internal"), 422, "action_failed", "Evidence belongs to another engagement")
		wantAction(t, set(consultant, shared, engagement, "restricted"), 403, "permission_denied", "")
		// Anyone who can upload may take a file back from the client, but not share it again.
		wantOK(t, set(consultant, shared, engagement, "internal"))
		wantAction(t, set(consultant, shared, engagement, "client_visible"), 403, "permission_denied", "")
		if stored(shared) != "internal" || choices(consultant, shared) != "" {
			t.Fatal(stored(shared), choices(consultant, shared))
		}
		wantOK(t, set(owner, shared, engagement, "restricted"))
		if choices(consultant, shared) != "not listed" {
			t.Fatal("a consultant still sees the restricted file")
		}
		wantOK(t, set(owner, shared, engagement, "restricted")) // no change, no second record
		if n := f.count(`select count(*) from audit_events where action = 'evidence.reclassified' and target_id = $1`, shared); n != 2 {
			t.Fatal("audit", n)
		}
		f.exec(`update evidence set restrictions = jsonb_build_object('userIds', jsonb_build_array($2::text)) where id = $1`, shared, ownerID)
		wantAction(t, set(owner, shared, engagement, "client_visible"), 422, "action_failed", "This file is limited to named people, so it cannot be shared with the client")
		f.exec(`update engagements set archived_at = now() where id = $1`, engagement)
		rec := set(owner, shared, engagement, "internal")
		f.exec(`update engagements set archived_at = null where id = $1`, engagement)
		if rec.Code == 200 || stored(shared) != "restricted" {
			t.Fatal("changed on an archived engagement", rec.Code)
		}
	})

	t.Run("enrichFindingIntelAction: parallel EPSS/KEV with TS error text", func(t *testing.T) {
		path := P + "/findings/" + findingID + "/enrich-intel"
		wantOK(t, f.act(path, owner, map[string]any{"engagementId": engagement}))
		if rec := f.act(path, owner, map[string]any{"engagementId": engagement}); !strings.Contains(rec.Body.String(), `"data":{"error":"Finding CVE must match CVE-YYYY-NNNN"}`) {
			t.Fatal(rec.Body.String())
		}
		f.exec(`update findings set cve = 'cve-2024-1234', "references" = '{https://a.example}' where id = $1`, findingID)

		var mu sync.Mutex
		var epssStatus, kevStatus = 200, 200
		epssBody := `{"data":[{"cve":"CVE-2024-1234","epss":"0.97"}]}`
		kevBody := `{"vulnerabilities":[{"cveID":"CVE-2024-1234"}]}`
		started := make(chan string, 4)
		release := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			es, ks, eb, kb := epssStatus, kevStatus, epssBody, kevBody
			mu.Unlock()
			if strings.Contains(r.URL.Path, "epss") {
				started <- "epss"
				<-release
				w.WriteHeader(es)
				_, _ = io.WriteString(w, eb)
				return
			}
			started <- "kev"
			<-release
			w.WriteHeader(ks)
			_, _ = io.WriteString(w, kb)
		}))
		defer upstream.Close()
		target, _ := url.Parse(upstream.URL)
		// Route the real provider URLs to the stub (DNS -> a public-looking
		// address the dialer never uses; the transport sends to the stub).
		f.x.svc.OutboundLookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		f.x.svc.HTTPClient = &http.Client{Transport: rewriteTransport{target: target}}
		defer func() { f.x.svc.HTTPClient, f.x.svc.OutboundLookup = nil, nil }()
		run := func() *httptest.ResponseRecorder {
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.act(path, owner, map[string]any{"engagementId": engagement}) }()
			// Both requests must be in flight at once (Promise.all).
			seen := map[string]bool{}
			for len(seen) < 2 {
				select {
				case name := <-started:
					seen[name] = true
				case <-time.After(5 * time.Second):
					close(release)
					t.Fatal("EPSS and KEV were not fetched in parallel", seen)
				}
			}
			release <- struct{}{}
			release <- struct{}{}
			return <-done
		}
		rec := run()
		if strings.TrimSpace(rec.Body.String()) != `{"ok":true,"data":{}}` {
			t.Fatal(rec.Body.String())
		}
		if got := f.scalar(`select epss_score::text || '|' || kev::text || '|' || array_to_string("references", ',') from findings where id = $1`, findingID); got !=
			"0.97|true|https://a.example,https://www.exploit-db.com/search?cve=CVE-2024-1234" {
			t.Fatal(got)
		}
		meta := f.scalar(`select metadata::text from audit_events where target_id = $1 and action = 'finding.intel_enriched' order by created_at desc limit 1`, findingID)
		var m map[string]any
		_ = json.Unmarshal([]byte(meta), &m)
		if m["cve"] != "CVE-2024-1234" || m["epssScore"] != "0.97" || m["kev"] != true {
			t.Fatal(meta)
		}
		// re-run does not duplicate the exploit-db reference
		run()
		if got := f.scalar(`select array_length("references", 1)::text from findings where id = $1`, findingID); got != "2" {
			t.Fatal("reference duplicated", got)
		}
		// HTTP error: the EPSS status wins when both fail (TS ternary order)
		mu.Lock()
		epssStatus, kevStatus = 503, 404
		mu.Unlock()
		if rec := run(); !strings.Contains(rec.Body.String(), `"error":"Intel providers returned HTTP 503"`) {
			t.Fatal(rec.Body.String())
		}
		mu.Lock()
		epssStatus = 200
		mu.Unlock()
		if rec := run(); !strings.Contains(rec.Body.String(), `"error":"Intel providers returned HTTP 404"`) {
			t.Fatal(rec.Body.String())
		}
		// malformed JSON: response.json() SyntaxError text
		mu.Lock()
		kevStatus, epssBody = 200, "<html>"
		mu.Unlock()
		if rec := run(); !strings.Contains(rec.Body.String(), `"error":"Unexpected token '\u003c', \"\u003chtml\u003e\" is not valid JSON"`) {
			t.Fatal(rec.Body.String())
		}
	})

	t.Run("finding assist: state shapes and provider calls", func(t *testing.T) {
		assist := P + "/findings/" + findingID + "/assist"
		confirm := AIConfirmation
		// Every failure is 200 {"ok":true,"data":{"error":...}} (useActionState).
		state := func(body map[string]any) string {
			rec := f.act(assist, owner, body)
			if rec.Code != 200 {
				t.Fatal(rec.Code, rec.Body.String())
			}
			return strings.TrimSpace(rec.Body.String())
		}
		if got := state(map[string]any{"engagementId": engagement, "action": "nope", "confirmation": confirm}); got !=
			`{"ok":true,"data":{"error":"Invalid option: expected one of \"remediation\"|\"executive\"|\"reproduction\"|\"scanner_summary\"|\"executive_summary\"|\"grammar\"|\"translate\"|\"vision_caption\""}}` {
			t.Fatal(got)
		}
		if got := state(map[string]any{"engagementId": engagement, "action": "remediation", "confirmation": confirm}); got !=
			`{"ok":true,"data":{"error":"AI features are disabled at the deployment level"}}` {
			t.Fatal(got)
		}
		f.env["AI_ENABLED"] = "true"
		defer delete(f.env, "AI_ENABLED")
		if got := state(map[string]any{"engagementId": engagement, "action": "remediation", "confirmation": confirm}); got !=
			`{"ok":true,"data":{"error":"AI is not enabled for this organisation"}}` {
			t.Fatal(got)
		}
		f.exec(`insert into ai_configurations (organisation_id, provider, model, enabled) values ($1, 'bogus', 'm', true)`, org)
		if got := state(map[string]any{"engagementId": engagement, "action": "remediation", "confirmation": confirm}); got !=
			`{"ok":true,"data":{"error":"Invalid option: expected one of \"ollama\"|\"openai\"|\"anthropic\""}}` {
			t.Fatal(got)
		}

		// Provider stub: records requests; replies per provider path.
		type seen struct {
			path, auth, key, version string
			body                     map[string]any
		}
		var mu sync.Mutex
		var requests []seen
		reply := map[string]string{}
		status := 200
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			requests = append(requests, seen{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"), r.Header.Get("Anthropic-Version"), body})
			out, code := reply[r.URL.Path], status
			mu.Unlock()
			w.WriteHeader(code)
			_, _ = io.WriteString(w, out)
		}))
		defer provider.Close()
		target, _ := url.Parse(provider.URL)
		f.x.assist.Lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		f.x.assist.HTTPClient = &http.Client{Transport: rewriteTransport{target: target}}
		defer func() { f.x.assist.HTTPClient, f.x.assist.Lookup = nil, nil }()
		key := "k-" + f.id()[:8]
		f.env["INTEGRATION_ENCRYPTION_KEY"] = strings.Repeat("ab", 32)
		defer delete(f.env, "INTEGRATION_ENCRYPTION_KEY")
		encrypted := encryptForTest(t, f.env["INTEGRATION_ENCRYPTION_KEY"], key)
		configure := func(provider, base string) {
			f.exec(`update ai_configurations set provider = $2, model = 'model-x', base_url = nullif($3,''), api_key_encrypted = $4 where organisation_id = $1`, org, provider, base, encrypted)
		}
		ask := func(action string) string {
			return state(map[string]any{"engagementId": engagement, "action": action, "confirmation": confirm})
		}
		set := func(path, body string, code int) {
			mu.Lock()
			reply[path], status = body, code
			mu.Unlock()
		}

		// OpenAI
		configure("openai", "https://api.openai.example/v1")
		set("/v1/responses", `{"output_text":"Use output encoding."}`, 200)
		if got := ask("remediation"); got != `{"ok":true,"data":{"draft":"Use output encoding.","field":"remediation","message":"Untrusted draft generated. Review before accepting."}}` {
			t.Fatal(got)
		}
		mu.Lock()
		last := requests[len(requests)-1]
		mu.Unlock()
		if last.path != "/v1/responses" || last.auth != "Bearer "+key || last.body["model"] != "model-x" || last.body["store"] != false ||
			!strings.Contains(last.body["input"].(string), "Draft remediation guidance for this finding.") {
			t.Fatalf("%+v", last)
		}
		if f.count(`select count(*) from ai_assist_runs where organisation_id = $1 and purpose = 'finding.remediation' and status = 'untrusted_draft'`, org) != 1 ||
			f.count(`select count(*) from audit_events where organisation_id = $1 and action = 'ai.draft.generated'`, org) != 1 {
			t.Fatal("assist run/audit")
		}
		// output_text "" wins over output[] and is "no text" (TS `??` then `!text`)
		set("/v1/responses", `{"output_text":"","output":[{"content":[{"type":"output_text","text":"ignored"}]}]}`, 200)
		if got := ask("remediation"); got != `{"ok":true,"data":{"error":"OpenAI returned no text output"}}` {
			t.Fatal(got)
		}
		// only the FIRST output_text item counts, even if empty
		set("/v1/responses", `{"output":[{"content":[{"type":"output_text","text":""}]},{"content":[{"type":"output_text","text":"second"}]}]}`, 200)
		if got := ask("remediation"); got != `{"ok":true,"data":{"error":"OpenAI returned no text output"}}` {
			t.Fatal(got)
		}
		set("/v1/responses", `{"output":[{"content":[{"type":"reasoning"},{"type":"output_text","text":"From output."}]}]}`, 200)
		if got := ask("executive_summary"); got != `{"ok":true,"data":{"draft":"From output.","field":null,"message":"Untrusted draft generated. Review before accepting."}}` {
			t.Fatal(got)
		}
		set("/v1/responses", `{}`, 429)
		if got := ask("remediation"); got != `{"ok":true,"data":{"error":"AI provider returned HTTP 429"}}` {
			t.Fatal(got)
		}
		set("/v1/responses", `not json`, 200)
		if got := ask("remediation"); got != `{"ok":true,"data":{"error":"Unexpected token 'o', \"not json\" is not valid JSON"}}` {
			t.Fatal(got)
		}

		// Anthropic
		configure("anthropic", "https://api.anthropic.example/v1")
		set("/v1/messages", `{"content":[{"type":"text","text":"Executive rewrite."}]}`, 200)
		if got := ask("executive"); got != `{"ok":true,"data":{"draft":"Executive rewrite.","field":"executiveSummary","message":"Untrusted draft generated. Review before accepting."}}` {
			t.Fatal(got)
		}
		mu.Lock()
		last = requests[len(requests)-1]
		mu.Unlock()
		if last.key != key || last.version != "2023-06-01" || last.body["max_tokens"] != float64(2000) {
			t.Fatalf("%+v", last)
		}
		set("/v1/messages", `{"content":[{"type":"text","text":""},{"type":"text","text":"second"}]}`, 200)
		if got := ask("executive"); got != `{"ok":true,"data":{"error":"Anthropic returned no text output"}}` {
			t.Fatal(got)
		}

		// Ollama (operator origin => plain client; tests still use the stub)
		configure("ollama", "https://ollama.example")
		set("/api/chat", `{"message":{"content":"Repro steps."}}`, 200)
		if got := ask("reproduction"); got != `{"ok":true,"data":{"draft":"Repro steps.","field":"reproductionSteps","message":"Untrusted draft generated. Review before accepting."}}` {
			t.Fatal(got)
		}
		mu.Lock()
		last = requests[len(requests)-1]
		mu.Unlock()
		if last.body["stream"] != false || last.auth != "" {
			t.Fatalf("%+v", last)
		}
		set("/api/chat", `{"message":{}}`, 200)
		if got := ask("reproduction"); got != `{"ok":true,"data":{"error":"Ollama returned no text output"}}` {
			t.Fatal(got)
		}
		if got := ask("vision_caption"); !strings.Contains(got, `"error":"Invalid UUID"`) {
			t.Fatal(got)
		}

		// accept: patch the narrative field (only while authoring)
		accept := P + "/findings/" + findingID + "/assist/accept"
		wantAction(t, f.act(accept, owner, map[string]any{"engagementId": engagement, "field": "remediation", "draft": "Too late."}), 422, "action_failed",
			"Finding content can only change during authoring or requested changes")
		f.exec(`update findings set status = 'changes_requested' where id = $1`, findingID)
		wantAction(t, f.act(accept, owner, map[string]any{"engagementId": engagement, "field": "caption", "draft": "x"}), 400, "validation_error", "")
		wantOK(t, f.act(accept, owner, map[string]any{"engagementId": engagement, "field": "remediation", "draft": "Accepted remediation."}))
		if got := f.scalar(`select remediation from findings where id = $1`, findingID); got != "Accepted remediation." {
			t.Fatal(got)
		}
		if f.count(`select count(*) from finding_versions where finding_id = $1 and change_summary = 'Accepted AI draft for remediation'`, findingID) != 1 {
			t.Fatal("version snapshot")
		}
	})
}

// rewriteTransport sends every request to target, keeping path and query.
type rewriteTransport struct{ target *url.URL }

func (t rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := r.Clone(r.Context())
	c.URL.Scheme, c.URL.Host = t.target.Scheme, t.target.Host
	c.Host = t.target.Host
	return http.DefaultTransport.RoundTrip(c)
}

// encryptForTest mirrors encryptIntegrationSecret (src/lib/integrations/
// crypto.ts): "v1.<iv>.<tag>.<ciphertext>", base64url, AES-256-GCM keyed by
// SHA-256 of the key material, 12-byte IV.
func encryptForTest(t *testing.T, material, plaintext string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(material))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, _ := cipher.NewGCM(block)
	iv := make([]byte, 12)
	_, _ = rand.Read(iv)
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	enc := base64.RawURLEncoding.EncodeToString
	out := "v1." + enc(iv) + "." + enc(tag) + "." + enc(ct)
	if back, err := integrationcrypto.DecryptWithKey(sum[:], out); err != nil || back != plaintext {
		t.Fatal("round trip", err)
	}
	return out
}

func TestFindingsAndEvidenceEnforceActiveClient(t *testing.T) {
	f := newFixture(t)
	org := f.org("Active Client Findings Tenant")
	ownerID := f.user("Owner")
	f.member(org, ownerID, "organisation_owner")
	owner := f.session(ownerID)

	activeClient := f.client(org)
	activeEng := f.engagement(org, activeClient)
	deletedClient := f.client(org)
	orphanEng := f.engagement(org, deletedClient)

	ctx := context.Background()
	actor := Actor{OrganisationID: org, UserID: ownerID}
	evActor := EvidenceActor{OrganisationID: org, UserID: ownerID, CanViewRestricted: true}

	activeFinding := must(tenant(f, org, func(ctx context.Context) (Finding, error) {
		return f.svc.CreateDraft(ctx, actor, DraftInput{EngagementID: activeEng, Identifier: "ACT-001", NarrativeInput: NarrativeInput{Title: "Active client finding", Severity: "high"}})
	}))
	orphanFinding := must(tenant(f, org, func(ctx context.Context) (Finding, error) {
		return f.svc.CreateDraft(ctx, actor, DraftInput{EngagementID: orphanEng, Identifier: "DEL-001", NarrativeInput: NarrativeInput{Title: "Deleted client finding", Severity: "high"}})
	}))
	f.exec(`update findings set status = 'ready_for_review' where id = $1`, orphanFinding.ID)
	orphanEvidence, err := f.ev.UploadBytes(ctx, evActor, UploadInput{
		EngagementID: orphanEng, Filename: "orphan.txt", MediaType: "text/plain",
		Bytes: []byte("orphan evidence " + f.id()), Classification: "internal",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Soft-delete the second client while leaving its engagement, finding, and evidence rows in place.
	f.exec(`update clients set deleted_at = now() where id = $1`, deletedClient)

	// /api/v1/findings excludes findings under soft-deleted clients and handles max int32 page without overflow.
	listRec := f.get("/api/v1/findings", owner)
	if listRec.Code != 200 {
		t.Fatalf("list findings => %d %s", listRec.Code, listRec.Body.String())
	}
	var listBody struct {
		Data       []Finding `json:"data"`
		Pagination struct {
			Total int `json:"total"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if listBody.Pagination.Total != 1 || len(listBody.Data) != 1 || listBody.Data[0].ID != activeFinding.ID {
		t.Fatalf("unexpected findings list: %+v", listBody)
	}
	if bigPage := f.get("/api/v1/findings?page=2147483647&pageSize=100", owner); bigPage.Code != 200 {
		t.Fatalf("large page => %d %s", bigPage.Code, bigPage.Body.String())
	}

	// Direct /api/v1 finding and evidence routes return 404 for soft-deleted clients.
	for _, tc := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/api/v1/findings/" + orphanFinding.ID, nil, 404},
		{"PATCH", "/api/v1/findings/" + orphanFinding.ID, map[string]any{"title": "Mutated", "changeSummary": "edit"}, 404},
		{"POST", "/api/v1/findings/" + orphanFinding.ID + "/transition", map[string]any{"status": "draft"}, 404},
		{"POST", "/api/v1/findings/" + orphanFinding.ID + "/retest", map[string]any{"notes": "retest"}, 404},
		{"GET", "/api/v1/evidence/" + orphanEvidence.ID + "/preview", nil, 404},
		{"POST", "/api/v1/evidence/" + orphanEvidence.ID + "/download", nil, 404},
	} {
		if rec := f.do(tc.method, tc.path, owner, tc.body, nil); rec.Code != tc.want {
			t.Fatalf("%s %s => %d %s, want %d", tc.method, tc.path, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// Internal SPA findings panel rejects soft-deleted client engagements.
	if rec := f.get("/api/app/findings/engagements/"+orphanEng+"/findings", owner); rec.Code != 404 {
		t.Fatalf("workspace findings => %d %s, want 404", rec.Code, rec.Body.String())
	}

	// Service-layer finding and evidence guards block reads and writes for soft-deleted clients.
	if err := f.deps.DB.WithTenant(ctx, org, func(ctx context.Context) error {
		if _, err := f.svc.CreateDraft(ctx, actor, DraftInput{EngagementID: orphanEng, Identifier: "DEL-002", NarrativeInput: NarrativeInput{Title: "Blocked", Severity: "low"}}); !IsScopeError(err) {
			t.Fatalf("CreateDraft err = %v, want FindingScopeError", err)
		}
		if rows, err := f.svc.EngagementFindings(ctx, org, orphanEng, ownerID); err != nil || len(rows) != 0 {
			t.Fatalf("EngagementFindings = %v, %v", rows, err)
		}
		if rows, err := f.svc.QaFindings(ctx, org, orphanEng); err != nil || len(rows) != 0 {
			t.Fatalf("QaFindings = %v, %v", rows, err)
		}
		if _, err := f.ev.GetForAccess(ctx, evActor, orphanEvidence.ID); !IsEvidenceScopeError(err) {
			t.Fatalf("GetForAccess err = %v, want EvidenceScopeError", err)
		}
		if _, err := f.ev.Locator(ctx, org, orphanEvidence.ID); !IsEvidenceScopeError(err) {
			t.Fatalf("Locator err = %v, want EvidenceScopeError", err)
		}
		if rows, err := f.ev.ListEngagement(ctx, evActor, orphanEng); err != nil || len(rows) != 0 {
			t.Fatalf("ListEngagement = %v, %v", rows, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ev.UploadBytes(ctx, evActor, UploadInput{
		EngagementID: orphanEng, Filename: "blocked.txt", MediaType: "text/plain",
		Bytes: []byte("blocked " + f.id()), Classification: "internal",
	}, nil); !IsEvidenceScopeError(err) {
		t.Fatalf("UploadBytes err = %v, want EvidenceScopeError", err)
	}

	// AI assist rejects findings belonging to soft-deleted clients.
	f.env["AI_ENABLED"] = "true"
	defer delete(f.env, "AI_ENABLED")
	f.exec(`insert into ai_configurations (organisation_id, provider, model, enabled) values ($1, 'ollama', 'llama3', true)`, org)
	assist := &Assist{svc: f.svc, evidence: f.ev}
	if _, err := assist.RequestFindingAssist(ctx, authz.Actor{OrganisationID: org, UserID: ownerID}, orphanFinding.ID, "remediation", "", AIConfirmation); err == nil || !strings.Contains(err.Error(), "Finding is unavailable") {
		t.Fatalf("RequestFindingAssist err = %v, want Finding is unavailable", err)
	}

	// AI assist applies client redactionTerms to prompts and rejects archived engagements.
	redClient := f.client(org)
	f.exec(`update clients set report_preferences = '{"redactionTerms":"SECRET-HOST-01, secret-host"}' where id = $1`, redClient)
	redEng := f.engagement(org, redClient)
	redFinding := must(tenant(f, org, func(ctx context.Context) (Finding, error) {
		return f.svc.CreateDraft(ctx, Actor{OrganisationID: org, UserID: ownerID}, DraftInput{
			EngagementID: redEng, Identifier: "AI-RED-1",
			NarrativeInput: NarrativeInput{
				Title:           "Exposure on SECRET-HOST-01",
				Severity:        "high",
				TechnicalDetail: strp("Observed secret-host credentials on SECRET-HOST-01"),
			},
		})
	}))
	var capturedBody string
	assist.HTTPClient = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(req.Body)
		capturedBody = string(b)
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":{"content":"Redacted draft"}}`)),
		}, nil
	})}
	if _, err := assist.RequestFindingAssist(ctx, authz.Actor{OrganisationID: org, UserID: ownerID}, redFinding.ID, "remediation", "", AIConfirmation); err != nil {
		t.Fatalf("RequestFindingAssist on active redacted engagement failed: %v", err)
	}
	if strings.Contains(strings.ToLower(capturedBody), "secret-host") || !strings.Contains(capturedBody, "[REDACTED]") {
		t.Fatalf("AI prompt leaked client redaction terms: %s", capturedBody)
	}
	f.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, redEng)
	if _, err := assist.RequestFindingAssist(ctx, authz.Actor{OrganisationID: org, UserID: ownerID}, redFinding.ID, "remediation", "", AIConfirmation); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("RequestFindingAssist on archived engagement = %v, want read-only error", err)
	}

	// Findings workspace hides restricted/named-user linked evidence IDs from consultants without EvidenceViewRestricted.
	visClient := f.client(org)
	visEng := f.engagement(org, visClient)
	visConsultantID := f.user("Visible Consultant")
	unassignedID := f.user("Unassigned Consultant")
	f.member(org, visConsultantID, "consultant")
	f.member(org, unassignedID, "consultant")
	if _, err := assist.RequestFindingAssist(ctx, authz.Actor{OrganisationID: org, UserID: unassignedID}, redFinding.ID, "remediation", "", AIConfirmation); err == nil || strings.Contains(err.Error(), "read-only") {
		t.Fatalf("RequestFindingAssist on archived engagement for unassigned consultant = %v, want permission error (not read-only)", err)
	}
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'consultant')`, org, visEng, visConsultantID)
	visConsultant, unassigned := f.session(visConsultantID), f.session(unassignedID)
	visFinding := must(tenant(f, org, func(ctx context.Context) (Finding, error) {
		return f.svc.CreateDraft(ctx, actor, DraftInput{
			EngagementID: visEng, Identifier: "VIS-1",
			NarrativeInput: NarrativeInput{Title: "Evidence visibility check", Severity: "medium"},
		})
	}))
	restrictedEv := must(f.ev.UploadBytes(ctx, evActor, UploadInput{
		EngagementID: visEng, Filename: "restricted.txt", MediaType: "text/plain",
		Bytes: []byte("restricted-" + f.id()), Classification: "restricted",
	}, nil))
	openEv := must(f.ev.UploadBytes(ctx, evActor, UploadInput{
		EngagementID: visEng, Filename: "open.txt", MediaType: "text/plain",
		Bytes: []byte("open-" + f.id()), Classification: "internal",
	}, nil))
	must(tenant(f, org, func(ctx context.Context) ([]IDRow, error) {
		return f.svc.LinkEvidence(ctx, actor, visFinding.ID, []string{restrictedEv.ID, openEv.ID})
	}))
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/findings", visConsultant); rec.Code != 200 {
		t.Fatalf("consultant findings section => %d %s", rec.Code, rec.Body.String())
	} else if strings.Contains(rec.Body.String(), restrictedEv.ID) || !strings.Contains(rec.Body.String(), openEv.ID) {
		t.Fatalf("consultant findings section leaked restricted evidence or missed open evidence: %s", rec.Body.String())
	}
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/findings", owner); rec.Code != 200 || !strings.Contains(rec.Body.String(), restrictedEv.ID) {
		t.Fatalf("owner findings section => %d %s, want restricted evidence visible", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), `"canAuthorFindings":true`) || !strings.Contains(rec.Body.String(), `"canApproveFindings":true`) {
		t.Fatalf("owner findings capabilities => %s", rec.Body.String())
	}
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/findings", visConsultant); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"canAuthorFindings":true`) || !strings.Contains(rec.Body.String(), `"canApproveFindings":false`) {
		t.Fatalf("consultant findings capabilities => %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/evidence", visConsultant); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"canUploadEvidence":true`) {
		t.Fatalf("consultant evidence capabilities => %d %s", rec.Code, rec.Body.String())
	}
	visReviewerID := f.user("Visible Reviewer")
	f.member(org, visReviewerID, "reviewer")
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'reviewer')`, org, visEng, visReviewerID)
	visReviewer := f.session(visReviewerID)
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/findings", visReviewer); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"canAuthorFindings":false`) || !strings.Contains(rec.Body.String(), `"canApproveFindings":true`) {
		t.Fatalf("reviewer findings capabilities => %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/evidence", visReviewer); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"canUploadEvidence":false`) {
		t.Fatalf("reviewer evidence capabilities => %d %s", rec.Code, rec.Body.String())
	}
	f.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, visEng)
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/findings", owner); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"canAuthorFindings":false`) || !strings.Contains(rec.Body.String(), `"canApproveFindings":false`) {
		t.Fatalf("archived owner findings capabilities => %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.get("/api/app/findings/engagements/"+visEng+"/evidence", owner); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"canUploadEvidence":false`) {
		t.Fatalf("archived owner evidence capabilities => %d %s", rec.Code, rec.Body.String())
	}
	f.exec(`update engagements set status = 'testing', archived_at = null where id = $1`, visEng)

	// Findings library reports canManageTemplates accurately per role.
	if rec := f.get("/api/app/findings/library", owner); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"canManageTemplates":true`) {
		t.Fatalf("owner library => %d %s, want canManageTemplates=true", rec.Code, rec.Body.String())
	}
	if rec := f.get("/api/app/findings/library", visConsultant); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"canManageTemplates":false`) {
		t.Fatalf("consultant library => %d %s, want canManageTemplates=false", rec.Code, rec.Body.String())
	}

	// Unassigned consultant receives 404 before body validation on bulk-update.
	if rec := f.act("/api/app/findings/engagements/"+visEng+"/bulk-update", unassigned, map[string]any{"status": "bogus"}); rec.Code != 404 {
		t.Fatalf("unassigned bulk-update => %d %s, want 404 before validation", rec.Code, rec.Body.String())
	}

	// Bulk update must enforce BOTH finding:approve and finding:create independently:
	// a reviewer cannot smuggle severity or authoring transitions alongside clientVisible.
	wantAction(t, f.act("/api/app/findings/engagements/"+visEng+"/bulk-update", visReviewer, map[string]any{
		"ids": visFinding.ID, "severity": "critical", "clientVisible": "false",
	}), 403, "permission_denied", "")
	wantAction(t, f.act("/api/app/findings/engagements/"+visEng+"/bulk-update", visReviewer, map[string]any{
		"ids": visFinding.ID, "status": "ready_for_review", "clientVisible": "false",
	}), 403, "permission_denied", "")
	wantAction(t, f.act("/api/app/findings/engagements/"+visEng+"/bulk-update", visConsultant, map[string]any{
		"ids": visFinding.ID, "severity": "high", "clientVisible": "true",
	}), 403, "permission_denied", "")
	wantOK(t, f.act("/api/app/findings/engagements/"+visEng+"/bulk-update", visReviewer, map[string]any{
		"ids": visFinding.ID, "clientVisible": "false",
	}))
	var bulkSev, bulkStatus string
	if err := f.pool.QueryRow(ctx, `select severity::text, status::text from findings where id = $1`, visFinding.ID).Scan(&bulkSev, &bulkStatus); err != nil {
		t.Fatal(err)
	}
	if bulkSev != "medium" || bulkStatus != "draft" {
		t.Fatalf("reviewer bulk-update mutated finding: severity=%q status=%q", bulkSev, bulkStatus)
	}

	// Clearing cvssScore and dueAt via empty strings must reset both columns to NULL,
	// while an empty cvssScore with a valid vector still auto-scores.
	narrativePath := "/api/app/findings/findings/" + visFinding.ID + "/narrative"
	wantOK(t, f.act(narrativePath, visConsultant, map[string]any{
		"engagementId": visEng, "title": "Evidence visibility check", "severity": "medium",
		"cvssScore": "8.1", "dueAt": "2026-09-30", "changeSummary": "Set score and due date",
	}))
	wantOK(t, f.act(narrativePath, visConsultant, map[string]any{
		"engagementId": visEng, "title": "Evidence visibility check", "severity": "medium",
		"cvssScore": "", "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "dueAt": "", "changeSummary": "Auto score and clear due date",
	}))
	var gotScore *string
	var gotDue *time.Time
	if err := f.pool.QueryRow(ctx, `select cvss_score::text, due_at from findings where id = $1`, visFinding.ID).Scan(&gotScore, &gotDue); err != nil {
		t.Fatal(err)
	}
	if gotScore == nil || *gotScore != "7.5" || gotDue != nil {
		t.Fatalf("auto-score + clear dueAt => score=%v due=%v, want 7.5 and nil", gotScore, gotDue)
	}
	wantOK(t, f.act(narrativePath, visConsultant, map[string]any{
		"engagementId": visEng, "title": "Evidence visibility check", "severity": "medium",
		"cvssScore": "", "cvssVector": "", "dueAt": "", "changeSummary": "Clear CVSS score",
	}))
	if err := f.pool.QueryRow(ctx, `select cvss_score::text, due_at from findings where id = $1`, visFinding.ID).Scan(&gotScore, &gotDue); err != nil {
		t.Fatal(err)
	}
	if gotScore != nil || gotDue != nil {
		t.Fatalf("clear cvssScore + dueAt => score=%v due=%v, want both nil", gotScore, gotDue)
	}

	// Consultants cannot annotate client_visible images, so evidenceSection sets canAnnotate=false.
	clientImg := must(f.ev.UploadBytes(ctx, evActor, UploadInput{
		EngagementID: visEng, Filename: "client.png", MediaType: "image/png",
		Bytes: pngBytes(), Classification: "client_visible",
	}, nil))
	internalImgID := f.id()
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2,$3,$4,'internal.png','local',$5,'image/png',68,$6,$7,'internal','clean')`,
		internalImgID, org, visClient, visEng, org+"/x/internal.png", strings.Repeat("d", 64), ownerID)
	annotateFlag := func(cookie, id string) bool {
		t.Helper()
		var page EvidenceSectionData
		if err := json.Unmarshal(f.get("/api/app/findings/engagements/"+visEng+"/evidence", cookie).Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		for _, row := range page.Evidence {
			if row.ID == id {
				return row.CanAnnotate
			}
		}
		t.Fatalf("evidence %s not found", id)
		return false
	}
	if !annotateFlag(owner, clientImg.ID) || !annotateFlag(owner, internalImgID) {
		t.Fatal("owner should be allowed to annotate both client_visible and internal images")
	}
	if annotateFlag(visConsultant, clientImg.ID) || !annotateFlag(visConsultant, internalImgID) {
		t.Fatal("consultant should only be allowed to annotate internal images, not client_visible")
	}

	// requestAssist returns HTTP 403 mfa_required (not 200 action state) when org requires MFA.
	f.exec(`update organisations set security_policy = '{"mfaMode":"all_users_required","mfaGracePeriodDays":0}'::jsonb where id = $1`, org)
	defer f.exec(`update organisations set security_policy = '{}'::jsonb where id = $1`, org)
	if rec := f.act("/api/app/findings/findings/"+visFinding.ID+"/assist", visConsultant, map[string]any{"engagementId": visEng, "action": "remediation", "confirmation": AIConfirmation}); rec.Code != 403 || !strings.Contains(rec.Body.String(), `"mfa_required"`) {
		t.Fatalf("requestAssist without MFA => %d %s, want 403 mfa_required", rec.Code, rec.Body.String())
	}
}
