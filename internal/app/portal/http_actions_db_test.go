package portal_test

// HTTP coverage for the action endpoints http_db_test.go does not hit:
// request field names, guards, CSRF, validation order and status codes.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"dingodocs/internal/app/portal"
	"dingodocs/internal/app/reports"
	"dingodocs/internal/events"
	"dingodocs/internal/server"
)

func (hf *httpFixture) multipart(role, path string, fields map[string]string, file []byte) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if file != nil {
		fw, _ := mw.CreateFormFile("file", "proof.txt")
		_, _ = fw.Write(file)
	}
	_ = mw.Close()
	req := httptest.NewRequest("POST", "http://localhost:3000"+path, &buf)
	req.Header.Set("Cookie", hf.cookie[role])
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-DingoDocs-Action", "1")
	rec := httptest.NewRecorder()
	hf.h.ServeHTTP(rec, req)
	return rec
}

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) (code, message string) {
	t.Helper()
	m := decodeBody(t, rec)
	e, _ := m["error"].(map[string]any)
	code, _ = e["code"].(string)
	message, _ = e["message"].(string)
	return
}

func (hf *httpFixture) scalar(t *testing.T, sql string, args ...any) string {
	t.Helper()
	var v *string
	if err := hf.d.DB.System().QueryRow(context.Background(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
	if v == nil {
		return ""
	}
	return *v
}

func TestPortalApprovalRequiresScreenshot(t *testing.T) {
	hf := setupHTTPWithReports(t, server.Domain{Name: "reports", Register: reports.Register})
	ids := hf.ids
	version := ids["reportReviewVersion"]
	hf.fx.Exec(t, `update report_versions set content='{"sections":[{"definition":{"type":"image","options":{"caption":"Proof"}}}]}' where id=$1`, version)
	path := "/api/app/portal/engagements/" + ids["engagementA"] + "/approve-report"
	body := `{"reportId":"` + ids["reportReview"] + `","versionId":"` + version + `","revision":"initial"}`
	rec := hf.do("client", "POST", path, body, true)
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), "screenshot") || !strings.Contains(rec.Body.String(), "report author") {
		t.Fatalf("incomplete report approval: %d %s", rec.Code, rec.Body.String())
	}
	if got := hf.scalar(t, `select status::text from report_versions where id=$1`, version); got != "client_review" {
		t.Fatal(got)
	}
	hf.fx.Exec(t, `update report_versions set content='{"sections":[]}' where id=$1`, version)
	if rec := hf.do("client", "POST", path, body, true); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
}

func TestPortalHTTPActions(t *testing.T) {
	hf := setupHTTP(t)
	ids := hf.ids
	eng := ids["engagementA"]
	base := "/api/app/portal/engagements/" + eng

	t.Run("page data never ships internal retest or comment fields", func(t *testing.T) {
		rec := hf.do("client", "POST", base+"/request-retest", `{"findingId":"`+ids["findingVisible"]+`","note":"please"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		hf.fx.Exec(t, `insert into comments (organisation_id, target_type, target_id, body, visibility, author_id, mentions)
values ($1, 'finding', $2, 'mention', 'client', $3, $4)`, ids["orgA"], ids["findingVisible"], ids["tester"], []string{ids["tester"] + "@test.invalid"})
		rec = hf.do("client", "GET", base, "", false)
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Fatal(rec.Code, body)
		}
		for _, forbidden := range []string{"technicalDetail", "Internal exploit detail", "originalSnapshot", "remediationSnapshot",
			"comparison", "assignedTo", "requestedBy", "mentions", "authorId", "submittedBy", "createdBy", "approvedBy", ids["tester"]} {
			if strings.Contains(body, forbidden) {
				t.Errorf("GET %s exposes %q", base, forbidden)
			}
		}
		m := decodeBody(t, rec)
		attempts := m["retestAttempts"].([]any)
		if len(attempts) != 1 || attempts[0].(map[string]any)["status"] != "requested" {
			t.Fatal(attempts)
		}
	})

	t.Run("approve-report: fields, stale revision, success", func(t *testing.T) {
		path := base + "/approve-report"
		good := `{"reportId":"` + ids["reportReview"] + `","versionId":"` + ids["reportReviewVersion"] + `","revision":"initial"}`
		if rec := hf.do("client", "POST", path, good, false); rec.Code != 403 {
			t.Fatal("CSRF not enforced", rec.Code)
		}
		if rec := hf.do("tester", "POST", path, good, true); rec.Code != 422 {
			t.Fatal("internal user approved", rec.Code, rec.Body.String())
		}
		rec := hf.do("client", "POST", path, `{"reportId":"`+ids["reportReview"]+`","versionId":"`+ids["reportReviewVersion"]+`"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 400 || code != "validation_error" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", path, `{"reportId":"`+ids["reportReview"]+`","versionId":"`+ids["reportReviewVersion"]+`","revision":"stale"}`, true)
		if code, msg := errorOf(t, rec); rec.Code != 409 || code != "conflict" || !strings.HasPrefix(msg, "Report changed since review") {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", path, good, true)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if s := hf.scalar(t, `select status::text from report_versions where id = $1`, ids["reportReviewVersion"]); s != "approved" {
			t.Fatal(s)
		}
	})

	var attemptID string
	t.Run("schedule-retest / add-retest-note / attach-retest-evidence", func(t *testing.T) {
		attemptID = hf.scalar(t, `select id::text from retest_attempts where finding_id = $1 and status = 'requested' limit 1`, ids["findingVisible"])
		hidden := `"engagementId":"` + eng + `","attemptId":"` + attemptID + `"`
		// engagementId is validated before the guard (selects the page in TS).
		rec := hf.do("tester", "POST", "/api/app/portal/schedule-retest", `{"attemptId":"`+attemptID+`"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 400 || code != "validation_error" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", "/api/app/portal/schedule-retest", `{`+hidden+`,"assignedTo":"`+ids["tester"]+`","scheduledFor":"2026-08-01T10:00"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 403 || code != "permission_denied" {
			t.Fatal("client scheduled a retest", rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", "/api/app/portal/schedule-retest", `{`+hidden+`,"assignedTo":"`+ids["tester"]+`","scheduledFor":"2026-08-01 10:00"}`, true)
		if _, msg := errorOf(t, rec); rec.Code != 422 || msg != "Date and time must use YYYY-MM-DDTHH:mm" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", "/api/app/portal/schedule-retest", `{`+hidden+`,"assignedTo":"`+ids["tester"]+`","scheduledFor":"2026-08-01T10:00"}`, false)
		if rec.Code != 403 {
			t.Fatal("CSRF not enforced", rec.Code)
		}
		rec = hf.do("tester", "POST", "/api/app/portal/schedule-retest", `{`+hidden+`,"assignedTo":"`+ids["tester"]+`","scheduledFor":"2026-08-01T10:00"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		// users.time_zone defaults to Australia/Sydney (AEST, UTC+10 in August).
		if s := hf.scalar(t, `select to_char(scheduled_for at time zone 'UTC', 'YYYY-MM-DD HH24:MI') from retest_attempts where id = $1`, attemptID); s != "2026-08-01 00:00" {
			t.Fatal("scheduledFor", s)
		}
		rec = hf.do("tester", "POST", "/api/app/portal/add-retest-note", `{`+hidden+`,"body":"  Shared  ","visibility":"client"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", "/api/app/portal/add-retest-note", `{`+hidden+`,"body":"x","visibility":"public"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 400 || code != "validation_error" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if s := hf.scalar(t, `select body from retest_notes where retest_attempt_id = $1`, attemptID); s != "Shared" {
			t.Fatal(s)
		}
		rec = hf.do("tester", "POST", "/api/app/portal/attach-retest-evidence", `{`+hidden+`,"evidenceId":"`+portal.NewID()+`"}`, true)
		if rec.Code != 404 {
			t.Fatal("unknown evidence attached", rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", "/api/app/portal/attach-retest-evidence", `{`+hidden+`,"evidenceId":"`+ids["evidenceInternal"]+`"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("complete-retest commits, then revises the published report", func(t *testing.T) {
		hidden := `"engagementId":"` + eng + `","attemptId":"` + attemptID + `"`
		rec := hf.do("tester", "POST", "/api/app/portal/complete-retest", `{`+hidden+`,"outcome":"fixed"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 400 || code != "validation_error" {
			t.Fatal("missing comparison accepted", rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", "/api/app/portal/complete-retest", `{`+hidden+`,"outcome":"fixed","comparison":"x"}`, true)
		if rec.Code != 403 {
			t.Fatal("client completed a retest", rec.Code)
		}
		rec = hf.do("tester", "POST", "/api/app/portal/complete-retest", `{`+hidden+`,"outcome":"partially_remediated","comparison":"One path remains","notes":"n"}`, true)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if s := hf.scalar(t, `select comparison->>'summary' from retest_attempts where id = $1`, attemptID); s != "One path remains" {
			t.Fatal(s)
		}
		if s := hf.scalar(t, `select updated_report_version_id::text from retest_attempts where id = $1`, attemptID); s == "" {
			t.Fatal("no report revision linked")
		}
		rec = hf.do("tester", "POST", "/api/app/portal/complete-retest", `{`+hidden+`,"outcome":"fixed","comparison":"again"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 409 || code != "conflict" {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("grant-access / revoke-access require client:manage", func(t *testing.T) {
		grantID := hf.scalar(t, `select id::text from engagement_contacts where contact_id = $1`, ids["contactA"])
		rec := hf.do("client", "POST", base+"/revoke-access", `{"grantId":"`+grantID+`"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 403 || code != "permission_denied" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", base+"/revoke-access", `{"grantId":"`+grantID+`"}`, false)
		if rec.Code != 403 {
			t.Fatal("CSRF not enforced", rec.Code)
		}
		rec = hf.do("tester", "POST", base+"/revoke-access", `{"grantId":"`+grantID+`"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if rec = hf.do("client", "GET", base, "", false); rec.Code != 404 {
			t.Fatal("revoked client still reads the engagement", rec.Code)
		}
		rec = hf.do("tester", "POST", base+"/grant-access", `{"contactId":"`+ids["contactA"]+`","accessLevel":"owner"}`, true)
		if code, _ := errorOf(t, rec); rec.Code != 400 || code != "validation_error" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", base+"/grant-access", `{"contactId":"`+ids["contactB"]+`","accessLevel":"standard"}`, true)
		if rec.Code != 404 {
			t.Fatal("sibling-client contact granted", rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", base+"/grant-access", `{"contactId":"`+ids["contactA"]+`","accessLevel":"standard"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if rec = hf.do("client", "GET", base, "", false); rec.Code != 200 {
			t.Fatal("grant not restored", rec.Code)
		}
	})

	t.Run("set-report-visibility requires finding:approve and a shareable status", func(t *testing.T) {
		rec := hf.do("client", "POST", base+"/set-report-visibility", `{"reportVersionId":"`+ids["reportInternalVersion"]+`","visible":"true"}`, true)
		if rec.Code != 403 {
			t.Fatal(rec.Code)
		}
		rec = hf.do("tester", "POST", base+"/set-report-visibility", `{"reportVersionId":"`+ids["reportInternalVersion"]+`","visible":"true"}`, true)
		if rec.Code != 404 {
			t.Fatal("internal_review version shared", rec.Code, rec.Body.String())
		}
		rec = hf.do("tester", "POST", base+"/set-report-visibility", `{"reportVersionId":"`+ids["reportPublishedVersion"]+`","visible":"false"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if s := hf.scalar(t, `select client_visible::text from report_versions where id = $1`, ids["reportPublishedVersion"]); s != "false" {
			t.Fatal(s)
		}
		if s := hf.scalar(t, `select action from audit_events where organisation_id = $1 and action = 'portal.report_hidden' and target_id = $2`, ids["orgA"], ids["reportPublishedVersion"]); s == "" {
			t.Fatal("no audit row")
		}
		// Publishing came first here, so sharing is what tells the client.
		shared := func() (out []events.Event) {
			for _, e := range hf.fx.Recorder.Events {
				if e.EventType == "report.published" {
					out = append(out, e)
				}
			}
			return out
		}
		share := func(visible string) {
			t.Helper()
			rec := hf.do("tester", "POST", base+"/set-report-visibility", `{"reportVersionId":"`+ids["reportPublishedVersion"]+`","visible":"`+visible+`"}`, true)
			if rec.Code != 200 {
				t.Fatal(rec.Code, rec.Body.String())
			}
		}
		// The retest above replaced this version: old news is not announced.
		before := len(shared())
		share("true")
		if got := shared()[before:]; len(got) != 0 {
			t.Fatalf("superseded version announced: %+v", got)
		}
		share("false")
		hf.fx.Exec(t, `update report_versions set status = 'published' where id = $1`, ids["reportPublishedVersion"])
		share("true")
		share("true") // already shared, so nobody is told twice
		share("false")
		share("true") // nor after hiding it for a moment
		hf.fx.Exec(t, `update report_versions set status = 'superseded' where id = $1`, ids["reportPublishedVersion"])
		got := shared()[before:]
		if len(got) != 1 || got[0].Audience != events.AudienceClient || !got[0].InboxOnly || got[0].EngagementID != ids["engagementA"] || !strings.HasPrefix(got[0].Title, "Report published: ") {
			t.Fatalf("client notice after sharing: %+v", got)
		}
		before = len(shared())
		share("false")
		hf.fx.Exec(t, `update report_versions set status = 'client_review' where id = $1`, ids["reportPublishedVersion"])
		share("true")
		hf.fx.Exec(t, `update report_versions set status = 'superseded' where id = $1`, ids["reportPublishedVersion"])
		if got := shared()[before:]; len(got) != 1 || !strings.HasPrefix(got[0].Title, "Report ready for your review: ") {
			t.Fatalf("notice for a report in review: %+v", got)
		}
	})

	t.Run("upload-remediation-evidence: grant before file, read-only rejected, link stored", func(t *testing.T) {
		path := base + "/upload-remediation-evidence"
		// Grant/finding checks run before the file is validated (TS order).
		// A hidden finding is a plain Error in TS (422 with its message).
		rec := hf.multipart("client", path, map[string]string{"findingId": ids["findingHidden"]}, nil)
		if _, msg := errorOf(t, rec); rec.Code != 422 || msg != "The requested portal resource was not found" {
			t.Fatal("hidden finding must fail before the file check", rec.Code, rec.Body.String())
		}
		rec = hf.multipart("client", path, map[string]string{"findingId": ids["findingVisible"]}, nil)
		if _, msg := errorOf(t, rec); rec.Code != 400 || !strings.Contains(rec.Body.String(), `"details":[{"code":"invalid_type","expected":"File","path":[],"message":"Invalid input: expected File, received null"}]`) {
			t.Fatal(rec.Code, msg, rec.Body.String())
		}
		hf.fx.Exec(t, `update engagement_contacts set access_level = 'read_only' where contact_id = $1`, ids["contactA"])
		rec = hf.multipart("client", path, map[string]string{"findingId": ids["findingVisible"]}, []byte("proof"))
		hf.fx.Exec(t, `update engagement_contacts set access_level = 'standard' where contact_id = $1`, ids["contactA"])
		if rec.Code != 404 || len(hf.evidence.Uploaded) != 0 {
			t.Fatal("read-only grant uploaded", rec.Code, rec.Body.String())
		}
		rec = hf.multipart("tester", path, map[string]string{"findingId": ids["findingVisible"]}, []byte("proof"))
		if _, msg := errorOf(t, rec); rec.Code != 422 || msg != "Client portal access is required" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		hf.fx.Recorder.Events = nil
		rec = hf.multipart("client", path, map[string]string{"findingId": ids["findingVisible"]}, []byte("proof"))
		if evs := hf.fx.Recorder.Events; len(evs) != 1 || evs[0].EventType != "remediation.evidence_uploaded" ||
			evs[0].EngagementID != eng || strings.Contains(evs[0].Title, "proof.txt") {
			t.Fatalf("the team is not told about the upload: %+v", evs)
		}
		if rec.Code != 200 || len(hf.evidence.Uploaded) != 1 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		up := hf.evidence.Uploaded[0]
		if up.Classification != "client_visible" || up.EngagementID != eng || up.Filename != "proof.txt" || up.MediaType != "application/octet-stream" {
			t.Fatalf("upload = %+v", up)
		}
		if s := hf.scalar(t, `select ef.finding_id::text from evidence_findings ef join evidence ev on ev.id = ef.evidence_id
where ev.original_filename = 'proof.txt' and ev.engagement_id = $1`, eng); s != ids["findingVisible"] {
			t.Fatal("evidence_findings link", s)
		}
		// The finding says which files were sent for it, so an upload can be seen.
		uploaded := hf.scalar(t, `select id::text from evidence where original_filename = 'proof.txt' and engagement_id = $1`, eng)
		page := decodeBody(t, hf.do("client", "GET", base, "", false))
		for _, raw := range page["findings"].([]any) {
			f := raw.(map[string]any)
			linked, _ := json.Marshal(f["evidenceIds"])
			if f["id"] == ids["findingVisible"] && !strings.Contains(string(linked), uploaded) {
				t.Fatalf("evidenceIds %s", linked)
			}
		}
		if page["jiraConnected"] != false {
			t.Fatal("Jira offered without a connection", page["jiraConnected"])
		}
		// Closed and resolved findings reject new remediation evidence uploads.
		for _, status := range []string{"closed", "resolved"} {
			hf.fx.Exec(t, `update findings set status = $2 where id = $1`, ids["findingVisible"], status)
			before := len(hf.evidence.Uploaded)
			rec = hf.multipart("client", path, map[string]string{"findingId": ids["findingVisible"]}, []byte("late-proof"))
			if _, msg := errorOf(t, rec); rec.Code != 422 || msg != "Remediation evidence cannot be uploaded for a "+status+" finding" || len(hf.evidence.Uploaded) != before {
				hf.fx.Exec(t, `update findings set status = 'published' where id = $1`, ids["findingVisible"])
				t.Fatalf("%s finding upload => %d %q (uploads=%d), want 422", status, rec.Code, msg, len(hf.evidence.Uploaded)-before)
			}
		}
		hf.fx.Exec(t, `update findings set status = 'published' where id = $1`, ids["findingVisible"])
	})

	t.Run("security/revoke-session revokes only the caller's sessions", func(t *testing.T) {
		other := hf.signIn(t, "client2", ids["clientUser"])
		testerSession := hf.signIn(t, "tester2", ids["tester"])
		rec := hf.do("client", "POST", "/api/app/portal/security/revoke-session", `{"sessionId":"`+testerSession+`"}`, true)
		if _, msg := errorOf(t, rec); rec.Code != 422 || msg != "Session was not found" {
			t.Fatal("revoked another user's session", rec.Code, rec.Body.String())
		}
		rec = hf.do("client", "POST", "/api/app/portal/security/revoke-session", `{"sessionId":"`+other+`"}`, false)
		if rec.Code != 403 {
			t.Fatal("CSRF not enforced", rec.Code)
		}
		rec = hf.do("client", "POST", "/api/app/portal/security/revoke-session", `{"sessionId":"nope"}`, true)
		if rec.Code != 400 {
			t.Fatal(rec.Code)
		}
		rec = hf.do("client", "POST", "/api/app/portal/security/revoke-session", `{"sessionId":"`+other+`"}`, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		if rec = hf.do("client2", "GET", "/api/app/portal/security", "", false); rec.Code != 401 {
			t.Fatal("revoked session still works", rec.Code)
		}
		meta := hf.scalar(t, `select metadata::text from audit_events where action = 'authentication.session.revoked' and target_id = $1`, other)
		if meta != `{"initiatedBy": "user"}` {
			t.Fatal(meta)
		}
		// An impersonated session is hidden from the user's device list and cannot be revoked via revoke-session.
		impSession := hf.signIn(t, "clientImp", ids["clientUser"])
		hf.fx.Exec(t, `update sessions set impersonated_by = $2 where id = $1`, impSession, ids["tester"])
		rec = hf.do("client", "POST", "/api/app/portal/security/revoke-session", `{"sessionId":"`+impSession+`"}`, true)
		if _, msg := errorOf(t, rec); rec.Code != 422 || msg != "Session was not found" {
			t.Fatalf("impersonated session was revoked: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("rejects cross-engagement portal client actions and pre-body read-only evidence uploads", func(t *testing.T) {
		otherEngBase := "/api/app/portal/engagements/" + ids["engagementB"]
		if rec := hf.do("client", "POST", otherEngBase+"/add-comment", `{"targetType":"finding","targetId":"`+ids["findingVisible"]+`","body":"Cross-engagement"}`, true); rec.Code != 404 {
			t.Fatalf("cross-engagement comment => %d %s, want 404", rec.Code, rec.Body.String())
		}
		if rec := hf.do("client", "POST", otherEngBase+"/submit-remediation", `{"findingId":"`+ids["findingVisible"]+`","status":"in_progress"}`, true); rec.Code != 404 {
			t.Fatalf("cross-engagement remediation => %d %s, want 404", rec.Code, rec.Body.String())
		}
		if rec := hf.do("client", "POST", otherEngBase+"/request-retest", `{"findingId":"`+ids["findingVisible"]+`","note":"cross"}`, true); rec.Code != 404 {
			t.Fatalf("cross-engagement request-retest => %d %s, want 404", rec.Code, rec.Body.String())
		}
		// Read-only grant fails with 404 before multipart body parsing even when the body has no valid findingId.
		hf.fx.Exec(t, `update engagement_contacts set access_level = 'read_only' where contact_id = $1`, ids["contactA"])
		defer hf.fx.Exec(t, `update engagement_contacts set access_level = 'standard' where contact_id = $1`, ids["contactA"])
		if rec := hf.do("client", "POST", base+"/upload-remediation-evidence", `not-multipart`, true); rec.Code != 404 {
			t.Fatalf("read-only non-multipart upload => %d %s, want 404", rec.Code, rec.Body.String())
		}
	})
}

type jiraServer struct {
	mu       sync.Mutex
	requests []map[string]any
	auth     []string
	status   int
	body     string
}

func (j *jiraServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	defer j.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["_path"] = r.URL.Path
	j.requests = append(j.requests, m)
	j.auth = append(j.auth, r.Header.Get("Authorization"))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(j.status)
	_, _ = io.WriteString(w, j.body)
}

func TestPortalJiraPush(t *testing.T) {
	hf := setupHTTP(t)
	ids := hf.ids
	portal.AllowLoopbackJira(t)
	jira := &jiraServer{status: 201, body: `{"key":"SEC-101","id":"10001"}`}
	srv := httptest.NewServer(jira)
	defer srv.Close()
	path := "/api/app/portal/engagements/" + ids["engagementA"] + "/push-finding-to-jira"
	finding := `{"findingId":"` + ids["findingVisible"] + `"}`
	connect := func(config string) {
		hf.fx.Exec(t, `delete from integration_connections where organisation_id = $1`, ids["orgA"])
		hf.fx.Exec(t, `insert into integration_connections (organisation_id, provider, configuration_encrypted) values ($1, 'jira', $2)`,
			ids["orgA"], portal.EncryptJiraConfig(t, config))
	}
	cfg := func(extra string) string {
		return `{"baseUrl":"` + srv.URL + `","email":"jira@example.com","apiToken":"token-123456"` + extra + `}`
	}
	message := func(rec *httptest.ResponseRecorder) string {
		_, msg := errorOf(t, rec)
		return msg
	}

	for _, tc := range []struct{ name, config, want string }{
		{"missing project key", cfg(""), "Jira projectKey is required to create issues"},
		{"project key too long", cfg(`,"projectKey":"` + strings.Repeat("K", 33) + `"`), "Too big: expected string to have <=32 characters"},
		{"blank project key", cfg(`,"projectKey":"   "`), "Too small: expected string to have >=1 characters"},
		{"issue type too long", cfg(`,"projectKey":"SEC","issueType":"` + strings.Repeat("T", 65) + `"`), "Too big: expected string to have <=64 characters"},
		{"short token", `{"baseUrl":"` + srv.URL + `","email":"jira@example.com","apiToken":"short","projectKey":"SEC"}`, "Too small: expected string to have >=8 characters"},
		{"bad email", `{"baseUrl":"` + srv.URL + `","email":"nope","apiToken":"token-123456","projectKey":"SEC"}`, "Invalid email address"},
		{"bad url", `{"baseUrl":"not a url","email":"jira@example.com","apiToken":"token-123456","projectKey":"SEC"}`, "Invalid URL"},
		{"null project key", cfg(`,"projectKey":null`), "Invalid input: expected string, received null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			connect(tc.config)
			rec := hf.do("client", "POST", path, finding, true)
			if rec.Code != 422 || message(rec) != tc.want {
				t.Fatal(rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("creates the issue and records the key", func(t *testing.T) {
		connect(cfg(`,"projectKey":" SEC ","issueType":" Bug "`))
		rec := hf.do("client", "POST", path, finding, true)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		req := jira.requests[len(jira.requests)-1]
		fields := req["fields"].(map[string]any)
		if req["_path"] != "/rest/api/3/issue" || fields["project"].(map[string]any)["key"] != "SEC" ||
			fields["issuetype"].(map[string]any)["name"] != "Bug" || fields["summary"] != "F-001: Published portal finding" {
			t.Fatalf("request = %v", req)
		}
		text := fields["description"].(map[string]any)["content"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"]
		want := "DingoDocs finding F-001\nSeverity: high\nStatus: published\nA client-safe summary.\nInternal exploit detail must not be selected.\nRemediation:\nApply object-level authorisation."
		if text != want {
			t.Fatalf("description = %q", text)
		}
		if !strings.HasPrefix(jira.auth[len(jira.auth)-1], "Basic ") {
			t.Fatal(jira.auth)
		}
		if s := hf.scalar(t, `select source_provenance->>'jiraKey' from findings where id = $1`, ids["findingVisible"]); s != "SEC-101" {
			t.Fatal(s)
		}
		if s := hf.scalar(t, `select metadata->>'jiraKey' from audit_events where organisation_id = $1 and action = 'integration.jira.issue_created'`, ids["orgA"]); s != "SEC-101" {
			t.Fatal("audit jiraKey", s)
		}
	})

	t.Run("scrubs client redactionTerms before sending to Jira", func(t *testing.T) {
		hf.fx.Exec(t, `update clients set report_preferences = '{"redactionTerms":"portal finding, object-level, exploit detail"}'::jsonb where id = $1`, ids["clientA"])
		t.Cleanup(func() {
			hf.fx.Exec(t, `update clients set report_preferences = '{}'::jsonb where id = $1`, ids["clientA"])
		})
		connect(cfg(`,"projectKey":"SEC","issueType":"Bug"`))
		rec := hf.do("client", "POST", path, finding, true)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		req := jira.requests[len(jira.requests)-1]
		fields := req["fields"].(map[string]any)
		if fields["summary"] != "F-001: Published [REDACTED]" {
			t.Fatalf("redacted summary = %v", fields["summary"])
		}
		text := fields["description"].(map[string]any)["content"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
		for _, leaked := range []string{"portal finding", "exploit detail", "object-level"} {
			if strings.Contains(strings.ToLower(text), leaked) {
				t.Fatalf("redaction term %q leaked into Jira description: %q", leaked, text)
			}
		}
		if !strings.Contains(text, "Internal [REDACTED] must not be selected.") || !strings.Contains(text, "Apply [REDACTED] authorisation.") {
			t.Fatalf("unexpected redacted description: %q", text)
		}
	})

	t.Run("surfaces Jira HTTP failures", func(t *testing.T) {
		jira.status, jira.body = 400, `{"errorMessages":["project is required"]}`
		rec := hf.do("client", "POST", path, finding, true)
		if rec.Code != 422 || message(rec) != `Jira create issue failed (HTTP 400): {"errorMessages":["project is required"]}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		jira.status, jira.body = 201, `{"id":"1"}`
		rec = hf.do("client", "POST", path, finding, true)
		if rec.Code != 422 || message(rec) != "Jira did not return an issue key" {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("disabled connection reads as not connected", func(t *testing.T) {
		if page := decodeBody(t, hf.do("client", "GET", "/api/app/portal/engagements/"+ids["engagementA"], "", false)); page["jiraConnected"] != true {
			t.Fatal("jiraConnected", page["jiraConnected"])
		}
		hf.fx.Exec(t, `update integration_connections set enabled = false where organisation_id = $1`, ids["orgA"])
		rec := hf.do("client", "POST", path, finding, true)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true,"data":"Jira is not connected"}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("read-only grants and hidden findings cannot push", func(t *testing.T) {
		rec := hf.do("client", "POST", path, `{"findingId":"`+ids["findingHidden"]+`"}`, true)
		if rec.Code != 422 || message(rec) != "The requested portal resource was not found" {
			t.Fatal(rec.Code, rec.Body.String())
		}
		hf.fx.Exec(t, `update engagement_contacts set access_level = 'read_only' where contact_id = $1`, ids["contactA"])
		defer hf.fx.Exec(t, `update engagement_contacts set access_level = 'standard' where contact_id = $1`, ids["contactA"])
		rec = hf.do("client", "POST", path, finding, true)
		if rec.Code != 404 {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})
}

func TestPortalWorkspaceSectionCapabilityFlags(t *testing.T) {
	hf := setupHTTP(t)
	ids := hf.ids
	eng := ids["engagementA"]

	consultant := "0197f30f-122c-7000-8000-00000000c001"
	reviewer := "0197f30f-122c-7000-8000-00000000c002"
	hf.fx.Exec(t, `insert into users (id, email, name) values ($1, 'cap-cons@test.invalid', 'Cap Consultant'), ($2, 'cap-rev@test.invalid', 'Cap Reviewer')`, consultant, reviewer)
	t.Cleanup(func() {
		hf.fx.Exec(t, `delete from users where id in ($1, $2)`, consultant, reviewer)
	})
	hf.fx.Exec(t, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant'), ($1, $3, 'reviewer')`, ids["orgA"], consultant, reviewer)
	hf.fx.Exec(t, `insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant'), ($1, $2, $4, 'reviewer')`, ids["orgA"], eng, consultant, reviewer)
	hf.signIn(t, "cons", consultant)
	hf.signIn(t, "rev", reviewer)

	var admin portal.Administration
	var retests portal.EngagementRetests

	// Tester (organisation_owner) gets all capability flags on an active engagement.
	rec := hf.do("tester", "GET", "/api/app/portal/engagements/"+eng+"/administration", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &admin) != nil || !admin.CanManageAccess || !admin.CanManageVisibility {
		t.Fatalf("owner admin flags => %d %+v", rec.Code, admin)
	}
	rec = hf.do("tester", "GET", "/api/app/portal/engagements/"+eng+"/retests", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &retests) != nil || !retests.CanManageRetests {
		t.Fatalf("owner retests flags => %d %+v", rec.Code, retests)
	}

	// Reviewer has finding:approve (visibility + retests) but not client:manage (grants).
	admin = portal.Administration{}
	rec = hf.do("rev", "GET", "/api/app/portal/engagements/"+eng+"/administration", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &admin) != nil || admin.CanManageAccess || !admin.CanManageVisibility {
		t.Fatalf("reviewer admin flags => %d %+v", rec.Code, admin)
	}
	retests = portal.EngagementRetests{}
	rec = hf.do("rev", "GET", "/api/app/portal/engagements/"+eng+"/retests", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &retests) != nil || !retests.CanManageRetests {
		t.Fatalf("reviewer retests flags => %d %+v", rec.Code, retests)
	}

	// Consultant lacks both client:manage and finding:approve.
	admin = portal.Administration{}
	rec = hf.do("cons", "GET", "/api/app/portal/engagements/"+eng+"/administration", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &admin) != nil || admin.CanManageAccess || admin.CanManageVisibility {
		t.Fatalf("consultant admin flags => %d %+v", rec.Code, admin)
	}
	retests = portal.EngagementRetests{}
	rec = hf.do("cons", "GET", "/api/app/portal/engagements/"+eng+"/retests", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &retests) != nil || retests.CanManageRetests {
		t.Fatalf("consultant retests flags => %d %+v", rec.Code, retests)
	}

	// Archived engagement clears all write flags even for organisation_owner.
	hf.fx.Exec(t, `update engagements set status = 'archived', archived_at = now() where id = $1`, eng)
	admin = portal.Administration{}
	rec = hf.do("tester", "GET", "/api/app/portal/engagements/"+eng+"/administration", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &admin) != nil || admin.CanManageAccess || admin.CanManageVisibility {
		t.Fatalf("archived owner admin flags => %d %+v", rec.Code, admin)
	}
	retests = portal.EngagementRetests{}
	rec = hf.do("tester", "GET", "/api/app/portal/engagements/"+eng+"/retests", "", false)
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &retests) != nil || retests.CanManageRetests {
		t.Fatalf("archived owner retests flags => %d %+v", rec.Code, retests)
	}
}

func TestCommentsCanBeCorrectedAndWithdrawn(t *testing.T) {
	hf := setupHTTP(t)
	ids := hf.ids
	hf.signIn(t, "outsider", ids["outsider"])
	add := func(author, body, visibility string, parent any) string {
		id := portal.NewID()
		hf.fx.Exec(t, `insert into comments (id, organisation_id, target_type, target_id, body, visibility, author_id, parent_id)
values ($1, $2, 'finding', $3, $4, $5, $6, $7)`, id, ids["orgA"], ids["findingVisible"], body, visibility, ids[author], parent)
		return id
	}
	change := func(role, id, what, body string) (int, string) {
		t.Helper()
		rec := hf.do(role, "POST", "/api/app/portal/comments/"+id+"/"+what, body, true)
		if rec.Code == 200 {
			return 200, ""
		}
		_, msg := errorOf(t, rec)
		return rec.Code, msg
	}
	text := func(id string) string {
		return hf.scalar(t, `select case when deleted_at is null then body end from comments where id = $1`, id)
	}
	question := add("clientUser", "When is teh retest?", "client", nil)
	answer := add("tester", "Internal host is 10.0.0.4", "client", question)
	team := add("tester", "Team only", "team", nil)

	// The portal offers each client their own comments only.
	offered := map[string][2]bool{}
	page := decodeBody(t, hf.do("client", "GET", "/api/app/portal/engagements/"+ids["engagementA"], "", false))
	for _, raw := range page["comments"].([]any) {
		c := raw.(map[string]any)
		offered[c["id"].(string)] = [2]bool{c["canEdit"].(bool), c["canRemove"].(bool)}
	}
	if offered[question] != [2]bool{true, false} || offered[answer] != [2]bool{false, false} {
		t.Fatal(offered)
	}

	if code, msg := change("client", question, "edit", `{"body":"When is the retest?"}`); code != 200 || text(question) != "When is the retest?" {
		t.Fatal(code, msg, text(question))
	}
	if code, _ := change("client", question, "edit", `{"body":"  "}`); code != 400 {
		t.Fatal("an empty comment was accepted", code)
	}
	if code, _ := change("client", question, "remove", `{}`); code != 422 {
		t.Fatal("a comment with replies was removed", code)
	}
	for _, c := range []struct {
		role, id, what string
		want           int
	}{
		{"client", answer, "edit", 422}, {"client", answer, "remove", 422}, // staff wrote it
		{"client", team, "edit", 404}, {"client", team, "remove", 404}, // not visible to clients
		{"tester", question, "edit", 422}, {"tester", question, "remove", 422}, // a client wrote it
		{"outsider", team, "remove", 404}, // another organisation
	} {
		if code, msg := change(c.role, c.id, c.what, `{"body":"Changed"}`); code != c.want {
			t.Errorf("%s %s %s = %d %s, want %d", c.role, c.what, text(c.id), code, msg, c.want)
		}
	}

	if code, msg := change("tester", answer, "remove", `{}`); code != 200 || text(answer) != "" {
		t.Fatal(code, msg)
	}
	if rec := hf.do("client", "GET", "/api/app/portal/engagements/"+ids["engagementA"], "", false); strings.Contains(rec.Body.String(), "10.0.0.4") {
		t.Fatal("a withdrawn comment is still shown to the client")
	}
	if got := hf.scalar(t, `select string_agg(action || ' ' || target_id, ',' order by created_at) from audit_events where action like 'comment.%'`); got != "comment.edited "+question+",comment.removed "+answer {
		t.Fatal(got)
	}
	// With its only reply gone, the client can withdraw the question too.
	if code, msg := change("client", question, "remove", `{}`); code != 200 {
		t.Fatal(code, msg)
	}
	hf.fx.Exec(t, `update engagements set archived_at = now() where id = $1`, ids["engagementA"])
	if code, _ := change("tester", team, "edit", `{"body":"Late change"}`); code == 200 || text(team) != "Team only" {
		t.Fatal("an archived engagement's comment was changed", code)
	}
}

func TestStaffAndClientsAnswerEachOtherOnAFinding(t *testing.T) {
	hf := setupHTTP(t)
	// Every domain, with real notifications.
	deps := server.NewDeps(context.Background(), hf.d.Config, hf.d.DB)
	if err := server.Provide(deps); err != nil {
		t.Fatal(err)
	}
	h, err := server.New(deps, server.Domains)
	if err != nil {
		t.Fatal(err)
	}
	hf.h = h
	ids := hf.ids
	eng, finding := ids["engagementA"], ids["findingVisible"]
	staffPath := "/api/app/findings/findings/" + finding + "/comments"
	send := func(role, path string, body map[string]any, want int) {
		t.Helper()
		raw, _ := json.Marshal(body)
		if rec := hf.do(role, "POST", path, string(raw), true); rec.Code != want {
			t.Fatalf("%s %v = %d %s, want %d", role, body, rec.Code, rec.Body.String(), want)
		}
	}
	inbox := func(user string) string {
		return hf.scalar(t, `select coalesce(string_agg(event_type || '|' || title, ',' order by created_at, title), '') from notifications where user_id = $1`, ids[user])
	}
	latest := func(body string) string {
		return hf.scalar(t, `select id::text from comments where body = $1`, body)
	}

	send("client", "/api/app/portal/engagements/"+eng+"/add-comment", map[string]any{"targetType": "finding", "targetId": finding, "body": "Is a patch enough?"}, 200)
	question := latest("Is a patch enough?")
	if got := inbox("tester"); got != "comment.created|Comment on F-001" {
		t.Fatal(got)
	}
	send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Yes, then ask for a retest.", "parentId": question}, 200)
	if got := hf.scalar(t, `select parent_id || ' ' || visibility from comments where id = $1`, latest("Yes, then ask for a retest.")); got != question+" client" {
		t.Fatal(got)
	}
	if got := inbox("clientUser"); got != "comment.replied|Reply on F-001" {
		t.Fatal(got)
	}
	// One reply is one notification, though webhooks receive both events.
	send("client", "/api/app/portal/engagements/"+eng+"/add-comment", map[string]any{"targetType": "finding", "targetId": finding, "body": "Thanks", "parentId": question}, 200)
	if got := inbox("tester"); got != "comment.created|Comment on F-001,comment.replied|Comment on F-001" {
		t.Fatal(got)
	}

	// Clients hear about a comment meant for them, unless it is on a finding
	// they cannot open. Team comments never reach them.
	hf.fx.Exec(t, `delete from notifications where user_id = $1`, ids["clientUser"])
	send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Team aside", "visibility": "team"}, 200)
	send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Reply to the team", "parentId": latest("Team aside")}, 200)
	hf.fx.Exec(t, `update findings set client_visible = false where id = $1`, finding)
	send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Too early", "visibility": "client"}, 200)
	send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Still too early", "parentId": question}, 200)
	if got := inbox("clientUser"); got != "" {
		t.Fatal(got)
	}
	hf.fx.Exec(t, `update findings set client_visible = true where id = $1`, finding)
	send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Fix is ready to test", "visibility": "client"}, 200)
	if got := inbox("clientUser"); got != "comment.created|Comment on F-001" {
		t.Fatal(got)
	}

	other := portal.NewID()
	hf.fx.Exec(t, `insert into comments (id, organisation_id, target_type, target_id, body, visibility, author_id) values ($1, $2, 'finding', $3, 'Private note', 'private', $4)`,
		other, ids["orgA"], finding, ids["clientUser"])
	for _, parent := range []string{other, portal.NewID()} {
		send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Lost", "parentId": parent}, 404)
	}
	send("tester", staffPath, map[string]any{"engagementId": eng, "body": "Bad", "parentId": "nope"}, 400)
}

func TestARetestCanBeCancelled(t *testing.T) {
	hf := setupHTTP(t)
	ids := hf.ids
	eng, finding := ids["engagementA"], ids["findingVisible"]
	base := "/api/app/portal/engagements/" + eng
	request := func() string {
		t.Helper()
		if rec := hf.do("client", "POST", base+"/request-retest", `{"findingId":"`+finding+`"}`, true); rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		return hf.scalar(t, `select id::text from retest_attempts where finding_id = $1 and status = 'requested'`, finding)
	}
	staff := func(attempt, reason string) *httptest.ResponseRecorder {
		return hf.do("tester", "POST", "/api/app/portal/cancel-retest", `{"engagementId":"`+eng+`","attemptId":"`+attempt+`","reason":"`+reason+`"}`, true)
	}
	state := func(attempt string) string {
		return hf.scalar(t, `select ra.status || '|' || f.status || '|' || coalesce((select string_agg(visibility || ':' || body, ',') from retest_notes n where n.retest_attempt_id = ra.id), '')
from retest_attempts ra join findings f on f.id = ra.finding_id where ra.id = $1`, attempt)
	}
	status := hf.scalar(t, `select status::text from findings where id = $1`, finding)

	// The client changes their mind, then asks again.
	first := request()
	if rec := hf.do("client", "POST", base+"/cancel-retest", `{"attemptId":"`+first+`"}`, true); rec.Code != 200 || state(first) != "cancelled|"+status+"|" {
		t.Fatal(rec.Code, rec.Body.String(), state(first))
	}
	if rec := hf.do("client", "POST", base+"/cancel-retest", `{"attemptId":"`+first+`"}`, true); rec.Code != 409 {
		t.Fatal("cancelled twice", rec.Code)
	}
	// Staff cancel with a reason, which the client can read.
	second := request()
	if rec := hf.do("client", "POST", "/api/app/portal/cancel-retest", `{"engagementId":"`+eng+`","attemptId":"`+second+`"}`, true); rec.Code != 403 {
		t.Fatal("a client used the staff action", rec.Code)
	}
	if rec := hf.do("client", "POST", "/api/app/portal/engagements/"+portal.NewID()+"/cancel-retest", `{"attemptId":"`+second+`"}`, true); rec.Code != 404 {
		t.Fatal("another engagement's page cancelled it", rec.Code)
	}
	hf.fx.Recorder.Events = nil
	if rec := staff(second, "The fix is not deployed yet"); rec.Code != 200 || state(second) != "cancelled|"+status+"|client:The fix is not deployed yet" {
		t.Fatal(rec.Code, rec.Body.String(), state(second))
	}
	if evs := hf.fx.Recorder.Events; len(evs) != 1 || evs[0].EventType != "retest.cancelled" || evs[0].ClientSafe == nil || !*evs[0].ClientSafe {
		t.Fatalf("%+v", evs)
	}
	if rec := hf.do("client", "GET", base, "", false); !strings.Contains(rec.Body.String(), "The fix is not deployed yet") {
		t.Fatal("the client cannot see why")
	}
	// An open retest on a finding closed since cannot be completed, but it can be cancelled.
	third := request()
	hf.fx.Exec(t, `update findings set status = 'closed' where id = $1`, finding)
	if rec := staff(third, ""); rec.Code != 200 || state(third) != "cancelled|closed|" {
		t.Fatal(rec.Code, rec.Body.String(), state(third))
	}
	if n := hf.scalar(t, `select count(*)::text from audit_events where action = 'retest.cancelled' and target_id = any($1)`, []string{first, second, third}); n != "3" {
		t.Fatal(n)
	}
	// Clients with read-only access cannot cancel.
	hf.fx.Exec(t, `update findings set status = 'published' where id = $1`, finding)
	fourth := request()
	hf.fx.Exec(t, `update engagement_contacts set access_level = 'read_only' where engagement_id = $1`, eng)
	if rec := hf.do("client", "POST", base+"/cancel-retest", `{"attemptId":"`+fourth+`"}`, true); rec.Code == 200 {
		t.Fatal("a read-only contact cancelled a retest")
	}
}
