package engagements

import (
	"bytes"
	"encoding/csv"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOplogCSVExportAndGhostwriterImport(t *testing.T) {
	e := newEnv(t)
	org, otherOrg := e.org(), e.org()
	operator, viewer, outsider := e.user("Oplog Operator"), e.user("Oplog Viewer"), e.user("Other Org User")
	e.member(org, operator, "organisation_owner")
	e.member(org, viewer, "read_only")
	e.member(otherOrg, outsider, "organisation_owner")
	client := e.client(org, "Harbour Red Team Co")
	eng := e.engagement(org, client, "testing", "")
	e.engagementMember(org, eng, operator, "engagement_manager")
	e.engagementMember(org, eng, viewer, "read_only")

	opCookie := e.sessionCookie(operator, org)
	viewerCookie := e.sessionCookie(viewer, org)
	outsiderCookie := e.sessionCookie(outsider, otherOrg)
	base := "/api/app/engagements/engagements/" + eng

	// 1. Import a Ghostwriter oplog CSV via JSON payload.
	ghostwriterCSV := strings.Join([]string{
		"entry_identifier,start_date,end_date,source_ip,dest_ip,tool,user_context,command,description,output,comments,operator_name,tags",
		"1,2026-08-03 02:00:00+00:00,2026-08-03 02:05:00+00:00,203.0.113.10,dc01.corp.internal,impacket-GetUserSPNs,corp\\svc_audit,impacket-GetUserSPNs corp.internal/svc -request,Requested Kerberos TGS tickets,$krb5tgs$23$*svc_sql$,SIEM alert 4769,alice.red,\"T1558.003, kerberoast\"",
		"2,2026-08-03 03:00:00+00:00,,198.51.100.5,app01.corp.internal,Sliver,,=CMD|'/C calc'!A0,,,,bob.red,t1059.001",
		",,,,,,,,,,,,",
	}, "\n")

	// Read-only viewer cannot import.
	if r := e.do("POST", base+"/import-oplog", map[string]any{"csv": ghostwriterCSV}, viewerCookie, ""); r.Status != 403 {
		t.Fatalf("read_only import should be 403, got %d %s", r.Status, string(r.Raw))
	}
	// Outsider from another org cannot import or export.
	if r := e.do("POST", base+"/import-oplog", map[string]any{"csv": ghostwriterCSV}, outsiderCookie, ""); r.Status != 403 && r.Status != 404 {
		t.Fatalf("cross-org import should fail, got %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("GET", base+"/oplog.csv", nil, outsiderCookie, ""); r.Status != 404 {
		t.Fatalf("cross-org export should be 404, got %d %s", r.Status, string(r.Raw))
	}

	// Operator imports Ghostwriter CSV.
	r := e.do("POST", base+"/import-oplog", map[string]any{"csv": ghostwriterCSV}, opCookie, "")
	if r.Status != 200 {
		t.Fatalf("ghostwriter import failed: %d %s", r.Status, string(r.Raw))
	}
	data := r.Body["data"].(map[string]any)
	if data["imported"] != float64(2) || data["skipped"] != float64(1) || data["format"] != "ghostwriter" {
		t.Fatalf("unexpected import summary: %s", string(r.Raw))
	}

	// Imported rows are always internal-only (client_visible = false), preserve user_context and ATT&CK tags.
	visibleCount := e.scalar(`select count(*)::int from timeline_events where engagement_id = $1 and client_visible = true`, eng)
	if visibleCount != int32(0) {
		t.Fatalf("expected 0 client_visible imported events, got %v", visibleCount)
	}
	firstRow := e.scalar(`select concat_ws('|', operator, source_host, destination_host, tool, description, detection_notes, attack_mappings::text) from timeline_events where engagement_id = $1 order by occurred_at asc limit 1`, eng).(string)
	if !strings.Contains(firstRow, "alice.red|203.0.113.10|dc01.corp.internal|impacket-GetUserSPNs|[context: corp\\svc_audit] Requested Kerberos TGS tickets|SIEM alert 4769") || !strings.Contains(firstRow, "T1558.003") {
		t.Fatalf("unexpected first imported row: %s", firstRow)
	}

	// 2. Export CSV and verify UTF-8 BOM, headers, and formula neutralisation on =CMD|...
	expReq := httptest.NewRequest(http.MethodGet, base+"/oplog.csv", nil)
	for _, c := range opCookie {
		expReq.AddCookie(c)
	}
	expRec := httptest.NewRecorder()
	e.handler.ServeHTTP(expRec, expReq)
	if expRec.Code != 200 {
		t.Fatalf("oplog export failed: %d %s", expRec.Code, expRec.Body.String())
	}
	if ct := expRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("unexpected Content-Type: %s", ct)
	}
	expRaw := expRec.Body.Bytes()
	if !bytes.HasPrefix(expRaw, []byte("\ufeff")) {
		t.Fatalf("expected UTF-8 BOM in oplog CSV export")
	}
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(expRaw), "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatalf("failed to parse exported CSV: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("expected header + 2 rows, got %d rows", len(records))
	}
	// Second data row had commands starting with '=': must be prefixed with apostrophe.
	if !strings.HasPrefix(records[2][8], "'=CMD") {
		t.Fatalf("expected formula-neutralised command cell, got %q", records[2][8])
	}

	// 3. Round-trip multipart upload of the exported DingoDocs CSV.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "oplog.csv")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(expRaw)
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, base+"/import-oplog", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-DingoDocs-Action", "1")
	for _, c := range opCookie {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"format":"dingodocs"`) || !strings.Contains(rec.Body.String(), `"imported":2`) {
		t.Fatalf("multipart round-trip import failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Reject invalid CSV header and end_date before start_date.
	if r := e.do("POST", base+"/import-oplog", map[string]any{"csv": "foo,bar\n1,2"}, opCookie, ""); r.Status != 400 {
		t.Fatalf("expected 400 for unrecognised headers, got %d %s", r.Status, string(r.Raw))
	}
	badOrder := "occurred_at,ended_at,phase,description\n2026-08-03T12:00:00Z,2026-08-03T11:00:00Z,Recon,Backwards"
	if r := e.do("POST", base+"/import-oplog", map[string]any{"csv": badOrder}, opCookie, ""); r.Status != 400 {
		t.Fatalf("expected 400 for ended_at < occurred_at, got %d %s", r.Status, string(r.Raw))
	}

	// 5. Reject import on archived engagement.
	e.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, eng)
	if r := e.do("POST", base+"/import-oplog", map[string]any{"csv": ghostwriterCSV}, opCookie, ""); r.Status < 400 {
		t.Fatalf("expected 4xx on archived engagement import, got %d %s", r.Status, string(r.Raw))
	}

	// Audit events recorded for both export and imports.
	auditCount := e.scalar(`select count(*)::int from audit_events where target_id = $1 and action in ('timeline.oplog.exported', 'timeline.oplog.imported')`, eng)
	if auditCount != int32(3) {
		t.Fatalf("expected 3 oplog audit events (1 export + 2 imports), got %v", auditCount)
	}
}
