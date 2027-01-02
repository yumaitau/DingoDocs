package platform

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

func TestAuditCSVExportOverTenThousandRowsTruncationAndSIEMStatus(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Audit Export Limit Org")
	owner := f.user("Audit Owner")
	f.member(org, owner, "organisation_owner")
	f.d.Audit.SIEMWebhookURL = "http://127.0.0.1:9999/ingest"

	// Insert 10,005 audit events efficiently with generate_series.
	f.exec(`insert into audit_events (organisation_id, actor_id, action, target_type, target_id, created_at)
select $1, $2, 'audit.bulk.event', 'engagement', 'eng-' || gs::text, now() - (gs * interval '1 second')
from generate_series(1, 10005) as gs`, org, owner)

	// Add one dead-letter SIEM delivery to verify /audit surfaces SIEM status.
	if err := f.d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: org,
		ActorID:        owner,
		Action:         "audit.siem.status.seed",
		TargetType:     "organisation",
		TargetID:       org,
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`update siem_deliveries set status = 'dead_letter', failed_at = now(), last_error = 'HTTP 502' where organisation_id = $1`, org)

	c := f.signedIn(owner)

	// 1. /api/app/platform/audit exposes exportLimit, pagination.total, and siem status.
	resp, body := c.do("GET", "/api/app/platform/audit?action=audit.bulk.event", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("audit page status = %d: %s", resp.StatusCode, string(body))
	}
	var page struct {
		ExportLimit int               `json:"exportLimit"`
		SIEM        *audit.SIEMStatus `json:"siem"`
		Pagination  auditPageMeta     `json:"pagination"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	if page.ExportLimit != auditExportLimit || page.Pagination.Total != 10005 {
		t.Fatalf("exportLimit=%d total=%d, want 10000/10005", page.ExportLimit, page.Pagination.Total)
	}
	if page.SIEM == nil || !page.SIEM.Configured || page.SIEM.DeadLetter < 1 || page.SIEM.LastError == nil || *page.SIEM.LastError != "HTTP 502" {
		t.Fatalf("unexpected audit page SIEM status: %+v", page.SIEM)
	}

	// 2. /api/exports/audit truncates at 10,000 rows, sets headers, appends marker row, and records audit.exported.
	resp, body = c.do("GET", "/api/exports/audit?format=csv&action=audit.bulk.event", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("export status = %d: %s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Audit-Export-Truncated") != "true" ||
		resp.Header.Get("X-Audit-Export-Limit") != "10000" ||
		resp.Header.Get("X-Audit-Export-Row-Count") != "10000" ||
		resp.Header.Get("X-Audit-Export-Total-Count") != "10005" {
		t.Fatalf("unexpected export headers: %+v", resp.Header)
	}
	lines := strings.Split(string(body), "\r\n")
	// 1 header + 10,000 rows + 1 truncation marker row = 10,002 lines.
	if len(lines) != 10002 {
		t.Fatalf("CSV line count = %d, want 10002", len(lines))
	}
	if lines[0] != auditCSVHeader {
		t.Fatalf("unexpected CSV header: %s", lines[0])
	}
	lastLine := lines[len(lines)-1]
	if !strings.HasPrefix(lastLine, "audit.export.truncated,audit_export,") || !strings.Contains(lastLine, "exported 10000 of 10005") {
		t.Fatalf("unexpected truncation marker row: %s", lastLine)
	}

	var truncatedFlag bool
	var totalLogged int
	if err := f.pool.QueryRow(ctx, `select (metadata->>'truncated')::boolean, (metadata->>'totalCount')::int from audit_events where organisation_id = $1 and action = 'audit.exported' order by created_at desc limit 1`, org).Scan(&truncatedFlag, &totalLogged); err != nil {
		t.Fatal(err)
	}
	if !truncatedFlag || totalLogged != 10005 {
		t.Fatalf("audit.exported metadata: truncated=%v totalCount=%d", truncatedFlag, totalLogged)
	}
}

func TestServiceKeyAttributionAcrossAuditAndEngagementHistory(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Service Key Audit Org")
	creator := f.user("Creator Dana")
	f.member(org, creator, "organisation_owner")

	clientID := httpx.NewUUID()
	engID := httpx.NewUUID()
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Svc Client')`, clientID, org)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Svc Eng', $4, 'Web', 'testing')`, engID, org, clientID, "SVC-"+engID[:8])

	saID := httpx.NewUUID()
	keyID := httpx.NewUUID()
	plaintext := "dd_svc_testkey1234567890abcdef"
	prefix := "dd_svc_testk"
	f.exec(`insert into service_accounts (id, organisation_id, name, created_by) values ($1, $2, 'Nightly Nuclei Bot', $3)`, saID, org, creator)
	f.exec(`insert into api_keys (id, organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, service_account_id)
values ($1, $2, 'Nuclei CI Key', $3, $4, $5, $6, 'service', $7)`,
		keyID, org, prefix, authz.TokenHash(plaintext), []string{"findings:write"}, creator, saID)

	// Authenticate using authz.AuthenticateAPIKey inside an audit.EnsureContext request context.
	reqCtx := audit.WithRequestMeta(audit.EnsureContext(ctx), audit.RequestMeta{
		IPAddress: "198.51.100.88",
		UserAgent: "Nuclei-MCP/1.0",
		RequestID: "req-svc-key-1",
	})
	req := httptest.NewRequest("POST", "/api/v1/findings", nil).WithContext(reqCtx)
	req.Header.Set("Authorization", "Bearer "+plaintext)
	actor, err := authz.AuthenticateAPIKey(reqCtx, f.d.DB, req, "findings:write")
	if err != nil {
		t.Fatal(err)
	}
	if actor.APIKeyKind != "service" || actor.APIKeyPrefix != prefix || actor.APIKeyName != "Nuclei CI Key" || actor.ServiceAccountName != "Nightly Nuclei Bot" {
		t.Fatalf("unexpected service actor fields: %+v", actor)
	}

	// Write an engagement audit event under this service-key context.
	if err := f.d.Audit.Record(reqCtx, audit.RequestMeta{}, audit.Event{
		OrganisationID: org,
		ActorID:        actor.UserID,
		Action:         "timeline.entry.created",
		TargetType:     "engagement",
		TargetID:       engID,
		Metadata:       map[string]any{"tool": "nuclei"},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Searching /audit by service account name or key prefix finds the row and returns attribution fields.
	for _, query := range []string{"Nightly Nuclei Bot", prefix, keyID} {
		rows, page, err := loadAuditEventsPage(ctx, f.d.DB.System(), org, AuditListFilters{Q: query}, 1, "Australia/Sydney")
		if err != nil {
			t.Fatalf("search %q: %v", query, err)
		}
		if page.Total != 1 || len(rows) != 1 {
			t.Fatalf("search %q: got %d rows (total %d), want 1", query, len(rows), page.Total)
		}
		r := rows[0]
		if r.ActorID == nil || *r.ActorID != creator {
			t.Errorf("actorId = %v, want creator %s", r.ActorID, creator)
		}
		if r.APIKeyID == nil || *r.APIKeyID != keyID ||
			r.APIKeyKind == nil || *r.APIKeyKind != "service" ||
			r.APIKeyPrefix == nil || *r.APIKeyPrefix != prefix ||
			r.ServiceAccountID == nil || *r.ServiceAccountID != saID ||
			r.ServiceAccountName == nil || *r.ServiceAccountName != "Nightly Nuclei Bot" {
			t.Fatalf("missing service key attribution on auditRow: %+v", r)
		}
	}

	// 2. Audit CSV export includes apiKeyId, apiKeyKind, serviceAccountName, ipAddress, and details.
	c := f.signedIn(creator)
	resp, body := c.do("GET", "/api/exports/audit?format=csv&action=timeline.entry.created", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("CSV status = %d: %s", resp.StatusCode, string(body))
	}
	csvStr := string(body)
	for _, want := range []string{keyID, "service", "Nightly Nuclei Bot", "198.51.100.88", "Creator Dana"} {
		if !strings.Contains(csvStr, want) {
			t.Errorf("CSV missing %q:\n%s", want, csvStr)
		}
	}

	// 3. Engagement Audit History displays the service account, key prefix, and creator.
	engEvents, err := audit.EngagementEvents(ctx, f.d.DB.System(), org, engID)
	if err != nil {
		t.Fatal(err)
	}
	if len(engEvents) != 1 || engEvents[0].ActorName == nil {
		t.Fatalf("unexpected engagement events: %+v", engEvents)
	}
	wantName := "Nightly Nuclei Bot (" + prefix + ") · created by Creator Dana"
	if *engEvents[0].ActorName != wantName {
		t.Fatalf("engagement audit actorName = %q, want %q", *engEvents[0].ActorName, wantName)
	}

	// 4. Search by serviceAccountId finds the service-key event, and human browser
	// api_key.created events carrying serviceAccountId/serviceAccountName WITHOUT
	// apiKeyKind='service' do NOT populate ServiceAccountID/ServiceAccountName on auditRow.
	if err := f.d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: org,
		ActorID:        creator,
		Action:         "api_key.created",
		TargetType:     "api_key",
		TargetID:       keyID,
		Metadata: map[string]any{
			"kind":               "service",
			"serviceAccountId":   saID,
			"serviceAccountName": "Nightly Nuclei Bot",
		},
	}); err != nil {
		t.Fatal(err)
	}
	saRows, saPage, err := loadAuditEventsPage(ctx, f.d.DB.System(), org, AuditListFilters{Q: saID}, 1, "Australia/Sydney")
	if err != nil {
		t.Fatal(err)
	}
	if saPage.Total != 2 || len(saRows) != 2 {
		t.Fatalf("search by serviceAccountId: got %d rows (total %d), want 2", len(saRows), saPage.Total)
	}
	var sawKeyCreated, sawServiceEvent bool
	for _, r := range saRows {
		if r.Action == "api_key.created" {
			sawKeyCreated = true
			if r.ServiceAccountID != nil || r.ServiceAccountName != nil || r.APIKeyKind != nil {
				t.Fatalf("human api_key.created row must not populate service-key attribution badge fields: %+v", r)
			}
		}
		if r.Action == "timeline.entry.created" {
			sawServiceEvent = true
			if r.ServiceAccountID == nil || *r.ServiceAccountID != saID || r.APIKeyKind == nil || *r.APIKeyKind != "service" {
				t.Fatalf("service-key event missing attribution: %+v", r)
			}
		}
	}
	if !sawKeyCreated || !sawServiceEvent {
		t.Fatalf("expected both api_key.created (%v) and timeline.entry.created (%v)", sawKeyCreated, sawServiceEvent)
	}

	// Empty CSV filter returns 0 rows and total 0 from single-snapshot query.
	emptyRows, emptyTotal, err := loadAuditEvents(ctx, f.d.DB.System(), org, AuditListFilters{Action: "nonexistent.action"}, "Australia/Sydney")
	if err != nil || len(emptyRows) != 0 || emptyTotal != 0 {
		t.Fatalf("empty loadAuditEvents = (%d, %d, %v), want (0, 0, nil)", len(emptyRows), emptyTotal, err)
	}
}

func TestAuditPageSIEMStatusIsOrganisationScoped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	orgA := f.org("SIEM Scope Org A")
	orgB := f.org("SIEM Scope Org B")
	ownerA := f.user("Owner A")
	ownerB := f.user("Owner B")
	f.member(orgA, ownerA, "organisation_owner")
	f.member(orgB, ownerB, "organisation_owner")
	f.d.Audit.SIEMWebhookURL = "http://127.0.0.1:9999/ingest"

	// Org A: one delivered SIEM event, zero failures/waiting.
	if err := f.d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: orgA, ActorID: ownerA, Action: "orgA.ok", TargetType: "organisation", TargetID: orgA,
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`update siem_deliveries set status = 'delivered', delivered_at = now() where organisation_id = $1`, orgA)

	// Org B: one waiting + one dead-letter failure.
	if err := f.d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: orgB, ActorID: ownerB, Action: "orgB.wait", TargetType: "organisation", TargetID: orgB,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: orgB, ActorID: ownerB, Action: "orgB.fail", TargetType: "organisation", TargetID: orgB,
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`update siem_deliveries set status = 'dead_letter', failed_at = now(), last_error = 'HTTP 503'
where organisation_id = $1 and payload->>'action' = 'orgB.fail'`, orgB)

	getSIEM := func(userID string) audit.SIEMStatus {
		c := f.signedIn(userID)
		resp, body := c.do("GET", "/api/app/platform/audit", nil)
		if resp.StatusCode != 200 {
			t.Fatalf("GET /api/app/platform/audit = %d %s", resp.StatusCode, string(body))
		}
		var page struct {
			SIEM *audit.SIEMStatus `json:"siem"`
		}
		if err := json.Unmarshal(body, &page); err != nil || page.SIEM == nil {
			t.Fatalf("decode siem: %v (%s)", err, string(body))
		}
		return *page.SIEM
	}

	siemA := getSIEM(ownerA)
	if !siemA.Configured || siemA.Waiting != 0 || siemA.DeadLetter != 0 || siemA.LastError != nil || siemA.LastConfirmedDeliveryAt == nil {
		t.Fatalf("Org A leaked Org B SIEM status: %+v", siemA)
	}
	siemB := getSIEM(ownerB)
	if !siemB.Configured || siemB.Waiting != 1 || siemB.DeadLetter != 1 || siemB.LastError == nil || *siemB.LastError != "HTTP 503" || siemB.LastConfirmedDeliveryAt != nil {
		t.Fatalf("Org B unexpected SIEM status: %+v", siemB)
	}
}

func TestPlatformUseActionStateRefusalsAreAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("State Action Refusal Org")
	adminID := f.user("Platform Admin Ref")
	ownerID := f.user("Owner Ref")
	readerID := f.user("Reader Ref")
	f.member(org, ownerID, "organisation_owner")
	f.member(org, readerID, "read_only")

	// 1. Permission-denied HTTP-200 useActionState refusal (read_only -> save-mfa-policy).
	rc := f.signedIn(readerID)
	resp, body := rc.do("POST", "/api/app/platform/save-mfa-policy", map[string]any{"mfaMode": "optional"})
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"error"`) {
		t.Fatalf("expected HTTP 200 useActionState error, got %d %s", resp.StatusCode, string(body))
	}
	var permRefusalCount int
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'access.refused' and (metadata->>'status')::int = 403 and metadata->>'path' = '/api/app/platform/save-mfa-policy'`,
		org, readerID).Scan(&permRefusalCount); err != nil || permRefusalCount != 1 {
		t.Fatalf("useActionState permission refusal count = %d (err=%v), want 1", permRefusalCount, err)
	}

	// 2. Impersonation-refused HTTP-200 useActionState refusal (impersonating owner -> create-scim-token).
	oc := f.signedIn(ownerID)
	f.exec(`update sessions set impersonated_by = $1 where user_id = $2`, adminID, ownerID)
	resp, body = oc.do("POST", "/api/app/platform/create-scim-token", map[string]any{})
	if resp.StatusCode != 200 || !strings.Contains(strings.ToLower(string(body)), "stop impersonating") {
		t.Fatalf("expected HTTP 200 impersonation refusal, got %d %s", resp.StatusCode, string(body))
	}
	var impRefusalCount int
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'access.refused'
  and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $3::text
  and metadata->>'path' = '/api/app/platform/create-scim-token'`,
		org, adminID, ownerID).Scan(&impRefusalCount); err != nil || impRefusalCount != 1 {
		t.Fatalf("useActionState impersonation refusal count = %d (err=%v), want 1", impRefusalCount, err)
	}
}
