package platform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
	"dingodocs/internal/outbound"
	"dingodocs/internal/storage"
)

// DB-backed tests for the gaps found in the adversarial review: the
// engagement "Audit History" endpoint, every settings action over HTTP, the
// retention concurrency/retry cases from delivery-retention.integration.test.ts,
// the invitation revoke-before-consume race, global search rules from other
// domains' TS tests, and client refusal on dashboard data.

func (f *fixture) client(org, name string) string {
	id := httpx.NewUUID()
	f.exec(`insert into clients (id, organisation_id, name) values ($1,$2,$3)`, id, org, name)
	return id
}

func (f *fixture) engagement(org, client, name string) string {
	id := httpx.NewUUID()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1,$2,$3,$4,$5,'Web')`,
		id, org, client, name, "REF-"+id[:8])
	return id
}

func (f *fixture) evidence(org, client, engagement, uploader, filename, classification string, expired bool) string {
	id := httpx.NewUUID()
	retention := "null"
	if expired {
		retention = "now() - interval '1 minute'"
	}
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key,
media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status, retention_until)
values ($1,$2,$3,$4,$5,'test',$6,'text/plain',7,$7,$8,$9::evidence_classification,'clean',`+retention+`)`,
		id, org, client, engagement, filename, "retention/"+id, strings.Repeat("c", 64), uploader, classification)
	return id
}

func decodeAction(t *testing.T, body []byte) actionResult {
	t.Helper()
	var out struct {
		OK       bool            `json:"ok"`
		Redirect string          `json:"redirect"`
		Data     json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return actionResult{OK: out.OK, Redirect: out.Redirect, Data: out.Data}
}

// ---- engagement Audit History (blocker: uuid = text) ----

func TestEngagementAuditEventsWithPostgres(t *testing.T) {
	f := newFixture(t)
	org, other := f.org("Audit Org"), f.org("Other Audit Org")
	owner, consultant := f.user("Audit Owner"), f.user("Audit Consultant")
	f.member(org, owner, "organisation_owner")
	f.member(org, consultant, "consultant")
	client := f.client(org, "Audit Client")
	eng, otherEng := f.engagement(org, client, "Audited"), f.engagement(org, client, "Unrelated")
	finding, foreignFinding := httpx.NewUUID(), httpx.NewUUID()
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity) values
($1,$3,$4,'AUD-1','Audited finding','low'),($2,$3,$5,'AUD-2','Other finding','low')`, finding, foreignFinding, org, eng, otherEng)
	task, asset := httpx.NewUUID(), httpx.NewUUID()
	f.exec(`insert into tasks (id, organisation_id, engagement_id, title) values ($1,$2,$3,'Audited task')`, task, org, eng)
	f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values ($1,$2,$3,'Host','host','10.0.0.1')`, asset, org, eng)
	evidence := f.evidence(org, client, eng, owner, "audit.txt", "internal", false)
	report := httpx.NewUUID()
	f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title) values ($1,$2,$3,$4,'Audited report')`, report, org, client, eng)
	f.exec(`insert into audit_events (organisation_id, actor_id, action, target_type, target_id) values
($1,$2,'engagement.updated','engagement',$3),
($1,$2,'finding.created','finding',$4),
($1,$2,'report.created','report',$5),
($1,$2,'evidence.uploaded','evidence',$6),
($1,$2,'task.created','task',$7),
($1,$2,'asset.created','asset',$8),
($1,$2,'finding.created','finding',$9),
($10,null,'engagement.updated','engagement',$3)`, org, owner, eng, finding, report, evidence, task, asset, foreignFinding, other)

	t.Run("service query returns the engagement and child events only", func(t *testing.T) {
		var events []engagementAuditEvent
		err := f.d.DB.WithTenant(context.Background(), org, func(ctx context.Context) (err error) {
			events, err = listEngagementAuditEvents(ctx, f.d.DB.Q(ctx), org, eng, "UTC")
			return
		})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, e := range events {
			got[e.Action] = true
			if e.ActorName == nil || *e.ActorName != "Audit Owner" || !strings.HasSuffix(e.CreatedAtLabel, "UTC") {
				t.Fatalf("%+v", e)
			}
		}
		if len(events) != 6 {
			t.Fatalf("want 6 events, got %d: %v", len(events), got)
		}
		for _, a := range []string{"engagement.updated", "finding.created", "report.created", "evidence.uploaded", "task.created", "asset.created"} {
			if !got[a] {
				t.Fatal("missing", a)
			}
		}
	})

	t.Run("HTTP endpoint returns events and refuses missing or invisible engagements", func(t *testing.T) {
		c := f.signedIn(owner)
		resp, body := c.do("GET", "/api/app/platform/engagements/"+eng+"/audit", nil)
		if resp.StatusCode != 200 || !strings.HasPrefix(string(body), `{"events":[{"id":`) || resp.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal(resp.StatusCode, string(body))
		}
		var out struct {
			Events []engagementAuditEvent `json:"events"`
		}
		_ = json.Unmarshal(body, &out)
		if len(out.Events) != 6 {
			t.Fatal(string(body))
		}
		for _, p := range []string{"/api/app/platform/engagements/not-a-uuid/audit", "/api/app/platform/engagements/" + httpx.NewUUID() + "/audit"} {
			resp, body = c.do("GET", p, nil)
			if resp.StatusCode != 404 || !strings.Contains(string(body), "The requested engagement was not found") {
				t.Fatal(p, resp.StatusCode, string(body))
			}
		}
		// A consultant who is not on the engagement cannot see it.
		resp, body = f.signedIn(consultant).do("GET", "/api/app/platform/engagements/"+eng+"/audit", nil)
		if resp.StatusCode != 404 {
			t.Fatal(resp.StatusCode, string(body))
		}
	})
}

// ---- settings actions over HTTP ----

type flakyStorage struct {
	memStorage
	fail    bool
	deletes int
	onCall  func()
}

func (s *flakyStorage) Delete(ctx context.Context, key string) error {
	s.deletes++
	if s.onCall != nil {
		s.onCall()
	}
	if s.fail {
		return errors.New("storage unavailable")
	}
	return s.memStorage.Delete(ctx, key)
}

func TestSettingsActionsOverHTTPWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("Actions Org")
	owner, member, invited := f.user("Actions Owner"), f.user("Actions Member"), f.user("Invited Person")
	f.member(org, owner, "organisation_owner")
	f.member(org, member, "consultant")
	clientID := f.client(org, "Actions Client")
	eng := f.engagement(org, clientID, "Actions Engagement")
	c := f.signedIn(owner)
	ctx := context.Background()

	t.Run("create, list and revoke invitations", func(t *testing.T) {
		resp, body := c.do("POST", "/api/app/platform/create-invitation", map[string]any{"email": "jürgen@example.com", "role": "consultant"})
		// zod failures are typed validation errors: 400 envelope (§8).
		if resp.StatusCode != 400 || !strings.Contains(string(body), "Invalid email address") {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("POST", "/api/app/platform/create-invitation", map[string]any{"email": "New.Person@Example.com", "role": "consultant"})
		if resp.StatusCode != 200 || string(body) != `{"ok":true}`+"\n" && string(body) != `{"ok":true}` {
			t.Fatal(resp.StatusCode, string(body))
		}
		var id, stored string
		if err := f.pool.QueryRow(ctx, `select id, email from organisation_invitations where organisation_id = $1`, org).Scan(&id, &stored); err != nil {
			t.Fatal(err)
		}
		if stored != "new.person@example.com" {
			t.Fatal(stored)
		}
		_, body = c.do("GET", "/api/app/platform/settings", nil)
		if !strings.Contains(string(body), `"email":"new.person@example.com"`) {
			t.Fatal(string(body))
		}
		resp, _ = c.do("POST", "/api/app/platform/revoke-invitation", map[string]any{"invitationId": id})
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
		resp, body = c.do("POST", "/api/app/platform/revoke-invitation", map[string]any{"invitationId": id})
		if resp.StatusCode != 422 || !strings.Contains(string(body), "Active invitation was not found") {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("POST", "/api/app/platform/revoke-invitation", map[string]any{"invitationId": "nope"})
		if resp.StatusCode != 400 || !strings.Contains(string(body), "Invalid UUID") {
			t.Fatal(resp.StatusCode, string(body))
		}
	})

	t.Run("accept invitation over HTTP redirects to the dashboard once", func(t *testing.T) {
		token := httpx.NewUUID() + httpx.NewUUID()
		f.exec(`insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at)
values ($1,$2,'consultant',$3,$4,now() + interval '1 hour')`, org, invited+"@test.invalid", hashOf(token), owner)
		guest := f.signedIn(invited)
		resp, body := guest.do("POST", "/api/app/platform/invitations/short/accept", nil)
		if resp.StatusCode != 400 || !strings.Contains(string(body), `Too small: expected string to have \u003e=20 characters`) {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = guest.do("POST", "/api/app/platform/invitations/"+token+"/accept", nil)
		if resp.StatusCode != 200 || decodeAction(t, body).Redirect != "/dashboard" {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = guest.do("POST", "/api/app/platform/invitations/"+token+"/accept", nil)
		if resp.StatusCode != 422 || !strings.Contains(string(body), invalidInvitation) {
			t.Fatal(resp.StatusCode, string(body))
		}
		anon := &client{t: t, srv: guest.srv}
		resp, _ = anon.do("POST", "/api/app/platform/invitations/"+token+"/accept", nil)
		if resp.StatusCode != 401 {
			t.Fatal(resp.StatusCode)
		}
	})

	t.Run("forced logout and own-session revoke", func(t *testing.T) {
		memberClient := f.signedIn(member)
		resp, body := c.do("POST", "/api/app/platform/revoke-user-sessions", map[string]any{"userId": member})
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode, string(body))
		}
		var revokedAt *time.Time
		_ = f.pool.QueryRow(ctx, `select sessions_revoked_at from organisation_members where organisation_id = $1 and user_id = $2`, org, member).Scan(&revokedAt)
		if revokedAt == nil {
			t.Fatal("sessions_revoked_at not set")
		}
		resp, _ = memberClient.do("GET", "/api/app/platform/preferences", nil)
		if resp.StatusCode != 401 {
			t.Fatal("revoked session still works", resp.StatusCode)
		}
		resp, body = c.do("POST", "/api/app/platform/revoke-user-sessions", map[string]any{"userId": httpx.NewUUID()})
		if resp.StatusCode != 422 || !strings.Contains(string(body), "User is not an active organisation member") {
			t.Fatal(resp.StatusCode, string(body))
		}

		extra, err := f.d.Sessions.Create(ctx, owner, "127.0.0.1", "go-test", false)
		if err != nil {
			t.Fatal(err)
		}
		resp, body = c.do("POST", "/api/app/platform/revoke-own-session", map[string]any{"sessionId": extra.ID})
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode, string(body))
		}
		var n int
		_ = f.pool.QueryRow(ctx, `select count(*) from sessions where id = $1`, extra.ID).Scan(&n)
		if n != 0 {
			t.Fatal("session not deleted")
		}
		resp, body = c.do("POST", "/api/app/platform/revoke-own-session", map[string]any{"sessionId": extra.ID})
		if resp.StatusCode != 422 || !strings.Contains(string(body), "Session was not found") {
			t.Fatal(resp.StatusCode, string(body))
		}
		var audits int
		_ = f.pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and action in ('authentication.sessions.admin_revoked','authentication.session.revoked')`, org).Scan(&audits)
		if audits != 2 {
			t.Fatal(audits)
		}
	})

	t.Run("legal holds and purge over HTTP", func(t *testing.T) {
		expired := f.evidence(org, clientID, eng, owner, "expired.txt", "internal", true)
		resp, body := c.do("POST", "/api/app/platform/place-legal-hold", map[string]any{"evidenceId": expired, "reason": "no"})
		if resp.StatusCode != 400 || !strings.Contains(string(body), `Too small: expected string to have \u003e=4 characters`) {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("POST", "/api/app/platform/place-legal-hold", map[string]any{"evidenceId": expired, "reason": "  Litigation  "})
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode, string(body))
		}
		var holdID, reason string
		_ = f.pool.QueryRow(ctx, `select id, reason from evidence_legal_holds where evidence_id = $1`, expired).Scan(&holdID, &reason)
		if reason != "Litigation" {
			t.Fatal(reason)
		}
		_, body = c.do("GET", "/api/app/platform/settings", nil)
		if !strings.Contains(string(body), `"activeHolds":[{"id":"`+holdID) || !strings.Contains(string(body), `"retentionPreview":[]`) {
			t.Fatal(string(body))
		}
		resp, _ = c.do("POST", "/api/app/platform/release-legal-hold", map[string]any{"holdId": holdID})
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
		resp, body = c.do("POST", "/api/app/platform/release-legal-hold", map[string]any{"holdId": holdID})
		if resp.StatusCode != 422 || !strings.Contains(string(body), "Active legal hold was not found") {
			t.Fatal(resp.StatusCode, string(body))
		}
		// No storage configured: the confirmation is still checked first (TS order).
		f.d.Storage = nil
		resp, body = c.do("POST", "/api/app/platform/purge-retention", map[string]any{"confirmation": "PURGE 9"})
		if resp.StatusCode != 422 || !strings.Contains(string(body), "Type PURGE 1 to confirm irreversible destruction") {
			t.Fatal(resp.StatusCode, string(body))
		}
		resp, body = c.do("POST", "/api/app/platform/purge-retention", map[string]any{"confirmation": "PURGE 1"})
		if resp.StatusCode != 422 || !strings.Contains(string(body), "Storage is not available") {
			t.Fatal(resp.StatusCode, string(body))
		}
		var status string
		_ = f.pool.QueryRow(ctx, `select retention_status from evidence where id = $1`, expired).Scan(&status)
		if status != "active" {
			t.Fatal("purge without storage must not claim evidence:", status)
		}
		store := &flakyStorage{}
		f.d.Storage = store
		t.Cleanup(func() { f.d.Storage = nil })
		resp, body = c.do("POST", "/api/app/platform/purge-retention", map[string]any{"confirmation": "PURGE 1"})
		if resp.StatusCode != 200 || len(store.deleted) != 1 || store.deleted[0] != "retention/"+expired {
			t.Fatal(resp.StatusCode, string(body), store.deleted)
		}
		_ = f.pool.QueryRow(ctx, `select retention_status from evidence where id = $1`, expired).Scan(&status)
		if status != "destroyed" {
			t.Fatal(status)
		}
	})

	t.Run("Jira save and test", func(t *testing.T) {
		var mu sync.Mutex
		var reply string
		var gotAuth string
		jira := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			gotAuth = r.Header.Get("Authorization")
			if r.URL.Path != "/rest/api/3/myself" {
				w.WriteHeader(404)
				return
			}
			switch reply {
			case "401":
				w.WriteHeader(401)
			case "html":
				_, _ = io.WriteString(w, "<html><body>Gateway</body></html>")
			default:
				_, _ = io.WriteString(w, `{"displayName":"Jira Robot","emailAddress":"robot@example.com"}`)
			}
		}))
		t.Cleanup(jira.Close)
		// The SSRF guard refuses loopback; route the public test name to the
		// local server (DNS is the only thing faked; the guard still runs).
		restore := setJiraOutboundForTest(jira)
		t.Cleanup(restore)

		_, body := c.do("POST", "/api/app/platform/test-jira-connection", map[string]any{})
		if !strings.Contains(string(body), "Jira integration is not configured") {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-jira-connection", map[string]any{"baseUrl": "https://127.0.0.1", "email": "robot@example.com", "apiToken": "secret-token"})
		if !strings.Contains(string(body), "URL cannot target a private network") {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-jira-connection", map[string]any{"baseUrl": "not a url", "email": "robot@example.com", "apiToken": "secret-token"})
		if !strings.Contains(string(body), `"error":"Invalid URL"`) {
			t.Fatal(string(body))
		}
		_, body = c.do("POST", "/api/app/platform/save-jira-connection", map[string]any{
			"baseUrl": "https://example.com//", "email": "robot@example.com", "apiToken": "secret-token",
			"projectKey": "SEC", "enabled": "on",
		})
		if !strings.Contains(string(body), "Jira connection saved.") {
			t.Fatal(string(body))
		}
		var encrypted string
		var enabled bool
		_ = f.pool.QueryRow(ctx, `select configuration_encrypted, enabled from integration_connections where organisation_id = $1 and provider = 'jira'`, org).Scan(&encrypted, &enabled)
		if !enabled || !strings.HasPrefix(encrypted, "v1.") || strings.Contains(encrypted, "secret-token") {
			t.Fatal(encrypted, enabled)
		}
		plain, err := f.h.decryptIntegrationSecret(encrypted)
		if err != nil || plain != `{"baseUrl":"https://example.com","email":"robot@example.com","apiToken":"secret-token","projectKey":"SEC"}` {
			t.Fatal(plain, err)
		}
		_, body = c.do("GET", "/api/app/platform/settings", nil)
		if strings.Contains(string(body), "secret-token") || !strings.Contains(string(body), `"defaultBaseUrl":"https://example.com"`) {
			t.Fatal(string(body))
		}
		// Saving again updates the same row (upsert by provider).
		_, body = c.do("POST", "/api/app/platform/save-jira-connection", map[string]any{
			"baseUrl": "https://example.com", "email": "robot@example.com", "apiToken": "secret-token", "enabled": "on",
		})
		var rows int
		_ = f.pool.QueryRow(ctx, `select count(*) from integration_connections where organisation_id = $1`, org).Scan(&rows)
		if rows != 1 || !strings.Contains(string(body), "Jira connection saved.") {
			t.Fatal(rows, string(body))
		}
		for mode, want := range map[string]string{
			"":     "Jira OK: Jira Robot",
			"401":  "Jira connection test failed (HTTP 401)",
			"html": `Unexpected token '<', "<html><bod"... is not valid JSON`,
		} {
			mu.Lock()
			reply = mode
			mu.Unlock()
			_, body = c.do("POST", "/api/app/platform/test-jira-connection", map[string]any{})
			var state struct {
				Data stateResult `json:"data"`
			}
			_ = json.Unmarshal(body, &state)
			if state.Data.Message+state.Data.Error != want {
				t.Fatal(mode, string(body))
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if gotAuth != "Basic cm9ib3RAZXhhbXBsZS5jb206c2VjcmV0LXRva2Vu" {
			t.Fatal(gotAuth)
		}
	})

	t.Run("SCIM domain verification via TXT", func(t *testing.T) {
		_, body := c.do("POST", "/api/app/platform/add-scim-domain", map[string]any{"domain": "verify.platform-test.example"})
		if !strings.Contains(string(body), "Create a TXT record") {
			t.Fatal(string(body))
		}
		var token string
		_ = f.pool.QueryRow(ctx, `select d->>'token' from organisations o, jsonb_array_elements(o.security_policy->'scimDomains') d where o.id = $1`, org).Scan(&token)
		records := f.txtRecords
		_, body = c.do("POST", "/api/app/platform/verify-scim-domain", map[string]any{"domain": "verify.platform-test.example"})
		if !strings.Contains(string(body), "TXT record _dingodocs-verification.verify.platform-test.example with value dingodocs-domain-verification="+token+" was not found") {
			t.Fatal(string(body))
		}
		records["_dingodocs-verification.verify.platform-test.example"] = []string{" dingodocs-domain-verification=" + token + " "}
		_, body = c.do("POST", "/api/app/platform/verify-scim-domain", map[string]any{"domain": "Verify.Platform-Test.Example."})
		if !strings.Contains(string(body), "verify.platform-test.example is verified for SCIM provisioning.") {
			t.Fatal(string(body))
		}
		_, body = c.do("GET", "/api/app/platform/settings", nil)
		if !strings.Contains(string(body), `{"domain":"verify.platform-test.example","verified":true`) {
			t.Fatal(string(body))
		}
		// Another organisation cannot verify the same domain.
		org2 := f.org("Second SCIM Org")
		owner2 := f.user("Second Owner")
		f.member(org2, owner2, "organisation_owner")
		c2 := f.signedIn(owner2)
		_, body = c2.do("POST", "/api/app/platform/add-scim-domain", map[string]any{"domain": "verify.platform-test.example"})
		var token2 string
		_ = f.pool.QueryRow(ctx, `select d->>'token' from organisations o, jsonb_array_elements(o.security_policy->'scimDomains') d where o.id = $1`, org2).Scan(&token2)
		records["_dingodocs-verification.verify.platform-test.example"] = []string{"dingodocs-domain-verification=" + token2}
		_, body = c2.do("POST", "/api/app/platform/verify-scim-domain", map[string]any{"domain": "verify.platform-test.example"})
		if !strings.Contains(string(body), "verify.platform-test.example is already verified by another organisation") {
			t.Fatal(string(body))
		}
	})

	t.Run("SAML entry point uses WHATWG parsing", func(t *testing.T) {
		_, body := c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{"protocol": "saml", "issuer": "https://idp.example", "clientId": "dd", "entryPoint": "http://idp.example/sso"})
		if !strings.Contains(string(body), "SAML entry point must be an https:// URL") {
			t.Fatal(string(body))
		}
		// new URL("https:idp.example/sso") is valid; TS accepted it and moved
		// on to the certificate requirement.
		_, body = c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{"protocol": "saml", "issuer": "https://idp.example", "clientId": "dd", "entryPoint": "https:idp.example/sso"})
		if !strings.Contains(string(body), "SAML needs the IdP entry point (SSO URL) and signing certificate") {
			t.Fatal(string(body))
		}
	})

	t.Run("landing reports sign-up mode", func(t *testing.T) {
		resp, body := c.do("GET", "/api/app/platform/landing", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(body), `{"signUpOpen":true}`) {
			t.Fatal(resp.StatusCode, string(body))
		}
	})
}

// setJiraOutboundForTest resolves example.com to a public address (fake
// DNS only) and dials the local TLS test server, whose certificate is for
// example.com. AssertPublicHTTPURL and the client's address checks still run.
func setJiraOutboundForTest(srv *httptest.Server) func() {
	prev := jiraOutbound
	listener := srv.Listener.Addr().String()
	jiraOutbound = jiraOutboundConfig{
		options: outbound.Options{Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "example.com" {
				return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
			}
			return nil, errors.New("no such host")
		}},
		client: func(o outbound.Options, timeout time.Duration) *http.Client {
			base := outbound.Client(o, timeout)
			transport := srv.Client().Transport.(*http.Transport).Clone()
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				// Same address policy as the real dialer, then connect to the
				// local server instead of the (fake) public address.
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				if _, err := outbound.AssertPublicHTTPURL(ctx, "https://"+host, o); err != nil {
					return nil, err
				}
				var d net.Dialer
				return d.DialContext(ctx, network, listener)
			}
			base.Transport = transport
			return base
		},
	}
	return func() { jiraOutbound = prev }
}

// ---- delivery-retention.integration.test.ts (retention ordering) ----

func TestRetentionPurgeOrderingWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("Delivery Tenant")
	actorID := f.user("Delivery Admin")
	f.member(org, actorID, "organisation_owner")
	client := f.client(org, "Retention Client")
	eng := f.engagement(org, client, "Retention")
	actor := SecurityActor{OrganisationID: org, UserID: actorID}
	ctx := context.Background()

	t.Run("rechecks the hold after waiting for a concurrent hold transaction", func(t *testing.T) {
		evidenceID := f.evidence(org, client, eng, actorID, "race.txt", "internal", true)
		blocker, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var pid int
		if err := blocker.QueryRow(ctx, `select pg_backend_pid() from evidence where id = $1 for update`, evidenceID).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if _, err := blocker.Exec(ctx, `insert into evidence_legal_holds (organisation_id, evidence_id, reason, placed_by) values ($1,$2,'Concurrent hold',$3)`, org, evidenceID, actorID); err != nil {
			t.Fatal(err)
		}
		provider := &flakyStorage{}
		type result struct {
			res PurgeResult
			err error
		}
		done := make(chan result, 1)
		go func() {
			res, err := f.h.PurgeExpiredEvidence(ctx, org, PurgeOptions{Scheduled: true, Provider: provider})
			done <- result{res, err}
		}()
		// Wait until the purge's claim is blocked on our row lock.
		deadline := time.Now().Add(4 * time.Second)
		for {
			var waiting bool
			_ = f.pool.QueryRow(ctx, `select exists(select 1 from pg_stat_activity where $1::int = any(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				_ = blocker.Rollback(ctx)
				t.Fatal("purge never waited for the hold transaction")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := blocker.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		r := <-done
		if r.err != nil || r.res != (PurgeResult{Eligible: 1, Destroyed: 0}) {
			t.Fatal(r.res, r.err)
		}
		if provider.deletes != 0 {
			t.Fatal("storage delete called for held evidence")
		}
		var status string
		_ = f.pool.QueryRow(ctx, `select retention_status from evidence where id = $1`, evidenceID).Scan(&status)
		if status != "active" {
			t.Fatal(status)
		}
		var holdID string
		_ = f.pool.QueryRow(ctx, `select id from evidence_legal_holds where evidence_id = $1`, evidenceID).Scan(&holdID)
		if err := f.d.DB.WithTenant(ctx, org, func(ctx context.Context) error { _, err := f.h.ReleaseLegalHold(ctx, actor, holdID); return err }); err != nil {
			t.Fatal(err)
		}
		// Leave nothing eligible for the next case.
		f.exec(`update evidence set retention_until = null where id = $1`, evidenceID)
	})

	t.Run("retries a failed storage deletion before recording destruction", func(t *testing.T) {
		evidenceID := f.evidence(org, client, eng, actorID, "retry.txt", "internal", true)
		var statusAtDelete []string
		provider := &flakyStorage{fail: true}
		provider.onCall = func() {
			// Separate connection: only committed state is visible.
			var s string
			_ = f.pool.QueryRow(ctx, `select retention_status from evidence where id = $1`, evidenceID).Scan(&s)
			statusAtDelete = append(statusAtDelete, s)
		}
		res, err := f.h.PurgeExpiredEvidence(ctx, org, PurgeOptions{Scheduled: true, Provider: provider})
		if err != nil || res != (PurgeResult{Eligible: 1, Destroyed: 0}) {
			t.Fatal(res, err)
		}
		if strings.Join(statusAtDelete, ",") != "deletion_pending" {
			t.Fatal(statusAtDelete)
		}
		var jobs int
		_ = f.pool.QueryRow(ctx, `select count(*) from background_jobs where idempotency_key = $1`, "retention.delete:"+evidenceID).Scan(&jobs)
		if jobs != 1 {
			t.Fatal("retention.delete job not queued", jobs)
		}
		err = f.d.DB.WithTenant(ctx, org, func(ctx context.Context) error {
			_, err := f.h.PlaceLegalHold(ctx, actor, evidenceID, "Too late")
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "Evidence was not found in this organisation") {
			t.Fatal("late hold must be refused:", err)
		}
		retry := &flakyStorage{}
		ok, err := f.h.FinishEvidenceDeletion(ctx, org, evidenceID, "", false, retry)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		ok, err = f.h.FinishEvidenceDeletion(ctx, org, evidenceID, "", false, retry)
		if err != nil || ok {
			t.Fatal("second finish must be a no-op", ok, err)
		}
		if retry.deletes != 1 {
			t.Fatal(retry.deletes)
		}
		var audits int
		_ = f.pool.QueryRow(ctx, `select count(*) from audit_events where action = 'retention.evidence.destroyed' and target_id = $1 and actor_id is null`, evidenceID).Scan(&audits)
		if audits != 1 {
			t.Fatal(audits)
		}
	})
}

// ---- security-retention: revoke between preflight and consumption ----

func TestInvitationRevokedDuringAcceptanceWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("Race Org")
	owner, invited := f.user("Race Owner"), f.user("Race Invitee")
	f.member(org, owner, "organisation_owner")
	ctx := context.Background()
	email := invited + "@test.invalid"
	token := httpx.NewUUID() + httpx.NewUUID()
	var id string
	if err := f.pool.QueryRow(ctx, `insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at)
values ($1,$2,'organisation_administrator',$3,$4,now() + interval '1 minute') returning id`, org, email, hashOf(token), owner).Scan(&id); err != nil {
		t.Fatal(err)
	}
	// The TS test spies on db.transaction and revokes just before the
	// consuming transaction runs. Here a concurrent transaction revokes and
	// holds the row lock while acceptance starts, then commits: the
	// conditional UPDATE re-evaluates revoked_at after the lock is released
	// (READ COMMITTED) and must not consume the invitation.
	revoker, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := revoker.QueryRow(ctx, `update organisation_invitations set revoked_at = now() where id = $1 returning pg_backend_pid()`, id).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.h.AcceptSecureInvitation(ctx, invited, email, token)
		done <- err
	}()
	deadline := time.Now().Add(4 * time.Second)
	for {
		var waiting bool
		_ = f.pool.QueryRow(ctx, `select exists(select 1 from pg_stat_activity where $1::int = any(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			_ = revoker.Rollback(ctx)
			t.Fatal("acceptance never waited for the revoking transaction")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := revoker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatal(err)
	}
	var n int
	_ = f.pool.QueryRow(ctx, `select count(*) from organisation_members where organisation_id = $1 and user_id = $2`, org, invited).Scan(&n)
	if n != 0 {
		t.Fatal("membership granted after revocation")
	}
}

// ---- global search rules (data-exchange, engagement-workspace, runbooks,
// client-portal integration tests) ----

func TestGlobalSearchRulesWithPostgres(t *testing.T) {
	f := newFixture(t)
	orgA, orgB := f.org("Search Tenant A"), f.org("Search Tenant B")
	admin, consultant, clientUser, outsider := f.user("Search Admin"), f.user("Search Consultant"), f.user("Portal Person"), f.user("Search Outsider")
	f.member(orgA, admin, "organisation_owner")
	f.member(orgA, consultant, "consultant")
	f.member(orgA, clientUser, "client_user")
	f.member(orgB, outsider, "organisation_owner")
	clientA, clientB := f.client(orgA, "Needle Client"), f.client(orgB, "Other Client")
	shared := f.engagement(orgA, clientA, "Shared Needle Assessment")
	other := f.engagement(orgB, clientB, "Other Engagement")
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'consultant')`, orgA, shared, consultant)
	f.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, status, client_visible, published_at) values
($1,$2,'SHARED-1','Shared Needle Finding','high','published',true,now()),
($1,$2,'DRAFT-1','Secret Needle Draft','high','draft',false,null),
($3,$4,'OTHER-1','Other Needle Finding','high','published',true,now())`, orgA, shared, orgB, other)
	f.exec(`insert into notes (organisation_id, engagement_id, title, content, visibility, author_id) values
($1,$2,'Internal Needle Note','{}'::jsonb,'team',$3),
($1,$2,'Cobaltprivatecanary','{}'::jsonb,'private',$3)`, orgA, shared, admin)
	f.exec(`insert into runbook_templates (organisation_id, name, description, created_by) values ($1,'Attack surface review','Map the attack surface',$2)`, orgA, admin)
	restricted := f.evidence(orgA, clientA, shared, admin, "needle-restricted.txt", "restricted", false)
	visible := f.evidence(orgA, clientA, shared, admin, "needle-visible.txt", "client_visible", false)
	contact := httpx.NewUUID()
	f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values ($1,$2,$3,$4,'Portal Person','portal@test.invalid')`, contact, orgA, clientA, clientUser)
	f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id) values ($1,$2,$3)`, orgA, shared, contact)
	report, version := httpx.NewUUID(), httpx.NewUUID()
	f.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status) values ($1,$2,$3,$4,'Published Needle report','published')`, report, orgA, clientA, shared)
	f.exec(`insert into report_versions (id, organisation_id, report_id, version, content, status, client_visible) values ($1,$2,$3,1,'{}'::jsonb,'published',true)`, version, orgA, report)

	search := func(org, user, role, q string) []SearchResult {
		t.Helper()
		var out []SearchResult
		err := f.d.DB.WithTenant(context.Background(), org, func(ctx context.Context) (err error) {
			out, err = f.h.GlobalSearch(ctx, authz.Actor{OrganisationID: org, UserID: user, Role: role}, q, 30)
			return
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	titles := func(rs []SearchResult) map[string]bool {
		m := map[string]bool{}
		for _, r := range rs {
			if r.Title != nil {
				m[*r.Title] = true
			}
		}
		return m
	}

	t.Run("full-text search enforces publication and tenant restrictions", func(t *testing.T) {
		internal := titles(search(orgA, admin, "organisation_owner", "Needle"))
		for _, want := range []string{"Shared Needle Assessment", "SHARED-1 · Shared Needle Finding", "DRAFT-1 · Secret Needle Draft", "Internal Needle Note"} {
			if !internal[want] {
				t.Fatal("missing", want, internal)
			}
		}
		if internal["OTHER-1 · Other Needle Finding"] {
			t.Fatal("crossed tenant")
		}
		portal := titles(search(orgA, clientUser, "client_user", "Needle"))
		if !portal["Shared Needle Assessment"] || !portal["SHARED-1 · Shared Needle Finding"] {
			t.Fatal(portal)
		}
		for _, hidden := range []string{"DRAFT-1 · Secret Needle Draft", "Internal Needle Note", "OTHER-1 · Other Needle Finding"} {
			if portal[hidden] {
				t.Fatal("portal leaked", hidden)
			}
		}
		if got := search(orgA, clientUser, "client_user", `' OR 1=1; DROP TABLE findings; --`); len(got) != 0 {
			t.Fatal(got)
		}
	})

	t.Run("words match by their beginning, under the same restrictions", func(t *testing.T) {
		if got := titles(search(orgA, admin, "organisation_owner", "need asse")); !got["Shared Needle Assessment"] {
			t.Fatal("prefix search must find the engagement", got)
		}
		portal := titles(search(orgA, clientUser, "client_user", "need"))
		if !portal["Shared Needle Assessment"] || portal["DRAFT-1 · Secret Needle Draft"] || portal["Internal Needle Note"] || portal["OTHER-1 · Other Needle Finding"] {
			t.Fatal("portal prefix search", portal)
		}
		if titles(search(orgA, consultant, "consultant", "needle-restr"))["needle-restricted.txt"] {
			t.Fatal("consultant must not see restricted evidence by prefix")
		}
		// Operators keep their meaning.
		if got := titles(search(orgA, admin, "organisation_owner", "needle -assessment")); got["Shared Needle Assessment"] || !got["Internal Needle Note"] {
			t.Fatal("exclusion", got)
		}
		if got := search(orgA, admin, "organisation_owner", `"needle asse"`); len(got) != 0 {
			t.Fatal("a quoted phrase must match whole words", got)
		}
		for _, hostile := range []string{`a'b\`, `' & !(`, `:*`, `x:*A | y`, `<->`, `\\`} {
			search(orgA, admin, "organisation_owner", hostile) // must not be a syntax error
		}
	})

	t.Run("restricted evidence needs evidence:view_restricted", func(t *testing.T) {
		if !titles(search(orgA, admin, "organisation_owner", "needle-restricted.txt"))["needle-restricted.txt"] {
			t.Fatal("owner must see restricted evidence")
		}
		if titles(search(orgA, consultant, "consultant", "needle-restricted.txt"))["needle-restricted.txt"] {
			t.Fatal("consultant must not see restricted evidence")
		}
		portal := search(orgA, clientUser, "client_user", "needle-visible.txt")
		found := false
		for _, r := range portal {
			if r.ID == visible {
				found = true
			}
			if r.ID == restricted {
				t.Fatal("portal leaked restricted evidence")
			}
		}
		if !found {
			t.Fatal("portal must see client_visible evidence", portal)
		}
	})

	t.Run("private notes stay with their author", func(t *testing.T) {
		if n := len(search(orgA, consultant, "consultant", "Cobaltprivatecanary")); n != 0 {
			t.Fatal(n)
		}
		if n := len(search(orgA, admin, "organisation_owner", "Cobaltprivatecanary")); n != 1 {
			t.Fatal(n)
		}
	})

	t.Run("runbook results are tenant scoped", func(t *testing.T) {
		got := search(orgA, admin, "organisation_owner", "attack surface")
		if len(got) != 1 || got[0].Type != "runbook" || got[0].Href != "/runbooks" {
			t.Fatal(got)
		}
		if got := search(orgB, outsider, "organisation_owner", "attack surface"); len(got) != 0 {
			t.Fatal(got)
		}
	})

	t.Run("retention-archived reports are withdrawn from portal search", func(t *testing.T) {
		before := search(orgA, clientUser, "client_user", "Published Needle report")
		if len(before) != 1 || before[0].ID != version {
			t.Fatal(before)
		}
		f.exec(`update reports set retain_until = to_timestamp(0) where id = $1`, report)
		if err := f.d.DB.WithTenant(context.Background(), orgA, func(ctx context.Context) error {
			_, err := f.h.ApplyRetention(ctx, orgA, time.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, r := range search(orgA, clientUser, "client_user", "Published Needle report") {
			if r.ID == version {
				t.Fatal("archived report still in portal search")
			}
		}
	})

	t.Run("a single astral character is a two-unit query like TS", func(t *testing.T) {
		// TS: "😀".length === 2 so the query runs (and finds nothing here).
		if got := search(orgA, admin, "organisation_owner", "😀"); len(got) != 0 {
			t.Fatal(got)
		}
	})
}

// ---- client roles and dashboard data ----

func TestDashboardRefusesClientRolesWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("Dashboard Org")
	clientUser := f.user("Dashboard Client")
	f.member(org, clientUser, "client_user")
	resp, body := f.signedIn(clientUser).do("GET", "/api/app/platform/dashboard", nil)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "permission_denied") {
		t.Fatal(resp.StatusCode, string(body))
	}
}

// ---- MFA-blocked users on preferences data ----

func TestPreferencesDataRefusesMFABlockedUsersWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("MFA Org")
	owner := f.user("MFA Owner")
	f.member(org, owner, "organisation_owner")
	f.exec(`update organisations set security_policy = '{"mfaMode":"all_users_required","mfaGracePeriodDays":0}'::jsonb where id = $1`, org)
	resp, body := f.signedIn(owner).do("GET", "/api/app/platform/preferences", nil)
	// The SPA page turns this into the /account/security redirect.
	if resp.StatusCode != 403 || !strings.Contains(string(body), "mfa_required") {
		t.Fatal(resp.StatusCode, string(body))
	}
}

var _ storage.Provider = (*flakyStorage)(nil)

// ---- retention.* job handlers (registered through the Jobs port) ----

type fakeJobs struct{ handlers map[string]app.JobHandler }

func (j *fakeJobs) Enqueue(context.Context, string, string, map[string]any, string) (string, error) {
	return "", errors.New("not used")
}
func (j *fakeJobs) RegisterHandler(jobType string, h app.JobHandler) { j.handlers[jobType] = h }

func TestRetentionJobHandlersWithPostgres(t *testing.T) {
	f := newFixture(t)
	org := f.org("Job Org")
	actorID := f.user("Job Admin")
	f.member(org, actorID, "organisation_owner")
	clientID := f.client(org, "Job Client")
	eng := f.engagement(org, clientID, "Job Engagement")
	f.exec(`update engagements set retain_until = now() - interval '1 minute' where id = $1`, eng)
	evidenceID := f.evidence(org, clientID, eng, actorID, "job.txt", "internal", true)
	jobs := &fakeJobs{handlers: map[string]app.JobHandler{}}
	f.d.Services.SetJobs(jobs)
	store := &flakyStorage{}
	f.d.Storage = store
	registerRetentionJobs(f.d)
	process, del := jobs.handlers["retention.process"], jobs.handlers["retention.delete"]
	if process == nil || del == nil {
		t.Fatal("retention handlers not registered", jobs.handlers)
	}
	ctx := context.Background()
	if err := process(ctx, org, map[string]any{"organisationId": org}); err == nil || err.Error() != "Retention job payload is invalid" {
		t.Fatal(err)
	}
	if err := process(ctx, org, map[string]any{"organisationId": org, "asOf": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")}); err != nil {
		t.Fatal(err)
	}
	var status string
	var engDeleted bool
	_ = f.pool.QueryRow(ctx, `select retention_status from evidence where id = $1`, evidenceID).Scan(&status)
	_ = f.pool.QueryRow(ctx, `select deleted_at is not null from engagements where id = $1`, eng).Scan(&engDeleted)
	if status != "destroyed" || len(store.deleted) != 1 {
		t.Fatal(status, store.deleted)
	}
	// The engagement held the (now destroyed, unheld) evidence: applyRetention
	// soft-deletes it like TS.
	if !engDeleted {
		t.Fatal("expired engagement not soft-deleted")
	}
	if err := del(ctx, org, map[string]any{"organisationId": org}); err == nil || err.Error() != "Invalid evidence deletion job" {
		t.Fatal(err)
	}
	// Already destroyed: the delete job is an idempotent no-op.
	if err := del(ctx, org, map[string]any{"organisationId": org, "evidenceId": evidenceID, "scheduled": true}); err != nil || len(store.deleted) != 1 {
		t.Fatal(err, store.deleted)
	}
}

func TestEngagementAuditShowsAccountAtTimeOfGrant(t *testing.T) {
	f := newFixture(t)
	org := f.org("Access history")
	owner, previous, next := f.user("Manager"), f.user("First reader"), f.user("Second reader")
	f.member(org, owner, "organisation_owner")
	f.member(org, previous, "client_user")
	f.member(org, next, "client_user")
	client := f.client(org, "Accounts")
	eng := f.engagement(org, client, "First week")
	contact := httpx.NewUUID()
	f.exec(`insert into client_contacts (id,organisation_id,client_id,user_id,name,email)
values ($1,$2,$3,$4,'Billing','billing@example.test')`, contact, org, client, next)
	f.exec(`insert into audit_events (organisation_id,actor_id,action,target_type,target_id,metadata)
values ($1,$2,'portal.access_granted','engagement',$3,jsonb_build_object('contactId',$4::text,'portalUserId',$5::text)),
($1,$2,'portal.access_revoked','engagement',$3,jsonb_build_object('contactId',$4::text))`, org, owner, eng, contact, previous)
	resp, body := f.signedIn(owner).do("GET", "/api/app/platform/engagements/"+eng+"/audit", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "First reader") || !strings.Contains(string(body), "billing@example.test") || strings.Contains(string(body), "Second reader") {
		t.Fatalf("audit must identify the original account and label legacy contact records: %s", body)
	}
}
