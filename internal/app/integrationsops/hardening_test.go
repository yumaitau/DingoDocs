package integrationsops

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/events"
	"dingodocs/internal/jobs"
)

func TestAPICredentialHardeningAndServiceKeyRotation(t *testing.T) {
	f := newFixture(t, nil)
	h := f.handler()
	ctx := context.Background()
	a := f.actor()
	exp := time.Now().Add(24 * time.Hour)

	// Service-layer bounds and scope validation.
	for name, in := range map[string]CredentialInput{
		"blank name":            {Name: "   ", Kind: "personal", Scopes: []string{"clients:read"}, ExpiresAt: exp},
		"oversized name":        {Name: strings.Repeat("a", 101), Kind: "personal", Scopes: []string{"clients:read"}, ExpiresAt: exp},
		"empty scopes":          {Name: "Key", Kind: "personal", Scopes: nil, ExpiresAt: exp},
		"unsupported scope":     {Name: "Key", Kind: "personal", Scopes: []string{"root:all"}, ExpiresAt: exp},
		"oversized svc account": {Name: "Key", Kind: "service", ServiceAccountName: strings.Repeat("s", 101), Scopes: []string{"clients:read"}, ExpiresAt: exp},
	} {
		if _, err := f.svc.CreateAPICredential(ctx, a, in); err == nil {
			t.Fatalf("%s: expected error, got nil", name)
		}
	}

	// Non-UUID actor fields fail cleanly without SQLSTATE 22P02.
	if _, err := f.svc.CreateAPICredential(ctx, authz.Actor{OrganisationID: "not-a-uuid", UserID: f.owner}, CredentialInput{
		Name: "Bad org", Kind: "personal", Scopes: []string{"clients:read"}, ExpiresAt: exp,
	}); err == nil || !strings.Contains(err.Error(), "Organisation was not found") {
		t.Fatalf("bad org: %v", err)
	}
	if _, err := f.svc.CreateAPICredential(ctx, authz.Actor{OrganisationID: f.org, UserID: ""}, CredentialInput{
		Name: "No owner", Kind: "personal", Scopes: []string{"clients:read"}, ExpiresAt: exp,
	}); err == nil || !strings.Contains(err.Error(), "attributable owner") {
		t.Fatalf("missing owner: %v", err)
	}
	if err := f.svc.RevokeAPICredential(ctx, a, "not-a-uuid"); err == nil || err.Error() != "Active API key was not found" {
		t.Fatalf("non-uuid revoke: %v", err)
	}

	// An existing service account name adds a key to that account, so its key can
	// be rotated: both work until the old one is revoked.
	create := func(ctx context.Context, by authz.Actor, name string) (Credential, error) {
		return f.svc.CreateAPICredential(ctx, by, CredentialInput{
			Name: name, Kind: "service", ServiceAccountName: " ci-runner ", Scopes: []string{"reports:read"}, ExpiresAt: exp,
		})
	}
	first, err := create(ctx, a, "CI token 1")
	if err != nil {
		t.Fatalf("first service key: %v", err)
	}
	second, err := create(ctx, a, "CI token 2")
	if err != nil {
		t.Fatalf("second service key: %v", err)
	}
	account := func(c Credential) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/reports", nil)
		r.Header.Set("Authorization", "Bearer "+c.Plaintext)
		actor, err := authz.AuthenticateAPIKey(ctx, f.deps.DB, r, "reports:read")
		if err != nil {
			return ""
		}
		return actor.ServiceAccountID
	}
	id := account(first)
	if id == "" || account(second) != id {
		t.Fatalf("keys belong to accounts %q and %q, want one account", id, account(second))
	}
	if err := f.svc.RevokeAPICredential(ctx, a, first.ID); err != nil {
		t.Fatal(err)
	}
	if account(first) != "" || account(second) != id {
		t.Fatal("revoking the old key must not affect the new one")
	}

	// The same name in another organisation is another account.
	otherOrg, otherOwner := f.organisation("organisation_owner")
	other, err := create(ctx, authz.Actor{OrganisationID: otherOrg, UserID: otherOwner, Role: "organisation_owner"}, "Other token")
	if err != nil || account(other) == "" || account(other) == id {
		t.Fatalf("other organisation: account %q, err %v", account(other), err)
	}

	// A disabled account cannot be given a working key.
	f.exec(`update service_accounts set disabled_at = now() where id = $1`, id)
	if _, err := create(ctx, a, "CI token 3"); apiErr(err) == nil || apiErr(err).Status != http.StatusConflict || err.Error() != "This service account is disabled" {
		t.Fatalf("disabled account: %v", err)
	}
	r := do(h, "POST", "/api/app/integrationsops/create-api-key", map[string]any{
		"kind": "service", "name": "CI token 4", "serviceAccountName": "ci-runner", "scopes": "reports:read", "expiresAt": "",
	}, browser(f.sessionCookie(f.owner)))
	if r.status != http.StatusOK || r.json(t)["data"].(map[string]any)["error"] != "This service account is disabled" {
		t.Fatalf("action on a disabled account: %d %s", r.status, r.body)
	}
}

func TestWebhookHardeningUUIDGuardsAndSoftDeletedOrg(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(nil)
	ctx := context.Background()
	a := f.actor()

	// Service-layer validation bounds.
	if _, err := f.svc.CreateWebhook(ctx, a, WebhookInput{Name: "   ", URL: "https://8.8.8.8/h", Events: []string{"*"}}); err == nil {
		t.Fatal("blank webhook name accepted")
	}
	if _, err := f.svc.CreateWebhook(ctx, a, WebhookInput{Name: "Hook", URL: "https://8.8.8.8/h", Events: nil}); err == nil {
		t.Fatal("empty webhook events accepted")
	}
	if _, err := f.svc.CreateWebhook(ctx, a, WebhookInput{Name: "Hook", URL: "https://8.8.8.8/h", Events: []string{"   "}}); err == nil {
		t.Fatal("blank webhook event entry accepted")
	}

	// Non-UUID IDs fail cleanly without SQLSTATE 22P02.
	err := f.deps.DB.WithTenant(ctx, f.org, func(ctx context.Context) error {
		_, err := f.svc.RotateWebhookSecret(ctx, a, "not-a-uuid")
		return err
	})
	if e := apiErr(err); e == nil || e.Status != http.StatusNotFound || e.Message != "Webhook was not found" {
		t.Fatalf("non-uuid rotate: %v", err)
	}
	if _, err := f.svc.EnqueueWebhookEvent(ctx, "not-a-uuid", "finding.published", map[string]any{}); err == nil || !strings.Contains(err.Error(), "Organisation was not found") {
		t.Fatalf("non-uuid enqueue: %v", err)
	}
	if failures, err := f.svc.ListWebhookFailures(ctx, "not-a-uuid"); err != nil || len(failures) != 0 {
		t.Fatalf("non-uuid failures: %v %v", failures, err)
	}

	// Soft-deleted organisations must not enqueue new webhook deliveries.
	if _, err := f.svc.CreateWebhook(ctx, a, WebhookInput{Name: "Active Hook", URL: "https://8.8.8.8/h", Events: []string{"finding.published"}}); err != nil {
		t.Fatal(err)
	}
	f.exec(`update organisations set deleted_at = now() where id = $1`, f.org)
	queued, err := f.svc.EnqueueWebhookEvent(ctx, f.org, "finding.published", map[string]any{"ok": true})
	if err != nil || queued.Deliveries != 0 {
		t.Fatalf("soft-deleted org enqueued webhooks: %+v %v", queued, err)
	}
}

func TestNotificationChannelProviderValidationConfigHygieneAndQueueGuards(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(nil)
	ctx := context.Background()
	a := f.actor()

	// Unsupported providers must be rejected before persistence even when URL is valid.
	if _, err := f.svc.CreateNotificationChannel(ctx, a, ChannelInput{
		Name: "Bogus provider", Provider: "carrier_pigeon", Configuration: ChannelConfiguration{URL: "https://8.8.8.8/hook"},
	}); err == nil || !strings.Contains(userFacingError(err, ""), "webhook") {
		t.Fatalf("unsupported provider accepted: %v", err)
	}
	if _, err := f.svc.CreateNotificationChannel(ctx, a, ChannelInput{
		Name: "   ", Provider: "webhook", Configuration: ChannelConfiguration{URL: "https://8.8.8.8/hook"},
	}); err == nil {
		t.Fatal("blank channel name accepted")
	}

	// Unrelated fields are stripped when encrypting channel configuration.
	inApp, err := f.svc.CreateNotificationChannel(ctx, a, ChannelInput{
		Name:     "Owner inbox",
		Provider: "in_app",
		Configuration: ChannelConfiguration{
			UserID: f.owner,
			URL:    "http://169.254.169.254/latest/meta-data",
			To:     "leak@example.test",
		},
	})
	if err != nil {
		t.Fatalf("in_app create: %v", err)
	}
	var encrypted string
	if err := f.pool.QueryRow(ctx, `select configuration_encrypted from notification_channels where id = $1`, inApp.ID).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	plain, err := f.svc.decrypt(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, map[string]any{"userId": f.owner}) {
		t.Fatalf("unexpected persisted in_app config: %s", plain)
	}

	// QueueNotification guards non-UUID IDs, header injection control characters, and soft-deleted organisations.
	if _, err := f.svc.QueueNotification(ctx, f.org, "not-a-uuid", NotificationMessage{
		EventType: "report.published", Title: "Report ready",
	}); err == nil || err.Error() != "Notification channel is unavailable" {
		t.Fatalf("non-uuid channel queue: %v", err)
	}
	badRecipient := "user@example.test\r\nBcc: evil@example.test"
	if _, err := f.svc.QueueNotification(ctx, f.org, inApp.ID, NotificationMessage{
		EventType: "report.published", Title: "Report ready", Recipient: &badRecipient,
	}); err == nil || !strings.Contains(userFacingError(err, ""), "control characters") {
		t.Fatalf("control chars in recipient accepted: %v", err)
	}
	if _, err := f.svc.QueueNotification(ctx, f.org, inApp.ID, NotificationMessage{
		EventType: "report.published", Title: "Report\r\nInjected",
	}); err == nil || !strings.Contains(userFacingError(err, ""), "control characters") {
		t.Fatalf("control chars in title accepted: %v", err)
	}

	f.exec(`update organisations set deleted_at = now() where id = $1`, f.org)
	if _, err := f.svc.QueueNotification(ctx, f.org, inApp.ID, NotificationMessage{
		EventType: "report.published", Title: "Report ready",
	}); err == nil || err.Error() != "Notification channel is unavailable" {
		t.Fatalf("soft-deleted org queued notification: %v", err)
	}
}

func TestDomainEventSoftDeletedEngagementAndCancelledClientExclusion(t *testing.T) {
	a := newAudienceFixture(t)
	e := &Emitter{S: a.svc}
	ctx := context.Background()

	// Cancelled engagement (with archived_at null) must not notify client contacts.
	a.exec(`update engagements set status = 'cancelled', archived_at = null where id = $1`, a.engagementA)
	cancelledTitle := "Cancelled report " + uuid.NewString()
	e.Emit(ctx, events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "report.published", Title: cancelledTitle, EngagementID: a.engagementA,
	})
	if got := a.recipients(cancelledTitle); !sameSet(got, a.owner, a.member) {
		t.Fatalf("cancelled engagement notified unexpected recipients: %v", got)
	}

	// Archived status (even with archived_at null) also excludes client contacts.
	a.exec(`update engagements set status = 'archived', archived_at = null where id = $1`, a.engagementA)
	archivedTitle := "Archived status report " + uuid.NewString()
	e.Emit(ctx, events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "report.published", Title: archivedTitle, EngagementID: a.engagementA,
	})
	if got := a.recipients(archivedTitle); !sameSet(got, a.owner, a.member) {
		t.Fatalf("archived-status engagement notified unexpected recipients: %v", got)
	}
	a.exec(`update engagements set status = 'testing' where id = $1`, a.engagementA)

	// Soft-deleted engagement must not notify even organisation-wide owners/admins.
	a.exec(`update engagements set deleted_at = now() where id = $1`, a.engagementA)
	deletedEngTitle := "Deleted eng event " + uuid.NewString()
	e.Emit(ctx, events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "finding.transitioned", Title: deletedEngTitle, EngagementID: a.engagementA,
	})
	if got := a.recipients(deletedEngTitle); len(got) != 0 {
		t.Fatalf("soft-deleted engagement still notified recipients: %v", got)
	}
	a.exec(`update engagements set deleted_at = null where id = $1`, a.engagementA)

	// Soft-deleted client must not notify even organisation-wide owners/admins.
	a.exec(`update clients set deleted_at = now() where id = (select client_id from engagements where id = $1)`, a.engagementA)
	deletedClientTitle := "Deleted client event " + uuid.NewString()
	e.Emit(ctx, events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "finding.transitioned", Title: deletedClientTitle, EngagementID: a.engagementA,
	})
	if got := a.recipients(deletedClientTitle); len(got) != 0 {
		t.Fatalf("soft-deleted client still notified recipients: %v", got)
	}
	a.exec(`update clients set deleted_at = null where id = (select client_id from engagements where id = $1)`, a.engagementA)

	// Cross-tenant engagement ID must notify nobody in org A.
	otherOrg, _ := a.organisation("organisation_owner")
	otherClient, otherEng := uuid.NewString(), uuid.NewString()
	a.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Other Tenant')`, otherClient, otherOrg)
	a.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Other Eng', $4, 'Web')`,
		otherEng, otherOrg, otherClient, "OT-"+otherEng[:8])
	crossTenantTitle := "Cross-tenant eng " + uuid.NewString()
	e.Emit(ctx, events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "finding.transitioned", Title: crossTenantTitle, EngagementID: otherEng,
	})
	if got := a.recipients(crossTenantTitle); len(got) != 0 {
		t.Fatalf("cross-tenant engagement notified org A recipients: %v", got)
	}

	// Non-UUID ActorUserID does not break inbox fan-out; overlong ActionURL (>500) is dropped so channel delivery still queues.
	a.stubServer(nil)
	if _, err := a.svc.CreateNotificationChannel(ctx, a.fixture.actor(), ChannelInput{
		Name: "Slack", Provider: "slack", Configuration: ChannelConfiguration{URL: "https://8.8.8.8/slack"},
	}); err != nil {
		t.Fatal(err)
	}
	longURLTitle := "Long URL event " + uuid.NewString()
	e.Emit(ctx, events.Event{
		OrganisationID: a.org,
		ActorUserID:    "service-account",
		EventType:      "finding.transitioned",
		Title:          longURLTitle,
		EngagementID:   a.engagementA,
		ActionURL:      "/" + strings.Repeat("a", 505),
	})
	if got := a.recipients(longURLTitle); !sameSet(got, a.owner, a.actor, a.member) {
		t.Fatalf("non-uuid actor inbox recipients: %v", got)
	}
	var channelDeliveries int
	var storedURL *string
	a.pool.QueryRow(ctx, `select count(*), max(action_url) from notification_deliveries where organisation_id = $1 and title = $2`, a.org, longURLTitle).
		Scan(&channelDeliveries, &storedURL)
	if channelDeliveries != 1 || storedURL != nil {
		t.Fatalf("expected 1 channel delivery with dropped overlong action_url, got count=%d url=%v", channelDeliveries, storedURL)
	}
}

func TestDomainEventMultilineTitleStillReachesChannels(t *testing.T) {
	a := newAudienceFixture(t)
	a.stubServer(nil)
	ctx := context.Background()
	if _, err := a.svc.CreateNotificationChannel(ctx, a.fixture.actor(), ChannelInput{
		Name: "Slack", Provider: "slack", Configuration: ChannelConfiguration{URL: "https://8.8.8.8/slack"},
	}); err != nil {
		t.Fatal(err)
	}
	suffix := uuid.NewString()
	(&Emitter{S: a.svc}).Emit(ctx, events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "finding.transitioned",
		Title: "SQL injection\r\n\tin login " + suffix, EngagementID: a.engagementA,
	})
	var deliveries int
	if err := a.pool.QueryRow(ctx, `select count(*) from notification_deliveries where organisation_id = $1 and title = $2`,
		a.org, "SQL injection in login "+suffix).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("multi-line title must still queue one channel delivery, got %d", deliveries)
	}
}

func TestAIHardeningModelBoundsPreflightAndCaptionVisibility(t *testing.T) {
	x := newAssistFixture(t)
	ctx := context.Background()
	owner := x.actor()

	// Model validation bounds on ConfigureAIProvider.
	for name, in := range map[string]AIConfigInput{
		"empty model":   {Provider: "ollama", Model: "   ", Enabled: true},
		"long model":    {Provider: "ollama", Model: strings.Repeat("m", 101), Enabled: true},
		"control model": {Provider: "ollama", Model: "llama3\nX: 1", Enabled: true},
		"oversized key": {Provider: "openai", Model: "gpt-4o", APIKey: strings.Repeat("k", 4097), Enabled: true},
	} {
		if _, err := x.svc.ConfigureAIProvider(ctx, owner, in); err == nil {
			t.Fatalf("%s: expected error, got nil", name)
		}
	}

	// Missing encrypted key for a key-requiring provider fails closed in preflight without outbound calls.
	x.exec(`update ai_configurations set api_key_encrypted = null where organisation_id = $1`, x.org)
	if _, err := x.svc.RequestAIDraft(ctx, owner, "remediation", "Rewrite this remediation text.", AIConfirmation); errText(err) != "An API key is required for this provider" {
		t.Fatalf("missing key in DB: %v", err)
	}
	if len(x.provider.requests) != 0 {
		t.Fatalf("expected 0 provider requests on missing key, got %d", len(x.provider.requests))
	}

	// Restore key and verify RequestAIDraft validates purpose/prompt bounds directly.
	encKey, _ := x.svc.encrypt("sk-test")
	x.exec(`update ai_configurations set api_key_encrypted = $2 where organisation_id = $1`, x.org, encKey)
	if _, err := x.svc.RequestAIDraft(ctx, owner, "x", "Rewrite this remediation text.", AIConfirmation); err == nil {
		t.Fatal("short purpose accepted")
	}
	if _, err := x.svc.RequestAIDraft(ctx, owner, "wording", "short", AIConfirmation); err == nil {
		t.Fatal("short prompt accepted")
	}

	// Non-UUID actor user ID on RequestFindingAssist returns permission denied instead of SQLSTATE 22P02.
	if _, err := x.svc.RequestFindingAssist(ctx, authz.Actor{OrganisationID: x.org, UserID: ""}, x.finding, "remediation", "", AIConfirmation); apiErr(err) == nil || apiErr(err).Status != http.StatusForbidden {
		t.Fatalf("empty user assist: %v", err)
	}

	// ListCaptionImages enforces UUID safety, engagement visibility, and client exclusion.
	if got, err := x.svc.ListCaptionImages(ctx, owner, true, "not-a-uuid"); err != nil || len(got) != 0 {
		t.Fatalf("non-uuid engagement caption list: %+v %v", got, err)
	}
	outsider := x.user()
	x.member(x.org, outsider, "consultant")
	if got, err := x.svc.ListCaptionImages(ctx, x.as(outsider), true, x.engagement); err != nil || len(got) != 0 {
		t.Fatalf("unassigned consultant saw caption images: %+v %v", got, err)
	}
	clientUser := x.user()
	x.member(x.org, clientUser, "client_user")
	if got, err := x.svc.ListCaptionImages(ctx, authz.Actor{OrganisationID: x.org, UserID: clientUser, Role: "client_user"}, true, x.engagement); err != nil || len(got) != 0 {
		t.Fatalf("client user saw caption images: %+v %v", got, err)
	}
}

func TestJiraNullProvenanceMergeMidFlightArchiveAndTicketingGuards(t *testing.T) {
	f := newFixture(t, nil)
	s := &stub{}
	f.withStub(s)
	ctx := context.Background()
	a := f.actor()

	if err := f.scoped(func(ctx context.Context) error {
		return f.svc.SaveJiraConnection(ctx, a, JiraConfig{
			BaseURL: "https://acme.atlassian.net", Email: "bot@acme.io", APIToken: "jira-token-123", ProjectKey: "SEC",
		}, nil)
	}); err != nil {
		t.Fatal(err)
	}

	// JSONB 'null'::jsonb source_provenance must merge into an object, not a JSON array [null, {"jiraKey": ...}].
	nullProvFinding := f.finding("draft", `null`, strp("Summary"), strp("Detail"), strp("Fix"))
	s.reply = func(captured) (int, string) { return 201, `{"key":"SEC-77","id":"10077"}` }
	pushed, err := f.svc.PushFindingToJira(ctx, a, nullProvFinding)
	if err != nil || pushed.JiraKey != "SEC-77" {
		t.Fatalf("push null provenance: %+v %v", pushed, err)
	}
	var rawProv []byte
	if err := f.pool.QueryRow(ctx, `select source_provenance from findings where id = $1`, nullProvFinding).Scan(&rawProv); err != nil {
		t.Fatal(err)
	}
	var prov map[string]any
	if err := json.Unmarshal(rawProv, &prov); err != nil || prov["jiraKey"] != "SEC-77" {
		t.Fatalf("source_provenance corrupted: %s (err=%v)", rawProv, err)
	}
	// PullJiraStatus must immediately read SEC-77 from the merged object.
	port := &fakeFindings{}
	f.deps.Services.SetFindings(port)
	s.reply = func(captured) (int, string) { return 200, `{"fields":{"status":{"name":"Done"}}}` }
	pulled, err := f.svc.PullJiraStatus(ctx, a, nullProvFinding)
	if err != nil || !pulled.Transitioned || pulled.JiraKey != "SEC-77" || pulled.Mapped == nil || *pulled.Mapped != "resolved" {
		t.Fatalf("pull after null provenance push: %+v %v", pulled, err)
	}

	// Mid-flight engagement archival while Jira HTTP POST is in progress must prevent mutating the frozen finding.
	raceFinding := f.finding("draft", `{}`, strp("Race"), strp("Detail"), strp("Fix"))
	s.reply = func(captured) (int, string) {
		f.exec(`update engagements set status = 'archived', archived_at = now() where id = (select engagement_id from findings where id = $1)`, raceFinding)
		return 201, `{"key":"SEC-88","id":"10088"}`
	}
	if _, err := f.svc.PushFindingToJira(ctx, a, raceFinding); apiErr(err) == nil || apiErr(err).Status != http.StatusConflict || !strings.Contains(err.Error(), "SEC-88") {
		t.Fatalf("mid-flight archival push: %v", err)
	}
	if err := f.pool.QueryRow(ctx, `select source_provenance from findings where id = $1`, raceFinding).Scan(&rawProv); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawProv), "SEC-88") {
		t.Fatalf("archived finding provenance mutated: %s", rawProv)
	}
	for _, row := range f.audits("integration.jira.issue_created") {
		if row.TargetID == raceFinding {
			t.Fatalf("unexpected audit row written for archived finding: %+v", row)
		}
	}

	// The issue exists in Jira, so its key must stay traceable in the audit log.
	if rows := f.audits("integration.jira.issue_unlinked"); len(rows) != 1 || rows[0].TargetID != raceFinding {
		t.Fatalf("expected one unlinked audit row for %s, got %+v", raceFinding, rows)
	}

	// Blank issue titles / short descriptions rejected across ADO, GitHub, and ServiceNow.
	run := func(fn func(ctx context.Context) error) error { return f.scoped(fn) }
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveAzureDevOpsConnection(ctx, a, AzureDevOpsConfig{Organisation: "acme", Project: "sec", PAT: "ado-pat-12345"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if err := run(func(ctx context.Context) error {
		_, err := f.svc.CreateAzureDevOpsIssue(ctx, a, "   ", "d")
		return err
	}); errText(err) != "Issue title is required" {
		t.Fatalf("ado blank title: %v", err)
	}
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveGitHubIssuesConnection(ctx, a, GitHubConfig{Owner: "acme", Repo: "sec", Token: "test-github-token-12345"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if err := run(func(ctx context.Context) error { _, err := f.svc.CreateGitHubIssue(ctx, a, "  ", "b"); return err }); errText(err) != "Issue title is required" {
		t.Fatalf("github blank title: %v", err)
	}
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveServiceNowConnection(ctx, a, ServiceNowConfig{InstanceURL: "https://acme.service-now.com", Username: "svc", Password: "secret"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if err := run(func(ctx context.Context) error {
		_, err := f.svc.CreateServiceNowIncident(ctx, a, "  ", "d")
		return err
	}); errText(err) != "Incident short description is required" {
		t.Fatalf("servicenow blank shortDescription: %v", err)
	}

	// Oversized token rejected before persistence.
	if err := run(func(ctx context.Context) error {
		return f.svc.SaveGitHubIssuesConnection(ctx, a, GitHubConfig{Owner: "acme", Repo: "sec", Token: strings.Repeat("t", 4097)}, nil)
	}); err == nil {
		t.Fatal("oversized github token accepted")
	}

	// Soft-deleted organisation prevents loading ticketing connections (0 outbound calls).
	s.mu.Lock()
	before := len(s.requests)
	s.mu.Unlock()
	f.exec(`update organisations set deleted_at = now() where id = $1`, f.org)
	if _, err := f.svc.TestJiraConnection(ctx, a); errText(err) != "Jira integration is not configured" {
		t.Fatalf("deleted org jira test: %v", err)
	}
	if err := run(func(ctx context.Context) error {
		_, err := f.svc.CreateGitHubIssue(ctx, a, "Title", "Body")
		return err
	}); errText(err) != "GitHub issues integration is not configured" {
		t.Fatalf("deleted org github: %v", err)
	}
	s.mu.Lock()
	after := len(s.requests)
	s.mu.Unlock()
	if after != before {
		t.Fatalf("expected 0 outbound calls for soft-deleted org, got %d", after-before)
	}
}

func TestJobsPortEnqueueValidationAndStopStateIsolation(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	port := &JobsPort{Service: f.svc, Registry: jobs.NewRegistry()}

	if _, err := port.Enqueue(ctx, f.org, "   ", nil, ""); err == nil || !strings.Contains(err.Error(), "Job type is required") {
		t.Fatalf("blank jobType: %v", err)
	}
	if _, err := port.Enqueue(ctx, "not-a-uuid", "health.noop", nil, ""); err == nil || !strings.Contains(err.Error(), "Invalid organisation") {
		t.Fatalf("non-uuid org: %v", err)
	}
	// Nil payload defaults to '{}' instead of JSON 'null'.
	jobID, err := port.Enqueue(ctx, f.org, "health.noop", nil, "nil-payload-"+uuid.NewString())
	if err != nil || jobID == "" {
		t.Fatalf("nil payload enqueue: %q %v", jobID, err)
	}
	var payloadRaw string
	if err := f.pool.QueryRow(ctx, `select payload::text from background_jobs where id = $1`, jobID).Scan(&payloadRaw); err != nil {
		t.Fatal(err)
	}
	if payloadRaw != "{}" {
		t.Fatalf("expected '{}' payload, got %q", payloadRaw)
	}

	// Stop(otherDeps) must not overwrite active state for f.deps.
	active := getState(f.deps)
	cfg, _ := config.FromEnv(func(string) string { return "" })
	other := &app.Deps{Config: cfg}
	Stop(other, time.Second)
	if got := getState(f.deps); got != active {
		t.Fatal("Stop(other) clobbered active domain state")
	}
}
