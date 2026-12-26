package integrationsops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/app/integrationsops/objstore"
	"dingodocs/internal/authz"
	"dingodocs/internal/storage"
)

// evidencePort is the findings Evidence port's AccessCondition, copied from
// findings.AccessConditionSQL (evidenceAccessCondition in evidence.ts) so
// this package can be tested without importing findings.
type evidencePort struct{}

func (evidencePort) Upload(context.Context, app.EvidenceActor, app.EvidenceUpload) (app.EvidenceRecord, error) {
	panic("not used")
}

func (evidencePort) ScopedActor(context.Context, string, string, []authz.Role) (app.EvidenceActor, error) {
	panic("not used")
}

func (evidencePort) AccessCondition(v app.EvidenceViewer, alias string, args app.ArgAdder) string {
	p := alias + "."
	named := p + "restrictions->'userIds'"
	count := "(case when jsonb_typeof(" + named + ") = 'array' then jsonb_array_length(" + named + ") else 0 end)"
	parts := []string{p + "deleted_at is null", p + "quarantined_at is null", p + "malware_scan_status not in ('infected', 'pending')"}
	if v.ClientVisibleOnly {
		parts = append(parts, p+"classification = 'client_visible'")
	}
	if !v.CanViewRestricted {
		parts = append(parts, p+"classification <> 'restricted'")
	}
	if v.UserID != "" {
		user := args.Add(v.UserID)
		parts = append(parts, "("+count+" = 0 or "+named+" ? "+user+"::text or "+p+"uploaded_by::text = "+user+"::text)")
	} else {
		parts = append(parts, count+" = 0")
	}
	return "(" + strings.Join(parts, " and ") + ")"
}

// countingStore wraps local storage and counts reads.
type countingStore struct {
	storage.Provider
	mu    sync.Mutex
	reads int
}

func (c *countingStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.Provider.Get(ctx, key)
}

type assistFixture struct {
	*fixture
	engagement, finding, evidence, author, approver, qa string
	store                                               *countingStore
	provider                                            *stub
}

func newAssistFixture(t *testing.T) *assistFixture {
	f := newFixture(t, map[string]string{"AI_ENABLED": "true", "STORAGE_PROVIDER": "local"})
	x := &assistFixture{fixture: f, engagement: uuid.NewString(), finding: uuid.NewString(), evidence: uuid.NewString()}
	client := uuid.NewString()
	x.author, x.approver, x.qa = f.user(), f.user(), f.user()
	f.member(f.org, x.author, "consultant")
	f.member(f.org, x.approver, "consultant")
	f.member(f.org, x.qa, "consultant")
	f.exec(`insert into clients (id, organisation_id, name, report_preferences) values ($1, $2, $3, '{"language":"fr-FR"}')`, client, f.org, "Assist Client "+client[:8])
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Invoices Portal', $4, 'Web')`,
		x.engagement, f.org, client, "AS-"+x.engagement[:8])
	for _, u := range []string{x.author, x.approver, x.qa} {
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, f.org, x.engagement, u)
	}
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, executive_summary, technical_detail, reproduction_steps, remediation)
values ($1, $2, $3, 'WEB-001', 'Cross-tenant invoice access', 'qa_approved', 'high', 'Invoices leak.', 'The lookup omits the tenant.', '1. Log in', 'Scope lookups.')`,
		x.finding, f.org, x.engagement)
	f.exec(`insert into findings (organisation_id, engagement_id, identifier, title, status, severity, executive_summary)
values ($1, $2, 'WEB-002', 'Verbose errors', 'published', 'low', 'Stack traces shown.')`, f.org, x.engagement)
	root := t.TempDir()
	local, err := objstore.NewLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	key := f.org + "/" + x.engagement + "/invoice-proof.png"
	if _, err := local.Put(context.Background(), storage.PutInput{Key: key, Body: bytes.NewReader([]byte("PNGDATA")), MediaType: "image/png", ExpectedSize: -1}); err != nil {
		t.Fatal(err)
	}
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1, $2, $3, $4, 'invoice-proof.png', 'local', $5, 'image/png', 7, $6, $7, 'restricted', 'clean')`,
		x.evidence, f.org, client, x.engagement, key, strings.Repeat("b", 64), x.author)
	f.exec(`insert into evidence_findings (organisation_id, evidence_id, finding_id) values ($1, $2, $3)`, f.org, x.evidence, x.finding)
	x.store = &countingStore{Provider: local}
	f.deps.Storage = x.store
	f.deps.Services.SetEvidence(evidencePort{})
	x.provider = &stub{}
	f.withStub(x.provider)
	apiKey, _ := f.svc.encrypt("sk-test")
	f.exec(`insert into ai_configurations (organisation_id, provider, model, api_key_encrypted, enabled) values ($1, 'openai', 'gpt-test', $2, true)`, f.org, apiKey)
	return x
}

func (x *assistFixture) as(user string) authz.Actor {
	return authz.Actor{OrganisationID: x.org, UserID: user, Role: "consultant"}
}

// reports.integration.test.ts: "checks caption permissions before reading
// the selected evidence".
func TestCaptionPermissionsCheckedBeforeEvidenceRead(t *testing.T) {
	x := newAssistFixture(t)
	ctx := context.Background()
	qa := x.as(x.qa)
	restricted, err := x.svc.ListCaptionImages(ctx, qa, true, x.engagement)
	if err != nil || !reflect.DeepEqual(restricted, map[string][]CaptionImage{x.finding: {{ID: x.evidence, Name: "invoice-proof.png"}}}) {
		t.Fatalf("restricted viewer %+v %v", restricted, err)
	}
	if got, _ := x.svc.ListCaptionImages(ctx, qa, false, x.engagement); len(got) != 0 {
		t.Fatalf("unrestricted viewer sees %+v", got)
	}
	// A consultant lacks evidence:view_restricted, so the selected
	// restricted image is unavailable and storage is never read.
	_, err = x.svc.RequestFindingAssist(ctx, qa, x.finding, "vision_caption", x.evidence, AIConfirmation)
	if errText(err) != "Selected evidence image is unavailable" {
		t.Fatalf("vision caption: %v", err)
	}
	x.exec(`update evidence set restrictions = jsonb_build_object('userIds', jsonb_build_array($1::text)) where id = $2`, x.approver, x.evidence)
	if got, _ := x.svc.ListCaptionImages(ctx, qa, true, x.engagement); len(got) != 0 {
		t.Fatalf("named-user restriction ignored: %+v", got)
	}
	x.exec(`update evidence set restrictions = '{}', malware_scan_status = 'pending' where id = $1`, x.evidence)
	if got, _ := x.svc.ListCaptionImages(ctx, qa, true, x.engagement); len(got) != 0 {
		t.Fatalf("pending scan listed: %+v", got)
	}
	if x.store.reads != 0 || len(x.provider.requests) != 0 {
		t.Fatalf("reads %d provider calls %d", x.store.reads, len(x.provider.requests))
	}
	// Disabled AI or non-local storage lists nothing.
	x.exec(`update evidence set malware_scan_status = 'clean' where id = $1`, x.evidence)
	x.setEnv("STORAGE_PROVIDER", "s3")
	if got, _ := x.svc.ListCaptionImages(ctx, qa, true, x.engagement); len(got) != 0 {
		t.Fatalf("s3 storage listed: %+v", got)
	}
}

func TestFindingAssistPromptAuditAndVisionCaption(t *testing.T) {
	x := newAssistFixture(t)
	ctx := context.Background()
	author := x.as(x.author)
	var prompts []string
	x.provider.reply = func(c captured) (int, string) {
		var body map[string]any
		_ = json.Unmarshal(c.Body, &body)
		switch input := body["input"].(type) {
		case string:
			prompts = append(prompts, input)
		case []any:
			raw, _ := json.Marshal(input)
			prompts = append(prompts, string(raw))
		}
		return 200, `{"output_text":"Draft text"}`
	}

	// Gates, in TS order.
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "translate", "", "nope"); errText(err) != "Explicit AI data-transfer confirmation is required" {
		t.Fatalf("confirmation: %v", err)
	}
	if _, err := x.svc.RequestFindingAssist(ctx, author, uuid.NewString(), "translate", "", AIConfirmation); errText(err) != "Finding is unavailable" {
		t.Fatalf("missing finding: %v", err)
	}

	// translate: system prompt carries the client language hint.
	result, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "translate", "", AIConfirmation)
	if err != nil || result.Draft != "Draft text" || result.Trusted || result.Field == nil || *result.Field != "executiveSummary" {
		t.Fatalf("%+v %v", result, err)
	}
	wantPrompt := "You assist authorised security consultants drafting finding text.\n" +
		"Finding title: Cross-tenant invoice access\nSeverity: high\nEngagement: Invoices Portal\n" +
		"Mark the response as an untrusted_draft for human review. Do not claim the text is final.\n" +
		"write in the client's language if known, else English. Client: " + clientName(t, x) + ". Language hint: fr-FR\n\n" +
		"Translate or rewrite the executive summary for the client audience.\nInvoices leak."
	if prompts[0] != wantPrompt {
		t.Fatalf("prompt\n%q\nwant\n%q", prompts[0], wantPrompt)
	}
	var purpose, hash, status, confirmation string
	x.pool.QueryRow(ctx, `select purpose, input_hash, status, confirmation from ai_assist_runs where id = $1`, result.ID).Scan(&purpose, &hash, &status, &confirmation)
	sum := sha256.Sum256([]byte(wantPrompt))
	if purpose != "finding.translate" || hash != hex.EncodeToString(sum[:]) || status != "untrusted_draft" || confirmation != AIConfirmation {
		t.Fatalf("run %q %q %q", purpose, hash, status)
	}

	// executive_summary lists published findings; field is null.
	result, err = x.svc.RequestFindingAssist(ctx, author, x.finding, "executive_summary", "", AIConfirmation)
	if err != nil || result.Field != nil {
		t.Fatalf("%+v %v", result, err)
	}
	if !strings.HasSuffix(prompts[1], "Generate an engagement executive summary from these published findings:\n- WEB-002 [low] Verbose errors: Stack traces shown.") ||
		strings.Contains(prompts[1], "Language hint") {
		t.Fatalf("executive_summary prompt %q", prompts[1])
	}

	// vision_caption: restricted evidence needs evidence:view_restricted
	// (the organisation owner has it; uploading it is not enough, as in
	// evidenceAccessCondition). The image is sent inline and the audit row
	// names the evidence.
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "vision_caption", x.evidence, AIConfirmation); errText(err) != "Selected evidence image is unavailable" {
		t.Fatalf("uploader without view_restricted: %v", err)
	}
	result, err = x.svc.RequestFindingAssist(ctx, x.actor(), x.finding, "vision_caption", x.evidence, AIConfirmation)
	if err != nil || *result.Field != "caption" || x.store.reads != 1 {
		t.Fatalf("vision %+v %v reads %d", result, err, x.store.reads)
	}
	if !strings.Contains(prompts[2], `"image_url":"data:image/png;base64,UE5HREFUQQ=="`) ||
		!strings.Contains(prompts[2], "Write a short evidence caption suitable for a finding note. Describe only what is visible.") {
		t.Fatalf("vision body %s", prompts[2])
	}
	audits := x.audits("ai.draft.generated")
	if len(audits) != 3 || audits[2].ActorID != x.owner || audits[0].TargetType != "ai_assist_run" || audits[0].ActorID != x.author ||
		!reflect.DeepEqual(audits[0].Metadata, map[string]any{"provider": "openai", "model": "gpt-test", "purpose": "finding.translate", "findingId": x.finding, "status": "untrusted_draft"}) {
		t.Fatalf("audit %+v", audits)
	}
	if audits[2].Metadata["evidenceId"] != x.evidence || audits[1].Metadata["evidenceId"] != nil {
		t.Fatalf("evidenceId metadata %+v", audits)
	}

	// Vision preconditions.
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "vision_caption", "", AIConfirmation); errText(err) != "Select an available evidence image" {
		t.Fatalf("no evidence: %v", err)
	}
	x.exec(`update ai_configurations set provider = 'ollama', base_url = 'https://ollama.example.com' where organisation_id = $1`, x.org)
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "vision_caption", x.evidence, AIConfirmation); errText(err) != "Vision caption requires OpenAI or Anthropic" {
		t.Fatalf("ollama vision: %v", err)
	}
	// Provider failures keep the TS messages.
	x.exec(`update ai_configurations set provider = 'openai', base_url = null where organisation_id = $1`, x.org)
	x.provider.reply = func(captured) (int, string) { return 200, "<html>proxy error</html>" }
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "remediation", "", AIConfirmation); errText(err) != `Unexpected token '<', "<html>prox"... is not valid JSON` {
		t.Fatalf("bad json: %v", err)
	}
	x.provider.reply = func(captured) (int, string) { return 502, "{}" }
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "remediation", "", AIConfirmation); errText(err) != "AI provider returned HTTP 502" {
		t.Fatalf("502: %v", err)
	}
	x.provider.reply = func(captured) (int, string) { return 200, `{"output":[]}` }
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "remediation", "", AIConfirmation); errText(err) != "OpenAI returned no text output" {
		t.Fatalf("empty output: %v", err)
	}
	x.setEnv("AI_ENABLED", "false")
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "remediation", "", AIConfirmation); errText(err) != "AI features are disabled at the deployment level" {
		t.Fatalf("deployment gate: %v", err)
	}

	// Unassigned consultant must be denied even for non-vision actions.
	x.setEnv("AI_ENABLED", "true")
	outsider := x.user()
	x.member(x.org, outsider, "consultant")
	if _, err := x.svc.RequestFindingAssist(ctx, x.as(outsider), x.finding, "remediation", "", AIConfirmation); err == nil {
		t.Fatal("expected unassigned consultant to be denied finding assist")
	}

	// Unsupported actions and non-UUID identifiers return domain errors without hitting SQLSTATE 22P02.
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "bogus", "", AIConfirmation); errText(err) != "Unsupported AI assist action" {
		t.Fatalf("unsupported action: %v", err)
	}
	if _, err := x.svc.RequestFindingAssist(ctx, author, "not-a-uuid", "remediation", "", AIConfirmation); errText(err) != "Finding is unavailable" {
		t.Fatalf("invalid finding uuid: %v", err)
	}
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "vision_caption", "not-a-uuid", AIConfirmation); errText(err) != "Selected evidence image is unavailable" {
		t.Fatalf("invalid evidence uuid: %v", err)
	}

	// Client redactionTerms are scrubbed from prompts sent to external AI providers.
	var redactedPrompt string
	x.provider.reply = func(req captured) (int, string) {
		var body map[string]any
		_ = json.Unmarshal(req.Body, &body)
		if input, ok := body["input"].(string); ok {
			redactedPrompt = input
		}
		return 200, `{"output_text":"Redacted output"}`
	}
	x.exec(`update clients set report_preferences = '{"language":"fr-FR","redactionTerms":"Invoices, invoice"}' where id = (select client_id from engagements where id = $1)`, x.engagement)
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "translate", "", AIConfirmation); err != nil {
		t.Fatalf("redacted translate failed: %v", err)
	}
	if strings.Contains(strings.ToLower(redactedPrompt), "invoice") || !strings.Contains(redactedPrompt, "[REDACTED]") {
		t.Fatalf("prompt leaked client redaction terms: %q", redactedPrompt)
	}

	// Archived engagements reject AI finding assist requests for authorised users,
	// while unassigned consultants are refused before revealing read-only state.
	x.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, x.engagement)
	if _, err := x.svc.RequestFindingAssist(ctx, x.as(outsider), x.finding, "remediation", "", AIConfirmation); err == nil || strings.Contains(err.Error(), "read-only") {
		t.Fatalf("archived engagement assist for outsider = %v, want permission error (not read-only)", err)
	}
	if _, err := x.svc.RequestFindingAssist(ctx, author, x.finding, "remediation", "", AIConfirmation); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("archived engagement assist = %v, want read-only error", err)
	}
	x.exec(`update engagements set status = 'testing', archived_at = null where id = $1`, x.engagement)

	// Soft-deleted finding must not appear in caption image listings.
	x.exec(`update findings set deleted_at = now() where id = $1`, x.finding)
	if got, err := x.svc.ListCaptionImages(ctx, x.actor(), true, x.engagement); err != nil || len(got) != 0 {
		t.Fatalf("soft-deleted finding still listed caption images: %+v %v", got, err)
	}
}

func clientName(t *testing.T, x *assistFixture) string {
	t.Helper()
	var name string
	if err := x.pool.QueryRow(context.Background(), `select c.name from engagements e join clients c on c.id = e.client_id where e.id = $1`, x.engagement).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

var _ http.Handler = http.HandlerFunc(nil)
