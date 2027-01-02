package findings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/outbound"
)

// Finding assist: the parts of src/server/services/ai.ts used by the
// finding assist panel (requestFindingAssist, listCaptionImages,
// providerBaseUrl, callProvider). ai.ts is owned by integrations-ops; this
// is a cited copy for the findings actions (ARCHITECTURE §4 allows it).
// configureAiProvider/requestAiDraft stay with integrations-ops.

// AIConfirmation mirrors aiConfirmation.
const AIConfirmation = "I confirm this data may be sent to the configured AI provider"

// FindingAssistActions mirrors findingAssistActions.
var FindingAssistActions = []string{"remediation", "executive", "reproduction", "scanner_summary", "executive_summary", "grammar", "translate", "vision_caption"}

var assistField = map[string]*string{
	"remediation": ptr("remediation"), "executive": ptr("executiveSummary"), "reproduction": ptr("reproductionSteps"),
	"scanner_summary": ptr("technicalDetail"), "executive_summary": nil, "grammar": ptr("technicalDetail"),
	"translate": ptr("executiveSummary"), "vision_caption": ptr("caption"),
}

var aiProviders = []string{"ollama", "openai", "anthropic"}

const (
	defaultOllamaBaseURL = "http://127.0.0.1:11434"
	maxCaptionImageBytes = 20 << 20
)

var defaultOllamaHTTPClient = func() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   60 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return fmt.Errorf("redirects are not permitted")
		},
	}
}()

// Assist runs the AI requests. HTTPClient overrides the provider client
// (tests).
type Assist struct {
	svc        *Service
	evidence   *EvidenceService
	HTTPClient *http.Client
	// Lookup overrides DNS for the outbound checks (tests).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

func (x *Assist) getenv(k string) string { return x.svc.d.Config.Get(k) }

func isHTTPOriginURL(u *url.URL) bool {
	if u == nil || u.User != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "http" || scheme == "https"
}

func whatwgOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

func (x *Assist) isOperatorOllamaOrigin(value string) bool {
	trusted := []string{defaultOllamaBaseURL, "http://localhost:11434"}
	if op := x.getenv("OLLAMA_BASE_URL"); op != "" {
		trusted = []string{op}
	}
	u, err := url.Parse(value)
	if err != nil || !isHTTPOriginURL(u) {
		return false
	}
	origin := whatwgOrigin(u)
	for _, t := range trusted {
		tu, err := url.Parse(t)
		if err == nil && isHTTPOriginURL(tu) && whatwgOrigin(tu) == origin {
			return true
		}
	}
	return false
}

// providerBaseURL mirrors providerBaseUrl.
func (x *Assist) providerBaseURL(ctx context.Context, provider string, configured *string) (string, error) {
	value := ""
	switch {
	case configured != nil:
		value = *configured
	case provider == "openai":
		value = "https://api.openai.com/v1"
	case provider == "anthropic":
		value = "https://api.anthropic.com/v1"
	default:
		value = x.getenv("OLLAMA_BASE_URL")
		if value == "" {
			value = defaultOllamaBaseURL
		}
	}
	if provider == "ollama" && x.isOperatorOllamaOrigin(value) {
		u, _ := url.Parse(value)
		return strings.TrimSuffix(whatwgOrigin(u)+u.EscapedPath(), "/"), nil
	}
	development := x.getenv("NODE_ENV") != "production"
	u, err := outbound.AssertPublicHTTPURL(ctx, value, outbound.Options{AllowHTTP: development, AllowLoopback: provider == "ollama" && development, Lookup: x.Lookup})
	if err != nil {
		return "", apperr.Domain(err.Error())
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func (x *Assist) client(provider, target string) (*http.Client, bool) {
	if x.HTTPClient != nil {
		return x.HTTPClient, false
	}
	if provider == "ollama" && x.isOperatorOllamaOrigin(target) {
		return defaultOllamaHTTPClient, false
	}
	development := x.getenv("NODE_ENV") != "production"
	return outbound.Client(outbound.Options{AllowHTTP: development, AllowLoopback: provider == "ollama" && development, Lookup: x.Lookup}, 60*time.Second), true
}

type aiImage struct{ mediaType, base64 string }

func (x *Assist) post(ctx context.Context, provider, target string, headers map[string]string, body any) (map[string]any, error) {
	payload, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client, ephemeral := x.client(provider, target)
	if ephemeral {
		defer client.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		// providerFetch: undici "fetch failed", the timeout abort reason,
		// or the outbound refusal message.
		return nil, apperr.Domain(fetchError(ctx, err).Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, apperr.Domain(fmt.Sprintf("AI provider returned HTTP %d", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, apperr.Domain(fetchError(ctx, err).Error())
	}
	// response.json(): JSON.parse's SyntaxError message surfaced as-is.
	text := strings.TrimPrefix(string(raw), "\ufeff")
	if perr := jsonParseError(text); perr != nil {
		return nil, apperr.Domain(perr.Error())
	}
	var parsed any
	_ = json.Unmarshal([]byte(text), &parsed)
	data, _ := parsed.(map[string]any)
	return data, nil
}

// callProvider mirrors callProvider.
func (x *Assist) callProvider(ctx context.Context, provider, baseURL, model, apiKey, prompt string, image *aiImage) (string, error) {
	switch provider {
	case "openai":
		var body any = map[string]any{"model": model, "input": prompt, "store": false}
		if image != nil {
			body = map[string]any{"model": model, "store": false, "input": []any{map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "input_text", "text": prompt},
				map[string]any{"type": "input_image", "image_url": "data:" + image.mediaType + ";base64," + image.base64},
			}}}}
		}
		data, err := x.post(ctx, provider, baseURL+"/responses", map[string]string{"Authorization": "Bearer " + apiKey}, body)
		if err != nil {
			return "", err
		}
		// data.output_text ?? data.output?.flatMap(c => c.content ?? [])
		//   .find(c => c.type === "output_text")?.text; if (!text) throw.
		// A present output_text (even "") wins over output[]; only the
		// FIRST output_text item is used.
		var text any
		if v, present := data["output_text"]; present && v != nil {
			text = v
		} else if output, ok := data["output"].([]any); ok {
		search:
			for _, item := range output {
				m, _ := item.(map[string]any)
				content, _ := m["content"].([]any)
				for _, c := range content {
					if cm, _ := c.(map[string]any); cm["type"] == "output_text" {
						text = cm["text"]
						break search
					}
				}
			}
		}
		if s, ok := text.(string); ok && s != "" {
			return s, nil
		}
		return "", apperr.Domain("OpenAI returned no text output")
	case "anthropic":
		var content any = prompt
		if image != nil {
			content = []any{
				map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": image.mediaType, "data": image.base64}},
				map[string]any{"type": "text", "text": prompt},
			}
		}
		data, err := x.post(ctx, provider, baseURL+"/messages", map[string]string{"x-api-key": apiKey, "anthropic-version": "2023-06-01"},
			map[string]any{"model": model, "max_tokens": 2000, "messages": []any{map[string]any{"role": "user", "content": content}}})
		if err != nil {
			return "", err
		}
		// data.content?.find(item => item.type === "text")?.text
		items, _ := data["content"].([]any)
		for _, item := range items {
			if m, _ := item.(map[string]any); m["type"] == "text" {
				if text, ok := m["text"].(string); ok && text != "" {
					return text, nil
				}
				break
			}
		}
		return "", apperr.Domain("Anthropic returned no text output")
	}
	if image != nil {
		return "", apperr.Domain("Vision caption is not supported for Ollama")
	}
	data, err := x.post(ctx, provider, baseURL+"/api/chat", nil,
		map[string]any{"model": model, "stream": false, "messages": []any{map[string]any{"role": "user", "content": prompt}}})
	if err != nil {
		return "", err
	}
	message, _ := data["message"].(map[string]any)
	if text, ok := message["content"].(string); ok && text != "" {
		return text, nil
	}
	return "", apperr.Domain("Ollama returned no text output")
}

type aiConfig struct {
	provider, model string
	baseURL, apiKey *string
	enabled         bool
}

func (x *Assist) loadConfig(ctx context.Context, org string) (*aiConfig, error) {
	var c aiConfig
	err := x.svc.d.DB.Q(ctx).QueryRow(ctx, `select provider, model, base_url, api_key_encrypted, enabled from ai_configurations
where organisation_id = $1 limit 1`, org).Scan(&c.provider, &c.model, &c.baseURL, &c.apiKey, &c.enabled)
	if db.IsNoRows(err) {
		return nil, nil
	}
	return &c, err
}

// CaptionImage is a listCaptionImages entry.
type CaptionImage struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type captionRow struct {
	findingID, id, name, storageKey, storageProvider, mediaType string
}

func (x *Assist) captionImages(ctx context.Context, org, userID string, canViewRestricted bool, engagementID, findingID, evidenceID string) ([]captionRow, error) {
	var args db.Args
	where := []string{
		"ef.organisation_id = " + args.Add(org), "ev.organisation_id = " + args.Add(org),
		"ev.engagement_id = " + args.Add(engagementID), "ev.storage_provider = 'local'", "ev.media_type like 'image/%'",
		"f.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null",
		AccessConditionSQL(app.EvidenceViewer{UserID: userID, CanViewRestricted: canViewRestricted}, "ev", &args),
	}
	if findingID != "" {
		where = append(where, "ef.finding_id = "+args.Add(findingID), "ev.id = "+args.Add(evidenceID))
	}
	rows, err := x.svc.d.DB.Q(ctx).Query(ctx, `select ef.finding_id, ev.id, ev.original_filename, ev.storage_key, ev.storage_provider, ev.media_type
from evidence_findings ef
join evidence ev on ev.id = ef.evidence_id and ev.organisation_id = ef.organisation_id
join findings f on f.id = ef.finding_id and f.organisation_id = ef.organisation_id and f.engagement_id = ev.engagement_id
join engagements e on e.id = ev.engagement_id and e.organisation_id = ev.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+db.And(where...)+` order by ev.original_filename asc, ev.id asc`, args.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []captionRow
	for rows.Next() {
		var r captionRow
		if err := rows.Scan(&r.findingID, &r.id, &r.name, &r.storageKey, &r.storageProvider, &r.mediaType); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListCaptionImages mirrors listCaptionImages.
func (x *Assist) ListCaptionImages(ctx context.Context, org, userID string, canViewRestricted bool, engagementID string) (map[string][]CaptionImage, error) {
	out := map[string][]CaptionImage{}
	if x.getenv("AI_ENABLED") != "true" || x.svc.d.Config.GetDefault("STORAGE_PROVIDER", "local") != "local" {
		return out, nil
	}
	rows, err := x.captionImages(ctx, org, userID, canViewRestricted, engagementID, "", "")
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.findingID] = append(out[r.findingID], CaptionImage{ID: r.id, Name: r.name})
	}
	return out, nil
}

// AssistResult mirrors requestFindingAssist's result.
type AssistResult struct {
	ID    string
	Draft string
	Field *string
}

// RequestFindingAssist mirrors requestFindingAssist. Network I/O happens
// outside any tenant transaction; DB work uses short tenant scopes.
func (x *Assist) RequestFindingAssist(ctx context.Context, a authz.Actor, findingID, action, evidenceID, confirmation string) (AssistResult, error) {
	if x.getenv("AI_ENABLED") != "true" {
		return AssistResult{}, apperr.Domain("AI features are disabled at the deployment level")
	}
	if !slices.Contains(FindingAssistActions, action) {
		return AssistResult{}, apperr.Domain("Unsupported AI assist action")
	}
	if confirmation != AIConfirmation {
		return AssistResult{}, apperr.Domain("Explicit AI data-transfer confirmation is required")
	}
	if !db.IsUUID(findingID) {
		return AssistResult{}, apperr.Domain("Finding is unavailable")
	}
	if action == "vision_caption" && evidenceID != "" && !db.IsUUID(evidenceID) {
		return AssistResult{}, apperr.Domain("Selected evidence image is unavailable")
	}
	org := a.OrganisationID
	var (
		cfg     *aiConfig
		finding struct {
			title, severity, engagementID, engagementName, engagementStatus, clientName string
			engagementArchivedAt                                                        *time.Time
			executive, technical, reproduction, remediation                             *string
			prefs                                                                       json.RawMessage
		}
		published []string
		selected  *captionRow
	)
	err := x.svc.d.DB.WithTenant(ctx, org, func(ctx context.Context) error {
		var err error
		cfg, err = x.loadConfig(ctx, org)
		if err != nil {
			return err
		}
		if cfg == nil || !cfg.enabled {
			return apperr.Domain("AI is not enabled for this organisation")
		}
		// z.enum(aiProviders).parse(provider): a ZodError, whose first
		// issue message userFacingError returned.
		if !slices.Contains(aiProviders, cfg.provider) {
			return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{}, Message: enumMessage(aiProviders)})
		}
		err = x.svc.d.DB.Q(ctx).QueryRow(ctx, `select f.title, f.severity::text, f.executive_summary, f.technical_detail,
f.reproduction_steps, f.remediation, f.engagement_id, e.name, e.status::text, e.archived_at, c.name, c.report_preferences
from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, findingID, org).Scan(
			&finding.title, &finding.severity, &finding.executive, &finding.technical, &finding.reproduction, &finding.remediation,
			&finding.engagementID, &finding.engagementName, &finding.engagementStatus, &finding.engagementArchivedAt, &finding.clientName, &finding.prefs)
		if db.IsNoRows(err) {
			return apperr.Domain("Finding is unavailable")
		}
		if err != nil {
			return err
		}
		roles, err := x.svc.d.Checker.RequireActorPermission(ctx, a.UserID, org, authz.FindingCreate, finding.engagementID)
		if err != nil {
			return err
		}
		if finding.engagementArchivedAt != nil || finding.engagementStatus == "archived" || finding.engagementStatus == "cancelled" {
			return apperr.EngagementReadOnly()
		}
		if action == "vision_caption" {
			if cfg.provider == "ollama" {
				return apperr.Domain("Vision caption requires OpenAI or Anthropic")
			}
			if x.svc.d.Config.GetDefault("STORAGE_PROVIDER", "local") != "local" {
				return apperr.Domain("Vision caption requires local evidence storage")
			}
			if evidenceID == "" {
				return apperr.Domain("Select an available evidence image")
			}
			canView := false
			for _, r := range roles {
				if authz.HasPermission(r, authz.EvidenceViewRestricted) {
					canView = true
				}
			}
			rows, err := x.captionImages(ctx, org, a.UserID, canView, finding.engagementID, findingID, evidenceID)
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				return apperr.Domain("Selected evidence image is unavailable")
			}
			selected = &rows[0]
		}
		if action == "executive_summary" {
			rows, err := x.svc.d.DB.Q(ctx).Query(ctx, `select identifier, title, severity::text, executive_summary from findings
where organisation_id = $1 and engagement_id = $2 and status = 'published' and deleted_at is null order by identifier asc, id asc`, org, finding.engagementID)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var identifier, title, severity string
				var summary *string
				if err := rows.Scan(&identifier, &title, &severity, &summary); err != nil {
					return err
				}
				published = append(published, fmt.Sprintf("- %s [%s] %s: %s", identifier, severity, title, deref(summary)))
			}
			return rows.Err()
		}
		return nil
	})
	if err != nil {
		return AssistResult{}, err
	}

	var image *aiImage
	if selected != nil {
		provider, err := x.evidence.provider()
		if err != nil {
			return AssistResult{}, err
		}
		if provider.Name() != selected.storageProvider {
			return AssistResult{}, apperr.Domain("Evidence storage provider is unavailable")
		}
		content, err := x.evidence.ReadLimited(ctx, selected.storageKey, maxCaptionImageBytes)
		if err != nil {
			return AssistResult{}, err
		}
		if len(content) == 0 {
			return AssistResult{}, apperr.Domain("Selected evidence image is empty")
		}
		image = &aiImage{mediaType: selected.mediaType, base64: base64.StdEncoding.EncodeToString(content)}
	}

	var prefs map[string]any
	_ = json.Unmarshal(finding.prefs, &prefs)
	language := "unknown"
	if l, ok := prefs["language"].(string); ok && l != "" {
		language = l
	}
	system := []string{
		"You assist authorised security consultants drafting finding text.",
		"Finding title: " + finding.title,
		"Severity: " + finding.severity,
		"Engagement: " + finding.engagementName,
		"Mark the response as an untrusted_draft for human review. Do not claim the text is final.",
	}
	if action == "translate" {
		system = append(system, fmt.Sprintf("write in the client's language if known, else English. Client: %s. Language hint: %s", finding.clientName, language))
	}
	var user string
	switch action {
	case "remediation":
		user = "Draft remediation guidance for this finding.\nTechnical detail:\n" + deref(finding.technical)
	case "executive":
		user = "Rewrite this finding for an executive audience.\nCurrent summary:\n" + deref(finding.executive) + "\nTechnical detail:\n" + deref(finding.technical)
	case "reproduction":
		user = "Expand reproduction steps for this finding.\nCurrent steps:\n" + deref(finding.reproduction) + "\nTechnical detail:\n" + deref(finding.technical)
	case "scanner_summary":
		user = "Summarise scanner or technical notes into clear technical detail.\nNotes:\n" + deref(finding.technical)
	case "executive_summary":
		user = "Generate an engagement executive summary from these published findings:\n" + strings.Join(published, "\n")
	case "grammar":
		user = "Improve grammar and consistency of this technical detail. Keep meaning unchanged.\n" + deref(finding.technical)
	case "translate":
		user = "Translate or rewrite the executive summary for the client audience.\n" + deref(finding.executive)
	case "vision_caption":
		user = "Write a short evidence caption suitable for a finding note. Describe only what is visible."
	}
	prompt := redactPromptText(strings.Join(system, "\n")+"\n\n"+user, prefs)
	apiKey := ""
	if cfg.apiKey != nil {
		// decryptIntegrationSecret with the configured key material
		// (d.Config, not os.Getenv: same env names, test-injectable).
		material, kerr := integrationcrypto.KeyMaterial(x.getenv)
		if kerr != nil {
			return AssistResult{}, apperr.Domain(kerr.Error())
		}
		sum := sha256.Sum256([]byte(material))
		apiKey, err = integrationcrypto.DecryptWithKey(sum[:], *cfg.apiKey)
		if err != nil {
			return AssistResult{}, err
		}
	}
	base, err := x.providerBaseURL(ctx, cfg.provider, cfg.baseURL)
	if err != nil {
		return AssistResult{}, err
	}
	output, err := x.callProvider(ctx, cfg.provider, base, cfg.model, apiKey, prompt, image)
	if err != nil {
		return AssistResult{}, err
	}
	sum := sha256.Sum256([]byte(prompt))
	var runID string
	err = x.svc.d.DB.WithTenant(ctx, org, func(ctx context.Context) error {
		q := x.svc.d.DB.Q(ctx)
		if err := q.QueryRow(ctx, `insert into ai_assist_runs (organisation_id, actor_id, provider, model, purpose, input_hash, output_draft, confirmation, status)
values ($1,$2,$3,$4,$5,$6,$7,$8,'untrusted_draft') returning id`, org, a.UserID, cfg.provider, cfg.model, "finding."+action,
			hex.EncodeToString(sum[:]), output, confirmation).Scan(&runID); err != nil {
			return err
		}
		actorID := a.UserID
		metadata := map[string]any{"provider": cfg.provider, "model": cfg.model, "purpose": "finding." + action, "findingId": findingID}
		if image != nil {
			metadata["evidenceId"] = evidenceID
		}
		metadata["status"] = "untrusted_draft"
		metadata = audit.ApplyImpersonation(ctx, &actorID, metadata)
		meta, _ := json.Marshal(metadata)
		_, err := q.Exec(ctx, `insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1,$2,'ai.draft.generated','ai_assist_run',$3,$4)`, org, actorID, runID, meta)
		return err
	})
	if err != nil {
		return AssistResult{}, err
	}
	return AssistResult{ID: runID, Draft: output, Field: assistField[action]}, nil
}

// redactPromptText applies client-configured redactionTerms from
// clients.report_preferences in a single case-insensitive pass so sensitive
// hostnames or tokens are never sent to AI providers.
func redactPromptText(value string, prefs map[string]any) string {
	if value == "" || len(prefs) == 0 {
		return value
	}
	var phrases []string
	switch raw := prefs["redactionTerms"].(type) {
	case string:
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			if p := strings.TrimSpace(part); p != "" {
				phrases = append(phrases, p)
			}
		}
	case []any:
		for _, item := range raw {
			if s, ok := item.(string); ok {
				if p := strings.TrimSpace(s); p != "" {
					phrases = append(phrases, p)
				}
			}
		}
	}
	if len(phrases) == 0 {
		return value
	}
	sort.SliceStable(phrases, func(i, j int) bool { return len(phrases[i]) > len(phrases[j]) })
	patterns := make([]string, len(phrases))
	for i, p := range phrases {
		patterns[i] = regexp.QuoteMeta(p)
	}
	re := regexp.MustCompile("(?i)" + strings.Join(patterns, "|"))
	return re.ReplaceAllLiteralString(value, "[REDACTED]")
}
