package integrationsops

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
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/outbound"
)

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
			return &outbound.URLError{Message: "Redirects are not permitted"}
		},
	}
}()

// AIConfigInput mirrors configureAiProvider's input.
type AIConfigInput struct {
	Provider string
	Model    string
	BaseURL  string // "" = undefined
	APIKey   string // "" = undefined
	Enabled  bool
}

// ConfigureAIProvider mirrors configureAiProvider (upsert per organisation;
// an omitted API key keeps the stored one only when staying on the same
// provider, and switching to Ollama without a key clears any stored key).
func (s *Service) ConfigureAIProvider(ctx context.Context, a authz.Actor, in AIConfigInput) (string, error) {
	if !slices.Contains(AIProviders, in.Provider) {
		return "", fieldError([]any{"provider"}, "invalid_value", enumMessage(AIProviders))
	}
	trimmedModel := strings.TrimSpace(in.Model)
	if trimmedModel == "" {
		return "", fieldError([]any{"model"}, "too_small", "Too small: expected string to have >=1 characters")
	}
	if utf16Len(trimmedModel) > 100 {
		return "", fieldError([]any{"model"}, "too_big", "Too big: expected string to have <=100 characters")
	}
	if strings.ContainsAny(trimmedModel, "\r\n\x00") {
		return "", apperr.Domain("Model name must not contain control characters")
	}
	trimmedKey := strings.TrimSpace(in.APIKey)
	if strings.ContainsAny(trimmedKey, "\r\n\x00") {
		return "", apperr.Domain("API key must not contain control characters")
	}
	if utf8.RuneCountInString(trimmedKey) > 4096 {
		return "", apperr.Domain("API key is too long")
	}
	baseURL, err := s.ProviderBaseURL(ctx, in.Provider, in.BaseURL)
	if err != nil {
		return "", err
	}
	if !db.IsUUID(a.OrganisationID) {
		return "", apperr.Domain("Organisation was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return "", apperr.Domain("API key does not have an attributable owner")
	}
	var apiKey any
	if trimmedKey != "" {
		encrypted, err := s.encrypt(trimmedKey)
		if err != nil {
			return "", err
		}
		apiKey = encrypted
	}
	var id string
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		if in.Provider != "ollama" && trimmedKey == "" {
			var existingProvider string
			var hasKey bool
			err := q.QueryRow(ctx, `select provider, api_key_encrypted is not null
from ai_configurations where organisation_id = $1 limit 1 for update`, a.OrganisationID).Scan(&existingProvider, &hasKey)
			if isNoRows(err) {
				return apperr.Domain("An API key is required for this provider")
			}
			if err != nil {
				return err
			}
			if existingProvider != in.Provider || !hasKey {
				return apperr.Domain("An API key is required for this provider")
			}
		}
		if err := q.QueryRow(ctx, `insert into ai_configurations (organisation_id, provider, model, base_url, api_key_encrypted, enabled, updated_by)
values ($1, $2, $3, $4, $5, $6, $7)
on conflict (organisation_id) do update set
  provider = excluded.provider, model = excluded.model, base_url = excluded.base_url,
  api_key_encrypted = case
    when $5 is not null then $5
    when excluded.provider = 'ollama' then null
    when ai_configurations.provider = excluded.provider then ai_configurations.api_key_encrypted
    else null
  end,
  enabled = excluded.enabled, updated_by = excluded.updated_by, updated_at = now()
returning id::text`, a.OrganisationID, in.Provider, trimmedModel, baseURL, apiKey, in.Enabled, nullable(a.UserID)).Scan(&id); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "ai.configuration.updated", "ai_configuration", id,
			map[string]any{"provider": in.Provider, "model": trimmedModel, "enabled": in.Enabled})
	})
	return id, err
}

func isHTTPOriginURL(u *url.URL) bool {
	if u == nil || u.Host == "" || u.User != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "http" || scheme == "https"
}

func (s *Service) isOperatorOllamaOrigin(value string) bool {
	trusted := []string{defaultOllamaBaseURL, "http://localhost:11434"}
	if operator := s.env("OLLAMA_BASE_URL"); operator != "" {
		trusted = []string{operator}
	}
	u, err := url.Parse(value)
	if err != nil || !isHTTPOriginURL(u) {
		return false
	}
	origin := strings.ToLower(whatwgOrigin(u))
	for _, t := range trusted {
		tu, err := url.Parse(t)
		if err == nil && isHTTPOriginURL(tu) && strings.ToLower(whatwgOrigin(tu)) == origin {
			return true
		}
	}
	return false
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

// ProviderBaseURL mirrors providerBaseUrl.
func (s *Service) ProviderBaseURL(ctx context.Context, provider, configured string) (string, error) {
	value := configured
	if value == "" {
		switch provider {
		case "openai":
			value = "https://api.openai.com/v1"
		case "anthropic":
			value = "https://api.anthropic.com/v1"
		default:
			value = s.env("OLLAMA_BASE_URL")
			if value == "" {
				value = defaultOllamaBaseURL
			}
		}
	}
	if provider == "ollama" && s.isOperatorOllamaOrigin(value) {
		u, _ := url.Parse(value)
		path := u.EscapedPath()
		return strings.TrimSuffix(whatwgOrigin(u)+path, "/"), nil
	}
	development := !s.production()
	o := s.strictOutbound()
	o.AllowHTTP = development
	o.AllowLoopback = provider == "ollama" && development
	normalised, err := assertPublicURL(ctx, value, o)
	if err != nil {
		return "", domainURLError(err)
	}
	return strings.TrimSuffix(normalised, "/"), nil
}

type aiConfiguration struct {
	Provider, Model string
	BaseURL         *string
	APIKeyEncrypted *string
	Enabled         bool
}

func (s *Service) loadAIConfiguration(ctx context.Context, organisationID string) (*aiConfiguration, error) {
	var c aiConfiguration
	err := s.D.DB.Q(ctx).QueryRow(ctx, `select provider, model, base_url, api_key_encrypted, enabled
from ai_configurations where organisation_id = $1 limit 1`, organisationID).Scan(&c.Provider, &c.Model, &c.BaseURL, &c.APIKeyEncrypted, &c.Enabled)
	if isNoRows(err) {
		return nil, nil
	}
	return &c, err
}

func (s *Service) aiPreflight(ctx context.Context, organisationID, confirmation string) (*aiConfiguration, string, error) {
	if s.env("AI_ENABLED") != "true" {
		return nil, "", apperr.Domain("AI features are disabled at the deployment level")
	}
	if confirmation != AIConfirmation {
		return nil, "", apperr.Domain("Explicit AI data-transfer confirmation is required")
	}
	if !db.IsUUID(organisationID) {
		return nil, "", apperr.Domain("AI is not enabled for this organisation")
	}
	var cfg *aiConfiguration
	err := s.D.DB.WithTenant(ctx, organisationID, func(ctx context.Context) error {
		var err error
		cfg, err = s.loadAIConfiguration(ctx, organisationID)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	if cfg == nil || !cfg.Enabled {
		return nil, "", apperr.Domain("AI is not enabled for this organisation")
	}
	if !slices.Contains(AIProviders, cfg.Provider) {
		return nil, "", fieldError([]any{}, "invalid_value", enumMessage(AIProviders))
	}
	apiKey := ""
	if cfg.APIKeyEncrypted != nil {
		var err error
		if apiKey, err = s.decrypt(*cfg.APIKeyEncrypted); err != nil {
			return nil, "", err
		}
	}
	if cfg.Provider != "ollama" && strings.TrimSpace(apiKey) == "" {
		return nil, "", apperr.Domain("An API key is required for this provider")
	}
	if strings.ContainsAny(apiKey, "\r\n\x00") {
		return nil, "", apperr.Domain("API key must not contain control characters")
	}
	return cfg, apiKey, nil
}

// AIDraftResult mirrors requestAiDraft's result.
type AIDraftResult struct {
	ID      string `json:"id"`
	Draft   string `json:"draft"`
	Trusted bool   `json:"trusted"`
}

// RequestAIDraft mirrors requestAiDraft.
func (s *Service) RequestAIDraft(ctx context.Context, a authz.Actor, purpose, prompt, confirmation string) (AIDraftResult, error) {
	cfg, apiKey, err := s.aiPreflight(ctx, a.OrganisationID, confirmation)
	if err != nil {
		return AIDraftResult{}, err
	}
	purpose, err = checkString([]any{"purpose"}, purpose, true, strRule{trim: true, min: 2, max: 100})
	if err != nil {
		return AIDraftResult{}, err
	}
	prompt, err = checkString([]any{"prompt"}, prompt, true, strRule{trim: true, min: 10, max: 50000})
	if err != nil {
		return AIDraftResult{}, err
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return AIDraftResult{}, apperr.Domain("API key does not have an attributable owner")
	}
	base := ""
	if cfg.BaseURL != nil {
		base = *cfg.BaseURL
	}
	baseURL, err := s.ProviderBaseURL(ctx, cfg.Provider, base)
	if err != nil {
		return AIDraftResult{}, err
	}
	output, err := s.callProvider(ctx, cfg.Provider, baseURL, cfg.Model, apiKey, prompt, nil)
	if err != nil {
		return AIDraftResult{}, err
	}
	sum := sha256.Sum256([]byte(prompt))
	var id, draft string
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		if err := s.D.DB.Q(ctx).QueryRow(ctx, `insert into ai_assist_runs
(organisation_id, actor_id, provider, model, purpose, input_hash, output_draft, confirmation, status)
values ($1, $2, $3, $4, $5, $6, $7, $8, 'untrusted_draft') returning id::text, output_draft`,
			a.OrganisationID, nullable(a.UserID), cfg.Provider, cfg.Model, purpose, hex.EncodeToString(sum[:]), output, confirmation).Scan(&id, &draft); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "ai.draft.generated", "ai_assist_run", id, map[string]any{
			"provider": cfg.Provider, "model": cfg.Model, "purpose": purpose, "status": "untrusted_draft",
		})
	})
	if err != nil {
		return AIDraftResult{}, err
	}
	return AIDraftResult{ID: id, Draft: draft, Trusted: false}, nil
}

type aiImage struct{ MediaType, Base64 string }

func (s *Service) providerPost(ctx context.Context, provider, target string, headers map[string]string, body []byte) (fetchResult, error) {
	if provider == "ollama" && s.isOperatorOllamaOrigin(target) {
		ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return fetchResult{}, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		client := s.PlainHTTPClient
		if client == nil {
			client = defaultOllamaHTTPClient
		}
		resp, err := client.Do(req)
		if err != nil {
			return fetchResult{}, fetchError(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			return fetchResult{}, fetchError(err)
		}
		return fetchResult{Status: resp.StatusCode, Body: data}, nil
	}
	development := !s.production()
	o := s.strictOutbound()
	o.AllowHTTP = development
	o.AllowLoopback = provider == "ollama" && development
	return s.fetch(ctx, http.MethodPost, target, headers, bytes.NewReader(body), 60*time.Second, o)
}

func checkedJSON(r fetchResult, into any) error {
	if !ok2xx(r.Status) {
		return apperr.Domain(fmt.Sprintf("AI provider returned HTTP %d", r.Status))
	}
	// response.json() threw a SyntaxError whose message reached the UI.
	return responseJSON(r.Body, into)
}

func (s *Service) callProvider(ctx context.Context, provider, baseURL, model, apiKey, prompt string, image *aiImage) (string, error) {
	switch provider {
	case "openai":
		var body any = map[string]any{"model": model, "input": prompt, "store": false}
		if image != nil {
			body = map[string]any{"model": model, "store": false, "input": []any{map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "input_text", "text": prompt},
					map[string]any{"type": "input_image", "image_url": "data:" + image.MediaType + ";base64," + image.Base64},
				},
			}}}
		}
		raw, _ := marshalJS(body)
		r, err := s.providerPost(ctx, provider, baseURL+"/responses", map[string]string{
			"content-type": "application/json", "authorization": "Bearer " + apiKey,
		}, raw)
		if err != nil {
			return "", domainURLError(err)
		}
		var data struct {
			OutputText *string `json:"output_text"`
			Output     []struct {
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
			} `json:"output"`
		}
		if err := checkedJSON(r, &data); err != nil {
			return "", err
		}
		if data.OutputText != nil && *data.OutputText != "" {
			return *data.OutputText, nil
		}
		for _, item := range data.Output {
			for _, c := range item.Content {
				if c.Type == "output_text" && c.Text != "" {
					return c.Text, nil
				}
			}
		}
		return "", apperr.Domain("OpenAI returned no text output")
	case "anthropic":
		var content any = prompt
		if image != nil {
			content = []any{
				map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": image.MediaType, "data": image.Base64}},
				map[string]any{"type": "text", "text": prompt},
			}
		}
		raw, _ := marshalJS(map[string]any{"model": model, "max_tokens": 2000, "messages": []any{map[string]any{"role": "user", "content": content}}})
		r, err := s.providerPost(ctx, provider, baseURL+"/messages", map[string]string{
			"content-type": "application/json", "x-api-key": apiKey, "anthropic-version": "2023-06-01",
		}, raw)
		if err != nil {
			return "", domainURLError(err)
		}
		var data struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := checkedJSON(r, &data); err != nil {
			return "", err
		}
		for _, c := range data.Content {
			if c.Type == "text" && c.Text != "" {
				return c.Text, nil
			}
		}
		return "", apperr.Domain("Anthropic returned no text output")
	}
	if image != nil {
		return "", apperr.Domain("Vision caption is not supported for Ollama")
	}
	raw, _ := marshalJS(map[string]any{"model": model, "stream": false, "messages": []any{map[string]any{"role": "user", "content": prompt}}})
	r, err := s.providerPost(ctx, provider, baseURL+"/api/chat", map[string]string{"content-type": "application/json"}, raw)
	if err != nil {
		return "", domainURLError(err)
	}
	var data struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := checkedJSON(r, &data); err != nil {
		return "", err
	}
	if data.Message.Content == "" {
		return "", apperr.Domain("Ollama returned no text output")
	}
	return data.Message.Content, nil
}

// FindingAssistActions mirrors findingAssistActions.
var FindingAssistActions = []string{"remediation", "executive", "reproduction", "scanner_summary", "executive_summary", "grammar", "translate", "vision_caption"}

var assistField = map[string]*string{
	"remediation": ptr("remediation"), "executive": ptr("executiveSummary"), "reproduction": ptr("reproductionSteps"),
	"scanner_summary": ptr("technicalDetail"), "executive_summary": nil, "grammar": ptr("technicalDetail"),
	"translate": ptr("executiveSummary"), "vision_caption": ptr("caption"),
}

func ptr(s string) *string { return &s }

// FindingAssistResult mirrors requestFindingAssist's result.
type FindingAssistResult struct {
	ID      string  `json:"id"`
	Draft   string  `json:"draft"`
	Field   *string `json:"field"`
	Trusted bool    `json:"trusted"`
}

type assistFinding struct {
	ID, Title, Severity, Status                                       string
	ExecutiveSummary, TechnicalDetail, ReproductionSteps, Remediation *string
	EngagementID, EngagementName, EngagementStatus, ClientName        string
	EngagementArchivedAt                                              *time.Time
	ClientPreferences                                                 json.RawMessage
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// RequestFindingAssist mirrors requestFindingAssist. Exposed to the
// findings domain through the extended Jobs port (port.go).
func (s *Service) RequestFindingAssist(ctx context.Context, a authz.Actor, findingID, action, evidenceID, confirmation string) (FindingAssistResult, error) {
	if !slices.Contains(FindingAssistActions, action) {
		return FindingAssistResult{}, apperr.Domain("Unsupported AI assist action")
	}
	if !db.IsUUID(findingID) {
		return FindingAssistResult{}, apperr.Domain("Finding is unavailable")
	}
	if action == "vision_caption" && evidenceID != "" && !db.IsUUID(evidenceID) {
		return FindingAssistResult{}, apperr.Domain("Selected evidence image is unavailable")
	}
	cfg, apiKey, err := s.aiPreflight(ctx, a.OrganisationID, confirmation)
	if err != nil {
		return FindingAssistResult{}, err
	}
	var f assistFinding
	var roles []authz.Role
	var published []struct{ Identifier, Title, Severity, Summary string }
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		err := q.QueryRow(ctx, `select f.id::text, f.title, f.severity, f.status, f.executive_summary, f.technical_detail,
  f.reproduction_steps, f.remediation, f.engagement_id::text, e.name, e.status::text, e.archived_at, c.name, coalesce(c.report_preferences, 'null'::jsonb)
from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, findingID, a.OrganisationID).Scan(
			&f.ID, &f.Title, &f.Severity, &f.Status, &f.ExecutiveSummary, &f.TechnicalDetail, &f.ReproductionSteps,
			&f.Remediation, &f.EngagementID, &f.EngagementName, &f.EngagementStatus, &f.EngagementArchivedAt, &f.ClientName, &f.ClientPreferences)
		if isNoRows(err) {
			return apperr.Domain("Finding is unavailable")
		}
		if err != nil {
			return err
		}
		if !db.IsUUID(a.UserID) {
			return apperr.PermissionDenied(string(authz.FindingCreate), "roles [none] are not permitted")
		}
		roles, err = s.D.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingCreate, f.EngagementID)
		if err != nil {
			return err
		}
		if f.EngagementArchivedAt != nil || f.EngagementStatus == "archived" || f.EngagementStatus == "cancelled" {
			return apperr.EngagementReadOnly()
		}
		if action != "executive_summary" {
			return nil
		}
		rows, err := q.Query(ctx, `select identifier, title, severity, coalesce(executive_summary, '') from findings
where organisation_id = $1 and engagement_id = $2 and status = 'published' and deleted_at is null
order by identifier asc, id asc`, a.OrganisationID, f.EngagementID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p struct{ Identifier, Title, Severity, Summary string }
			if err := rows.Scan(&p.Identifier, &p.Title, &p.Severity, &p.Summary); err != nil {
				return err
			}
			published = append(published, p)
		}
		return rows.Err()
	})
	if err != nil {
		return FindingAssistResult{}, err
	}
	var image *aiImage
	if action == "vision_caption" {
		if image, err = s.captionImage(ctx, a, roles, cfg.Provider, f, evidenceID); err != nil {
			return FindingAssistResult{}, err
		}
	}
	var languageHint string
	var prefs map[string]any
	if json.Unmarshal(f.ClientPreferences, &prefs) == nil {
		languageHint, _ = prefs["language"].(string)
	}
	system := []string{
		"You assist authorised security consultants drafting finding text.",
		"Finding title: " + f.Title,
		"Severity: " + f.Severity,
		"Engagement: " + f.EngagementName,
		"Mark the response as an untrusted_draft for human review. Do not claim the text is final.",
	}
	if action == "translate" {
		hint := languageHint
		if hint == "" {
			hint = "unknown"
		}
		system = append(system, "write in the client's language if known, else English. Client: "+f.ClientName+". Language hint: "+hint)
	}
	prompt := redactPromptText(strings.Join(system, "\n")+"\n\n"+buildAssistPrompt(action, f, published), prefs)
	base := ""
	if cfg.BaseURL != nil {
		base = *cfg.BaseURL
	}
	baseURL, err := s.ProviderBaseURL(ctx, cfg.Provider, base)
	if err != nil {
		return FindingAssistResult{}, err
	}
	output, err := s.callProvider(ctx, cfg.Provider, baseURL, cfg.Model, apiKey, prompt, image)
	if err != nil {
		return FindingAssistResult{}, err
	}
	sum := sha256.Sum256([]byte(prompt))
	purpose := "finding." + action
	var id, draft string
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		if err := s.D.DB.Q(ctx).QueryRow(ctx, `insert into ai_assist_runs
(organisation_id, actor_id, provider, model, purpose, input_hash, output_draft, confirmation, status)
values ($1, $2, $3, $4, $5, $6, $7, $8, 'untrusted_draft') returning id::text, output_draft`,
			a.OrganisationID, nullable(a.UserID), cfg.Provider, cfg.Model, purpose, hex.EncodeToString(sum[:]), output, confirmation).Scan(&id, &draft); err != nil {
			return err
		}
		meta := map[string]any{"provider": cfg.Provider, "model": cfg.Model, "purpose": purpose, "findingId": f.ID, "status": "untrusted_draft"}
		if image != nil {
			meta["evidenceId"] = evidenceID
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "ai.draft.generated", "ai_assist_run", id, meta)
	})
	if err != nil {
		return FindingAssistResult{}, err
	}
	return FindingAssistResult{ID: id, Draft: draft, Field: assistField[action], Trusted: false}, nil
}

func buildAssistPrompt(action string, f assistFinding, published []struct{ Identifier, Title, Severity, Summary string }) string {
	switch action {
	case "remediation":
		return "Draft remediation guidance for this finding.\nTechnical detail:\n" + deref(f.TechnicalDetail)
	case "executive":
		return "Rewrite this finding for an executive audience.\nCurrent summary:\n" + deref(f.ExecutiveSummary) + "\nTechnical detail:\n" + deref(f.TechnicalDetail)
	case "reproduction":
		return "Expand reproduction steps for this finding.\nCurrent steps:\n" + deref(f.ReproductionSteps) + "\nTechnical detail:\n" + deref(f.TechnicalDetail)
	case "scanner_summary":
		return "Summarise scanner or technical notes into clear technical detail.\nNotes:\n" + deref(f.TechnicalDetail)
	case "executive_summary":
		lines := make([]string, len(published))
		for i, p := range published {
			lines[i] = fmt.Sprintf("- %s [%s] %s: %s", p.Identifier, p.Severity, p.Title, p.Summary)
		}
		return "Generate an engagement executive summary from these published findings:\n" + strings.Join(lines, "\n")
	case "grammar":
		return "Improve grammar and consistency of this technical detail. Keep meaning unchanged.\n" + deref(f.TechnicalDetail)
	case "translate":
		return "Translate or rewrite the executive summary for the client audience.\n" + deref(f.ExecutiveSummary)
	}
	return "Write a short evidence caption suitable for a finding note. Describe only what is visible."
}

// CaptionImage is one listCaptionImages entry.
type CaptionImage struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type captionRow struct {
	FindingID, ID, Name, StorageKey, StorageProvider, MediaType string
}

func (s *Service) captionImages(ctx context.Context, a authz.Actor, viewer app.EvidenceViewer, engagementID, findingID, evidenceID string, enforceVisibility bool) ([]captionRow, error) {
	ev := s.D.Services.Evidence()
	if ev == nil {
		return nil, apperr.ServerFault("Evidence service is not available")
	}
	var args db.Args
	where := []string{
		"ef.organisation_id = " + args.Add(a.OrganisationID),
		"ev.organisation_id = " + args.Add(a.OrganisationID),
		"ev.engagement_id = " + args.Add(engagementID),
		"ev.storage_provider = 'local'",
		"ev.media_type like 'image/%'",
		"f.deleted_at is null",
		"e.deleted_at is null",
		"c.deleted_at is null",
		"o.deleted_at is null",
		"(" + ev.AccessCondition(viewer, "ev", &args) + ")",
	}
	if enforceVisibility {
		if vis := authz.EngagementVisibility(a, "ev.engagement_id", &args); vis != "" {
			where = append(where, "("+vis+")")
		}
	}
	if findingID != "" {
		where = append(where, "ef.finding_id = "+args.Add(findingID), "ev.id = "+args.Add(evidenceID))
	}
	var out []captionRow
	err := s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		rows, err := s.D.DB.Q(ctx).Query(ctx, `select ef.finding_id::text, ev.id::text, ev.original_filename, ev.storage_key, ev.storage_provider, ev.media_type
from evidence_findings ef
join evidence ev on ev.id = ef.evidence_id and ev.organisation_id = ef.organisation_id
join findings f on f.id = ef.finding_id and f.organisation_id = ef.organisation_id and f.engagement_id = ev.engagement_id
join engagements e on e.id = ev.engagement_id and e.organisation_id = ev.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
join organisations o on o.id = e.organisation_id
where `+strings.Join(where, " and ")+` order by ev.original_filename asc, ev.id asc`, args.Values()...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r captionRow
			if err := rows.Scan(&r.FindingID, &r.ID, &r.Name, &r.StorageKey, &r.StorageProvider, &r.MediaType); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ListCaptionImages mirrors listCaptionImages (by finding id).
func (s *Service) ListCaptionImages(ctx context.Context, a authz.Actor, canViewRestricted bool, engagementID string) (map[string][]CaptionImage, error) {
	out := map[string][]CaptionImage{}
	if s.env("AI_ENABLED") != "true" || storageProviderName(s.env("STORAGE_PROVIDER")) != "local" {
		return out, nil
	}
	if !db.IsUUID(engagementID) || !db.IsUUID(a.OrganisationID) || (a.UserID != "" && !db.IsUUID(a.UserID)) || a.IsClient() {
		return out, nil
	}
	rows, err := s.captionImages(ctx, a, app.EvidenceViewer{UserID: a.UserID, CanViewRestricted: canViewRestricted}, engagementID, "", "", true)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.FindingID] = append(out[r.FindingID], CaptionImage{ID: r.ID, Name: r.Name})
	}
	return out, nil
}

func storageProviderName(v string) string {
	if v == "" {
		return "local"
	}
	return v
}

func (s *Service) captionImage(ctx context.Context, a authz.Actor, roles []authz.Role, provider string, f assistFinding, evidenceID string) (*aiImage, error) {
	if provider == "ollama" {
		return nil, apperr.Domain("Vision caption requires OpenAI or Anthropic")
	}
	if storageProviderName(s.env("STORAGE_PROVIDER")) != "local" {
		return nil, apperr.Domain("Vision caption requires local evidence storage")
	}
	if evidenceID == "" {
		return nil, apperr.Domain("Select an available evidence image")
	}
	canViewRestricted := slices.ContainsFunc(roles, func(r authz.Role) bool { return authz.HasPermission(r, authz.EvidenceViewRestricted) })
	rows, err := s.captionImages(ctx, a, app.EvidenceViewer{UserID: a.UserID, CanViewRestricted: canViewRestricted}, f.EngagementID, f.ID, evidenceID, false)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, apperr.Domain("Selected evidence image is unavailable")
	}
	selected := rows[0]
	store := s.D.Storage
	if store == nil || store.Name() != selected.StorageProvider {
		return nil, apperr.Domain("Evidence storage provider is unavailable")
	}
	r, err := store.Get(ctx, selected.StorageKey)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, maxCaptionImageBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, apperr.Domain("Selected evidence image is empty")
	}
	if len(data) > maxCaptionImageBytes {
		return nil, apperr.Domain("Selected evidence image exceeds the 20 MB vision caption limit")
	}
	return &aiImage{MediaType: selected.MediaType, Base64: base64.StdEncoding.EncodeToString(data)}, nil
}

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
