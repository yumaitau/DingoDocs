package portal

// Minimal port of pushFindingToJira (src/server/services/jira.ts, owned by
// integrations-ops) for pushFindingToJiraAction. There is no Jira port in
// internal/app/services.go, so the portal carries this copy.
// TODO(integrations-ops): replace with a Jira port at integration.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/outbound"
)

type jiraConfig struct {
	BaseURL    string
	Email      string
	APIToken   string
	ProjectKey string // trimmed; "" = absent
	IssueType  string // trimmed; "" = absent
}

// errJiraNotConfigured mirrors "Jira integration is not configured".
var errJiraNotConfigured = apperr.Domain("Jira integration is not configured")

// jiraOutbound is the outbound policy for Jira calls (tests relax it to
// reach an httptest server on loopback over http).
var jiraOutbound = outbound.Options{}

type jiraFinding struct {
	ID, Title, Identifier, Severity, Status        string
	ExecutiveSummary, TechnicalDetail, Remediation *string
	SourceProvenance                               json.RawMessage
	ClientPreferences                              json.RawMessage
}

// zodEmail is zod v4's z.string().email() pattern.
var zodEmail = regexp.MustCompile(`^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$`)

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

var specialSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "file": true}

// canParseURL approximates WHATWG URL.canParse (zod v4 z.string().url()):
// an absolute URL with a scheme; special schemes need a host.
func canParseURL(value string) bool {
	v := strings.TrimSpace(value)
	if !urlScheme.MatchString(v) {
		return false
	}
	u, err := url.Parse(v)
	if err != nil {
		return false
	}
	if specialSchemes[strings.ToLower(u.Scheme)] && u.Host == "" && strings.ToLower(u.Scheme) != "file" {
		return false
	}
	return true
}

// zodTypeName mirrors zod's parsed type names for invalid_type messages.
func zodTypeName(v any, present bool) string {
	if !present {
		return "undefined"
	}
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case float64, json.Number:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	default:
		return "object"
	}
}

// parseJiraConfig mirrors jiraConfigSchema.parse(JSON.parse(plain)) and
// returns the first zod issue's message as the error (userFacingError on a
// ZodError).
func parseJiraConfig(plain string) (jiraConfig, error) {
	var cfg jiraConfig
	var raw map[string]any
	if err := json.Unmarshal([]byte(plain), &raw); err != nil {
		return cfg, apperr.Domain("Jira configuration is invalid").WithCause(err)
	}
	str := func(name string, optional bool) (string, bool, error) {
		v, present := raw[name]
		if optional && !present {
			return "", false, nil
		}
		s, ok := v.(string)
		if !ok {
			return "", false, apperr.Domain("Invalid input: expected string, received " + zodTypeName(v, present))
		}
		return s, true, nil
	}
	var err error
	if cfg.BaseURL, _, err = str("baseUrl", false); err != nil {
		return cfg, err
	}
	if !canParseURL(cfg.BaseURL) {
		return cfg, apperr.Domain("Invalid URL")
	}
	if cfg.Email, _, err = str("email", false); err != nil {
		return cfg, err
	}
	if !zodEmail.MatchString(cfg.Email) {
		return cfg, apperr.Domain("Invalid email address")
	}
	if cfg.APIToken, _, err = str("apiToken", false); err != nil {
		return cfg, err
	}
	if _, err := checkJiraText(cfg.APIToken, 8, 4096); err != nil {
		return cfg, err
	}
	if strings.ContainsAny(cfg.Email, "\r\n\x00:") || strings.ContainsAny(cfg.APIToken, "\r\n\x00") {
		return cfg, apperr.Domain("Jira credentials must not contain control characters")
	}
	for _, f := range []struct {
		name string
		max  int
		dst  *string
	}{{"projectKey", 32, &cfg.ProjectKey}, {"issueType", 64, &cfg.IssueType}} {
		v, present, err := str(f.name, true)
		if err != nil {
			return cfg, err
		}
		if !present {
			continue
		}
		if *f.dst, err = checkJiraText(strings.TrimSpace(v), 1, f.max); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func checkJiraText(v string, min, max int) (string, error) {
	n := utf16Len(v)
	if n < min {
		return "", apperr.Domain(fmt.Sprintf("Too small: expected string to have >=%d characters", min))
	}
	if max > 0 && n > max {
		return "", apperr.Domain(fmt.Sprintf("Too big: expected string to have <=%d characters", max))
	}
	return v, nil
}

// loadJira reads the connection (tenant scope) and the finding. Errors are
// apperr.Domain with the TS message so the action shows it
// (userFacingError semantics).
func (s *Service) loadJira(ctx context.Context, a Actor, findingID string) (jiraConfig, jiraFinding, error) {
	var cfg jiraConfig
	var f jiraFinding
	var encrypted string
	var enabled bool
	err := s.q(ctx).QueryRow(ctx, `select configuration_encrypted, enabled from integration_connections
where organisation_id = $1 and provider = 'jira' limit 1`, a.OrganisationID).Scan(&encrypted, &enabled)
	if db.IsNoRows(err) || (err == nil && !enabled) {
		return cfg, f, errJiraNotConfigured
	}
	if err != nil {
		return cfg, f, err
	}
	plain, err := integrationcrypto.Decrypt(encrypted)
	if err != nil {
		return cfg, f, apperr.Domain("Encrypted integration value is invalid").WithCause(err)
	}
	if cfg, err = parseJiraConfig(plain); err != nil {
		return cfg, f, err
	}
	var engStatus string
	var engArchivedAt *time.Time
	err = s.q(ctx).QueryRow(ctx, `select f.id, f.title, f.identifier, f.severity::text, f.status::text, f.executive_summary, f.technical_detail, f.remediation, f.source_provenance, e.status::text, e.archived_at, coalesce(c.report_preferences, 'null'::jsonb)
from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, findingID, a.OrganisationID).
		Scan(&f.ID, &f.Title, &f.Identifier, &f.Severity, &f.Status, &f.ExecutiveSummary, &f.TechnicalDetail, &f.Remediation, &f.SourceProvenance, &engStatus, &engArchivedAt, &f.ClientPreferences)
	if db.IsNoRows(err) {
		return cfg, f, apperr.Domain("Finding was not found")
	}
	if err != nil {
		return cfg, f, err
	}
	if err := assertEngagementWritable(engStatus, engArchivedAt); err != nil {
		return cfg, f, err
	}
	if cfg.ProjectKey == "" {
		return cfg, f, apperr.Domain("Jira projectKey is required to create issues")
	}
	return cfg, f, nil
}

func trimmedOr(p *string, fallback string) string {
	if p != nil && strings.TrimSpace(*p) != "" {
		return strings.TrimSpace(*p)
	}
	return fallback
}

func sliceUTF16(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func redactJiraText(value string, prefs map[string]any) string {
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

// createJiraIssue performs the outbound call (outside any tenant scope).
func createJiraIssue(ctx context.Context, cfg jiraConfig, f jiraFinding) (string, string, error) {
	var prefs map[string]any
	_ = json.Unmarshal(f.ClientPreferences, &prefs)
	title := redactJiraText(f.Title, prefs)
	summary := redactJiraText(trimmedOr(f.ExecutiveSummary, f.Title), prefs)
	tech := ""
	if f.TechnicalDetail != nil {
		tech = redactJiraText(strings.TrimSpace(*f.TechnicalDetail), prefs)
	}
	rem := ""
	if f.Remediation != nil && *f.Remediation != "" {
		rem = "Remediation:\n" + redactJiraText(*f.Remediation, prefs)
	}
	var parts []string
	for _, p := range []string{
		"DingoDocs finding " + f.Identifier, "Severity: " + f.Severity, "Status: " + f.Status, "",
		summary, "", tech, "", rem,
	} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	description := strings.Join(parts, "\n")
	issueType := "Task"
	if cfg.IssueType != "" {
		issueType = cfg.IssueType
	}
	body, _ := json.Marshal(map[string]any{"fields": map[string]any{
		"project": map[string]any{"key": cfg.ProjectKey},
		"summary": sliceUTF16(f.Identifier+": "+title, 255),
		"description": map[string]any{"type": "doc", "version": 1, "content": []any{
			map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": sliceUTF16(description, 30_000)}}},
		}},
		"issuetype": map[string]any{"name": issueType},
	}})
	endpoint := strings.TrimRight(cfg.BaseURL, "/") + "/rest/api/3/issue"
	if _, err := outbound.AssertPublicHTTPURL(ctx, endpoint, jiraOutbound); err != nil {
		return "", "", outboundError(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", "", apperr.Domain("fetch failed").WithCause(err)
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Email+":"+cfg.APIToken)))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	client := outbound.Client(jiraOutbound, 15*time.Second)
	defer client.CloseIdleConnections()
	res, err := client.Do(req)
	if err != nil {
		return "", "", outboundError(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		detail := ""
		if len(raw) > 0 {
			detail = ": " + sliceUTF16(string(raw), 200)
		}
		return "", "", apperr.Domain(fmt.Sprintf("Jira create issue failed (HTTP %d)%s", res.StatusCode, detail))
	}
	var created struct {
		Key string `json:"key"`
		ID  string `json:"id"`
	}
	_ = json.Unmarshal(raw, &created)
	if created.Key == "" {
		return "", "", apperr.Domain("Jira did not return an issue key")
	}
	return created.Key, created.ID, nil
}

// outboundError mirrors what TS surfaced from outboundFetch: an
// OutboundUrlError's own message, AbortSignal.timeout's DOMException
// message, or undici's generic "fetch failed" (never the dial detail).
func outboundError(err error) error {
	var blocked *outbound.URLError
	switch {
	case errors.As(err, &blocked):
		return apperr.Domain(blocked.Message).WithCause(err)
	case errors.Is(err, context.DeadlineExceeded):
		return apperr.Domain("The operation was aborted due to timeout").WithCause(err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return apperr.Domain("The operation was aborted due to timeout").WithCause(err)
	}
	return apperr.Domain("fetch failed").WithCause(err)
}

// recordJiraIssue stores the key and audit row (tenant scope).
func (s *Service) recordJiraIssue(ctx context.Context, a Actor, f jiraFinding, key string) error {
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.q(ctx).Exec(ctx, `update findings set source_provenance = case when jsonb_typeof(source_provenance) = 'object' then source_provenance else '{}'::jsonb end || jsonb_build_object('jiraKey', $1::text),
updated_at = now() where id = $2 and organisation_id = $3 and deleted_at is null`, key, f.ID, a.OrganisationID); err != nil {
			return err
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "integration.jira.issue_created",
			TargetType: "finding", TargetID: f.ID, Metadata: map[string]any{"jiraKey": key},
		})
	})
}
