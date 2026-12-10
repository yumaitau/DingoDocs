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
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"dingodocs/internal/audit"
	"dingodocs/internal/db"
	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/outbound"
)

type jiraConfig struct {
	BaseURL    string  `json:"baseUrl"`
	Email      string  `json:"email"`
	APIToken   string  `json:"apiToken"`
	ProjectKey *string `json:"projectKey"`
	IssueType  *string `json:"issueType"`
}

// errJiraNotConfigured mirrors "Jira integration is not configured".
var errJiraNotConfigured = errors.New("Jira integration is not configured")

type jiraFinding struct {
	ID, Title, Identifier, Severity, Status        string
	ExecutiveSummary, TechnicalDetail, Remediation *string
	SourceProvenance                               json.RawMessage
}

// loadJira reads the connection (tenant scope) and the finding.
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
		return cfg, f, err
	}
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return cfg, f, err
	}
	if u, err := url.Parse(cfg.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
		return cfg, f, errors.New("Jira configuration is invalid")
	}
	if _, err := mail.ParseAddress(cfg.Email); err != nil || len(cfg.APIToken) < 8 {
		return cfg, f, errors.New("Jira configuration is invalid")
	}
	err = s.q(ctx).QueryRow(ctx, `select id, title, identifier, severity::text, status::text, executive_summary, technical_detail, remediation, source_provenance
from findings where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, findingID, a.OrganisationID).
		Scan(&f.ID, &f.Title, &f.Identifier, &f.Severity, &f.Status, &f.ExecutiveSummary, &f.TechnicalDetail, &f.Remediation, &f.SourceProvenance)
	if db.IsNoRows(err) {
		return cfg, f, errors.New("Finding was not found")
	}
	if err != nil {
		return cfg, f, err
	}
	if cfg.ProjectKey == nil || strings.TrimSpace(*cfg.ProjectKey) == "" {
		return cfg, f, errors.New("Jira projectKey is required to create issues")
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

// createJiraIssue performs the outbound call (outside any tenant scope).
func createJiraIssue(ctx context.Context, cfg jiraConfig, f jiraFinding) (string, string, error) {
	tech := ""
	if f.TechnicalDetail != nil {
		tech = strings.TrimSpace(*f.TechnicalDetail)
	}
	rem := ""
	if f.Remediation != nil && *f.Remediation != "" {
		rem = "Remediation:\n" + *f.Remediation
	}
	var parts []string
	for _, p := range []string{
		"DingoDocs finding " + f.Identifier, "Severity: " + f.Severity, "Status: " + f.Status, "",
		trimmedOr(f.ExecutiveSummary, f.Title), "", tech, "", rem,
	} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	description := strings.Join(parts, "\n")
	issueType := "Task"
	if cfg.IssueType != nil && *cfg.IssueType != "" {
		issueType = *cfg.IssueType
	}
	body, _ := json.Marshal(map[string]any{"fields": map[string]any{
		"project": map[string]any{"key": *cfg.ProjectKey},
		"summary": sliceUTF16(f.Identifier+": "+f.Title, 255),
		"description": map[string]any{"type": "doc", "version": 1, "content": []any{
			map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": sliceUTF16(description, 30_000)}}},
		}},
		"issuetype": map[string]any{"name": issueType},
	}})
	endpoint := cfg.BaseURL + "/rest/api/3/issue"
	if _, err := outbound.AssertPublicHTTPURL(ctx, endpoint, outbound.Options{}); err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Email+":"+cfg.APIToken)))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	res, err := outbound.Client(outbound.Options{}, 15*time.Second).Do(req)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		detail := ""
		if len(raw) > 0 {
			detail = ": " + sliceUTF16(string(raw), 200)
		}
		return "", "", fmt.Errorf("Jira create issue failed (HTTP %d)%s", res.StatusCode, detail)
	}
	var created struct {
		Key string `json:"key"`
		ID  string `json:"id"`
	}
	_ = json.Unmarshal(raw, &created)
	if created.Key == "" {
		return "", "", errors.New("Jira did not return an issue key")
	}
	return created.Key, created.ID, nil
}

// recordJiraIssue stores the key and audit row (tenant scope).
func (s *Service) recordJiraIssue(ctx context.Context, a Actor, f jiraFinding, key string) error {
	if _, err := s.q(ctx).Exec(ctx, `update findings set source_provenance = coalesce(source_provenance, '{}'::jsonb) || jsonb_build_object('jiraKey', $1::text),
updated_at = now() where id = $2 and organisation_id = $3`, key, f.ID, a.OrganisationID); err != nil {
		return err
	}
	return s.D.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "integration.jira.issue_created",
		TargetType: "finding", TargetID: f.ID, Metadata: map[string]any{"jiraKey": key},
	})
}
