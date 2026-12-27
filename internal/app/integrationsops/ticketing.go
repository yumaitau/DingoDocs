package integrationsops

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Ports of jira.ts, ado.ts, github-issues.ts and servicenow.ts. Every
// connection is one encrypted integration_connections row per provider.
// Callers run these inside the organisation's tenant scope (the TS
// services used the ambient db, which the action wrappers scoped).

var trailingSlashes = regexp.MustCompile(`/+$`)

func (s *Service) saveConnection(ctx context.Context, organisationID, provider string, config any, enabled bool) error {
	raw, err := marshalJS(config)
	if err != nil {
		return err
	}
	encrypted, err := s.encrypt(string(raw))
	if err != nil {
		return err
	}
	_, err = s.D.DB.Q(ctx).Exec(ctx, `insert into integration_connections (organisation_id, provider, configuration_encrypted, enabled)
values ($1, $2, $3, $4)
on conflict (organisation_id, provider) do update set configuration_encrypted = excluded.configuration_encrypted, enabled = excluded.enabled`,
		organisationID, provider, encrypted, enabled)
	return err
}

func (s *Service) loadConnection(ctx context.Context, organisationID, provider, notConfigured string, into any) error {
	if !db.IsUUID(organisationID) {
		return apperr.Domain(notConfigured)
	}
	var encrypted string
	var enabled bool
	err := s.D.DB.Q(ctx).QueryRow(ctx, `select ic.configuration_encrypted, ic.enabled from integration_connections ic
join organisations o on o.id = ic.organisation_id
where ic.organisation_id = $1 and ic.provider = $2 and o.deleted_at is null limit 1`, organisationID, provider).Scan(&encrypted, &enabled)
	if isNoRows(err) || (err == nil && !enabled) {
		return apperr.Domain(notConfigured)
	}
	if err != nil {
		return err
	}
	plaintext, err := s.decrypt(encrypted)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(plaintext), into)
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func boolOr(v *bool, fallback bool) bool {
	if v == nil {
		return fallback
	}
	return *v
}

// ---- Jira ---------------------------------------------------------------

// JiraConfig mirrors jiraConfigSchema.
type JiraConfig struct {
	BaseURL    string `json:"baseUrl"`
	Email      string `json:"email"`
	APIToken   string `json:"apiToken"`
	ProjectKey string `json:"projectKey,omitempty"`
	IssueType  string `json:"issueType,omitempty"`
}

// parseJiraConfig mirrors jiraConfigSchema.parse(raw): raw is the decoded
// JSON object, so a stored `"projectKey": null` fails like zod does
// (.optional() accepts only undefined) instead of reading as absent.
func parseJiraConfig(raw map[string]any) (JiraConfig, error) {
	var v validator
	var c JiraConfig
	get := func(k string) (any, bool) { x, ok := raw[k]; return x, ok }
	x, ok := get("baseUrl")
	c.BaseURL, _ = v.str([]any{"baseUrl"}, x, ok, strRule{format: "url", max: 2048})
	x, ok = get("email")
	c.Email, _ = v.str([]any{"email"}, x, ok, strRule{format: "email", max: 320})
	x, ok = get("apiToken")
	c.APIToken, _ = v.str([]any{"apiToken"}, x, ok, strRule{min: 8, max: 4096})
	if x, ok := get("projectKey"); ok {
		c.ProjectKey, _ = v.str([]any{"projectKey"}, x, true, strRule{trim: true, min: 1, max: 32})
	}
	if x, ok := get("issueType"); ok {
		c.IssueType, _ = v.str([]any{"issueType"}, x, true, strRule{trim: true, min: 1, max: 64})
	}
	if err := v.err(); err != nil {
		return c, err
	}
	if strings.ContainsAny(c.Email, "\r\n\x00:") || strings.ContainsAny(c.APIToken, "\r\n\x00") {
		return c, apperr.Domain("Jira credentials must not contain control characters")
	}
	return c, nil
}

// jiraInput is the object saveJiraConnection passed to the schema
// (undefined optional fields are left out).
func jiraInput(c JiraConfig) map[string]any {
	m := map[string]any{"baseUrl": c.BaseURL, "email": c.Email, "apiToken": c.APIToken}
	if c.ProjectKey != "" {
		m["projectKey"] = c.ProjectKey
	}
	if c.IssueType != "" {
		m["issueType"] = c.IssueType
	}
	return m
}

// SaveJiraConnection mirrors saveJiraConnection.
func (s *Service) SaveJiraConnection(ctx context.Context, a authz.Actor, in JiraConfig, enabled *bool) error {
	in.BaseURL = trailingSlashes.ReplaceAllString(in.BaseURL, "")
	config, err := parseJiraConfig(jiraInput(in))
	if err != nil {
		return err
	}
	if _, err := assertPublicURL(ctx, config.BaseURL, s.strictOutbound()); err != nil {
		return domainURLError(err)
	}
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		if err := s.saveConnection(ctx, a.OrganisationID, "jira", config, boolOr(enabled, true)); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.jira.saved", "integration_connection", a.OrganisationID,
			map[string]any{"provider": "jira", "baseUrl": config.BaseURL})
	})
}

func (s *Service) loadJira(ctx context.Context, organisationID string) (JiraConfig, error) {
	var raw map[string]any
	if err := s.loadConnection(ctx, organisationID, "jira", "Jira integration is not configured", &raw); err != nil {
		return JiraConfig{}, err
	}
	return parseJiraConfig(raw)
}

// JiraTestResult mirrors testJiraConnection's result.
type JiraTestResult struct {
	OK           bool    `json:"ok"`
	DisplayName  *string `json:"displayName,omitempty"`
	EmailAddress *string `json:"emailAddress,omitempty"`
}

// TestJiraConnection mirrors testJiraConnection. Loads config in a tenant
// scope and calls Jira outside it.
func (s *Service) TestJiraConnection(ctx context.Context, a authz.Actor) (JiraTestResult, error) {
	if !db.IsUUID(a.OrganisationID) {
		return JiraTestResult{}, apperr.Domain("Jira integration is not configured")
	}
	var config JiraConfig
	if err := s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) (err error) {
		config, err = s.loadJira(ctx, a.OrganisationID)
		return err
	}); err != nil {
		return JiraTestResult{}, err
	}
	baseURL := trailingSlashes.ReplaceAllString(config.BaseURL, "")
	r, err := s.fetch(ctx, http.MethodGet, baseURL+"/rest/api/3/myself", map[string]string{
		"authorization": basicAuth(config.Email, config.APIToken), "accept": "application/json",
	}, nil, 10*time.Second, s.strictOutbound())
	if err != nil {
		return JiraTestResult{}, domainURLError(err)
	}
	if !ok2xx(r.Status) {
		return JiraTestResult{}, apperr.Domain(fmt.Sprintf("Jira connection test failed (HTTP %d)", r.Status))
	}
	var body struct {
		DisplayName  *string `json:"displayName"`
		EmailAddress *string `json:"emailAddress"`
	}
	if err := responseJSON(r.Body, &body); err != nil {
		return JiraTestResult{}, err
	}
	return JiraTestResult{OK: true, DisplayName: body.DisplayName, EmailAddress: body.EmailAddress}, nil
}

// JiraPushResult mirrors pushFindingToJira's result.
type JiraPushResult struct {
	JiraKey string `json:"jiraKey"`
	JiraID  string `json:"jiraId,omitempty"`
}

// PushFindingToJira mirrors pushFindingToJira.
func (s *Service) PushFindingToJira(ctx context.Context, a authz.Actor, findingID string) (JiraPushResult, error) {
	if !db.IsUUID(findingID) || !db.IsUUID(a.OrganisationID) || (a.UserID != "" && !db.IsUUID(a.UserID)) {
		return JiraPushResult{}, apperr.Domain("Finding was not found")
	}
	var config JiraConfig
	var f struct {
		ID, Title, Identifier, Severity, Status   string
		ExecutiveSummary, TechnicalDetail, Remedy *string
		Provenance                                json.RawMessage
		EngagementStatus                          string
		ArchivedAt                                *time.Time
		ClientPreferences                         json.RawMessage
	}
	err := s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		var err error
		if config, err = s.loadJira(ctx, a.OrganisationID); err != nil {
			return err
		}
		var args db.Args
		where := db.And(
			"f.id = "+args.Add(findingID),
			"f.organisation_id = "+args.Add(a.OrganisationID),
			"f.deleted_at is null",
			"e.deleted_at is null",
			"c.deleted_at is null",
			authz.EngagementVisibility(a, "f.engagement_id", &args),
		)
		err = s.D.DB.Q(ctx).QueryRow(ctx, `select f.id::text, f.title, f.identifier, f.severity, f.status, f.executive_summary, f.technical_detail, f.remediation, f.source_provenance, e.status::text, e.archived_at, coalesce(c.report_preferences, 'null'::jsonb)
from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` limit 1`, args.Values()...).Scan(
			&f.ID, &f.Title, &f.Identifier, &f.Severity, &f.Status, &f.ExecutiveSummary, &f.TechnicalDetail, &f.Remedy, &f.Provenance, &f.EngagementStatus, &f.ArchivedAt, &f.ClientPreferences)
		if isNoRows(err) {
			return apperr.Domain("Finding was not found")
		}
		if err != nil {
			return err
		}
		if f.ArchivedAt != nil || f.EngagementStatus == "archived" || f.EngagementStatus == "cancelled" {
			return apperr.Conflict("Archived engagements cannot be modified")
		}
		return nil
	})
	if err != nil {
		return JiraPushResult{}, err
	}
	if config.ProjectKey == "" {
		return JiraPushResult{}, apperr.Domain("Jira projectKey is required to create issues")
	}
	var prefs map[string]any
	_ = json.Unmarshal(f.ClientPreferences, &prefs)
	title := redactPromptText(f.Title, prefs)
	summary := redactPromptText(strings.TrimSpace(deref(f.ExecutiveSummary)), prefs)
	if summary == "" {
		summary = title
	}
	technicalDetail := redactPromptText(strings.TrimSpace(deref(f.TechnicalDetail)), prefs)
	parts := []string{
		"DingoDocs finding " + f.Identifier, "Severity: " + f.Severity, "Status: " + f.Status, "",
		summary, "", technicalDetail, "",
	}
	if f.Remedy != nil && *f.Remedy != "" {
		parts = append(parts, "Remediation:\n"+redactPromptText(*f.Remedy, prefs))
	} else {
		parts = append(parts, "")
	}
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	description := strings.Join(kept, "\n")
	issueType := config.IssueType
	if issueType == "" {
		issueType = "Task"
	}
	payload, _ := marshalJS(map[string]any{"fields": map[string]any{
		"project": map[string]any{"key": config.ProjectKey},
		"summary": truncateRunes(f.Identifier+": "+title, 255),
		"description": map[string]any{"type": "doc", "version": 1, "content": []any{map[string]any{
			"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": truncateRunes(description, 30000)}},
		}}},
		"issuetype": map[string]any{"name": issueType},
	}})
	baseURL := trailingSlashes.ReplaceAllString(config.BaseURL, "")
	r, err := s.fetch(ctx, http.MethodPost, baseURL+"/rest/api/3/issue", map[string]string{
		"authorization": basicAuth(config.Email, config.APIToken), "accept": "application/json", "content-type": "application/json",
	}, bytes.NewReader(payload), 15*time.Second, s.strictOutbound())
	if err != nil {
		return JiraPushResult{}, domainURLError(err)
	}
	if !ok2xx(r.Status) {
		detail := ""
		if len(r.Body) > 0 {
			detail = ": " + truncateRunes(string(r.Body), 200)
		}
		return JiraPushResult{}, apperr.Domain(fmt.Sprintf("Jira create issue failed (HTTP %d)%s", r.Status, detail))
	}
	var created struct {
		Key string `json:"key"`
		ID  string `json:"id"`
	}
	if err := responseJSON(r.Body, &created); err != nil {
		return JiraPushResult{}, err
	}
	if created.Key == "" {
		return JiraPushResult{}, apperr.Domain("Jira did not return an issue key")
	}
	unlinked := false
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		tag, err := s.D.DB.Q(ctx).Exec(ctx, `update findings
set source_provenance = case when jsonb_typeof(source_provenance) = 'object' then source_provenance else '{}'::jsonb end || jsonb_build_object('jiraKey', $3::text),
    updated_at = now()
where id = $1 and organisation_id = $2 and deleted_at is null
  and exists (
    select 1 from engagements e
    join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
    where e.id = findings.engagement_id and e.organisation_id = findings.organisation_id
      and e.deleted_at is null and c.deleted_at is null
      and e.archived_at is null and e.status not in ('archived', 'cancelled')
  )`, f.ID, a.OrganisationID, created.Key)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			// The remote issue already exists, so record it instead of losing the key.
			unlinked = true
			return s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.jira.issue_unlinked", "finding", f.ID, map[string]any{"jiraKey": created.Key})
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.jira.issue_created", "finding", f.ID, map[string]any{"jiraKey": created.Key})
	})
	if err != nil {
		return JiraPushResult{}, err
	}
	if unlinked {
		return JiraPushResult{}, apperr.Conflict("Jira issue " + created.Key + " was created but could not be linked because the finding or engagement is no longer editable")
	}
	return JiraPushResult{JiraKey: created.Key, JiraID: created.ID}, nil
}

var jiraStatusAliases = map[string]string{
	"draft": "draft", "in progress": "in_progress", "in_progress": "in_progress",
	"ready for review": "ready_for_review", "ready_for_review": "ready_for_review",
	"changes requested": "changes_requested", "changes_requested": "changes_requested",
	"peer reviewed": "peer_reviewed", "peer_reviewed": "peer_reviewed",
	"qa approved": "qa_approved", "qa_approved": "qa_approved", "published": "published",
	"remediation in progress": "remediation_in_progress", "remediation_in_progress": "remediation_in_progress",
	"ready for retest": "ready_for_retest", "ready_for_retest": "ready_for_retest",
	"retested": "retested", "resolved": "resolved", "done": "resolved",
	"risk accepted": "risk_accepted", "risk_accepted": "risk_accepted", "closed": "closed", "close": "closed",
}

var whitespaceRun = regexp.MustCompile(`\s+`)

// MapJiraStatus mirrors the statusAliases lookup.
func MapJiraStatus(remote string) (string, bool) {
	lower := strings.ToLower(remote)
	if v, ok := jiraStatusAliases[lower]; ok {
		return v, true
	}
	v, ok := jiraStatusAliases[whitespaceRun.ReplaceAllString(lower, "_")]
	return v, ok
}

// JiraPullResult mirrors pullJiraStatus's result.
type JiraPullResult struct {
	JiraKey      string  `json:"jiraKey"`
	RemoteStatus string  `json:"remoteStatus"`
	Mapped       *string `json:"mapped"`
	Transitioned bool    `json:"transitioned"`
}

// PullJiraStatus mirrors pullJiraStatus; transitions go through the
// findings port (transitionFinding emits the finding events).
func (s *Service) PullJiraStatus(ctx context.Context, a authz.Actor, findingID string) (JiraPullResult, error) {
	if !db.IsUUID(findingID) || !db.IsUUID(a.OrganisationID) || (a.UserID != "" && !db.IsUUID(a.UserID)) {
		return JiraPullResult{}, apperr.Domain("Finding was not found")
	}
	var config JiraConfig
	var status, engStatus string
	var archivedAt *time.Time
	var provenance json.RawMessage
	err := s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		var err error
		if config, err = s.loadJira(ctx, a.OrganisationID); err != nil {
			return err
		}
		var args db.Args
		where := db.And(
			"f.id = "+args.Add(findingID),
			"f.organisation_id = "+args.Add(a.OrganisationID),
			"f.deleted_at is null",
			"e.deleted_at is null",
			"c.deleted_at is null",
			authz.EngagementVisibility(a, "f.engagement_id", &args),
		)
		err = s.D.DB.Q(ctx).QueryRow(ctx, `select f.status, f.source_provenance, e.status::text, e.archived_at
from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` limit 1`, args.Values()...).Scan(&status, &provenance, &engStatus, &archivedAt)
		if isNoRows(err) {
			return apperr.Domain("Finding was not found")
		}
		if err != nil {
			return err
		}
		if archivedAt != nil || engStatus == "archived" || engStatus == "cancelled" {
			return apperr.Conflict("Archived engagements cannot be modified")
		}
		return nil
	})
	if err != nil {
		return JiraPullResult{}, err
	}
	var prov map[string]any
	_ = json.Unmarshal(provenance, &prov)
	jiraKey, _ := prov["jiraKey"].(string)
	if jiraKey == "" {
		return JiraPullResult{}, apperr.Domain("Finding has no jiraKey in sourceProvenance")
	}
	baseURL := trailingSlashes.ReplaceAllString(config.BaseURL, "")
	r, err := s.fetch(ctx, http.MethodGet, baseURL+"/rest/api/3/issue/"+encodeURIComponent(jiraKey)+"?fields=status", map[string]string{
		"authorization": basicAuth(config.Email, config.APIToken), "accept": "application/json",
	}, nil, 10*time.Second, s.strictOutbound())
	if err != nil {
		return JiraPullResult{}, domainURLError(err)
	}
	if !ok2xx(r.Status) {
		return JiraPullResult{}, apperr.Domain(fmt.Sprintf("Jira get issue failed (HTTP %d)", r.Status))
	}
	var body struct {
		Fields struct {
			Status struct {
				Name string `json:"name"`
			} `json:"status"`
		} `json:"fields"`
	}
	if err := responseJSON(r.Body, &body); err != nil {
		return JiraPullResult{}, err
	}
	remote := strings.TrimSpace(body.Fields.Status.Name)
	if remote == "" {
		return JiraPullResult{}, apperr.Domain("Jira issue status was missing")
	}
	mapped, ok := MapJiraStatus(remote)
	if !ok {
		return JiraPullResult{JiraKey: jiraKey, RemoteStatus: remote}, nil
	}
	if mapped == status {
		return JiraPullResult{JiraKey: jiraKey, RemoteStatus: remote, Mapped: &mapped}, nil
	}
	findings := s.D.Services.Findings()
	if findings == nil {
		return JiraPullResult{}, apperr.ServerFault("Findings service is not available")
	}
	if err := findings.Transition(ctx, a, findingID, mapped, fmt.Sprintf(`Synced from Jira %s status "%s"`, jiraKey, remote)); err != nil {
		return JiraPullResult{}, err
	}
	return JiraPullResult{JiraKey: jiraKey, RemoteStatus: remote, Mapped: &mapped, Transitioned: true}, nil
}

// ---- Azure DevOps ---------------------------------------------------------

// AzureDevOpsConfig mirrors ado.ts configSchema.
type AzureDevOpsConfig struct {
	Organisation string `json:"organisation"`
	Project      string `json:"project"`
	PAT          string `json:"pat"`
	BaseURL      string `json:"baseUrl,omitempty"`
}

func validateADO(c AzureDevOpsConfig) (AzureDevOpsConfig, error) {
	var err error
	if c.Organisation, err = checkString([]any{"organisation"}, c.Organisation, true, strRule{trim: true, min: 1, max: 255}); err != nil {
		return c, err
	}
	if c.Project, err = checkString([]any{"project"}, c.Project, true, strRule{trim: true, min: 1, max: 255}); err != nil {
		return c, err
	}
	if c.PAT, err = checkString([]any{"pat"}, c.PAT, true, strRule{min: 8, max: 4096}); err != nil {
		return c, err
	}
	if strings.ContainsAny(c.PAT, "\r\n\x00") {
		return c, apperr.Domain("Azure DevOps PAT must not contain control characters")
	}
	if c.BaseURL != "" {
		if c.BaseURL, err = checkString([]any{"baseUrl"}, c.BaseURL, true, strRule{format: "url", max: 2048}); err != nil {
			return c, err
		}
	}
	return c, nil
}

// SaveAzureDevOpsConnection mirrors saveAzureDevOpsConnection.
func (s *Service) SaveAzureDevOpsConnection(ctx context.Context, a authz.Actor, in AzureDevOpsConfig, enabled *bool) error {
	if in.BaseURL != "" {
		in.BaseURL = trailingSlashes.ReplaceAllString(in.BaseURL, "")
	}
	config, err := validateADO(in)
	if err != nil {
		return err
	}
	if config.BaseURL != "" {
		if _, err := assertPublicURL(ctx, config.BaseURL, s.strictOutbound()); err != nil {
			return domainURLError(err)
		}
	}
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		if err := s.saveConnection(ctx, a.OrganisationID, "azure_devops", config, boolOr(enabled, true)); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.azure_devops.saved", "integration_connection", a.OrganisationID,
			map[string]any{"provider": "azure_devops"})
	})
}

// CreateAzureDevOpsIssue mirrors createAzureDevOpsIssue.
func (s *Service) CreateAzureDevOpsIssue(ctx context.Context, a authz.Actor, title, description string) (map[string]any, error) {
	var config AzureDevOpsConfig
	if err := s.loadConnection(ctx, a.OrganisationID, "azure_devops", "Azure DevOps integration is not configured", &config); err != nil {
		return nil, err
	}
	config, err := validateADO(config)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(title) == "" {
		return nil, apperr.Domain("Issue title is required")
	}
	base := "https://dev.azure.com/" + encodeURIComponent(config.Organisation)
	if config.BaseURL != "" {
		base = trailingSlashes.ReplaceAllString(config.BaseURL, "")
	}
	body, _ := marshalJS([]any{
		map[string]any{"op": "add", "path": "/fields/System.Title", "value": truncateRunes(title, 255)},
		map[string]any{"op": "add", "path": "/fields/System.Description", "value": truncateRunes(description, 30000)},
	})
	r, err := s.fetch(ctx, http.MethodPost, base+"/"+encodeURIComponent(config.Project)+"/_apis/wit/workitems/$Issue?api-version=7.1", map[string]string{
		"authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+config.PAT)),
		"content-type":  "application/json-patch+json", "accept": "application/json",
	}, bytes.NewReader(body), 15*time.Second, s.strictOutbound())
	if err != nil {
		return nil, domainURLError(err)
	}
	if !ok2xx(r.Status) {
		return nil, apperr.Domain(fmt.Sprintf("Azure DevOps create issue failed (HTTP %d)", r.Status))
	}
	var created struct {
		ID  *float64 `json:"id"`
		URL *string  `json:"url"`
	}
	if err := responseJSON(r.Body, &created); err != nil {
		return nil, err
	}
	if err := s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.azure_devops.issue_created", "integration_connection", a.OrganisationID,
		map[string]any{"workItemId": created.ID}); err != nil {
		return nil, err
	}
	return map[string]any{"id": created.ID, "url": created.URL}, nil
}

// ---- GitHub Issues --------------------------------------------------------

// GitHubConfig mirrors github-issues.ts configSchema.
type GitHubConfig struct {
	Owner      string `json:"owner"`
	Repo       string `json:"repo"`
	Token      string `json:"token"`
	APIBaseURL string `json:"apiBaseUrl,omitempty"`
}

func validateGitHub(c GitHubConfig) (GitHubConfig, error) {
	var err error
	if c.Owner, err = checkString([]any{"owner"}, c.Owner, true, strRule{trim: true, min: 1, max: 255}); err != nil {
		return c, err
	}
	if c.Repo, err = checkString([]any{"repo"}, c.Repo, true, strRule{trim: true, min: 1, max: 255}); err != nil {
		return c, err
	}
	if c.Token, err = checkString([]any{"token"}, c.Token, true, strRule{min: 8, max: 4096}); err != nil {
		return c, err
	}
	if strings.ContainsAny(c.Token, "\r\n\x00") {
		return c, apperr.Domain("GitHub token must not contain control characters")
	}
	if c.APIBaseURL != "" {
		if c.APIBaseURL, err = checkString([]any{"apiBaseUrl"}, c.APIBaseURL, true, strRule{format: "url", max: 2048}); err != nil {
			return c, err
		}
	}
	return c, nil
}

// SaveGitHubIssuesConnection mirrors saveGitHubIssuesConnection.
func (s *Service) SaveGitHubIssuesConnection(ctx context.Context, a authz.Actor, in GitHubConfig, enabled *bool) error {
	if in.APIBaseURL != "" {
		in.APIBaseURL = trailingSlashes.ReplaceAllString(in.APIBaseURL, "")
	}
	config, err := validateGitHub(in)
	if err != nil {
		return err
	}
	if config.APIBaseURL != "" {
		if _, err := assertPublicURL(ctx, config.APIBaseURL, s.strictOutbound()); err != nil {
			return domainURLError(err)
		}
	}
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		if err := s.saveConnection(ctx, a.OrganisationID, "github", config, boolOr(enabled, true)); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.github.saved", "integration_connection", a.OrganisationID,
			map[string]any{"provider": "github", "owner": config.Owner, "repo": config.Repo})
	})
}

// CreateGitHubIssue mirrors createGitHubIssue.
func (s *Service) CreateGitHubIssue(ctx context.Context, a authz.Actor, title, body string) (map[string]any, error) {
	var config GitHubConfig
	if err := s.loadConnection(ctx, a.OrganisationID, "github", "GitHub issues integration is not configured", &config); err != nil {
		return nil, err
	}
	config, err := validateGitHub(config)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(title) == "" {
		return nil, apperr.Domain("Issue title is required")
	}
	base := "https://api.github.com"
	if config.APIBaseURL != "" {
		base = config.APIBaseURL
	}
	base = trailingSlashes.ReplaceAllString(base, "")
	payload, _ := marshalJS(map[string]any{"title": truncateRunes(title, 256), "body": truncateRunes(body, 65000)})
	r, err := s.fetch(ctx, http.MethodPost, base+"/repos/"+encodeURIComponent(config.Owner)+"/"+encodeURIComponent(config.Repo)+"/issues", map[string]string{
		"authorization": "Bearer " + config.Token, "accept": "application/vnd.github+json",
		"content-type": "application/json", "x-github-api-version": "2022-11-28",
	}, bytes.NewReader(payload), 15*time.Second, s.strictOutbound())
	if err != nil {
		return nil, domainURLError(err)
	}
	if !ok2xx(r.Status) {
		return nil, apperr.Domain(fmt.Sprintf("GitHub create issue failed (HTTP %d)", r.Status))
	}
	var created struct {
		Number  *float64 `json:"number"`
		HTMLURL *string  `json:"html_url"`
		ID      *float64 `json:"id"`
	}
	if err := responseJSON(r.Body, &created); err != nil {
		return nil, err
	}
	if err := s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.github.issue_created", "integration_connection", a.OrganisationID,
		map[string]any{"issueNumber": created.Number, "issueId": created.ID}); err != nil {
		return nil, err
	}
	return map[string]any{"number": created.Number, "url": created.HTMLURL, "id": created.ID}, nil
}

// ---- ServiceNow -----------------------------------------------------------

// ServiceNowConfig mirrors servicenow.ts configSchema.
type ServiceNowConfig struct {
	InstanceURL string `json:"instanceUrl"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Table       string `json:"table"`
}

func validateServiceNow(c ServiceNowConfig) (ServiceNowConfig, error) {
	var err error
	if c.InstanceURL, err = checkString([]any{"instanceUrl"}, c.InstanceURL, true, strRule{format: "url", max: 2048}); err != nil {
		return c, err
	}
	if c.Username, err = checkString([]any{"username"}, c.Username, true, strRule{trim: true, min: 1, max: 255}); err != nil {
		return c, err
	}
	if c.Password, err = checkString([]any{"password"}, c.Password, true, strRule{min: 1, max: 4096}); err != nil {
		return c, err
	}
	if strings.ContainsAny(c.Username, "\r\n\x00:") || strings.ContainsAny(c.Password, "\r\n\x00") {
		return c, apperr.Domain("ServiceNow credentials must not contain control characters")
	}
	if c.Table == "" {
		c.Table = "incident"
	} else if c.Table, err = checkString([]any{"table"}, c.Table, true, strRule{trim: true, min: 1, max: 255}); err != nil {
		return c, err
	}
	return c, nil
}

// SaveServiceNowConnection mirrors saveServiceNowConnection.
func (s *Service) SaveServiceNowConnection(ctx context.Context, a authz.Actor, in ServiceNowConfig, enabled *bool) error {
	in.InstanceURL = trailingSlashes.ReplaceAllString(in.InstanceURL, "")
	config, err := validateServiceNow(in)
	if err != nil {
		return err
	}
	if _, err := assertPublicURL(ctx, config.InstanceURL, s.strictOutbound()); err != nil {
		return domainURLError(err)
	}
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		if err := s.saveConnection(ctx, a.OrganisationID, "servicenow", config, boolOr(enabled, true)); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.servicenow.saved", "integration_connection", a.OrganisationID,
			map[string]any{"provider": "servicenow"})
	})
}

// CreateServiceNowIncident mirrors createServiceNowIncident.
func (s *Service) CreateServiceNowIncident(ctx context.Context, a authz.Actor, shortDescription, description string) (map[string]any, error) {
	var config ServiceNowConfig
	if err := s.loadConnection(ctx, a.OrganisationID, "servicenow", "ServiceNow integration is not configured", &config); err != nil {
		return nil, err
	}
	config, err := validateServiceNow(config)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(shortDescription) == "" {
		return nil, apperr.Domain("Incident short description is required")
	}
	payload, _ := marshalJS(map[string]any{
		"short_description": truncateRunes(shortDescription, 160), "description": truncateRunes(description, 40000),
	})
	instanceURL := trailingSlashes.ReplaceAllString(config.InstanceURL, "")
	r, err := s.fetch(ctx, http.MethodPost, instanceURL+"/api/now/table/"+encodeURIComponent(config.Table), map[string]string{
		"authorization": basicAuth(config.Username, config.Password), "accept": "application/json", "content-type": "application/json",
	}, bytes.NewReader(payload), 15*time.Second, s.strictOutbound())
	if err != nil {
		return nil, domainURLError(err)
	}
	if !ok2xx(r.Status) {
		return nil, apperr.Domain(fmt.Sprintf("ServiceNow create failed (HTTP %d)", r.Status))
	}
	var created struct {
		Result struct {
			SysID  *string `json:"sys_id"`
			Number *string `json:"number"`
		} `json:"result"`
	}
	if err := responseJSON(r.Body, &created); err != nil {
		return nil, err
	}
	if err := s.auditRaw(ctx, a.OrganisationID, a.UserID, "integration.servicenow.issue_created", "integration_connection", a.OrganisationID,
		map[string]any{"sysId": created.Result.SysID, "number": created.Result.Number}); err != nil {
		return nil, err
	}
	return map[string]any{"sysId": created.Result.SysID, "number": created.Result.Number}, nil
}
