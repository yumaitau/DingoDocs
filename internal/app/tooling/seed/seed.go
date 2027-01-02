// Package seed ports src/db/seeds/index.ts (demo/dev data) and the two
// libraries it installs (src/db/seeds/finding-library.ts and
// runbook-library.ts). The library contents and the seeded report template
// definition (professionalPentestTemplate with Dingo Security branding) are
// embedded from data/*.json, dumped from the TS sources by
// data/dump-seed-data.ts so the rows are identical.
package seed

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
)

// Fixed demo ids (src/db/seeds/index.ts `ids`).
const (
	UserID            = "0197f30f-122c-7000-8000-000000000001"
	OrganisationID    = "0197f30f-122c-7000-8000-000000000002"
	ClientID          = "0197f30f-122c-7000-8000-000000000003"
	EngagementID      = "0197f30f-122c-7000-8000-000000000004"
	ScopeID           = "0197f30f-122c-7000-8000-000000000005"
	ScopeItemID       = "0197f30f-122c-7000-8000-000000000006"
	AssetID           = "0197f30f-122c-7000-8000-000000000007"
	FindingTemplateID = "0197f30f-122c-7000-8000-000000000008"
	FindingID         = "0197f30f-122c-7000-8000-000000000009"
	ReportTemplateID  = "0197f30f-122c-7000-8000-000000000010"
	ReportID          = "0197f30f-122c-7000-8000-000000000011"
	ReportVersionID   = "0197f30f-122c-7000-8000-000000000013"
	TaskID            = "0197f30f-122c-7000-8000-000000000012"

	AdminEmail    = "admin@dingodocs.local"
	AdminPassword = "DingoDocs-Demo-2026!"
)

// Done is the final line the TS seed printed.
const Done = "Seeded DingoDocs demo data. Sign in with admin@dingodocs.local / DingoDocs-Demo-2026!"

// ErrProduction mirrors the TS refusal.
var ErrProduction = errors.New("Refusing to seed demo data in production")

var (
	//go:embed data/finding-library.json
	findingLibraryJSON []byte
	//go:embed data/runbook-library.json
	runbookLibraryJSON []byte
	//go:embed data/report-template.json
	reportTemplateJSON []byte
)

// Mapping is FrameworkMapping.
type Mapping struct {
	Framework string `json:"framework"`
	Reference string `json:"reference"`
	Title     string `json:"title,omitempty"`
}

// FindingTemplate is FindingLibraryTemplate.
type FindingTemplate struct {
	StableKey            string    `json:"stableKey"`
	Title                string    `json:"title"`
	Severity             string    `json:"severity"`
	Summary              string    `json:"summary"`
	TechnicalDescription string    `json:"technicalDescription"`
	Remediation          string    `json:"remediation"`
	Tags                 []string  `json:"tags"`
	Mappings             []Mapping `json:"mappings"`
	AssessmentTypes      []string  `json:"assessmentTypes"`
	References           []string  `json:"references"`
}

// RunbookStep is RunbookLibraryStep.
type RunbookStep struct {
	Title            string  `json:"title"`
	Procedure        string  `json:"procedure"`
	Objective        *string `json:"objective"`
	ExpectedEvidence *string `json:"expectedEvidence"`
	Required         *bool   `json:"required"`
}

// RunbookTemplate is RunbookLibraryTemplate.
type RunbookTemplate struct {
	Name            string        `json:"name"`
	Description     string        `json:"description"`
	AssessmentTypes []string      `json:"assessmentTypes"`
	Tags            []string      `json:"tags"`
	Steps           []RunbookStep `json:"steps"`
}

// FindingLibrary is FINDING_LIBRARY.
func FindingLibrary() []FindingTemplate {
	var out []FindingTemplate
	if err := json.Unmarshal(findingLibraryJSON, &out); err != nil {
		panic(err)
	}
	return out
}

// RunbookLibrary is RUNBOOK_LIBRARY.
func RunbookLibrary() []RunbookTemplate {
	var out []RunbookTemplate
	if err := json.Unmarshal(runbookLibraryJSON, &out); err != nil {
		panic(err)
	}
	return out
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// SeedFindingLibrary mirrors seedFindingLibrary(tx, organisationId): inserts
// library templates whose stable key the organisation does not have yet, in
// chunks of 40. Returns (inserted, skipped).
func SeedFindingLibrary(ctx context.Context, q db.Querier, organisationID string) (int, int, error) {
	library := FindingLibrary()
	rows, err := q.Query(ctx, `select stable_key from finding_templates where organisation_id = $1`, organisationID)
	if err != nil {
		return 0, 0, err
	}
	present := map[string]bool{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			rows.Close()
			return 0, 0, err
		}
		present[key] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	var missing []FindingTemplate
	for _, item := range library {
		if !present[item.StableKey] {
			missing = append(missing, item)
		}
	}
	if len(missing) == 0 {
		return 0, len(library), nil
	}
	const chunkSize = 40
	for i := 0; i < len(missing); i += chunkSize {
		chunk := missing[i:min(i+chunkSize, len(missing))]
		var args db.Args
		values := make([]string, len(chunk))
		for j, item := range chunk {
			mappings, err := json.Marshal(item.Mappings)
			if err != nil {
				return 0, 0, err
			}
			values[j] = fmt.Sprintf("(%s, %s, 1, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, 'approved')",
				args.Add(organisationID), args.Add(item.StableKey), args.Add(item.Title), args.Add(item.Summary),
				args.Add(item.TechnicalDescription), args.Add(item.Severity), args.Add(item.Remediation),
				args.Add(orEmpty(item.Tags)), args.Add(string(mappings)), args.Add(orEmpty(item.AssessmentTypes)),
				args.Add(orEmpty(item.References)))
		}
		if _, err := q.Exec(ctx, `insert into finding_templates (organisation_id, stable_key, version, title, summary,
  technical_description, severity, remediation, tags, mappings, assessment_types, "references", review_status)
values `+strings.Join(values, ", "), args.Values()...); err != nil {
			return 0, 0, err
		}
	}
	return len(missing), len(library) - len(missing), nil
}

// SeedRunbookLibrary mirrors seedRunbookLibrary(tx, organisationId,
// createdBy): one published template per library entry unless a
// template with the same name already exists (including archived ones).
// Returns (inserted, total).
func SeedRunbookLibrary(ctx context.Context, q db.Querier, organisationID, createdBy string) (int, int, error) {
	library := RunbookLibrary()
	inserted := 0
	for _, item := range library {
		var existing string
		err := q.QueryRow(ctx, `select id from runbook_templates
where organisation_id = $1 and name = $2 limit 1`, organisationID, item.Name).Scan(&existing)
		if err == nil {
			continue
		}
		if !db.IsNoRows(err) {
			return 0, 0, err
		}
		var templateID string
		if err := q.QueryRow(ctx, `insert into runbook_templates (organisation_id, name, description, assessment_types, tags, version, status, created_by)
values ($1, $2, $3, $4, $5, 1, 'published', $6) returning id`,
			organisationID, item.Name, item.Description, orEmpty(item.AssessmentTypes), orEmpty(item.Tags), createdBy).Scan(&templateID); err != nil {
			return 0, 0, fmt.Errorf("Unable to seed runbook %s: %w", item.Name, err)
		}
		var args db.Args
		values := make([]string, len(item.Steps))
		for i, step := range item.Steps {
			required := true
			if step.Required != nil {
				required = *step.Required
			}
			values[i] = fmt.Sprintf("(%s, %s, %s, %s, %s, %s, %s, %s)",
				args.Add(organisationID), args.Add(templateID), args.Add(i+1), args.Add(step.Title),
				args.Add(step.Objective), args.Add(step.Procedure), args.Add(step.ExpectedEvidence), args.Add(required))
		}
		if _, err := q.Exec(ctx, `insert into runbook_template_steps (organisation_id, template_id, position, title, objective, procedure, expected_evidence, required)
values `+strings.Join(values, ", "), args.Values()...); err != nil {
			return 0, 0, err
		}
		inserted++
	}
	return inserted, len(library), nil
}

// jsNow is new Date() as drizzle sends it (millisecond precision).
func jsNow() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func jsISO(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// Options configures Run.
type Options struct {
	// Production refuses to seed (NODE_ENV=production).
	Production bool
	// HashPassword defaults to session.HashPassword (better-auth format).
	HashPassword func(string) (string, error)
}

// Run mirrors main() in src/db/seeds/index.ts: one owner transaction, every
// insert ON CONFLICT DO NOTHING (re-runs keep existing rows, including the
// admin password), and a seed.completed audit event on every run.
func Run(ctx context.Context, database *db.DB, opts Options) error {
	if opts.Production {
		return ErrProduction
	}
	hash := opts.HashPassword
	if hash == nil {
		hash = session.HashPassword
	}
	password, err := hash(AdminPassword)
	if err != nil {
		return err
	}
	// Owner transaction outside any tenant scope, like db.transaction() in
	// the TS seed (it ran without withTenant).
	return database.Tx(ctx, func(ctx context.Context) error {
		q := database.Q(ctx)
		exec := func(sql string, args ...any) error {
			_, err := q.Exec(ctx, sql, args...)
			return err
		}
		steps := []struct {
			sql  string
			args []any
		}{
			{`insert into users (id, name, email, email_verified) values ($1, 'Alex Morgan', $2, true) on conflict do nothing`,
				[]any{UserID, AdminEmail}},
			{`insert into accounts (user_id, provider_id, account_id, password) values ($1, 'credential', $2, $3) on conflict do nothing`,
				[]any{UserID, UserID, password}},
			{`insert into organisations (id, name, slug, security_policy) values ($1, 'Dingo Security', 'dingo-security', '{"mfaMode":"optional"}'::jsonb) on conflict do nothing`,
				[]any{OrganisationID}},
			{`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'organisation_owner', $3) on conflict do nothing`,
				[]any{OrganisationID, UserID, jsNow()}},
			{`insert into clients (id, organisation_id, name, legal_name, industry, security_classification)
values ($1, $2, 'Northstar Systems', 'Northstar Systems Pty Ltd', 'Financial services', 'Confidential') on conflict do nothing`,
				[]any{ClientID, OrganisationID}},
			{`insert into engagements (id, organisation_id, client_id, name, reference, type, status, start_date, end_date, reporting_deadline, health, progress, objectives)
values ($1, $2, $3, 'Northstar customer portal assessment', 'ENG-2026-001', 'Web Application Assessment', 'testing',
  '2026-07-14', '2026-07-25', '2026-08-01', 'on_track', 46,
  'Assess the customer portal and supporting API for exploitable weaknesses before the August release.') on conflict do nothing`,
				[]any{EngagementID, OrganisationID, ClientID}},
			{`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'engagement_manager') on conflict do nothing`,
				[]any{OrganisationID, EngagementID, UserID}},
			{`insert into scope_versions (id, organisation_id, engagement_id, version, status, change_summary, approved_by, approved_at, created_by)
values ($1, $2, $3, 1, 'approved', 'Initial approved scope', $4, $5, $4) on conflict do nothing`,
				[]any{ScopeID, OrganisationID, EngagementID, UserID, jsNow()}},
			{`insert into scope_items (id, organisation_id, engagement_id, scope_version_id, name, type, value, environment, scope_status, approved_methods)
values ($1, $2, $3, $4, 'Customer portal', 'web_application', 'https://portal.northstar.example', 'production', 'in_scope', $5) on conflict do nothing`,
				[]any{ScopeItemID, OrganisationID, EngagementID, ScopeID, []string{"authenticated testing", "automated scanning"}}},
			{`insert into assets (id, organisation_id, engagement_id, name, type, identifier, environment, criticality)
values ($1, $2, $3, 'Customer Portal', 'application', 'portal.northstar.example', 'production', 'high') on conflict do nothing`,
				[]any{AssetID, OrganisationID, EngagementID}},
			{`insert into finding_templates (id, organisation_id, stable_key, version, title, summary, technical_description, severity, remediation, "references", tags, assessment_types, review_status, author_id)
values ($1, $2, 'missing-object-authorisation', 1, 'Missing object-level authorisation',
  'Object identifiers can be modified to access another user''s records.',
  'The application does not consistently verify that the authenticated principal owns the requested object.',
  'high', 'Enforce object-level authorisation on every server-side data access path.',
  $3, $4, $5, 'approved', $6) on conflict do nothing`,
				[]any{FindingTemplateID, OrganisationID, []string{"https://owasp.org/API-Security/"}, []string{"access-control", "api"},
					[]string{"Web Application Assessment", "API Assessment"}, UserID}},
		}
		for _, s := range steps {
			if err := exec(s.sql, s.args...); err != nil {
				return err
			}
		}
		if _, _, err := SeedFindingLibrary(ctx, q, OrganisationID); err != nil {
			return err
		}
		if _, _, err := SeedRunbookLibrary(ctx, q, OrganisationID, UserID); err != nil {
			return err
		}
		if err := exec(`insert into findings (id, organisation_id, engagement_id, template_id, template_version, template_snapshot, identifier, title, status, severity,
  likelihood, impact, cvss_vector, cvss_score, executive_summary, technical_detail, remediation, author_id, reviewer_id)
values ($1, $2, $3, $4, 1, $5::jsonb, 'WEB-001', 'Missing object-level authorisation exposes invoices', 'ready_for_review', 'high',
  'likely', 'major', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N', 7.1,
  'Authenticated users can retrieve invoices belonging to other customer accounts.',
  'Changing the invoice identifier returns records without verifying tenant ownership.',
  'Authorise every invoice lookup against the authenticated account before returning data.', $6, $6) on conflict do nothing`,
			FindingID, OrganisationID, EngagementID, FindingTemplateID, templateSnapshot, UserID); err != nil {
			return err
		}
		if err := exec(`insert into report_templates (id, organisation_id, name, version, definition, created_by)
values ($1, $2, 'Technical Penetration Test Report', 1, $3::jsonb, $4) on conflict do nothing`,
			ReportTemplateID, OrganisationID, string(reportTemplateJSON), UserID); err != nil {
			return err
		}
		if err := exec(`insert into reports (id, organisation_id, client_id, engagement_id, template_id, template_version, title, status, created_by)
values ($1, $2, $3, $4, $5, 1, 'Northstar Customer Portal Assessment', 'internal_review', $6) on conflict do nothing`,
			ReportID, OrganisationID, ClientID, EngagementID, ReportTemplateID, UserID); err != nil {
			return err
		}
		content := strings.Replace(reportVersionContent, "@GENERATED_AT@", jsISO(time.Now()), 1)
		if err := exec(`insert into report_versions (id, organisation_id, report_id, version, status, created_by, content, template_id, template_version)
values ($1, $2, $3, 1, 'internal_review', $4, $5::jsonb, $6, 1) on conflict do nothing`,
			ReportVersionID, OrganisationID, ReportID, UserID, content, ReportTemplateID); err != nil {
			return err
		}
		if err := exec(`insert into tasks (id, organisation_id, engagement_id, finding_id, title, description, status, priority, assignee_id, due_at, created_by)
values ($1, $2, $3, $4, 'Peer review WEB-001', 'Validate reproduction steps and remediation guidance.', 'todo', 'high', $5, '2026-07-16T07:00:00Z', $5) on conflict do nothing`,
			TaskID, OrganisationID, EngagementID, FindingID, UserID); err != nil {
			return err
		}
		return exec(`insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1, $2, 'seed.completed', 'organisation', $3, '{"dataset":"demo"}'::jsonb)`, OrganisationID, UserID, OrganisationID)
	})
}

// templateSnapshot is the findings.template_snapshot of the demo finding.
const templateSnapshot = `{"title":"Missing object-level authorisation","summary":"Object identifiers can be modified to access another user's records.","executiveDescription":null,"technicalDescription":"The application does not consistently verify that the authenticated principal owns the requested object.","businessImpact":null,"technicalImpact":null,"likelihood":null,"severity":"high","riskRationale":null,"remediation":"Enforce object-level authorisation on every server-side data access path.","verificationSteps":null,"references":["https://owasp.org/API-Security/"],"tags":["access-control","api"],"assessmentTypes":["Web Application Assessment","API Assessment"],"mappings":[]}`

// reportVersionContent is report_versions.content of the demo report;
// generatedAt is new Date().toISOString() at seed time.
const reportVersionContent = `{"reportId":"` + ReportID + `","reportVersionId":"` + ReportVersionID + `","version":1,"title":"Northstar Customer Portal Assessment","organisationName":"Dingo Security","clientName":"Northstar Systems","engagementName":"Northstar customer portal assessment","engagementReference":"ENG-2026-001","classification":"Confidential","generatedAt":"@GENERATED_AT@","theme":{"primaryColour":"#174b6b","accentColour":"#d59b2d","bodyFont":"Arial","headingFont":"Arial","bodySize":11,"pageSize":"A4","headerLeft":"Dingo Security","headerRight":"Confidential","footerLeft":"ENG-2026-001","showPageNumbers":true,"watermark":"CONFIDENTIAL"},"sections":[{"definition":{"id":"cover","type":"cover"}},{"definition":{"id":"executive-summary","type":"executive_summary","title":"Executive summary"},"content":"This report presents the outcomes of the Northstar customer portal assessment."},{"definition":{"id":"scope","type":"scope","title":"Assessment scope"}},{"definition":{"id":"findings","type":"findings","title":"Detailed findings"}}],"findings":[{"identifier":"WEB-001","title":"Missing object-level authorisation exposes invoices","severity":"high","status":"ready_for_review","executiveSummary":"Authenticated users can retrieve invoices belonging to other customer accounts.","technicalDetail":"Changing the invoice identifier returns records without verifying tenant ownership.","businessImpact":"Customer invoice data may be disclosed.","remediation":"Authorise every invoice lookup against the authenticated account.","cvssVector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}],"scope":[{"name":"Customer portal","value":"https://portal.northstar.example","status":"in_scope"}],"assets":[{"name":"Customer Portal","type":"application","identifier":"portal.northstar.example","criticality":"high"}],"evidence":[],"severityCounts":{"critical":0,"high":1,"medium":0,"low":0,"informational":0},"signatures":[{"label":"Prepared by","role":"Lead consultant"},{"label":"Approved by","role":"Quality assurance"}]}`
