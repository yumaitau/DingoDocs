package seed

import (
	"context"
	"errors"
	"strings"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
)

// Homelab E2E seed: a Go port of ~/.config/dingodocs-homelab/seed-homelab-e2e.ts.
// It runs against a long-lived (production-mode) deployment, so unlike Run it
// does not refuse production. Instead it is opt-in by explicit credentials and
// only touches the fixed demo ids plus one reviewer id. Re-runs reset both
// identities to a known state (password, no 2FA, not banned, no lockout rows),
// refresh the seeded report's updated_at so it stays first on long-lived
// databases, and keep every other row (ON CONFLICT DO NOTHING), like the TS seed.

// HomelabReviewerID is the E2E reviewer identity.
const HomelabReviewerID = "0197f30f-122c-7000-8000-000000000099"

// HomelabOptions carries the dummy E2E credentials.
type HomelabOptions struct {
	AdminEmail, AdminPassword       string
	ReviewerEmail, ReviewerPassword string
	HashPassword                    func(string) (string, error)
}

// ErrHomelabCredentials is returned when any E2E credential is missing.
var ErrHomelabCredentials = errors.New("E2E_ADMIN_EMAIL, E2E_ADMIN_PASSWORD, E2E_REVIEWER_EMAIL and E2E_REVIEWER_PASSWORD are required")

// Homelab seeds the homelab E2E identities and demo fixtures.
func Homelab(ctx context.Context, database *db.DB, o HomelabOptions) error {
	o.AdminEmail, o.ReviewerEmail = strings.TrimSpace(o.AdminEmail), strings.TrimSpace(o.ReviewerEmail)
	if o.AdminEmail == "" || o.AdminPassword == "" || o.ReviewerEmail == "" || o.ReviewerPassword == "" {
		return ErrHomelabCredentials
	}
	hash := o.HashPassword
	if hash == nil {
		hash = session.HashPassword
	}
	adminHash, err := hash(o.AdminPassword)
	if err != nil {
		return err
	}
	reviewerHash, err := hash(o.ReviewerPassword)
	if err != nil {
		return err
	}
	return database.Tx(ctx, func(ctx context.Context) error {
		q := database.Q(ctx)
		exec := func(sql string, args ...any) error {
			_, err := q.Exec(ctx, sql, args...)
			return err
		}
		identity := func(id, name, email, role, passwordHash string) error {
			if err := exec(`insert into users (id, name, email, email_verified, two_factor_enabled, role)
values ($1, $2, $3, true, false, $4)
on conflict (id) do update set name = excluded.name, email = excluded.email, email_verified = true,
  two_factor_enabled = false, mfa_enrolled_at = null, disabled_at = null, banned = false,
  role = excluded.role, updated_at = now()`, id, name, email, role); err != nil {
				return err
			}
			if err := exec(`delete from two_factor where user_id = $1`, id); err != nil {
				return err
			}
			if err := exec(`delete from login_attempts where identifier = $1`, email); err != nil {
				return err
			}
			return exec(`insert into accounts (user_id, provider_id, account_id, password)
values ($1, 'credential', $2, $3)
on conflict (provider_id, account_id) do update set password = excluded.password, updated_at = now()`, id, id, passwordHash)
		}
		if err := identity(UserID, "E2E Admin", o.AdminEmail, "admin", adminHash); err != nil {
			return err
		}
		if err := identity(HomelabReviewerID, "E2E Reviewer", o.ReviewerEmail, "user", reviewerHash); err != nil {
			return err
		}
		steps := []struct {
			sql  string
			args []any
		}{
			{`insert into organisations (id, name, slug, security_policy) values ($1, 'Dingo Security', 'dingo-security', '{"mfaMode":"optional"}'::jsonb) on conflict do nothing`,
				[]any{OrganisationID}},
			{`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'organisation_owner', now()), ($1, $3, 'reviewer', now()) on conflict do nothing`,
				[]any{OrganisationID, UserID, HomelabReviewerID}},
			{`insert into clients (id, organisation_id, name, legal_name, industry, security_classification)
values ($1, $2, 'Northstar Systems', 'Northstar Systems Pty Ltd', 'Financial services', 'Confidential') on conflict do nothing`,
				[]any{ClientID, OrganisationID}},
			{`insert into engagements (id, organisation_id, client_id, name, reference, type, status, start_date, end_date, reporting_deadline, health, progress, objectives)
values ($1, $2, $3, 'Northstar customer portal assessment', 'ENG-2026-001', 'Web Application Assessment', 'testing',
  '2026-07-14', '2026-07-25', '2026-08-01', 'on_track', 46,
  'Assess the customer portal and supporting API for exploitable weaknesses before the August release.') on conflict do nothing`,
				[]any{EngagementID, OrganisationID, ClientID}},
			{`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'engagement_manager'), ($1, $2, $4, 'reviewer') on conflict do nothing`,
				[]any{OrganisationID, EngagementID, UserID, HomelabReviewerID}},
			{`insert into scope_versions (id, organisation_id, engagement_id, version, status, change_summary, approved_by, approved_at, created_by)
values ($1, $2, $3, 1, 'approved', 'Initial approved scope', $4, now(), $4) on conflict do nothing`,
				[]any{ScopeID, OrganisationID, EngagementID, UserID}},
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
  'Authorise every invoice lookup against the authenticated account before returning data.', $6, $7) on conflict do nothing`,
			FindingID, OrganisationID, EngagementID, FindingTemplateID, templateSnapshot, UserID, HomelabReviewerID); err != nil {
			return err
		}
		if err := exec(`insert into report_templates (id, organisation_id, name, version, definition, created_by)
values ($1, $2, 'Technical Penetration Test Report', 1, $3::jsonb, $4) on conflict do nothing`,
			ReportTemplateID, OrganisationID, string(reportTemplateJSON), UserID); err != nil {
			return err
		}
		if err := exec(`insert into reports (id, organisation_id, client_id, engagement_id, template_id, template_version, title, status, created_by)
values ($1, $2, $3, $4, $5, 1, 'Northstar Customer Portal Assessment', 'internal_review', $6)
on conflict (id) do update set updated_at = now()`,
			ReportID, OrganisationID, ClientID, EngagementID, ReportTemplateID, UserID); err != nil {
			return err
		}
		if err := exec(`insert into report_versions (id, organisation_id, report_id, version, status, created_by, content, template_id, template_version)
values ($1, $2, $3, 1, 'internal_review', $4, $5::jsonb, $6, 1) on conflict do nothing`,
			ReportVersionID, OrganisationID, ReportID, UserID, strings.Replace(reportVersionContent, "@GENERATED_AT@", jsISO(jsNow()), 1), ReportTemplateID); err != nil {
			return err
		}
		if err := exec(`insert into tasks (id, organisation_id, engagement_id, finding_id, title, description, status, priority, assignee_id, due_at, created_by)
values ($1, $2, $3, $4, 'Peer review WEB-001', 'Validate reproduction steps and remediation guidance.', 'todo', 'high', $5, '2026-07-16T07:00:00Z', $5) on conflict do nothing`,
			TaskID, OrganisationID, EngagementID, FindingID, UserID); err != nil {
			return err
		}
		return exec(`insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1, $2, 'seed.homelab_e2e.verified', 'organisation', $3, '{"dataset":"homelab-e2e"}'::jsonb)`, OrganisationID, UserID, OrganisationID)
	})
}
