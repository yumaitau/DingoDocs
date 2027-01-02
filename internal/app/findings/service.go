package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

// Ports src/server/services/findings.ts, finding-schedule.ts and
// retest-api.ts. Every function reads/writes through s.d.DB.Q(ctx), so the
// caller decides the tenant scope (Auth.RunInOrganisation) exactly like the
// TS routes did with runInOrganisation; db.transaction becomes s.d.DB.Tx
// (a savepoint inside a scope).

// Service implements the findings domain logic.
type Service struct {
	d *app.Deps
	// HTTPClient overrides outbound clients (intel, LanguageTool; tests).
	HTTPClient *http.Client
	// OutboundLookup overrides DNS for the outbound URL checks (tests).
	OutboundLookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewService builds the service.
func NewService(d *app.Deps) *Service { return &Service{d: d} }

// Actor mirrors FindingActor (+ optional ServiceAccountID for API keys).
type Actor struct{ OrganisationID, UserID, ServiceAccountID string }

// ScopeError mirrors FindingScopeError: a record named in the request is not
// available to the caller. It is a Domain error (422 with its message).
func ScopeError(message string) *apperr.Error {
	if message == "" {
		message = "Finding record is not available in the active organisation"
	}
	e := apperr.Domain(message)
	e.Name = "FindingScopeError"
	return e
}

func errDuplicateIdentifier() error {
	return apperr.Conflict("A finding with this identifier already exists on the engagement, or was removed from it. Use another identifier.")
}

// IsScopeError reports a FindingScopeError.
func IsScopeError(err error) bool {
	e, ok := apperr.As(err)
	return ok && e.Name == "FindingScopeError"
}

func fail(message string) error { return apperr.Domain(message) }

// invalidUUIDError stands in for the Postgres error TS hit when a non-UUID
// reached a uuid column (22P02 "invalid input syntax for type uuid"). It
// carries a SQLSTATE so it is a database error everywhere: /api/v1 -> 500
// internal_error, actions -> the userFacingError fallback, exactly like TS.
type invalidUUIDError struct{}

func (invalidUUIDError) Error() string    { return "invalid input syntax for type uuid" }
func (invalidUUIDError) SQLState() string { return "22P02" }

var errInvalidUUID error = invalidUUIDError{}

// ---- audit (direct inserts, as the TS services did: no redaction, no
// request metadata) ------------------------------------------------------

type auditRow struct {
	Action, TargetType, TargetID string
	Metadata                     any
	Previous, Next               any
}

func (s *Service) auditLogger() *audit.Logger {
	if s.d.Audit != nil {
		return s.d.Audit
	}
	return &audit.Logger{DB: s.d.DB}
}

func (s *Service) audit(ctx context.Context, a Actor, row auditRow) error {
	return s.auditLogger().Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: a.OrganisationID,
		ActorID:        a.UserID,
		Action:         row.Action,
		TargetType:     row.TargetType,
		TargetID:       row.TargetID,
		Metadata:       audit.MetadataMap(row.Metadata),
		PreviousValues: audit.MetadataMap(row.Previous),
		NewValues:      audit.MetadataMap(row.Next),
	})
}

// ---- loaders ---------------------------------------------------------------

func (s *Service) requireTemplate(ctx context.Context, org, id string) (Template, error) {
	if !db.IsUUID(id) {
		return Template{}, errInvalidUUID
	}
	t, err := scanTemplate(s.d.DB.Q(ctx).QueryRow(ctx, `select `+templateColumns("")+` from finding_templates
where id = $1 and organisation_id = $2 limit 1`, id, org))
	if db.IsNoRows(err) {
		return t, ScopeError("")
	}
	return t, err
}

func (s *Service) requireFinding(ctx context.Context, org, id string) (Finding, error) {
	if !db.IsUUID(id) {
		return Finding{}, errInvalidUUID
	}
	f, err := scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `select `+findingColumns("f")+` from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, id, org))
	if db.IsNoRows(err) {
		return f, ScopeError("")
	}
	return f, err
}

type engagementRef struct {
	ID, ClientID, Status string
	ArchivedAt           *time.Time
}

// requireEngagement loads an engagement for a write; archived or cancelled
// ones are rejected (assertEngagementWritable).
func (s *Service) requireEngagement(ctx context.Context, org, id string) (engagementRef, error) {
	var e engagementRef
	if !db.IsUUID(id) {
		return e, errInvalidUUID
	}
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select e.id, e.client_id, e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, id, org).Scan(&e.ID, &e.ClientID, &e.Status, &e.ArchivedAt)
	if db.IsNoRows(err) {
		return e, ScopeError("")
	}
	if err != nil {
		return e, err
	}
	if e.ArchivedAt != nil || e.Status == "archived" || e.Status == "cancelled" {
		return e, apperr.EngagementReadOnly()
	}
	return e, nil
}

func uniqueStrings(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func allUUIDs(ids []string) bool {
	for _, id := range ids {
		if !db.IsUUID(id) {
			return false
		}
	}
	return true
}

func (s *Service) requireAssets(ctx context.Context, org, engagementID string, assetIDs []string) ([]string, error) {
	ids := uniqueStrings(assetIDs)
	if len(ids) == 0 {
		return nil, nil
	}
	if !allUUIDs(ids) {
		return nil, errInvalidUUID
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select id from assets
where organisation_id = $1 and engagement_id = $2 and id = any($3::uuid[]) and deleted_at is null`, org, engagementID, ids)
	if err != nil {
		return nil, err
	}
	var found []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		found = append(found, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(found) != len(ids) {
		return nil, ScopeError("")
	}
	return found, nil
}

func findingSnapshot(f Finding) json.RawMessage {
	b, _ := json.Marshal(f)
	return b
}

func (s *Service) snapshotCurrent(ctx context.Context, a Actor, f Finding, changeSummary string) error {
	_, err := s.d.DB.Q(ctx).Exec(ctx, `insert into finding_versions
(organisation_id, finding_id, version, snapshot, changed_by, change_summary)
values ($1, $2, $3, $4, $5, $6) on conflict do nothing`, a.OrganisationID, f.ID, f.Version, findingSnapshot(f), a.UserID, changeSummary)
	return err
}

// ---- schedule (finding-schedule.ts) ----------------------------------------

// ScheduleDefaults mirrors findingScheduleDefaults.
func (s *Service) ScheduleDefaults(ctx context.Context, org, clientID, severity string, dueAt *time.Time) (*time.Time, *time.Time, error) {
	q := s.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `select severity, days, client_id from sla_policies where organisation_id = $1 order by id asc`, org)
	if err != nil {
		return nil, nil, err
	}
	var policies []SlaPolicy
	for rows.Next() {
		var p SlaPolicy
		var client *string
		if err := rows.Scan(&p.Severity, &p.Days, &client); err != nil {
			rows.Close()
			return nil, nil, err
		}
		p.ClientID = deref(client)
		policies = append(policies, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var retention json.RawMessage
	if err := q.QueryRow(ctx, `select retention_policy from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, clientID, org).Scan(&retention); err != nil && !db.IsNoRows(err) {
		return nil, nil, err
	}
	var policy map[string]any
	_ = json.Unmarshal(retention, &policy)
	if dueAt == nil {
		dueAt = DueAtFromSla(severity, clientID, policies, time.Now())
	}
	var retainUntil *time.Time
	if days, ok := positiveDays(policy["findingDays"]); ok {
		t := time.Now().Add(time.Duration(days) * 24 * time.Hour)
		retainUntil = &t
	}
	return dueAt, retainUntil, nil
}

// ---- templates ---------------------------------------------------------------

// TemplateInput mirrors FindingTemplateInput. Pointer/nil = absent.
type TemplateInput struct {
	StableKey            *string
	Title                *string
	Summary              *string
	ExecutiveDescription *string
	TechnicalDescription *string
	BusinessImpact       *string
	TechnicalImpact      *string
	Likelihood           *string
	Severity             *string
	RiskRationale        *string
	Remediation          *string
	VerificationSteps    *string
	References           *[]string
	Tags                 *[]string
	AssessmentTypes      *[]string
	Mappings             *[]Mapping
}

type normalisedTemplate struct {
	title, summary, technicalDescription, severity, remediation       string
	executiveDescription, businessImpact, technicalImpact, likelihood *string
	riskRationale, verificationSteps                                  *string
	references, tags, assessmentTypes                                 []string
	mappings                                                          json.RawMessage
}

func trimPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := strings.TrimSpace(*p)
	return &v
}

func normaliseTemplate(in TemplateInput) normalisedTemplate {
	n := normalisedTemplate{
		title: strings.TrimSpace(deref(in.Title)), summary: strings.TrimSpace(deref(in.Summary)),
		technicalDescription: strings.TrimSpace(deref(in.TechnicalDescription)), severity: deref(in.Severity),
		remediation:          strings.TrimSpace(deref(in.Remediation)),
		executiveDescription: trimPtr(in.ExecutiveDescription), businessImpact: trimPtr(in.BusinessImpact),
		technicalImpact: trimPtr(in.TechnicalImpact), likelihood: trimPtr(in.Likelihood),
		riskRationale: trimPtr(in.RiskRationale), verificationSteps: trimPtr(in.VerificationSteps),
		references: []string{}, tags: []string{}, assessmentTypes: []string{}, mappings: json.RawMessage("[]"),
	}
	if in.References != nil {
		n.references = nonNil(*in.References)
	}
	if in.Tags != nil {
		n.tags = nonNil(*in.Tags)
	}
	if in.AssessmentTypes != nil {
		n.assessmentTypes = nonNil(*in.AssessmentTypes)
	}
	if in.Mappings != nil {
		m := *in.Mappings
		if m == nil {
			m = []Mapping{}
		}
		n.mappings, _ = json.Marshal(m)
	}
	return n
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(value string) string {
	s := nonSlug.ReplaceAllString(strings.ToLower(norm.NFKD.String(value)), "-")
	s = strings.TrimPrefix(s, "-")
	s = strings.TrimSuffix(s, "-")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func (s *Service) insertTemplate(ctx context.Context, a Actor, stableKey string, version int, n normalisedTemplate) (Template, error) {
	return scanTemplate(s.d.DB.Q(ctx).QueryRow(ctx, `insert into finding_templates
(organisation_id, stable_key, version, title, summary, executive_description, technical_description, business_impact,
 technical_impact, likelihood, severity, risk_rationale, remediation, verification_steps, "references", tags,
 assessment_types, mappings, author_id, review_status)
values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text::severity,$12,$13,$14,$15,$16,$17,$18,$19,'draft')
returning `+templateColumns(""),
		a.OrganisationID, stableKey, version, n.title, n.summary, n.executiveDescription, n.technicalDescription,
		n.businessImpact, n.technicalImpact, n.likelihood, n.severity, n.riskRationale, n.remediation,
		n.verificationSteps, n.references, n.tags, n.assessmentTypes, n.mappings, a.UserID))
}

// CreateTemplate mirrors createFindingTemplate.
func (s *Service) CreateTemplate(ctx context.Context, a Actor, in TemplateInput) (Template, error) {
	stableKey := strings.TrimSpace(deref(in.StableKey))
	if stableKey == "" {
		stableKey = slugify(deref(in.Title))
	}
	var out Template
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		var existing string
		err := s.d.DB.Q(ctx).QueryRow(ctx, `select id from finding_templates where organisation_id = $1 and stable_key = $2 limit 1`,
			a.OrganisationID, stableKey).Scan(&existing)
		if err == nil {
			return fail("A template with this stable key already exists")
		}
		if !db.IsNoRows(err) {
			return err
		}
		out, err = s.insertTemplate(ctx, a, stableKey, 1, normaliseTemplate(in))
		if err != nil {
			if db.IsUniqueViolation(err) {
				return fail("A template with this stable key already exists")
			}
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "finding_template.created", TargetType: "finding_template", TargetID: out.ID,
			Metadata: map[string]any{"stableKey": stableKey, "version": 1}})
	})
	return out, err
}

func templateInputFromRow(t Template) TemplateInput {
	var mappings []Mapping
	_ = json.Unmarshal(t.Mappings, &mappings)
	refs, tags, types := t.References, t.Tags, t.AssessmentTypes
	return TemplateInput{
		StableKey: &t.StableKey, Title: &t.Title, Summary: &t.Summary, ExecutiveDescription: t.ExecutiveDescription,
		TechnicalDescription: &t.TechnicalDescription, BusinessImpact: t.BusinessImpact, TechnicalImpact: t.TechnicalImpact,
		Likelihood: t.Likelihood, Severity: &t.Severity, RiskRationale: t.RiskRationale, Remediation: &t.Remediation,
		VerificationSteps: t.VerificationSteps, References: &refs, Tags: &tags, AssessmentTypes: &types, Mappings: &mappings,
	}
}

func mergeTemplate(base, changes TemplateInput) TemplateInput {
	pick := func(a, b *string) *string {
		if b != nil {
			return b
		}
		return a
	}
	pickList := func(a, b *[]string) *[]string {
		if b != nil {
			return b
		}
		return a
	}
	out := base
	out.Title, out.Summary = pick(base.Title, changes.Title), pick(base.Summary, changes.Summary)
	out.ExecutiveDescription = pick(base.ExecutiveDescription, changes.ExecutiveDescription)
	out.TechnicalDescription = pick(base.TechnicalDescription, changes.TechnicalDescription)
	out.BusinessImpact = pick(base.BusinessImpact, changes.BusinessImpact)
	out.TechnicalImpact = pick(base.TechnicalImpact, changes.TechnicalImpact)
	out.Likelihood = pick(base.Likelihood, changes.Likelihood)
	out.Severity = pick(base.Severity, changes.Severity)
	out.RiskRationale = pick(base.RiskRationale, changes.RiskRationale)
	out.Remediation = pick(base.Remediation, changes.Remediation)
	out.VerificationSteps = pick(base.VerificationSteps, changes.VerificationSteps)
	out.References = pickList(base.References, changes.References)
	out.Tags = pickList(base.Tags, changes.Tags)
	out.AssessmentTypes = pickList(base.AssessmentTypes, changes.AssessmentTypes)
	if changes.Mappings != nil {
		out.Mappings = changes.Mappings
	}
	return out
}

// ReviseTemplate mirrors reviseFindingTemplate.
func (s *Service) ReviseTemplate(ctx context.Context, a Actor, templateID string, changes TemplateInput) (Template, error) {
	var out Template
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		t, err := s.requireTemplate(ctx, a.OrganisationID, templateID)
		if err != nil {
			return err
		}
		var latestID string
		err = s.d.DB.Q(ctx).QueryRow(ctx, `select id from finding_templates where organisation_id = $1 and stable_key = $2
order by version desc limit 1 for update`, a.OrganisationID, t.StableKey).Scan(&latestID)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if latestID != t.ID {
			return fail("Only the latest template version can be revised")
		}
		out, err = s.insertTemplate(ctx, a, t.StableKey, t.Version+1, normaliseTemplate(mergeTemplate(templateInputFromRow(t), changes)))
		if err != nil {
			return err
		}
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `update finding_templates set superseded_at = now() where id = $1 and organisation_id = $2`, t.ID, a.OrganisationID); err != nil {
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "finding_template.revised", TargetType: "finding_template", TargetID: out.ID,
			Metadata: map[string]any{"stableKey": t.StableKey, "previousVersion": t.Version, "version": out.Version}})
	})
	return out, err
}

var templateReviewTransitions = map[string][]string{
	"draft":             {"in_review"},
	"in_review":         {"changes_requested", "approved"},
	"changes_requested": {"in_review"},
	"approved":          {},
}

// TransitionTemplateReview mirrors transitionTemplateReview. The returned
// pointer is nil when a concurrent change won (TS returned undefined).
func (s *Service) TransitionTemplateReview(ctx context.Context, a Actor, templateID, toStatus string, reason *string) (*Template, error) {
	var out *Template
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		t, err := s.requireTemplate(ctx, a.OrganisationID, templateID)
		if err != nil {
			return err
		}
		if t.SupersededAt != nil {
			return fail("Superseded template versions cannot be reviewed")
		}
		if !slices.Contains(templateReviewTransitions[t.ReviewStatus], toStatus) {
			return fail(fmt.Sprintf("Template cannot transition from %s to %s", t.ReviewStatus, toStatus))
		}
		if toStatus == "changes_requested" && strings.TrimSpace(deref(reason)) == "" {
			return fail("Requested changes require a reason")
		}
		updated, err := scanTemplate(s.d.DB.Q(ctx).QueryRow(ctx, `update finding_templates set review_status = $1
where id = $2 and organisation_id = $3 and review_status = $4 and superseded_at is null returning `+templateColumns(""), toStatus, t.ID, a.OrganisationID, t.ReviewStatus))
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &updated
		var reasonValue any
		if reason != nil {
			reasonValue = *reason
		}
		return s.audit(ctx, a, auditRow{Action: "finding_template.review_transition", TargetType: "finding_template", TargetID: t.ID,
			Previous: map[string]any{"reviewStatus": t.ReviewStatus}, Next: map[string]any{"reviewStatus": toStatus},
			Metadata: map[string]any{"reason": reasonValue, "version": t.Version}})
	})
	return out, err
}

var templateLikeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// TemplatePageSize is the number of templates SearchTemplates returns per page.
const TemplatePageSize = 200

// SearchTemplates mirrors searchFindingTemplates. Pages start at 1.
func (s *Service) SearchTemplates(ctx context.Context, org, query string, approvedOnly bool, page int) ([]Template, error) {
	var args db.Args
	where := templateSearch(&args, org, query, approvedOnly)
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select `+templateColumns("")+` from finding_templates where `+where+`
order by title asc, version desc, id desc limit `+args.Add(TemplatePageSize)+` offset `+args.Add(int64(page-1)*TemplatePageSize), args.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Template{}
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// countTemplates counts what SearchTemplates finds over all pages.
func (s *Service) countTemplates(ctx context.Context, org, query string, approvedOnly bool) (int, error) {
	var args db.Args
	where := templateSearch(&args, org, query, approvedOnly)
	var total int
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select count(*)::int from finding_templates where `+where, args.Values()...).Scan(&total)
	return total, err
}

func templateSearch(args *db.Args, org, query string, approvedOnly bool) string {
	where := []string{"organisation_id = " + args.Add(org)}
	if approvedOnly {
		where = append(where, "review_status = 'approved'")
	}
	if search := strings.TrimSpace(query); search != "" {
		p := args.Add("%" + templateLikeEscaper.Replace(search) + "%")
		where = append(where, fmt.Sprintf(`title ilike %[1]s escape '\' or summary ilike %[1]s escape '\' or stable_key ilike %[1]s escape '\' or tags::text ilike %[1]s escape '\' or mappings::text ilike %[1]s escape '\'`, p))
	}
	return db.And(where...)
}

// allTemplates returns every page of SearchTemplates.
func (s *Service) allTemplates(ctx context.Context, org, query string) ([]Template, error) {
	out := []Template{}
	for page := 1; ; page++ {
		rows, err := s.SearchTemplates(ctx, org, query, false, page)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(rows) < TemplatePageSize {
			return out, nil
		}
	}
}

// approvedTemplateOptions lists every approved template a finding can be
// created from, in library order.
func (s *Service) approvedTemplateOptions(ctx context.Context, org string) ([]TemplateOption, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select id::text, title, version from finding_templates
where organisation_id = $1 and review_status = 'approved' order by title asc, version desc, id desc`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TemplateOption{}
	for rows.Next() {
		var t TemplateOption
		if err := rows.Scan(&t.ID, &t.Title, &t.Version); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---- findings ------------------------------------------------------------

// CreateFromTemplate mirrors createFindingFromTemplate.
func (s *Service) CreateFromTemplate(ctx context.Context, a Actor, engagementID, templateID, identifier string, assetIDs []string) (Finding, error) {
	var out Finding
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		e, err := s.requireEngagement(ctx, a.OrganisationID, engagementID)
		if err != nil {
			return err
		}
		t, err := s.requireTemplate(ctx, a.OrganisationID, templateID)
		if err != nil {
			return err
		}
		if t.ReviewStatus != "approved" {
			return fail("Only approved templates can create findings")
		}
		dueAt, retainUntil, err := s.ScheduleDefaults(ctx, a.OrganisationID, e.ClientID, t.Severity, nil)
		if err != nil {
			return err
		}
		executive := t.ExecutiveDescription
		if executive == nil {
			executive = &t.Summary
		}
		out, err = scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `insert into findings
(organisation_id, engagement_id, template_id, template_version, template_snapshot, identifier, title, severity, due_at,
 retain_until, likelihood, executive_summary, technical_detail, business_impact, technical_impact, remediation,
 verification_guidance, "references", mappings, author_id)
values ($1,$2,$3,$4,$5,$6,$7,$8::text::severity,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
returning `+findingColumns(""),
			a.OrganisationID, engagementID, t.ID, t.Version, templateSnapshot(t), identifier, t.Title, t.Severity, dueAt,
			retainUntil, t.Likelihood, executive, t.TechnicalDescription, t.BusinessImpact, t.TechnicalImpact, t.Remediation,
			t.VerificationSteps, t.References, rawOrEmptyArray(t.Mappings), a.UserID))
		if db.IsUniqueViolation(err) {
			return errDuplicateIdentifier()
		}
		if err != nil {
			return err
		}
		assets, err := s.requireAssets(ctx, a.OrganisationID, engagementID, assetIDs)
		if err != nil {
			return err
		}
		if err := s.linkAssets(ctx, a, out.ID, assets); err != nil {
			return err
		}
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `insert into finding_versions
(organisation_id, finding_id, version, snapshot, changed_by, change_summary) values ($1,$2,1,$3,$4,$5)`,
			a.OrganisationID, out.ID, findingSnapshot(out), a.UserID,
			fmt.Sprintf("Created from template %s v%d", t.StableKey, t.Version)); err != nil {
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "finding.created_from_template", TargetType: "finding", TargetID: out.ID,
			Metadata: map[string]any{"engagementId": engagementID, "templateId": t.ID, "templateVersion": t.Version}})
	})
	return out, err
}

func (s *Service) linkAssets(ctx context.Context, a Actor, findingID string, assets []string) error {
	for _, id := range assets {
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `insert into finding_assets (organisation_id, finding_id, asset_id) values ($1,$2,$3)`,
			a.OrganisationID, findingID, id); err != nil {
			return err
		}
	}
	return nil
}

// NarrativeInput mirrors FindingNarrativeInput. nil pointers are
// `undefined` (Drizzle skipped those columns in .set()).
type NarrativeInput struct {
	Title          string
	Severity       string
	SeverityLocked bool
	Likelihood     *string
	Impact         *string
	CvssVector     *string
	CvssScore      *string
	ClearCvssScore bool
	// KeepCvssScore takes CvssScore as given even when the vector changes.
	KeepCvssScore        bool
	ExecutiveSummary     *string
	TechnicalDetail      *string
	ReproductionSteps    *string
	ProofOfConcept       *string
	BusinessImpact       *string
	TechnicalImpact      *string
	Remediation          *string
	VerificationGuidance *string
	References           []string
	Mappings             *[]Mapping
	MappingsRaw          json.RawMessage // patch path: current row value
	Cwe                  *string
	Owasp                *string
	AttackTechniques     []string
	Cve                  *string
	ComplianceTags       []string
	ClientOwner          *string
	DueAt                *time.Time
	ClearDueAt           bool
	ExpectedVersion      *int
}

func (n NarrativeInput) mappingsJSON() json.RawMessage {
	if n.Mappings != nil {
		m := *n.Mappings
		if m == nil {
			m = []Mapping{}
		}
		b, _ := json.Marshal(m)
		return b
	}
	if len(n.MappingsRaw) > 0 {
		return n.MappingsRaw
	}
	return json.RawMessage("[]")
}

// validateNarrative mirrors validateFindingNarrative: the stored score or nil.
func validateNarrative(vector, score *string) (*float64, error) {
	var cvss *float64
	invalid := false
	if score != nil && strings.TrimSpace(*score) != "" {
		v, err := strconv.ParseFloat(strings.TrimSpace(*score), 64)
		if err != nil {
			invalid = true
		} else {
			cvss = &v
		}
	}
	if v := strings.TrimSpace(deref(vector)); v != "" {
		scored, err := ScoreCvss(v)
		if err != nil {
			return nil, apperr.Domain(err.Error())
		}
		if cvss == nil || math.IsInf(*cvss, 0) || math.IsNaN(*cvss) {
			cvss, invalid = &scored.Score, false
		}
	}
	if invalid || (cvss != nil && (math.IsInf(*cvss, 0) || math.IsNaN(*cvss) || *cvss < 0 || *cvss > 10)) {
		return nil, fail("CVSS score must be between 0 and 10")
	}
	return cvss, nil
}

// narrativeScore is the score to store when f is saved with in, or nil to leave
// it. A new vector calculates the score again, unless another score was given
// with it. A vector that is already stored is not checked again, so older
// findings stay editable, and their score doesn't change by itself. Nothing is
// calculated when in names neither of the two.
func narrativeScore(f Finding, in NarrativeInput) (*float64, error) {
	vector, stored := strings.TrimSpace(deref(in.CvssVector)), strings.TrimSpace(deref(f.CvssVector))
	if in.CvssVector == nil || vector == stored {
		if in.CvssScore == nil && !in.ClearCvssScore && (in.CvssVector == nil || f.CvssScore != nil) {
			return nil, nil
		}
		if _, err := ScoreCvss(stored); err != nil {
			return validateNarrative(nil, in.CvssScore)
		}
		return validateNarrative(&stored, in.CvssScore)
	}
	if vector != "" && !in.KeepCvssScore && in.CvssScore != nil && f.CvssScore != nil && sameScore(*in.CvssScore, *f.CvssScore) {
		in.CvssScore = nil
	}
	return validateNarrative(&vector, in.CvssScore)
}

// sameScore compares two scores as numbers, so that "7" equals "7.0".
func sameScore(a, b string) bool {
	x, errX := strconv.ParseFloat(strings.TrimSpace(a), 64)
	y, errY := strconv.ParseFloat(strings.TrimSpace(b), 64)
	return errX == nil && errY == nil && toFixed1(x) == toFixed1(y)
}

// toFixed1 mirrors Number.prototype.toFixed(1) (exact binary value, half up).
func toFixed1(v float64) string {
	f := new(big.Float).SetFloat64(v)
	f.Mul(f, big.NewFloat(10))
	if v >= 0 {
		f.Add(f, big.NewFloat(0.5))
	} else {
		f.Sub(f, big.NewFloat(0.5))
	}
	i, _ := f.Int(nil)
	r := new(big.Float).SetInt(i)
	r.Quo(r, big.NewFloat(10))
	out, _ := r.Float64()
	return strconv.FormatFloat(out, 'f', 1, 64)
}

func (s *Service) loadDefaultRiskMatrix(ctx context.Context, org, clientID string) (*RiskMatrixDefinition, error) {
	q := s.d.DB.Q(ctx)
	var raw json.RawMessage
	if clientID != "" {
		err := q.QueryRow(ctx, `select definition from risk_matrices where organisation_id = $1 and client_id = $2
and is_default = true and superseded_at is null order by version desc, id desc limit 1`, org, clientID).Scan(&raw)
		if err != nil && !db.IsNoRows(err) {
			return nil, err
		}
	}
	if raw == nil {
		err := q.QueryRow(ctx, `select definition from risk_matrices where organisation_id = $1 and client_id is null
and is_default = true and superseded_at is null order by version desc, id desc limit 1`, org).Scan(&raw)
		if db.IsNoRows(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	var d RiskMatrixDefinition
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Service) resolveSeverity(ctx context.Context, org, clientID string, in NarrativeInput) (string, error) {
	if in.SeverityLocked || strings.TrimSpace(deref(in.Likelihood)) == "" || strings.TrimSpace(deref(in.Impact)) == "" {
		return in.Severity, nil
	}
	m, err := s.loadDefaultRiskMatrix(ctx, org, clientID)
	if err != nil || m == nil {
		return in.Severity, err
	}
	if sev := SeverityFromMatrix(*m, *in.Likelihood, *in.Impact); sev != "" {
		return sev, nil
	}
	return in.Severity, nil
}

// DraftInput is createFindingDraft's extra input.
type DraftInput struct {
	NarrativeInput
	EngagementID     string
	Identifier       string
	AssetIDs         []string
	SourceProvenance map[string]any
}

// CreateDraft mirrors createFindingDraft.
func (s *Service) CreateDraft(ctx context.Context, a Actor, in DraftInput) (Finding, error) {
	score, err := validateNarrative(in.CvssVector, in.CvssScore)
	if err != nil {
		return Finding{}, err
	}
	var scoreText *string
	if score != nil {
		scoreText = ptr(toFixed1(*score))
	}
	provenance := in.SourceProvenance
	if provenance == nil {
		provenance = map[string]any{}
	}
	provenanceJSON, _ := json.Marshal(provenance)
	var out Finding
	err = s.d.DB.Tx(ctx, func(ctx context.Context) error {
		e, err := s.requireEngagement(ctx, a.OrganisationID, in.EngagementID)
		if err != nil {
			return err
		}
		severity, err := s.resolveSeverity(ctx, a.OrganisationID, e.ClientID, in.NarrativeInput)
		if err != nil {
			return err
		}
		dueAt, retainUntil, err := s.ScheduleDefaults(ctx, a.OrganisationID, e.ClientID, severity, in.DueAt)
		if err != nil {
			return err
		}
		out, err = scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `insert into findings
(organisation_id, engagement_id, identifier, title, severity, severity_locked, likelihood, impact, cvss_vector, cvss_score,
 executive_summary, technical_detail, reproduction_steps, proof_of_concept, business_impact, technical_impact,
 remediation, verification_guidance, "references", mappings, cwe, owasp, attack_techniques, cve, compliance_tags,
 client_owner, due_at, retain_until, author_id, source_provenance)
values ($1,$2,$3,$4,$5::text::severity,$6,$7,$8,$9,$10::text::numeric,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30)
returning `+findingColumns(""),
			a.OrganisationID, in.EngagementID, strings.TrimSpace(in.Identifier), strings.TrimSpace(in.Title), severity, in.SeverityLocked,
			trimPtr(in.Likelihood), trimPtr(in.Impact), trimPtr(in.CvssVector), scoreText,
			trimPtr(in.ExecutiveSummary), trimPtr(in.TechnicalDetail), trimPtr(in.ReproductionSteps), trimPtr(in.ProofOfConcept),
			trimPtr(in.BusinessImpact), trimPtr(in.TechnicalImpact), trimPtr(in.Remediation), trimPtr(in.VerificationGuidance),
			nonNil(in.References), in.mappingsJSON(), trimPtr(in.Cwe), trimPtr(in.Owasp), nonNil(in.AttackTechniques),
			trimPtr(in.Cve), nonNil(in.ComplianceTags), trimPtr(in.ClientOwner), dueAt, retainUntil, a.UserID, provenanceJSON))
		if db.IsUniqueViolation(err) {
			return errDuplicateIdentifier()
		}
		if err != nil {
			return err
		}
		assets, err := s.requireAssets(ctx, a.OrganisationID, in.EngagementID, in.AssetIDs)
		if err != nil {
			return err
		}
		if err := s.linkAssets(ctx, a, out.ID, assets); err != nil {
			return err
		}
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `insert into finding_versions
(organisation_id, finding_id, version, snapshot, changed_by, change_summary) values ($1,$2,$3,$4,$5,'Created as a draft')`,
			a.OrganisationID, out.ID, out.Version, findingSnapshot(out), a.UserID); err != nil {
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "finding.created", TargetType: "finding", TargetID: out.ID,
			Metadata: map[string]any{"engagementId": in.EngagementID, "sourceProvenance": provenance}})
	})
	return out, err
}

// TemplateChange is one compareFindingTemplate change.
type TemplateChange struct {
	Field  string          `json:"field"`
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
}

// TemplateComparison mirrors compareFindingTemplate's result.
type TemplateComparison struct {
	Latest  Template         `json:"latest"`
	Changes []TemplateChange `json:"changes"`
}

func canonicalJSON(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// CompareTemplate mirrors compareFindingTemplate (nil = null).
func (s *Service) CompareTemplate(ctx context.Context, org, findingID string) (*TemplateComparison, error) {
	f, err := s.requireFinding(ctx, org, findingID)
	if err != nil {
		return nil, err
	}
	return s.compareFor(ctx, org, f)
}

func (s *Service) compareFor(ctx context.Context, org string, f Finding) (*TemplateComparison, error) {
	if f.TemplateID == nil || f.TemplateVersion == nil || *f.TemplateVersion == 0 {
		return nil, nil
	}
	source, err := s.requireTemplate(ctx, org, *f.TemplateID)
	if err != nil {
		return nil, err
	}
	latest, err := scanTemplate(s.d.DB.Q(ctx).QueryRow(ctx, `select `+templateColumns("")+` from finding_templates
where organisation_id = $1 and stable_key = $2 and version > $3 and review_status = 'approved'
order by version desc, id desc limit 1`, org, source.StableKey, *f.TemplateVersion))
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var previous map[string]json.RawMessage
	_ = json.Unmarshal(f.TemplateSnapshot, &previous)
	var next map[string]json.RawMessage
	_ = json.Unmarshal(templateSnapshot(latest), &next)
	changes := []TemplateChange{}
	for _, field := range versionedFields {
		before, hasBefore := previous[field]
		after := next[field]
		if hasBefore && canonicalJSON(before) == canonicalJSON(after) {
			continue
		}
		changes = append(changes, TemplateChange{Field: field, Before: before, After: after})
	}
	return &TemplateComparison{Latest: latest, Changes: changes}, nil
}

var errStateChanged = errors.New("Finding state changed; reload and try again")

func stateChanged() error { return fail(errStateChanged.Error()) }

// UpdateFromLatestTemplate mirrors updateFindingFromLatestTemplate.
func (s *Service) UpdateFromLatestTemplate(ctx context.Context, a Actor, findingID string) (Finding, error) {
	var out Finding
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		f, err := s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		if !slices.Contains(editableStatuses, f.Status) {
			return fail("Finding cannot update its template in the current state")
		}
		if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
			return err
		}
		cmp, err := s.compareFor(ctx, a.OrganisationID, f)
		if err != nil {
			return err
		}
		if cmp == nil {
			return fail("No newer approved template is available")
		}
		if err := s.snapshotCurrent(ctx, a, f, "Before template update"); err != nil {
			return err
		}
		t := cmp.Latest
		executive := t.ExecutiveDescription
		if executive == nil {
			executive = &t.Summary
		}
		out, err = scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `update findings set template_id = $1, template_version = $2,
template_snapshot = $3, title = $4, severity = $5::text::severity, likelihood = $6, executive_summary = $7, technical_detail = $8,
business_impact = $9, technical_impact = $10, remediation = $11, verification_guidance = $12, "references" = $13,
mappings = $14, version = $15, updated_at = now()
where id = $16 and organisation_id = $17 and version = $18 and status = $19::text::finding_status and deleted_at is null returning `+findingColumns(""),
			t.ID, t.Version, templateSnapshot(t), t.Title, t.Severity, t.Likelihood, executive, t.TechnicalDescription,
			t.BusinessImpact, t.TechnicalImpact, t.Remediation, t.VerificationSteps, t.References, rawOrEmptyArray(t.Mappings),
			f.Version+1, f.ID, a.OrganisationID, f.Version, f.Status))
		if db.IsNoRows(err) {
			return stateChanged()
		}
		if err != nil {
			return err
		}
		fields := make([]string, 0, len(cmp.Changes))
		for _, c := range cmp.Changes {
			fields = append(fields, c.Field)
		}
		return s.audit(ctx, a, auditRow{Action: "finding.template_updated", TargetType: "finding", TargetID: f.ID,
			Metadata: map[string]any{"previousTemplateVersion": f.TemplateVersion, "templateVersion": t.Version, "changedFields": fields}})
	})
	return out, err
}

// UpdateNarrative mirrors updateFindingNarrative.
func (s *Service) UpdateNarrative(ctx context.Context, a Actor, findingID string, in NarrativeInput, changeSummary string) (Finding, error) {
	var out Finding
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		f, err := s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		if !slices.Contains(editableStatuses, f.Status) {
			return fail("Finding content can only change during authoring or requested changes")
		}
		if in.ExpectedVersion != nil && *in.ExpectedVersion != f.Version {
			return fail("This finding changed in another window. Reload before saving.")
		}
		score, err := narrativeScore(f, in)
		if err != nil {
			return err
		}
		e, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID)
		if err != nil {
			return err
		}
		severity, err := s.resolveSeverity(ctx, a.OrganisationID, e.ClientID, in)
		if err != nil {
			return err
		}
		if err := s.snapshotCurrent(ctx, a, f, changeSummary); err != nil {
			return err
		}
		var args db.Args
		sets := []string{
			"title = " + args.Add(in.Title),
			"severity = " + args.Add(severity) + "::text::severity",
			"severity_locked = " + args.Add(in.SeverityLocked),
		}
		optional := func(column string, v *string) {
			if v != nil {
				sets = append(sets, column+" = "+args.Add(*v))
			}
		}
		optional("likelihood", in.Likelihood)
		optional("impact", in.Impact)
		optional("cvss_vector", in.CvssVector)
		if score != nil {
			sets = append(sets, "cvss_score = "+args.Add(toFixed1(*score))+"::text::numeric")
		} else if in.ClearCvssScore {
			sets = append(sets, "cvss_score = null")
		}
		optional("executive_summary", in.ExecutiveSummary)
		optional("technical_detail", in.TechnicalDetail)
		optional("reproduction_steps", in.ReproductionSteps)
		optional("proof_of_concept", in.ProofOfConcept)
		optional("business_impact", in.BusinessImpact)
		optional("technical_impact", in.TechnicalImpact)
		optional("remediation", in.Remediation)
		optional("verification_guidance", in.VerificationGuidance)
		sets = append(sets, `"references" = `+args.Add(nonNil(in.References)), "mappings = "+args.Add(in.mappingsJSON()))
		optional("cwe", in.Cwe)
		optional("owasp", in.Owasp)
		sets = append(sets, "attack_techniques = "+args.Add(nonNil(in.AttackTechniques)))
		optional("cve", in.Cve)
		sets = append(sets, "compliance_tags = "+args.Add(nonNil(in.ComplianceTags)))
		optional("client_owner", in.ClientOwner)
		if in.DueAt != nil {
			sets = append(sets, "due_at = "+args.Add(*in.DueAt))
		} else if in.ClearDueAt {
			sets = append(sets, "due_at = null")
		}
		sets = append(sets, "version = "+args.Add(f.Version+1), "updated_at = now()")
		out, err = scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `update findings set `+strings.Join(sets, ", ")+
			` where id = `+args.Add(f.ID)+` and organisation_id = `+args.Add(a.OrganisationID)+` and version = `+args.Add(f.Version)+` and status = `+args.Add(f.Status)+
			`::text::finding_status and deleted_at is null returning `+findingColumns(""), args.Values()...))
		if db.IsNoRows(err) {
			return stateChanged()
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "finding.updated", TargetType: "finding", TargetID: f.ID,
			Metadata: map[string]any{"version": f.Version + 1, "changeSummary": changeSummary}})
	})
	return out, err
}

// NarrativePatch is patchFindingNarrative's partial input.
type NarrativePatch struct {
	Title, Severity                                              *string
	SeverityLocked                                               *bool
	Likelihood, Impact, CvssVector, CvssScore                    *string
	ExecutiveSummary, TechnicalDetail, ReproductionSteps         *string
	ProofOfConcept, BusinessImpact, TechnicalImpact, Remediation *string
	VerificationGuidance, Cwe, Owasp, Cve, ClientOwner           *string
	References, AttackTechniques, ComplianceTags                 *[]string
	Mappings                                                     *[]Mapping
	DueAt                                                        *time.Time
	ExpectedVersion                                              *int
}

// PatchNarrative mirrors patchFindingNarrative.
func (s *Service) PatchNarrative(ctx context.Context, a Actor, findingID string, p NarrativePatch, changeSummary string) (Finding, error) {
	if !db.IsUUID(findingID) {
		return Finding{}, errInvalidUUID
	}
	var out Finding
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		var engagementID string
		err := s.d.DB.Q(ctx).QueryRow(ctx, `select f.engagement_id from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, findingID, a.OrganisationID).Scan(&engagementID)
		if db.IsNoRows(err) {
			return ScopeError("")
		}
		if err != nil {
			return err
		}
		if _, err := s.requireEngagement(ctx, a.OrganisationID, engagementID); err != nil {
			return err
		}
		cur, err := scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `select `+findingColumns("f")+` from findings f
where f.id = $1 and f.organisation_id = $2 and f.engagement_id = $3 and f.deleted_at is null limit 1 for update`, findingID, a.OrganisationID, engagementID))
		if db.IsNoRows(err) {
			return ScopeError("")
		}
		if err != nil {
			return err
		}
		or := func(v, current *string) *string {
			if v != nil {
				return v
			}
			return current
		}
		orList := func(v *[]string, current []string) []string {
			if v != nil {
				return *v
			}
			return current
		}
		severityLocked := cur.SeverityLocked
		if p.SeverityLocked != nil {
			severityLocked = *p.SeverityLocked
		}
		in := NarrativeInput{
			Title: deref(or(p.Title, &cur.Title)), Severity: deref(or(p.Severity, &cur.Severity)), SeverityLocked: severityLocked,
			Likelihood: or(p.Likelihood, cur.Likelihood), Impact: or(p.Impact, cur.Impact), CvssVector: p.CvssVector,
			CvssScore: p.CvssScore, KeepCvssScore: p.CvssScore != nil, ExecutiveSummary: or(p.ExecutiveSummary, cur.ExecutiveSummary),
			TechnicalDetail: or(p.TechnicalDetail, cur.TechnicalDetail), ReproductionSteps: or(p.ReproductionSteps, cur.ReproductionSteps),
			ProofOfConcept: or(p.ProofOfConcept, cur.ProofOfConcept), BusinessImpact: or(p.BusinessImpact, cur.BusinessImpact),
			TechnicalImpact: or(p.TechnicalImpact, cur.TechnicalImpact), Remediation: or(p.Remediation, cur.Remediation),
			VerificationGuidance: or(p.VerificationGuidance, cur.VerificationGuidance),
			References:           orList(p.References, cur.References), Mappings: p.Mappings, MappingsRaw: cur.Mappings,
			Cwe: or(p.Cwe, cur.Cwe), Owasp: or(p.Owasp, cur.Owasp), AttackTechniques: orList(p.AttackTechniques, cur.AttackTechniques),
			Cve: or(p.Cve, cur.Cve), ComplianceTags: orList(p.ComplianceTags, cur.ComplianceTags),
			ClientOwner: or(p.ClientOwner, cur.ClientOwner), DueAt: p.DueAt,
			ExpectedVersion: p.ExpectedVersion,
		}
		if in.DueAt == nil && cur.DueAt != nil {
			t := cur.DueAt.Time
			in.DueAt = &t
		}
		out, err = s.UpdateNarrative(ctx, a, findingID, in, changeSummary)
		return err
	})
	return out, err
}

// TransitionInput mirrors FindingTransitionInput.
type TransitionInput struct {
	FindingID      string
	ToStatus       string
	Comment        *string
	CanOverride    bool
	OverrideReason *string
}

func (s *Service) transitionInTx(ctx context.Context, a Actor, in TransitionInput) (Finding, error) {
	f, err := s.requireFinding(ctx, a.OrganisationID, in.FindingID)
	if err != nil {
		return f, err
	}
	if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
		return f, err
	}
	reason := deref(in.OverrideReason)
	workflowOverride, err := AssertTransition(f.Status, in.ToStatus, in.CanOverride, reason)
	if err != nil {
		return f, err
	}
	isAuthor := f.AuthorID != nil && *f.AuthorID == a.UserID
	if in.ToStatus == "peer_reviewed" && isAuthor {
		return f, fail("A finding author cannot review their own finding")
	}
	authorApproval := isAuthor && (in.ToStatus == "qa_approved" || in.ToStatus == "published")
	if authorApproval && !(in.CanOverride && strings.TrimSpace(reason) != "") {
		return f, fail("A finding author cannot approve or publish their own finding without an override reason")
	}
	if in.ToStatus == "qa_approved" && f.ReviewerID != nil && *f.ReviewerID == a.UserID {
		return f, fail("QA approval requires a different reviewer")
	}
	mismatch := in.ToStatus == "published" && (f.ApprovedVersion == nil || *f.ApprovedVersion != f.Version)
	if mismatch && !in.CanOverride {
		return f, fail("Publication requires QA approval of the current finding version")
	}
	if mismatch && strings.TrimSpace(reason) == "" {
		return f, fail("A publication approval-version override requires a reason")
	}
	override := workflowOverride || mismatch || authorApproval
	if in.ToStatus == "changes_requested" && strings.TrimSpace(deref(in.Comment)) == "" {
		return f, fail("Changes requested requires a comment")
	}
	reviewer := f.ReviewerID
	if in.ToStatus == "peer_reviewed" || in.ToStatus == "qa_approved" {
		reviewer = &a.UserID
	}
	approved := f.ApprovedVersion
	if in.ToStatus == "qa_approved" {
		approved = &f.Version
	}
	updated, err := scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `update findings set status = $1::text::finding_status, reviewer_id = $2,
approved_version = $3, published_at = case when $1 = 'published' then now() else published_at end, updated_at = now()
where id = $4 and organisation_id = $5 and status = $6::text::finding_status and version = $7 and deleted_at is null returning `+findingColumns(""),
		in.ToStatus, reviewer, approved, f.ID, a.OrganisationID, f.Status, f.Version))
	if db.IsNoRows(err) {
		return f, stateChanged()
	}
	if err != nil {
		return f, err
	}
	var overrideReason any
	if override && in.OverrideReason != nil {
		overrideReason = *in.OverrideReason
	}
	var comment any
	if in.Comment != nil {
		comment = *in.Comment
	}
	if _, err := s.d.DB.Q(ctx).Exec(ctx, `insert into finding_transitions
(organisation_id, finding_id, from_status, to_status, actor_id, comment, finding_version, override_reason)
values ($1,$2,$3::text::finding_status,$4::text::finding_status,$5,$6,$7,$8)`,
		a.OrganisationID, f.ID, f.Status, in.ToStatus, a.UserID, comment, f.Version, overrideReason); err != nil {
		return f, err
	}
	action := "finding.transitioned"
	if override {
		action = "finding.transition.overridden"
	}
	err = s.audit(ctx, a, auditRow{Action: action, TargetType: "finding", TargetID: f.ID,
		Previous: map[string]any{"status": f.Status}, Next: map[string]any{"status": in.ToStatus},
		Metadata: map[string]any{"findingVersion": f.Version, "comment": comment, "overrideReason": overrideReason,
			"approvalVersionMismatch": mismatch}})
	return updated, err
}

func (s *Service) emitTransition(ctx context.Context, a Actor, f Finding) {
	s.d.Events.Emit(ctx, events.Event{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "finding.transitioned",
		Title:     fmt.Sprintf("Finding %s transitioned to %s", f.Identifier, f.Status),
		ActionURL: "/engagements/" + f.EngagementID + "?view=findings&finding=" + f.ID, EngagementID: f.EngagementID,
		Payload: map[string]any{"findingId": f.ID, "identifier": f.Identifier, "status": f.Status, "engagementId": f.EngagementID},
	})
}

// TransitionFinding mirrors transitionFinding.
func (s *Service) TransitionFinding(ctx context.Context, a Actor, in TransitionInput) (Finding, error) {
	var out Finding
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		var err error
		out, err = s.transitionInTx(ctx, a, in)
		return err
	})
	if err != nil {
		return out, err
	}
	s.emitTransition(ctx, a, out)
	return out, nil
}

// BulkInput mirrors bulkUpdateFindings input.
type BulkInput struct {
	IDs           []string
	Status        string
	Severity      string
	AssigneeID    string
	ClientVisible *bool
}

// BulkUpdate mirrors bulkUpdateFindings.
func (s *Service) BulkUpdate(ctx context.Context, a Actor, in BulkInput) ([]Finding, error) {
	if len(in.IDs) == 0 {
		return []Finding{}, nil
	}
	if len(in.IDs) > 100 {
		return nil, fail("Bulk update is capped at 100 findings")
	}
	if in.AssigneeID != "" {
		return nil, fail("Bulk assignment is not supported for findings")
	}
	ids := uniqueStrings(in.IDs)
	if !allUUIDs(ids) {
		return nil, errInvalidUUID
	}
	var updated, transitioned []Finding
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		engRows, err := s.d.DB.Q(ctx).Query(ctx, `select distinct engagement_id from findings
where organisation_id = $1 and id = any($2::uuid[]) and deleted_at is null order by engagement_id asc`, a.OrganisationID, ids)
		if err != nil {
			return err
		}
		var engIDs []string
		for engRows.Next() {
			var engID string
			if err := engRows.Scan(&engID); err != nil {
				engRows.Close()
				return err
			}
			engIDs = append(engIDs, engID)
		}
		engRows.Close()
		if err := engRows.Err(); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, engID := range engIDs {
			seen[engID] = true
			if _, err := s.requireEngagement(ctx, a.OrganisationID, engID); err != nil {
				return err
			}
		}
		rows, err := s.d.DB.Q(ctx).Query(ctx, `select `+findingColumns("")+` from findings
where organisation_id = $1 and id = any($2::uuid[]) and deleted_at is null order by id asc for update`, a.OrganisationID, ids)
		if err != nil {
			return err
		}
		var list []Finding
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				rows.Close()
				return err
			}
			list = append(list, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(list) != len(ids) {
			return ScopeError("")
		}
		for _, f := range list {
			if !seen[f.EngagementID] {
				seen[f.EngagementID] = true
				if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
					return err
				}
			}
		}
		for _, f := range list {
			current, changed := f, false
			var sets []string
			var args db.Args
			if in.Severity != "" && in.Severity != f.Severity {
				if !slices.Contains(editableStatuses, f.Status) {
					return fail(fmt.Sprintf("Finding %s severity can only change during authoring or requested changes", f.Identifier))
				}
				if err := s.snapshotCurrent(ctx, a, f, "Bulk severity update"); err != nil {
					return err
				}
				sets = append(sets, "severity = "+args.Add(in.Severity)+"::text::severity", "version = "+args.Add(f.Version+1))
			}
			if in.ClientVisible != nil && *in.ClientVisible != f.ClientVisible {
				sets = append(sets, "client_visible = "+args.Add(*in.ClientVisible))
			}
			if len(sets) > 0 {
				row, err := scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `update findings set `+strings.Join(sets, ", ")+`, updated_at = now()
where id = `+args.Add(f.ID)+` and organisation_id = `+args.Add(a.OrganisationID)+` and version = `+args.Add(f.Version)+` and status = `+args.Add(f.Status)+`::text::finding_status and deleted_at is null
returning `+findingColumns(""), args.Values()...))
				if db.IsNoRows(err) {
					return stateChanged()
				}
				if err != nil {
					return err
				}
				if err := s.audit(ctx, a, auditRow{Action: "finding.bulk_updated", TargetType: "finding", TargetID: f.ID,
					Previous: map[string]any{"severity": f.Severity, "clientVisible": f.ClientVisible},
					Next:     map[string]any{"severity": row.Severity, "clientVisible": row.ClientVisible},
					Metadata: map[string]any{"version": row.Version}}); err != nil {
					return err
				}
				current, changed = row, true
			}
			if in.Status != "" && in.Status != current.Status {
				next, err := s.transitionInTx(ctx, a, TransitionInput{FindingID: current.ID, ToStatus: in.Status})
				if err != nil {
					return err
				}
				current, changed = next, true
				transitioned = append(transitioned, current)
			}
			if changed {
				updated = append(updated, current)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, f := range transitioned {
		s.emitTransition(ctx, a, f)
	}
	if updated == nil {
		updated = []Finding{}
	}
	return updated, nil
}

// ReplyToComment answers a comment on a finding, in the same thread and with
// the same visibility.
func (s *Service) ReplyToComment(ctx context.Context, a authz.Actor, findingID, parentID, body string) error {
	port := s.d.Services.Comments()
	if port == nil {
		return apperr.Domain("Replies are not available")
	}
	f, err := s.requireFinding(ctx, a.OrganisationID, findingID)
	if err != nil {
		return err
	}
	if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
		return err
	}
	var visibility string
	err = s.d.DB.Q(ctx).QueryRow(ctx, `select root.visibility from comments p
join comments root on root.id = coalesce(p.parent_id, p.id) and root.organisation_id = p.organisation_id and root.deleted_at is null
where p.id = $1 and p.organisation_id = $2 and p.target_type = 'finding' and p.target_id = $3 and p.deleted_at is null
  and (root.visibility <> 'private' or root.author_id = $4)`, parentID, a.OrganisationID, f.ID, a.UserID).Scan(&visibility)
	if db.IsNoRows(err) {
		return apperr.NotFound("Comment was not found")
	}
	if err != nil {
		return err
	}
	if visibility == "client" {
		if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, f.EngagementID); err != nil {
			return err
		}
	}
	_, err = port.Reply(ctx, a, parentID, body)
	return err
}

// AddComment mirrors addFindingComment.
func (s *Service) AddComment(ctx context.Context, a Actor, findingID, body, visibility string) (Comment, error) {
	var f Finding
	var c Comment
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		var err error
		f, err = s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
			return err
		}
		if visibility == "client" {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, f.EngagementID); err != nil {
				return err
			}
		}
		c, err = scanComment(s.d.DB.Q(ctx).QueryRow(ctx, `insert into comments
(organisation_id, target_type, target_id, body, visibility, author_id) values ($1,'finding',$2,$3,$4,$5)
returning `+commentColumns, a.OrganisationID, f.ID, body, visibility, a.UserID))
		return err
	})
	if err != nil {
		return Comment{}, err
	}
	if visibility != "private" {
		clientSafe := visibility == "client" && f.ClientVisible && f.PublishedAt != nil && slices.Contains(authz.ClientFindingStatuses, f.Status)
		s.d.Events.Emit(ctx, events.Event{
			OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "comment.created", ClientSafe: &clientSafe,
			Title: "Comment on " + f.Identifier, ActionURL: "/engagements/" + f.EngagementID + "?view=findings&finding=" + f.ID,
			EngagementID: f.EngagementID,
			Payload:      map[string]any{"commentId": c.ID, "targetType": "finding", "targetId": f.ID, "visibility": visibility},
		})
	}
	return c, nil
}

// IDRow is a {id} result row.
type IDRow struct {
	ID string `json:"id"`
}

// LinkEvidence mirrors linkFindingEvidence.
func (s *Service) LinkEvidence(ctx context.Context, a Actor, findingID string, evidenceIDs []string) ([]IDRow, error) {
	out := []IDRow{}
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		f, err := s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
			return err
		}
		ids := uniqueStrings(evidenceIDs)
		if len(ids) > 100 {
			return fail("A maximum of 100 evidence items can be linked at once")
		}
		if !allUUIDs(ids) {
			return errInvalidUUID
		}
		if len(ids) > 0 {
			canViewRestricted := false
			viewerUserID := a.UserID
			if a.ServiceAccountID != "" {
				viewerUserID = ""
			}
			if viewerUserID != "" {
				roles, err := s.d.Checker.RolesForOperation(ctx, viewerUserID, a.OrganisationID, f.EngagementID)
				if err != nil {
					return err
				}
				for _, r := range roles {
					if authz.HasPermission(r, authz.EvidenceViewRestricted) {
						canViewRestricted = true
						break
					}
				}
			}
			var args db.Args
			where := db.And(
				"ev.organisation_id = "+args.Add(a.OrganisationID),
				"ev.engagement_id = "+args.Add(f.EngagementID),
				"ev.id = any("+args.Add(ids)+"::uuid[])",
				AccessConditionSQL(app.EvidenceViewer{UserID: viewerUserID, CanViewRestricted: canViewRestricted}, "ev", &args),
			)
			rows, err := s.d.DB.Q(ctx).Query(ctx, `select ev.id from evidence ev where `+where+` order by ev.id asc for share`, args.Values()...)
			if err != nil {
				return err
			}
			for rows.Next() {
				var r IDRow
				if err := rows.Scan(&r.ID); err != nil {
					rows.Close()
					return err
				}
				out = append(out, r)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		if len(out) != len(ids) {
			return ScopeError("")
		}
		for _, r := range out {
			if _, err := s.d.DB.Q(ctx).Exec(ctx, `insert into evidence_findings (organisation_id, evidence_id, finding_id)
values ($1,$2,$3) on conflict do nothing`, a.OrganisationID, r.ID, f.ID); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

var hexColour = regexp.MustCompile(`(?i)^#[0-9a-f]{6}$`)

func validateRiskMatrix(d RiskMatrixDefinition) error {
	if len(d.Likelihood) == 0 || len(d.Impact) == 0 {
		return fail("Risk matrix requires likelihood and impact axes")
	}
	likelihood, impact := map[string]bool{}, map[string]bool{}
	for _, l := range d.Likelihood {
		likelihood[l.Key] = true
	}
	for _, i := range d.Impact {
		impact[i.Key] = true
	}
	for _, item := range append(slices.Clone(d.Likelihood), d.Impact...) {
		if strings.TrimSpace(item.Key) == "" || strings.TrimSpace(item.Label) == "" {
			return fail("Risk matrix entries require accessible text labels")
		}
	}
	for _, r := range d.Ratings {
		if !likelihood[r.Likelihood] || !impact[r.Impact] {
			return fail("Risk matrix rating references an unknown axis value")
		}
		if strings.TrimSpace(r.Label) == "" || !hexColour.MatchString(r.Colour) {
			return fail("Risk ratings require a text label and six-digit colour")
		}
	}
	return nil
}

// CreateRiskMatrix mirrors createRiskMatrix. definition is stored as given.
func (s *Service) CreateRiskMatrix(ctx context.Context, a Actor, clientID, name string, definition json.RawMessage, isDefault bool) (RiskMatrix, error) {
	// JSON.parse already ran in the action; validate with JS semantics so
	// malformed shapes surface the same TypeError text TS did.
	if err := jsonParseError(string(definition)); err != nil {
		return RiskMatrix{}, fail(err.Error())
	}
	var parsed any
	_ = json.Unmarshal(definition, &parsed)
	if err := validateRiskMatrixJS(parsed); err != nil {
		return RiskMatrix{}, fail(err.Error())
	}
	var out RiskMatrix
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		var client any
		if clientID != "" {
			var id string
			err := q.QueryRow(ctx, `select id from clients where id = $1 and organisation_id = $2 and deleted_at is null for share`, clientID, a.OrganisationID).Scan(&id)
			if db.IsNoRows(err) {
				return ScopeError("Client is unavailable")
			}
			if err != nil {
				return err
			}
			client = clientID
		}
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, "risk_matrix_scope:"+a.OrganisationID+":"+clientID); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, "risk_matrix:"+a.OrganisationID+":"+name); err != nil {
			return err
		}
		var latest int
		err := q.QueryRow(ctx, `select coalesce(max(version), 0) from risk_matrices where organisation_id = $1 and name = $2`, a.OrganisationID, name).Scan(&latest)
		if err != nil {
			return err
		}
		out, err = scanRiskMatrix(q.QueryRow(ctx, `insert into risk_matrices
(organisation_id, client_id, name, definition, is_default, version, created_by) values ($1,$2,$3,$4,$5,$6,$7)
returning `+riskMatrixColumns, a.OrganisationID, client, name, definition, isDefault, latest+1, a.UserID))
		if err != nil {
			return err
		}
		if latest > 0 {
			if _, err := q.Exec(ctx, `update risk_matrices set superseded_at = now(), is_default = false
where organisation_id = $1 and client_id is not distinct from $2 and name = $3 and id <> $4 and superseded_at is null`, a.OrganisationID, client, name, out.ID); err != nil {
				return err
			}
		}
		if isDefault {
			if _, err := q.Exec(ctx, `update risk_matrices set is_default = false
where organisation_id = $1 and client_id is not distinct from $2 and id <> $3 and is_default = true`, a.OrganisationID, client, out.ID); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// ListRiskMatrices is the findings-library page query (newest first).
func (s *Service) ListRiskMatrices(ctx context.Context, org string) ([]RiskMatrix, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select `+riskMatrixColumns+` from risk_matrices where organisation_id = $1 order by created_at desc, id desc`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RiskMatrix{}
	for rows.Next() {
		m, err := scanRiskMatrix(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListVisibleRiskMatrices returns organisation-wide risk matrices plus active
// client-specific matrices visible to the actor.
func (s *Service) ListVisibleRiskMatrices(ctx context.Context, a authz.Actor) ([]RiskMatrix, error) {
	var args db.Args
	conds := []string{
		"rm.organisation_id = " + args.Add(a.OrganisationID),
		"(rm.client_id is null or c.id is not null)",
	}
	if vis := authz.ClientVisibility(a, "rm.client_id", &args); vis != "" {
		conds = append(conds, "(rm.client_id is null or "+vis+")")
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select rm.id, rm.organisation_id, rm.client_id, rm.name, rm.definition, rm.is_default, rm.version,
rm.created_by, rm.created_at, rm.superseded_at from risk_matrices rm
left join clients c on c.id = rm.client_id and c.organisation_id = rm.organisation_id and c.deleted_at is null
where `+db.And(conds...)+` order by rm.created_at desc, rm.id desc`, args.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RiskMatrix{}
	for rows.Next() {
		m, err := scanRiskMatrix(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// EngagementFinding is a getEngagementFindings row.
type EngagementFinding struct {
	Finding
	AssetIDs    []string         `json:"assetIds"`
	EvidenceIDs []string         `json:"evidenceIds"`
	Comments    []FindingComment `json:"comments"`
	// RemediationUpdates are what the client reported in the portal, newest first.
	RemediationUpdates []FindingRemediationUpdate `json:"remediationUpdates"`
}

// FindingComment is a comment with its author, so staff can tell a client's
// question from a colleague's note.
type FindingComment struct {
	Comment
	AuthorName *string `json:"authorName"`
	FromClient bool    `json:"fromClient"`
	CanEdit    bool    `json:"canEdit"`
	CanRemove  bool    `json:"canRemove"`
}

// FindingRemediationUpdate is a client's remediation report on a finding.
type FindingRemediationUpdate struct {
	ID            string  `json:"id"`
	Status        string  `json:"status"`
	Owner         *string `json:"owner"`
	Note          *string `json:"note"`
	SubmittedName *string `json:"submittedByName"`
	CreatedAt     db.Time `json:"createdAt"`
}

// clientRoles are the membership roles of portal contacts.
var clientRoles = []string{string(authz.ClientUser), string(authz.ClientAdministrator)}

// EngagementFindings mirrors getEngagementFindings. userID "" = no viewer.
func (s *Service) EngagementFindings(ctx context.Context, org, engagementID, userID string) ([]EngagementFinding, error) {
	return s.engagementFindings(ctx, org, engagementID, userID, nil)
}

// EngagementFindingsForActor returns engagement findings with linked evidence
// IDs filtered to evidence the actor can access.
func (s *Service) EngagementFindingsForActor(ctx context.Context, org, engagementID string, viewer app.EvidenceViewer) ([]EngagementFinding, error) {
	return s.engagementFindings(ctx, org, engagementID, viewer.UserID, &viewer)
}

func (s *Service) engagementFindings(ctx context.Context, org, engagementID, userID string, viewer *app.EvidenceViewer) ([]EngagementFinding, error) {
	q := s.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `select `+findingColumns("f")+` from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.organisation_id = $1 and f.engagement_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null order by f.created_at desc, f.id desc`, org, engagementID)
	if err != nil {
		return nil, err
	}
	out := []EngagementFinding{}
	index := map[string]int{}
	var ids []string
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		index[f.ID] = len(out)
		ids = append(ids, f.ID)
		out = append(out, EngagementFinding{Finding: f, AssetIDs: []string{}, EvidenceIDs: []string{}, Comments: []FindingComment{}, RemediationUpdates: []FindingRemediationUpdate{}})
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return out, err
	}
	pairs := func(sql string, queryArgs []any, assign func(i int, v string)) error {
		r, err := q.Query(ctx, sql, queryArgs...)
		if err != nil {
			return err
		}
		defer r.Close()
		for r.Next() {
			var findingID, v string
			if err := r.Scan(&findingID, &v); err != nil {
				return err
			}
			assign(index[findingID], v)
		}
		return r.Err()
	}
	if err := pairs(`select fa.finding_id, fa.asset_id from finding_assets fa
join assets a on a.id = fa.asset_id and a.organisation_id = fa.organisation_id
where fa.finding_id = any($1::uuid[]) and fa.organisation_id = $2 and a.deleted_at is null order by a.name asc, fa.asset_id asc`, []any{ids, org}, func(i int, v string) {
		out[i].AssetIDs = append(out[i].AssetIDs, v)
	}); err != nil {
		return nil, err
	}
	if viewer != nil {
		var evArgs db.Args
		evWhere := db.And(
			"ef.finding_id = any("+evArgs.Add(ids)+"::uuid[])",
			"ef.organisation_id = "+evArgs.Add(org),
			AccessConditionSQL(*viewer, "ev", &evArgs),
		)
		if err := pairs(`select ef.finding_id, ef.evidence_id from evidence_findings ef
join evidence ev on ev.id = ef.evidence_id and ev.organisation_id = ef.organisation_id
where `+evWhere+` order by ev.created_at asc, ef.evidence_id asc`, evArgs.Values(), func(i int, v string) {
			out[i].EvidenceIDs = append(out[i].EvidenceIDs, v)
		}); err != nil {
			return nil, err
		}
	} else {
		if err := pairs(`select ef.finding_id, ef.evidence_id from evidence_findings ef
join evidence ev on ev.id = ef.evidence_id and ev.organisation_id = ef.organisation_id
where ef.finding_id = any($1::uuid[]) and ef.organisation_id = $2 and ev.deleted_at is null order by ev.created_at asc, ef.evidence_id asc`, []any{ids, org}, func(i int, v string) {
			out[i].EvidenceIDs = append(out[i].EvidenceIDs, v)
		}); err != nil {
			return nil, err
		}
	}
	var args db.Args
	org1, ids2 := args.Add(org), args.Add(ids)
	visible := authz.VisibleToAuthor("c.visibility", "c.author_id", userID, &args)
	cr, err := q.Query(ctx, `select c.id, c.target_id, c.body, c.visibility, c.parent_id, c.author_id, c.created_at, c.edited_at, u.name,
coalesce(m.role::text = any(`+args.Add(clientRoles)+`), false)
from comments c
left join users u on u.id = c.author_id
left join organisation_members m on m.user_id = c.author_id and m.organisation_id = c.organisation_id
where c.organisation_id = `+org1+` and c.target_type = 'finding' and c.target_id = any(`+ids2+`::uuid[]) and c.deleted_at is null and `+visible+`
order by c.created_at asc, c.id asc`, args.Values()...)
	if err != nil {
		return nil, err
	}
	defer cr.Close()
	for cr.Next() {
		c := FindingComment{Comment: Comment{OrganisationID: org, TargetType: "finding", Mentions: []string{}}}
		if err := cr.Scan(&c.ID, &c.TargetID, &c.Body, &c.Visibility, &c.ParentID, &c.AuthorID, &c.CreatedAt, &c.EditedAt, &c.AuthorName, &c.FromClient); err != nil {
			return nil, err
		}
		if i, ok := index[c.TargetID]; ok {
			out[i].Comments = append(out[i].Comments, c)
		}
	}
	if err := cr.Err(); err != nil {
		return nil, err
	}
	cr.Close()
	ur, err := q.Query(ctx, `select r.finding_id, r.id, r.status, r.owner, r.note, u.name, r.created_at
from remediation_updates r left join users u on u.id = r.submitted_by
where r.organisation_id = $1 and r.finding_id = any($2::uuid[]) order by r.created_at desc, r.id desc`, org, ids)
	if err != nil {
		return nil, err
	}
	defer ur.Close()
	for ur.Next() {
		var findingID string
		var u FindingRemediationUpdate
		if err := ur.Scan(&findingID, &u.ID, &u.Status, &u.Owner, &u.Note, &u.SubmittedName, &u.CreatedAt); err != nil {
			return nil, err
		}
		if i, ok := index[findingID]; ok {
			out[i].RemediationUpdates = append(out[i].RemediationUpdates, u)
		}
	}
	return out, ur.Err()
}

// AssertFindingEngagement mirrors assertFindingEngagement.
func (s *Service) AssertFindingEngagement(ctx context.Context, org, engagementID, findingID string) (Finding, error) {
	f, err := s.requireFinding(ctx, org, findingID)
	if err != nil {
		return f, err
	}
	if f.EngagementID != engagementID {
		return f, ScopeError("")
	}
	return f, nil
}

// QaFinding is a listEngagementQaFindings row.
type QaFinding struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Status     string `json:"status"`
}

// QaFindings mirrors listEngagementQaFindings (engagement-panels.ts).
func (s *Service) QaFindings(ctx context.Context, org, engagementID string) ([]QaFinding, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select f.id, f.identifier, f.title, f.severity::text, f.status::text from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.organisation_id = $1 and f.engagement_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null
and f.status in ('ready_for_review','changes_requested','peer_reviewed','qa_approved') order by f.updated_at desc, f.id desc`, org, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []QaFinding{}
	for rows.Next() {
		var f QaFinding
		if err := rows.Scan(&f.ID, &f.Identifier, &f.Title, &f.Severity, &f.Status); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ---- retest-api.ts ---------------------------------------------------------

var retestableStatuses = []string{"published", "remediation_in_progress", "ready_for_retest", "retested", "resolved", "risk_accepted"}

// RequestRetestForAPI mirrors requestRetestForApi.
func (s *Service) RequestRetestForAPI(ctx context.Context, a Actor, findingID string, note *string) (RetestAttempt, error) {
	if !db.IsUUID(findingID) {
		return RetestAttempt{}, errInvalidUUID
	}
	var f Finding
	var attempt RetestAttempt
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		var engagementID string
		err := q.QueryRow(ctx, `select f.engagement_id from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, findingID, a.OrganisationID).Scan(&engagementID)
		if db.IsNoRows(err) {
			return ScopeError("Finding was not found")
		}
		if err != nil {
			return err
		}
		if _, err := s.requireEngagement(ctx, a.OrganisationID, engagementID); err != nil {
			return err
		}
		f, err = scanFinding(q.QueryRow(ctx, `select `+findingColumns("f")+` from findings f
where f.id = $1 and f.organisation_id = $2 and f.engagement_id = $3 and f.deleted_at is null limit 1 for update`, findingID, a.OrganisationID, engagementID))
		if db.IsNoRows(err) {
			return ScopeError("Finding was not found")
		}
		if err != nil {
			return err
		}
		if !slices.Contains(retestableStatuses, f.Status) {
			return apperr.Conflict(fmt.Sprintf("A retest cannot be requested for a %s finding", f.Status))
		}
		var open string
		err = q.QueryRow(ctx, `select id from retest_attempts where organisation_id = $1 and finding_id = $2
and status in ('requested','scheduled') limit 1`, a.OrganisationID, findingID).Scan(&open)
		if err == nil {
			return apperr.Conflict("A retest is already open for this finding")
		}
		if !db.IsNoRows(err) {
			return err
		}
		remediation := json.RawMessage("{}")
		var latest json.RawMessage
		err = q.QueryRow(ctx, `select json_build_object('id', id, 'organisationId', organisation_id, 'findingId', finding_id,
'submittedBy', submitted_by, 'status', status, 'owner', owner, 'note', note,
'createdAt', to_char(created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
from remediation_updates where organisation_id = $1 and finding_id = $2 order by created_at desc, id desc limit 1`,
			a.OrganisationID, findingID).Scan(&latest)
		if err == nil {
			remediation = latest
		} else if !db.IsNoRows(err) {
			return err
		}
		var notes any
		if note != nil && strings.TrimSpace(*note) != "" {
			notes = strings.TrimSpace(*note)
		}
		attempt, err = scanRetest(q.QueryRow(ctx, `insert into retest_attempts
(organisation_id, finding_id, requested_by, status, notes, original_finding_version, original_snapshot, remediation_snapshot)
values ($1,$2,$3,'requested',$4,$5,$6,$7) returning `+retestColumns,
			a.OrganisationID, findingID, a.UserID, notes, f.Version, findingSnapshot(f), remediation))
		if err != nil {
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "api.retest_requested", TargetType: "retest_attempt", TargetID: attempt.ID,
			Metadata: map[string]any{"findingId": findingID, "findingVersion": f.Version}})
	})
	if err != nil {
		return attempt, err
	}
	s.d.Events.Emit(ctx, events.Event{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "retest.requested",
		Title: "Retest requested for " + f.Identifier, ActionURL: "/engagements/" + f.EngagementID + "?view=retesting",
		EngagementID: f.EngagementID,
		Payload:      map[string]any{"attemptId": attempt.ID, "findingId": f.ID, "identifier": f.Identifier},
	})
	return attempt, nil
}
