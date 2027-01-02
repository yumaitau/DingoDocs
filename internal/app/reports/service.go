package reports

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
	"dingodocs/internal/logx"
	"dingodocs/internal/storage"
)

// Port of src/server/services/reports.ts. Every exported method expects to
// run inside a tenant scope (Auth.RunInOrganisation / DB.WithTenant) so
// Q(ctx) is RLS-filtered, exactly like the TS callers did.

// Actor mirrors ReportActor.
type Actor struct {
	OrganisationID string
	UserID         string
}

// ScopeError mirrors ReportScopeError (→ 404 not_found).
func ScopeError(message string) *apperr.Error {
	if message == "" {
		message = "Report is unavailable in the active organisation"
	}
	e := apperr.NotFound(message)
	e.Name = "ReportScopeError"
	return e
}

// IsScopeError reports a ReportScopeError.
func IsScopeError(err error) bool {
	e, ok := apperr.As(err)
	return ok && e.Name == "ReportScopeError"
}

// domainErr is a plain `throw new Error(message)` (500 on /api/v1, message
// kept for server-action replacements).
func domainErr(message string) error { return apperr.Domain(message) }

// Workflow mirrors reportWorkflow (key order = reportStatuses).
var Workflow = []struct {
	From string
	To   []string
}{
	{"draft", []string{"internal_review"}},
	{"internal_review", []string{"changes_requested", "qa_approved"}},
	{"changes_requested", []string{"draft", "internal_review"}},
	{"qa_approved", []string{"client_review", "approved", "changes_requested"}},
	{"client_review", []string{"changes_requested", "approved"}},
	{"approved", []string{"published", "changes_requested"}},
	{"published", []string{"superseded", "archived"}},
	{"superseded", []string{"archived"}},
	{"archived", []string{}},
}

// Statuses mirrors reportStatuses.
var Statuses = func() []string {
	out := []string{}
	for _, w := range Workflow {
		out = append(out, w.From)
	}
	return out
}()

// IsStatus reports a known report status.
func IsStatus(s string) bool { return slices.Contains(Statuses, s) }

func allowedTransition(from, to string) bool {
	return slices.Contains(nextStatuses(from), to)
}

// nextStatuses lists the statuses the workflow allows after from.
func nextStatuses(from string) []string {
	for _, w := range Workflow {
		if w.From == from {
			return w.To
		}
	}
	return nil
}

// permittedNextStatuses keeps the moves that one of roles may make.
func permittedNextStatuses(from string, roles []authz.Role) []string {
	out := []string{}
	for _, status := range nextStatuses(from) {
		permission := TransitionPermission(status)
		if slices.ContainsFunc(roles, func(r authz.Role) bool { return authz.HasPermission(r, permission) }) {
			out = append(out, status)
		}
	}
	return out
}

// permittedNextStatusesForActor filters permittedNextStatuses by the
// separation-of-duties rules enforced by Transition, and returns short user
// notes explaining any withheld move or prerequisite on the current version.
func permittedNextStatusesForActor(from string, roles []authz.Role, userID string, current *VersionRow) ([]string, []string) {
	moves := []string{}
	notes := []string{}
	for _, status := range permittedNextStatuses(from, roles) {
		if status == "qa_approved" && current != nil && current.CreatedBy != nil && *current.CreatedBy == userID {
			notes = append(notes, "Another reviewer must complete QA approval because you created this version.")
			continue
		}
		if status == "approved" && current != nil && current.ApprovedBy != nil && *current.ApprovedBy == userID {
			notes = append(notes, "Another approver must complete final approval because you completed QA approval.")
			continue
		}
		if status == "published" && current != nil && current.RenderStatus != "completed" {
			notes = append(notes, "Generate exports before publishing this version.")
		}
		moves = append(moves, status)
	}
	return moves, notes
}

// Kinds mirrors ReportKind.
var Kinds = []string{"assessment", "attestation", "remediation_letter", "retest", "zero_finding"}

// Service implements the report engine.
type Service struct {
	DB      *db.DB
	Audit   *audit.Logger
	Events  func() events.Emitter
	Storage func() storage.Provider
	// Enqueue inserts a background job in the caller's transaction. It is
	// the app.Jobs port when integrations-ops provides one, otherwise a
	// direct insert with identical columns.
	Enqueue func(ctx context.Context, organisationID, jobType string, payload map[string]any, idempotencyKey string) (string, error)
	Now     func() time.Time
	// RetryDelay overrides the fallback worker's retry backoff (tests).
	RetryDelay func(attempts int) time.Duration
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) q(ctx context.Context) db.Querier { return s.DB.Q(ctx) }

func (s *Service) audit(ctx context.Context, meta audit.RequestMeta, a Actor, action, targetType, targetID string, metadata, prev, next map[string]any) error {
	return s.Audit.Record(ctx, meta, audit.Event{
		OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: action,
		TargetType: targetType, TargetID: targetID, Metadata: metadata,
		PreviousValues: prev, NewValues: next,
	})
}

// ---- rows ----------------------------------------------------------------

// TemplateRow mirrors report_templates (drizzle key order).
type TemplateRow struct {
	ID             string          `json:"id"`
	OrganisationID string          `json:"organisationId"`
	ClientID       *string         `json:"clientId"`
	Name           string          `json:"name"`
	Version        int             `json:"version"`
	Definition     json.RawMessage `json:"definition"`
	CustomCSS      *string         `json:"customCss"`
	CreatedBy      *string         `json:"createdBy"`
	CreatedAt      db.Time         `json:"createdAt"`
	SupersededAt   *db.Time        `json:"supersededAt"`
}

const templateCols = `id::text, organisation_id::text, client_id::text, name, version, definition, custom_css, created_by::text, created_at, superseded_at`

const templateColsT = `t.id::text, t.organisation_id::text, t.client_id::text, t.name, t.version, t.definition, t.custom_css, t.created_by::text, t.created_at, t.superseded_at`

func scanTemplate(row pgx.Row) (*TemplateRow, error) {
	var t TemplateRow
	var def []byte
	if err := row.Scan(&t.ID, &t.OrganisationID, &t.ClientID, &t.Name, &t.Version, &def, &t.CustomCSS, &t.CreatedBy, &t.CreatedAt, &t.SupersededAt); err != nil {
		return nil, err
	}
	t.Definition = def
	return &t, nil
}

// ReportRow mirrors reports (drizzle key order).
type ReportRow struct {
	ID              string   `json:"id"`
	OrganisationID  string   `json:"organisationId"`
	ClientID        string   `json:"clientId"`
	EngagementID    string   `json:"engagementId"`
	TemplateID      *string  `json:"templateId"`
	TemplateVersion *int     `json:"templateVersion"`
	Title           string   `json:"title"`
	Kind            string   `json:"kind"`
	Status          string   `json:"status"`
	RetainUntil     *db.Time `json:"retainUntil"`
	CurrentVersion  int      `json:"currentVersion"`
	CreatedBy       *string  `json:"createdBy"`
	CreatedAt       db.Time  `json:"createdAt"`
	UpdatedAt       db.Time  `json:"updatedAt"`
}

const reportCols = `id::text, organisation_id::text, client_id::text, engagement_id::text, template_id::text, template_version, title, kind, status::text, retain_until, current_version, created_by::text, created_at, updated_at`

const reportColsR = `r.id::text, r.organisation_id::text, r.client_id::text, r.engagement_id::text, r.template_id::text, r.template_version, r.title, r.kind, r.status::text, r.retain_until, r.current_version, r.created_by::text, r.created_at, r.updated_at`

func scanReport(row pgx.Row) (*ReportRow, error) {
	var r ReportRow
	err := row.Scan(&r.ID, &r.OrganisationID, &r.ClientID, &r.EngagementID, &r.TemplateID, &r.TemplateVersion, &r.Title, &r.Kind, &r.Status, &r.RetainUntil, &r.CurrentVersion, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	return &r, err
}

// VersionRow mirrors report_versions (drizzle key order). RedactionTerms is
// server-only and never serialised.
type VersionRow struct {
	ID                 string            `json:"id"`
	OrganisationID     string            `json:"organisationId"`
	ReportID           string            `json:"reportId"`
	Version            int               `json:"version"`
	Status             string            `json:"status"`
	Content            json.RawMessage   `json:"content"`
	RedactionTerms     []string          `json:"-"`
	Immutable          bool              `json:"immutable"`
	ClientVisible      bool              `json:"clientVisible"`
	StorageKeyPDF      *string           `json:"storageKeyPdf"`
	StorageKeyDOCX     *string           `json:"storageKeyDocx"`
	ExportKeys         map[string]string `json:"exportKeys"`
	ExportChecksums    map[string]string `json:"exportChecksums"`
	RenderStatus       string            `json:"renderStatus"`
	RenderError        *string           `json:"renderError"`
	RenderedAt         *db.Time          `json:"renderedAt"`
	Checksum           *string           `json:"checksum"`
	CreatedBy          *string           `json:"createdBy"`
	ApprovedBy         *string           `json:"approvedBy"`
	ApprovedAt         *db.Time          `json:"approvedAt"`
	ClientApprovedBy   *string           `json:"clientApprovedBy"`
	ClientApprovedAt   *db.Time          `json:"clientApprovedAt"`
	PublishedAt        *db.Time          `json:"publishedAt"`
	CreatedAt          db.Time           `json:"createdAt"`
	TemplateID         *string           `json:"templateId"`
	TemplateVersion    *int              `json:"templateVersion"`
	TemplateSwitchUndo json.RawMessage   `json:"-"`
	ReviewBaseline     json.RawMessage   `json:"-"`
}

const versionCols = `id::text, organisation_id::text, report_id::text, version, status::text, content, redaction_terms, immutable, client_visible, storage_key_pdf, storage_key_docx, export_keys, export_checksums, render_status, render_error, rendered_at, checksum, created_by::text, approved_by::text, approved_at, client_approved_by::text, client_approved_at, published_at, created_at, template_id::text, template_version, template_switch_undo, review_baseline`

const versionColsV = `v.id::text, v.organisation_id::text, v.report_id::text, v.version, v.status::text, v.content, v.redaction_terms, v.immutable, v.client_visible, v.storage_key_pdf, v.storage_key_docx, v.export_keys, v.export_checksums, v.render_status, v.render_error, v.rendered_at, v.checksum, v.created_by::text, v.approved_by::text, v.approved_at, v.client_approved_by::text, v.client_approved_at, v.published_at, v.created_at, v.template_id::text, v.template_version, v.template_switch_undo, v.review_baseline`

func scanVersion(row pgx.Row) (*VersionRow, error) {
	var v VersionRow
	var content, keys, sums, undo, reviewBaseline []byte
	err := row.Scan(&v.ID, &v.OrganisationID, &v.ReportID, &v.Version, &v.Status, &content, &v.RedactionTerms, &v.Immutable, &v.ClientVisible,
		&v.StorageKeyPDF, &v.StorageKeyDOCX, &keys, &sums, &v.RenderStatus, &v.RenderError, &v.RenderedAt, &v.Checksum,
		&v.CreatedBy, &v.ApprovedBy, &v.ApprovedAt, &v.ClientApprovedBy, &v.ClientApprovedAt, &v.PublishedAt, &v.CreatedAt, &v.TemplateID, &v.TemplateVersion, &undo, &reviewBaseline)
	if err != nil {
		return nil, err
	}
	v.Content = content
	v.TemplateSwitchUndo = undo
	v.ReviewBaseline = reviewBaseline
	v.ExportKeys, v.ExportChecksums = map[string]string{}, map[string]string{}
	_ = json.Unmarshal(keys, &v.ExportKeys)
	_ = json.Unmarshal(sums, &v.ExportChecksums)
	return &v, nil
}

func scanVersionWithClient(row pgx.Row) (*VersionRow, string, error) {
	var v VersionRow
	var content, keys, sums, undo, reviewBaseline []byte
	var clientID string
	err := row.Scan(&v.ID, &v.OrganisationID, &v.ReportID, &v.Version, &v.Status, &content, &v.RedactionTerms, &v.Immutable, &v.ClientVisible,
		&v.StorageKeyPDF, &v.StorageKeyDOCX, &keys, &sums, &v.RenderStatus, &v.RenderError, &v.RenderedAt, &v.Checksum,
		&v.CreatedBy, &v.ApprovedBy, &v.ApprovedAt, &v.ClientApprovedBy, &v.ClientApprovedAt, &v.PublishedAt, &v.CreatedAt, &v.TemplateID, &v.TemplateVersion, &undo, &reviewBaseline, &clientID)
	if err != nil {
		return nil, "", err
	}
	v.Content = content
	v.TemplateSwitchUndo = undo
	v.ReviewBaseline = reviewBaseline
	v.ExportKeys, v.ExportChecksums = map[string]string{}, map[string]string{}
	_ = json.Unmarshal(keys, &v.ExportKeys)
	_ = json.Unmarshal(sums, &v.ExportChecksums)
	return &v, clientID, nil
}

// MarshalJSON keeps exportKeys/exportChecksums in reportFormats order is not
// needed (drizzle returned jsonb key order); Go sorts map keys, which is
// acceptable for these maps (documented deviation).

// TransitionRow mirrors report_transitions.
type TransitionRow struct {
	ID              string  `json:"id"`
	OrganisationID  string  `json:"organisationId"`
	ReportID        string  `json:"reportId"`
	ReportVersionID string  `json:"reportVersionId"`
	FromStatus      string  `json:"fromStatus"`
	ToStatus        string  `json:"toStatus"`
	ActorID         *string `json:"actorId"`
	Comment         *string `json:"comment"`
	CreatedAt       db.Time `json:"createdAt"`
}

type engagementRow struct {
	ID, OrganisationID, ClientID, Name, Reference string
	Type, Status, Objectives, Constraints         *string
	StartDate, EndDate                            *string
	ArchivedAt                                    *time.Time
}

func (s *Service) requireTemplate(ctx context.Context, organisationID, id string) (*TemplateRow, error) {
	if !db.IsUUID(id) {
		return nil, ScopeError("")
	}
	t, err := scanTemplate(s.q(ctx).QueryRow(ctx, `select `+templateCols+` from report_templates where id = $1 and organisation_id = $2 limit 1`, id, organisationID))
	if db.IsNoRows(err) {
		return nil, ScopeError("")
	}
	return t, err
}

func (s *Service) requireReport(ctx context.Context, organisationID, id string) (*ReportRow, error) {
	return s.loadReport(ctx, organisationID, id, false)
}

func (s *Service) lockReport(ctx context.Context, organisationID, id string) (*ReportRow, error) {
	return s.loadReport(ctx, organisationID, id, true)
}

// lockReportAndWritableEngagement acquires locks in canonical parent-before-child
// order (engagements FOR SHARE -> reports FOR UPDATE) so report mutations cannot
// deadlock against engagement archival or sibling writes.
func (s *Service) lockReportAndWritableEngagement(ctx context.Context, organisationID, id string) (*ReportRow, error) {
	if !db.IsUUID(id) {
		return nil, ScopeError("")
	}
	var engagementID string
	err := s.q(ctx).QueryRow(ctx, `select r.engagement_id::text from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.id = $1 and r.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, id, organisationID).Scan(&engagementID)
	if db.IsNoRows(err) {
		return nil, ScopeError("")
	}
	if err != nil {
		return nil, err
	}
	if err := s.lockWritableEngagement(ctx, organisationID, engagementID); err != nil {
		return nil, err
	}
	r, err := s.lockReport(ctx, organisationID, id)
	if err != nil {
		return nil, err
	}
	if r.EngagementID != engagementID {
		return nil, ScopeError("")
	}
	return r, nil
}

func (s *Service) loadReport(ctx context.Context, organisationID, id string, forUpdate bool) (*ReportRow, error) {
	if !db.IsUUID(id) {
		return nil, ScopeError("")
	}
	lock := ""
	if forUpdate {
		lock = " for update of r"
	}
	r, err := scanReport(s.q(ctx).QueryRow(ctx, `select `+reportColsR+` from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.id = $1 and r.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`+lock, id, organisationID))
	if db.IsNoRows(err) {
		return nil, ScopeError("")
	}
	return r, err
}

func (s *Service) requireCurrentVersion(ctx context.Context, organisationID string, r *ReportRow, forUpdate bool) (*VersionRow, error) {
	lock := ""
	if forUpdate {
		lock = " for update"
	}
	v, err := scanVersion(s.q(ctx).QueryRow(ctx, `select `+versionCols+` from report_versions where organisation_id = $1 and report_id = $2 and version = $3 limit 1`+lock, organisationID, r.ID, r.CurrentVersion))
	if db.IsNoRows(err) {
		return nil, ScopeError("Current report version is unavailable")
	}
	return v, err
}

func (s *Service) requireEngagement(ctx context.Context, organisationID, id string) (*engagementRow, error) {
	if !db.IsUUID(id) {
		return nil, ScopeError("")
	}
	var e engagementRow
	err := s.q(ctx).QueryRow(ctx, `select e.id::text, e.organisation_id::text, e.client_id::text, e.name, e.reference, e.type, e.status::text,
e.objectives, e.constraints, e.start_date::text, e.end_date::text, e.archived_at
from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, id, organisationID).
		Scan(&e.ID, &e.OrganisationID, &e.ClientID, &e.Name, &e.Reference, &e.Type, &e.Status, &e.Objectives, &e.Constraints, &e.StartDate, &e.EndDate, &e.ArchivedAt)
	if db.IsNoRows(err) {
		return nil, ScopeError("")
	}
	return &e, err
}

func assertWritable(status string, archivedAt *time.Time) error {
	if archivedAt != nil || status == "archived" || status == "cancelled" {
		return apperr.EngagementReadOnly()
	}
	return nil
}

// lockWritableEngagement mirrors lockWritableEngagement (FOR SHARE).
func (s *Service) lockWritableEngagement(ctx context.Context, organisationID, engagementID string) error {
	if !db.IsUUID(engagementID) {
		return ScopeError("")
	}
	var status string
	var archivedAt *time.Time
	err := s.q(ctx).QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null for share of e, c`, engagementID, organisationID).Scan(&status, &archivedAt)
	if db.IsNoRows(err) {
		return ScopeError("")
	}
	if err != nil {
		return err
	}
	return assertWritable(status, archivedAt)
}

// ---- validation ----------------------------------------------------------

// ValidateTemplate mirrors validateReportTemplate (mutates sections/exam).
func ValidateTemplate(raw []byte) (*TemplateDefinition, error) {
	if len(raw) > MaxLayoutLength {
		return nil, invalid("Report layout exceeds the 40 MB limit")
	}
	var def TemplateDefinition
	if err := json.Unmarshal(raw, &def); err != nil {
		if json.Valid(raw) {
			// Well-formed JSON with the wrong shape: TS reached a zod parse
			// (or a TypeError) and the editor showed its fallback text.
			return nil, zodFail([]any{}, "invalid_type", "Invalid input")
		}
		// TS: JSON.parse threw a SyntaxError whose V8 message the editor
		// displayed verbatim; the wording cannot be reproduced exactly.
		return nil, invalid("Report layout is not valid JSON")
	}
	sections, err := ParseReportSections(def.Sections)
	if err != nil {
		return nil, err
	}
	def.Sections = sections
	if def.Exam, err = ParseExam(def.Exam); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, sct := range def.Sections {
		if strings.TrimSpace(sct.ID) == "" || ids[sct.ID] {
			return nil, invalid("Report section identifiers must be unique")
		}
		ids[sct.ID] = true
		if sct.Type == "reusable_content" && deref(sct.ReusableKey) == "" {
			return nil, invalid("Reusable sections require a reusable content key")
		}
	}
	if !hexColour.MatchString(def.Branding.PrimaryColour) || !hexColour.MatchString(def.Branding.AccentColour) {
		return nil, invalid("Brand colours must use six-digit hexadecimal values")
	}
	if def.Typography.BodySize < 8 || def.Typography.BodySize > 16 {
		return nil, invalid("Report body text must be between 8 and 16 points")
	}
	if def.Typography.PageSize != nil {
		if *def.Typography.PageSize == "" {
			def.Typography.PageSize = nil
		} else if *def.Typography.PageSize != "A4" && *def.Typography.PageSize != "LETTER" {
			return nil, invalid("Report page size must be A4 or LETTER")
		}
	}
	return &def, nil
}

// ---- templates -----------------------------------------------------------

// CreateTemplate mirrors createReportTemplate.
func (s *Service) CreateTemplate(ctx context.Context, meta audit.RequestMeta, a Actor, name, clientID string, definition []byte, customCSS *string) (*TemplateRow, error) {
	def, err := ValidateTemplate(definition)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	stored, _ := json.Marshal(def)
	var row *TemplateRow
	err = s.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		if clientID != "" {
			if !db.IsUUID(clientID) {
				return ScopeError("Client is unavailable")
			}
			var id string
			err := q.QueryRow(ctx, `select id::text from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`, clientID, a.OrganisationID).Scan(&id)
			if db.IsNoRows(err) {
				return ScopeError("Client is unavailable")
			}
			if err != nil {
				return err
			}
		}
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, "report_template:"+a.OrganisationID+":"+name); err != nil {
			return err
		}
		var latest int
		var latestClientID *string
		err := q.QueryRow(ctx, `select version, client_id::text from report_templates where organisation_id = $1 and name = $2 order by version desc limit 1 for update`, a.OrganisationID, name).Scan(&latest, &latestClientID)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if latest > 0 && deref(latestClientID) != clientID {
			return domainErr("A report template with this name already exists for a different scope. Choose a different name.")
		}
		row, err = scanTemplate(q.QueryRow(ctx, `insert into report_templates (organisation_id, client_id, name, version, definition, custom_css, created_by)
values ($1, $2, $3, $4, $5, $6, $7) returning `+templateCols,
			a.OrganisationID, nullable(clientID), name, latest+1, stored, customCSS, a.UserID))
		if err != nil {
			return err
		}
		if latest > 0 {
			if _, err := q.Exec(ctx, `update report_templates set superseded_at = $1 where organisation_id = $2 and name = $3 and id <> $4 and superseded_at is null`, s.now(), a.OrganisationID, name, row.ID); err != nil {
				return err
			}
		}
		var client any
		if clientID != "" {
			client = clientID
		}
		return s.audit(ctx, meta, a, "report_template.created", "report_template", row.ID,
			map[string]any{"name": name, "version": row.Version, "clientId": client}, nil, nil)
	})
	return row, err
}

// ReviseTemplate mirrors reviseReportTemplate.
func (s *Service) ReviseTemplate(ctx context.Context, meta audit.RequestMeta, a Actor, templateID string, definition []byte, customCSS *string) (*TemplateRow, error) {
	def, err := ValidateTemplate(definition)
	if err != nil {
		return nil, err
	}
	var out *TemplateRow
	err = s.DB.Tx(ctx, func(ctx context.Context) error {
		t, err := s.requireTemplate(ctx, a.OrganisationID, templateID)
		if err != nil {
			return err
		}
		if t.ClientID != nil {
			var id string
			err := s.q(ctx).QueryRow(ctx, `select id::text from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`, *t.ClientID, a.OrganisationID).Scan(&id)
			if db.IsNoRows(err) {
				return ScopeError("Client is unavailable")
			}
			if err != nil {
				return err
			}
		}
		if _, err := s.q(ctx).Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, "report_template:"+a.OrganisationID+":"+t.Name); err != nil {
			return err
		}
		var latestID string
		err = s.q(ctx).QueryRow(ctx, `select id::text from report_templates where organisation_id = $1 and name = $2 order by version desc limit 1 for update`, a.OrganisationID, t.Name).Scan(&latestID)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if latestID != t.ID || t.SupersededAt != nil {
			return domainErr("Only the latest report template can be revised")
		}
		stored, _ := json.Marshal(def)
		out, err = scanTemplate(s.q(ctx).QueryRow(ctx, `insert into report_templates (organisation_id, client_id, name, version, definition, custom_css, created_by)
values ($1, $2, $3, $4, $5, $6, $7) returning `+templateCols, a.OrganisationID, t.ClientID, t.Name, t.Version+1, stored, customCSS, a.UserID))
		if err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `update report_templates set superseded_at = $1 where id = $2 and organisation_id = $3`, s.now(), t.ID, a.OrganisationID); err != nil {
			return err
		}
		return s.audit(ctx, meta, a, "report_template.revised", "report_template", out.ID,
			map[string]any{"previousTemplateId": t.ID, "version": out.Version}, nil, nil)
	})
	return out, err
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ---- model building -------------------------------------------------------

type clientDefaults struct {
	ReportPreferences map[string]any
	RetentionPolicy   map[string]any
}

func (s *Service) readClientDefaults(ctx context.Context, organisationID, clientID string) (*clientDefaults, error) {
	var prefs, policy []byte
	err := s.q(ctx).QueryRow(ctx, `select report_preferences, retention_policy from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, clientID, organisationID).Scan(&prefs, &policy)
	if db.IsNoRows(err) {
		return nil, domainErr("Client was not found")
	}
	if err != nil {
		return nil, err
	}
	out := &clientDefaults{ReportPreferences: map[string]any{}, RetentionPolicy: map[string]any{}}
	_ = json.Unmarshal(prefs, &out.ReportPreferences)
	_ = json.Unmarshal(policy, &out.RetentionPolicy)
	if out.ReportPreferences == nil {
		out.ReportPreferences = map[string]any{}
	}
	if out.RetentionPolicy == nil {
		out.RetentionPolicy = map[string]any{}
	}
	return out, nil
}

// positiveDays mirrors positiveDays (src/lib/clients/policy.ts).
func positiveDays(v any) (int, bool) {
	var n float64
	switch x := v.(type) {
	case float64:
		n = x
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil {
			return 0, false
		}
		n = f
	case bool:
		if x {
			n = 1
		}
	default:
		return 0, false
	}
	if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 || n > 36_500 {
		return 0, false
	}
	return int(math.Floor(n)), true
}

// applyClientPreferences mirrors applyClientReportPreferences, merging client
// redactionTerms with any template-defined redactionTerms so client rules can
// never be bypassed by template variables.
func applyClientPreferences(def *TemplateDefinition, prefs map[string]any) {
	if prefs == nil {
		return
	}
	var pageSize *string
	if p, ok := prefs["pageSize"].(string); ok && (p == "A4" || p == "LETTER") {
		pageSize = &p
	}
	var clientTerms []string
	switch raw := prefs["redactionTerms"].(type) {
	case string:
		clientTerms = ParseRedactionTerms(raw)
	case []any:
		for _, item := range raw {
			if s, ok := item.(string); ok {
				clientTerms = append(clientTerms, ParseRedactionTerms(s)...)
			}
		}
	}
	if deref(def.Typography.PageSize) == "" {
		def.Typography.PageSize = pageSize
	}
	terms := strings.Join(clientTerms, ",")
	if terms == "" {
		return
	}
	current := strings.TrimSpace(def.Variables["redactionTerms"])
	next := terms
	if current != "" {
		next = current + "," + terms
	}
	if def.Variables == nil {
		def.Variables = map[string]string{}
	}
	def.Variables["redactionTerms"] = next
}

const issueDateLabel = "Date of issue"

// issueDate is today for the person making the report. In UTC it would be
// yesterday for most of an Australian morning.
func (s *Service) issueDate(ctx context.Context, userID string) (string, error) {
	var zone string
	if err := s.q(ctx).QueryRow(ctx, `select coalesce((select time_zone from users where id::text = $1), 'UTC')`, userID).Scan(&zone); err != nil {
		return "", err
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location = time.UTC
	}
	return s.now().In(location).Format("2006-01-02"), nil
}

type buildInput struct {
	OrganisationID, ReportID, ReportVersionID string
	// ActorID is the person making the report. Its dates are in their time zone.
	ActorID       string
	Version       int
	Title         string
	Engagement    *engagementRow
	Template      *TemplateRow
	Kind          string
	Preferences   map[string]any
	PreviousTerms []string
	// RetainedSnapshot, when set (for template switching), evaluates section
	// conditions, finding counts, and generated.date against the report's
	// frozen snapshot instead of live engagement records.
	RetainedSnapshot *DocumentModel
}

var interpolation = regexp.MustCompile(`\{\{\s*([\w.]+)\s*\}\}`)

type orgBranding struct {
	OrganisationName *string `json:"organisationName"`
	LogoURL          *string `json:"logoUrl"`
	PrimaryColour    *string `json:"primaryColour"`
	AccentColour     *string `json:"accentColour"`
	Tagline          *string `json:"tagline"`
	Address          *string `json:"address"`
	Website          *string `json:"website"`
	ContactEmail     *string `json:"contactEmail"`
	ContactPhone     *string `json:"contactPhone"`
	WhiteLabel       *bool   `json:"whiteLabel"`
	PreparedBy       *string `json:"preparedBy"`
}

// mergeBranding mirrors `{...organisationBranding, ...definition.branding}`:
// a template key that is present (even "") wins over the organisation's.
func mergeBranding(org orgBranding, tpl Branding) orgBranding {
	pick := func(t, o *string) *string {
		if t != nil {
			return t
		}
		return o
	}
	out := org
	out.OrganisationName = pick(tpl.OrganisationName, org.OrganisationName)
	out.LogoURL = pick(tpl.LogoURL, org.LogoURL)
	out.PrimaryColour = ptr(tpl.PrimaryColour)
	out.AccentColour = ptr(tpl.AccentColour)
	out.Tagline = pick(tpl.Tagline, org.Tagline)
	out.Address = pick(tpl.Address, org.Address)
	out.Website = pick(tpl.Website, org.Website)
	out.ContactEmail = pick(tpl.ContactEmail, org.ContactEmail)
	out.ContactPhone = pick(tpl.ContactPhone, org.ContactPhone)
	out.PreparedBy = pick(tpl.PreparedBy, org.PreparedBy)
	if tpl.WhiteLabel != nil {
		out.WhiteLabel = tpl.WhiteLabel
	}
	return out
}

func strList(raw []string) []string {
	if raw == nil {
		return []string{}
	}
	return raw
}

// buildModel mirrors buildReportModel.
func (s *Service) buildModel(ctx context.Context, in buildInput) (*DocumentModel, []string, error) {
	q := s.q(ctx)
	prefs := in.Preferences
	if prefs == nil {
		d, err := s.readClientDefaults(ctx, in.OrganisationID, in.Engagement.ClientID)
		if err != nil {
			return nil, nil, err
		}
		prefs = d.ReportPreferences
	}
	def, err := decodeDefinition(in.Template.Definition)
	if err != nil {
		return nil, nil, err
	}
	if kind := sectionsForKind(orDefault(in.Kind, "assessment")); kind != nil {
		def.Sections = kind
	}
	applyClientPreferences(def, prefs)

	var orgName string
	var orgBrand orgBranding
	var orgBrandRaw []byte
	if err := q.QueryRow(ctx, `select name, branding from organisations where id = $1 and deleted_at is null limit 1`, in.OrganisationID).Scan(&orgName, &orgBrandRaw); err != nil && !db.IsNoRows(err) {
		return nil, nil, err
	}
	_ = json.Unmarshal(orgBrandRaw, &orgBrand)
	var clientName string
	var clientAddress, clientIndustry *string
	var clientBrandRaw []byte
	clientFound := true
	err = q.QueryRow(ctx, `select name, branding, address, industry from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, in.Engagement.ClientID, in.OrganisationID).
		Scan(&clientName, &clientBrandRaw, &clientAddress, &clientIndustry)
	if db.IsNoRows(err) {
		clientFound = false
	} else if err != nil {
		return nil, nil, err
	}
	var clientBrand struct {
		LogoURL *string `json:"logoUrl"`
	}
	_ = json.Unmarshal(clientBrandRaw, &clientBrand)

	var scope []ScopeRow
	var scopeVersionID string
	err = q.QueryRow(ctx, `select id::text from scope_versions where organisation_id = $1 and engagement_id = $2 and status = 'approved' order by version desc limit 1`, in.OrganisationID, in.Engagement.ID).Scan(&scopeVersionID)
	if err != nil && !db.IsNoRows(err) {
		return nil, nil, err
	}
	scope = []ScopeRow{}
	if scopeVersionID != "" {
		rows, err := q.Query(ctx, `select name, value, scope_status from scope_items where organisation_id = $1 and scope_version_id = $2 order by name asc, id asc`, in.OrganisationID, scopeVersionID)
		if err != nil {
			return nil, nil, err
		}
		scope, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScopeRow, error) {
			var x ScopeRow
			return x, r.Scan(&x.Name, &x.Value, &x.Status)
		})
		if err != nil {
			return nil, nil, err
		}
	}
	rows, err := q.Query(ctx, `select name, type, identifier, criticality from assets where organisation_id = $1 and engagement_id = $2 and deleted_at is null order by name asc, id asc`, in.OrganisationID, in.Engagement.ID)
	if err != nil {
		return nil, nil, err
	}
	assets, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (AssetRow, error) {
		var x AssetRow
		return x, r.Scan(&x.Name, &x.Type, &x.Identifier, &x.Criticality)
	})
	if err != nil {
		return nil, nil, err
	}

	type findingRow struct {
		id string
		m  FindingModel
	}
	rows, err = q.Query(ctx, `select id::text, identifier, title, severity::text as severity_text, status::text as status_text, executive_summary, technical_detail, reproduction_steps,
proof_of_concept, business_impact, technical_impact, remediation, "references", mappings, cwe, owasp, attack_techniques, cve, epss_score, kev,
compliance_tags, cvss_vector, cvss_score::text, case when status = 'retested' then retest_status end
from findings where organisation_id = $1 and engagement_id = $2 and status::text = any($3) and deleted_at is null
order by findings.severity desc, findings.identifier asc, findings.id asc`, in.OrganisationID, in.Engagement.ID, ReportableFindingStatuses)
	if err != nil {
		return nil, nil, err
	}
	findingRows, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (findingRow, error) {
		var x findingRow
		var mappings []byte
		var kev bool
		var refs, techniques, tags []string
		err := r.Scan(&x.id, &x.m.Identifier, &x.m.Title, &x.m.Severity, &x.m.Status, &x.m.ExecutiveSummary, &x.m.TechnicalDetail, &x.m.ReproductionSteps,
			&x.m.ProofOfConcept, &x.m.BusinessImpact, &x.m.TechnicalImpact, &x.m.Remediation, &refs, &mappings, &x.m.CWE, &x.m.OWASP, &techniques,
			&x.m.CVE, &x.m.EPSSScore, &kev, &tags, &x.m.CVSSVector, &x.m.CVSSScore, &x.m.RetestOutcome)
		x.m.References, x.m.AttackTechniques, x.m.ComplianceTags = strList(refs), strList(techniques), strList(tags)
		x.m.KEV = &kev
		x.m.Mappings = []json.RawMessage{}
		if len(mappings) > 0 {
			var list []json.RawMessage
			if json.Unmarshal(mappings, &list) == nil && list != nil {
				x.m.Mappings = list
			}
		}
		return x, err
	})
	if err != nil {
		return nil, nil, err
	}
	findingIDs := make([]string, len(findingRows))
	for i, f := range findingRows {
		findingIDs[i] = f.id
	}

	rows, err = q.Query(ctx, `select id::text, original_filename, media_type, classification::text, sha256 from evidence
where organisation_id = $1 and engagement_id = $2 and deleted_at is null and quarantined_at is null and malware_scan_status not in ('infected', 'pending') order by original_filename asc, id asc`, in.OrganisationID, in.Engagement.ID)
	if err != nil {
		return nil, nil, err
	}
	type evRow struct {
		id string
		EvidenceRow
	}
	evidenceRows, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (evRow, error) {
		var x evRow
		return x, r.Scan(&x.id, &x.Filename, &x.MediaType, &x.Classification, &x.SHA256)
	})
	if err != nil {
		return nil, nil, err
	}
	linked := map[string]bool{}
	assetsByFinding := map[string][]string{}
	if len(findingIDs) > 0 {
		rows, err = q.Query(ctx, `select evidence_id::text from evidence_findings where organisation_id = $1 and finding_id::text = any($2)`, in.OrganisationID, findingIDs)
		if err != nil {
			return nil, nil, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, nil, err
		}
		for _, id := range ids {
			linked[id] = true
		}
		rows, err = q.Query(ctx, `select fa.finding_id::text, a.name from finding_assets fa join assets a on a.id = fa.asset_id and a.organisation_id = fa.organisation_id
where fa.organisation_id = $1 and fa.finding_id::text = any($2) and a.deleted_at is null order by a.name asc, a.id asc`, in.OrganisationID, findingIDs)
		if err != nil {
			return nil, nil, err
		}
		type link struct{ finding, name string }
		links, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (link, error) {
			var l link
			return l, r.Scan(&l.finding, &l.name)
		})
		if err != nil {
			return nil, nil, err
		}
		for _, l := range links {
			assetsByFinding[l.finding] = append(assetsByFinding[l.finding], l.name)
		}
	}
	register := []EvidenceRow{}
	for _, e := range evidenceRows {
		if e.Classification == "client_visible" || linked[e.id] {
			register = append(register, e.EvidenceRow)
		}
	}
	var riskMatrix *RiskMatrix
	for _, clause := range []string{"client_id = $2", "client_id is null"} {
		args := []any{in.OrganisationID}
		if clause == "client_id = $2" {
			args = append(args, in.Engagement.ClientID)
		}
		var raw []byte
		err := q.QueryRow(ctx, `select definition from risk_matrices where organisation_id = $1 and `+clause+` and is_default = true and superseded_at is null order by version desc, id desc limit 1`, args...).Scan(&raw)
		if err == nil {
			var rm RiskMatrix
			if json.Unmarshal(raw, &rm) == nil {
				riskMatrix = &rm
			}
			break
		}
		if !db.IsNoRows(err) {
			return nil, nil, err
		}
	}

	branding := mergeBranding(orgBrand, def.Branding)
	organisationName := orDefault(orgName, "Organisation")
	if branding.OrganisationName != nil {
		organisationName = *branding.OrganisationName
	}
	if !clientFound {
		clientName = "Client"
	}
	whiteLabel := branding.WhiteLabel != nil && *branding.WhiteLabel
	startDate, endDate := deref(in.Engagement.StartDate), deref(in.Engagement.EndDate)

	terms := []string{}
	seenTerm := map[string]bool{}
	for _, t := range append(append([]string{}, in.PreviousTerms...), ParseRedactionTerms(def.Variables["redactionTerms"])...) {
		if !seenTerm[t] {
			seenTerm[t] = true
			terms = append(terms, t)
		}
	}
	var findings []FindingModel
	var counts Counts
	issued, err := s.issueDate(ctx, in.ActorID)
	if err != nil {
		return nil, nil, err
	}
	var generatedDate string
	if in.RetainedSnapshot != nil {
		scope = redactScopeList(in.RetainedSnapshot.Scope, terms)
		assets = redactAssetList(in.RetainedSnapshot.Assets, terms)
		register = redactEvidenceList(in.RetainedSnapshot.Evidence, terms)
		findings = redactFindingList(in.RetainedSnapshot.Findings, terms)
		counts = severityCountsFor(findings)
		for _, row := range in.RetainedSnapshot.DocumentControl {
			if row.Field == issueDateLabel {
				generatedDate = row.Value
			}
		}
		if generatedDate == "" {
			generatedDate = issued
		}
	} else {
		for i := range scope {
			if len(terms) > 0 {
				scope[i].Name = RedactReportText(scope[i].Name, terms)
				scope[i].Value = RedactReportText(scope[i].Value, terms)
			}
		}
		for i := range assets {
			if len(terms) > 0 {
				assets[i].Name = RedactReportText(assets[i].Name, terms)
				assets[i].Identifier = RedactReportText(assets[i].Identifier, terms)
			}
		}
		for i := range register {
			if len(terms) > 0 {
				register[i].Filename = RedactReportText(register[i].Filename, terms)
			}
		}
		findings = make([]FindingModel, 0, len(findingRows))
		for _, f := range findingRows {
			m := f.m
			m.AffectedAssets = strList(assetsByFinding[f.id])
			findings = append(findings, redactFinding(m, terms))
		}
		counts = severityCountsFor(findings)
		generatedDate = issued
	}
	variables := map[string]string{
		"organisation.name":      organisationName,
		"organisation.tagline":   deref(branding.Tagline),
		"client.name":            clientName,
		"client.industry":        deref(clientIndustry),
		"engagement.name":        in.Engagement.Name,
		"engagement.reference":   in.Engagement.Reference,
		"engagement.type":        deref(in.Engagement.Type),
		"engagement.status":      deref(in.Engagement.Status),
		"engagement.startDate":   startDate,
		"engagement.endDate":     endDate,
		"engagement.objectives":  deref(in.Engagement.Objectives),
		"engagement.constraints": deref(in.Engagement.Constraints),
		"finding.critical":       strconv.Itoa(counts.Get("critical")),
		"finding.high":           strconv.Itoa(counts.Get("high")),
		"finding.medium":         strconv.Itoa(counts.Get("medium")),
		"finding.low":            strconv.Itoa(counts.Get("low")),
		"finding.informational":  strconv.Itoa(counts.Get("informational")),
		"report.title":           in.Title,
		"report.version":         strconv.Itoa(in.Version),
		"report.classification":  def.Classification,
		"generated.date":         generatedDate,
	}
	for k, v := range def.Variables {
		variables[k] = v
	}
	delete(variables, "redactionTerms")
	interpolate := func(v *string) string {
		if v == nil {
			return ""
		}
		return interpolation.ReplaceAllStringFunc(*v, func(m string) string {
			return variables[interpolation.FindStringSubmatch(m)[1]]
		})
	}
	interpolatePtr := func(v *string) *string {
		if v == nil {
			return nil
		}
		out := interpolate(v)
		return &out
	}
	ctxValues := map[string]any{
		"hasFindings": len(findings) > 0,
		"hasEvidence": len(register) > 0,
		"hasScope":    len(scope) > 0,
		"status":      deref(in.Engagement.Status),
		"hasCritical": counts.Get("critical") > 0,
		"hasHigh":     counts.Get("high") > 0,
	}
	sections := []ModelSection{}
	for _, sd := range def.Sections {
		if !conditionMatches(sd.Condition, ctxValues) {
			continue
		}
		raw := resolveSectionContent(sd, def)
		var content *string
		if sd.Type == "code" {
			content = raw
		} else {
			v := interpolate(raw)
			content = &v
		}
		ms := ModelSection{}
		if sd.Type == "executive_summary" {
			auto := strings.TrimSpace(deref(content)) == ""
			if auto {
				content = ptr(DefaultExecutiveSummary(counts, findings))
			}
			ms.AutoSummary = &auto
		}
		if len(terms) > 0 && content != nil && *content != "" {
			content = ptr(RedactReportText(*content, terms))
		}
		d := sd
		d.Content = nil
		title := interpolatePtr(sd.Title)
		if len(terms) > 0 && title != nil && *title != "" {
			title = ptr(RedactReportText(*title, terms))
		}
		d.Title = title
		ms.Definition = d
		ms.Content = content
		sections = append(sections, ms)
	}
	testingWindow := "Not recorded"
	if startDate != "" || endDate != "" {
		testingWindow = orDefault(startDate, "not recorded") + " – " + orDefault(endDate, "not recorded")
	}
	contacts := []ContactRow{{Role: "Assessing organisation", Name: organisationName, Email: branding.ContactEmail, Phone: branding.ContactPhone}}
	if branding.PreparedBy != nil && *branding.PreparedBy != "" {
		contacts = append(contacts, ContactRow{Role: "Prepared by", Name: *branding.PreparedBy, Email: branding.ContactEmail})
	}
	pageSize := "A4"
	switch {
	case deref(def.Typography.PageSize) == "LETTER":
		pageSize = "LETTER"
	case deref(def.Typography.PageSize) == "" && in.RetainedSnapshot != nil && deref(in.RetainedSnapshot.Theme.PageSize) != "A4":
		// Nobody chose a size, so a draft that changes template keeps its own.
		// Older drafts that name none are US Letter.
		pageSize = "LETTER"
	}
	showPages := true
	if def.Footer.ShowPageNumbers != nil {
		showPages = *def.Footer.ShowPageNumbers
	}
	clientLogo := def.Branding.ClientLogoURL
	if clientLogo == nil {
		clientLogo = clientBrand.LogoURL
	}
	address := branding.Address
	if address == nil {
		address = clientAddress
	}
	signatures := def.Signatures
	if signatures == nil {
		signatures = []Signature{}
	}
	hl, hr, fl, wm := interpolatePtr(def.Header.Left), interpolatePtr(def.Header.Right), interpolatePtr(def.Footer.Left), interpolatePtr(def.Watermark)
	reportTitle := in.Title
	modelClientName := clientName
	engagementName := in.Engagement.Name
	engagementRef := in.Engagement.Reference
	if len(terms) > 0 {
		redactPtr := func(v *string) *string {
			if v == nil || *v == "" {
				return v
			}
			return ptr(RedactReportText(*v, terms))
		}
		hl = redactPtr(hl)
		hr = redactPtr(hr)
		fl = redactPtr(fl)
		wm = redactPtr(wm)
		reportTitle = RedactReportText(reportTitle, terms)
		modelClientName = RedactReportText(modelClientName, terms)
		engagementName = RedactReportText(engagementName, terms)
		engagementRef = RedactReportText(engagementRef, terms)
		if address != nil {
			redactedAddr := RedactReportText(*address, terms)
			address = &redactedAddr
		}
	}
	model := &DocumentModel{
		Exam:                def.Exam,
		ReportID:            in.ReportID,
		ReportVersionID:     in.ReportVersionID,
		Version:             in.Version,
		Title:               reportTitle,
		OrganisationName:    organisationName,
		ClientName:          modelClientName,
		EngagementName:      engagementName,
		EngagementReference: engagementRef,
		Classification:      def.Classification,
		GeneratedAt:         db.JSTime(s.now()),
		WhiteLabel:          &whiteLabel,
		Tagline:             branding.Tagline,
		LogoDataURI:         SafeLogoDataURI(branding.LogoURL),
		ClientLogoDataURI:   SafeLogoDataURI(clientLogo),
		StartDate:           in.Engagement.StartDate,
		EndDate:             in.Engagement.EndDate,
		PreparedBy:          branding.PreparedBy,
		Address:             address,
		Website:             branding.Website,
		ContactEmail:        branding.ContactEmail,
		ContactPhone:        branding.ContactPhone,
		DocumentControl: []ControlRow{
			{documentTitleLabel, reportTitle},
			{"Version", strconv.Itoa(in.Version)},
			{"Client", modelClientName},
			{"Engagement", engagementName + " (" + engagementRef + ")"},
			{documentClassificationLabel, def.Classification},
			{issueDateLabel, generatedDate},
			{"Testing window", testingWindow},
			{"Prepared by", or(branding.PreparedBy, organisationName)},
		},
		SeverityRatings: DefaultSeverityRatings,
		Glossary:        DefaultPentestGlossary,
		Contacts:        contacts,
		Recommendations: recommendationsFor(findings),
		RiskMatrix:      riskMatrix,
		Theme: Theme{
			PrimaryColour:   or(branding.PrimaryColour, def.Branding.PrimaryColour),
			AccentColour:    or(branding.AccentColour, def.Branding.AccentColour),
			BodyFont:        def.Typography.BodyFont,
			HeadingFont:     def.Typography.HeadingFont,
			BodySize:        def.Typography.BodySize,
			PageSize:        &pageSize,
			CustomCSS:       in.Template.CustomCSS,
			HeaderLeft:      hl,
			HeaderRight:     hr,
			FooterLeft:      fl,
			ShowPageNumbers: showPages,
			Watermark:       wm,
		},
		Sections:       sections,
		Findings:       findings,
		Scope:          scope,
		Assets:         emptyList(assets),
		Evidence:       register,
		SeverityCounts: counts,
		Signatures:     signatures,
	}
	redactDocumentMetadata(model, terms)
	if err := s.attachRecords(ctx, in.OrganisationID, in.Engagement.ID, model, in.RetainedSnapshot, terms); err != nil {
		return nil, nil, err
	}
	return model, terms, nil
}

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func decodeDefinition(raw []byte) (*TemplateDefinition, error) {
	var def TemplateDefinition
	if err := json.Unmarshal(raw, &def); err != nil {
		return nil, fmt.Errorf("report template definition is invalid: %w", err)
	}
	return &def, nil
}

func redactFinding(f FindingModel, terms []string) FindingModel {
	if len(terms) == 0 {
		return f
	}
	red := func(v *string) *string {
		if v == nil {
			return nil
		}
		r := RedactReportText(*v, terms)
		return &r
	}
	redSlice := func(in []string) []string {
		if len(in) == 0 {
			return in
		}
		out := make([]string, len(in))
		for i, item := range in {
			out[i] = RedactReportText(item, terms)
		}
		return out
	}
	f.Title = RedactReportText(f.Title, terms)
	f.ExecutiveSummary = red(f.ExecutiveSummary)
	f.TechnicalDetail = red(f.TechnicalDetail)
	f.ReproductionSteps = red(f.ReproductionSteps)
	f.ProofOfConcept = red(f.ProofOfConcept)
	f.BusinessImpact = red(f.BusinessImpact)
	f.TechnicalImpact = red(f.TechnicalImpact)
	f.Remediation = red(f.Remediation)
	f.CWE = red(f.CWE)
	f.OWASP = red(f.OWASP)
	f.CVE = red(f.CVE)
	f.AffectedAssets = redSlice(f.AffectedAssets)
	f.References = redSlice(f.References)
	f.AttackTechniques = redSlice(f.AttackTechniques)
	f.ComplianceTags = redSlice(f.ComplianceTags)
	if len(f.Mappings) > 0 {
		var redactAny func(any) any
		redactAny = func(v any) any {
			switch x := v.(type) {
			case string:
				return RedactReportText(x, terms)
			case []any:
				out := make([]any, len(x))
				for i, item := range x {
					out[i] = redactAny(item)
				}
				return out
			case map[string]any:
				out := make(map[string]any, len(x))
				for k, val := range x {
					out[k] = redactAny(val)
				}
				return out
			default:
				return v
			}
		}
		mappings := make([]json.RawMessage, len(f.Mappings))
		for i, raw := range f.Mappings {
			var decoded any
			if err := json.Unmarshal(raw, &decoded); err == nil {
				if reencoded, err := json.Marshal(redactAny(decoded)); err == nil {
					mappings[i] = reencoded
					continue
				}
			}
			mappings[i] = json.RawMessage(RedactReportText(string(raw), terms))
		}
		f.Mappings = mappings
	}
	return f
}

func resolveSectionContent(sd SectionDefinition, def *TemplateDefinition) *string {
	if sd.Type == "reusable_content" || deref(sd.ReusableKey) != "" {
		if v, ok := def.ReusableContent[deref(sd.ReusableKey)]; ok {
			return &v
		}
		return sd.Content
	}
	if sd.Type == "methodology" {
		key := "methodology"
		if sd.ReusableKey != nil {
			key = *sd.ReusableKey
		}
		if v, ok := def.ReusableContent[key]; ok {
			return &v
		}
		if sd.Content != nil {
			return sd.Content
		}
		return ptr(DefaultMethodology)
	}
	if sd.Type == "confidentiality" {
		if sd.Content != nil {
			return sd.Content
		}
		return ptr(DefaultConfidentialityNotice)
	}
	return sd.Content
}

func conditionMatches(c *ReportCondition, context map[string]any) bool {
	if c == nil {
		return true
	}
	value := context[c.Field]
	switch c.Operator {
	case "truthy":
		return truthy(value)
	case "not_equals":
		return value != c.Value
	}
	return value == c.Value
}

// ---- report lifecycle -----------------------------------------------------

// Created mirrors the createReport result.
type Created struct {
	Report  *ReportRow     `json:"report"`
	Version *VersionRow    `json:"version"`
	Model   *DocumentModel `json:"model"`
}

// CreateReport mirrors createReport.
func (s *Service) CreateReport(ctx context.Context, meta audit.RequestMeta, a Actor, engagementID, templateID, title, kind string) (*Created, error) {
	t, err := s.requireTemplate(ctx, a.OrganisationID, templateID)
	if err != nil {
		return nil, err
	}
	e, err := s.requireEngagement(ctx, a.OrganisationID, engagementID)
	if err != nil {
		return nil, err
	}
	if err := assertWritable(deref(e.Status), e.ArchivedAt); err != nil {
		return nil, err
	}
	if t.ClientID != nil && *t.ClientID != e.ClientID {
		return nil, ScopeError("Template belongs to another client")
	}
	defaults, err := s.readClientDefaults(ctx, a.OrganisationID, e.ClientID)
	if err != nil {
		return nil, err
	}
	kind = orDefault(kind, "assessment")
	title = strings.TrimSpace(title)
	reportID, versionID := uuid.NewString(), uuid.NewString()
	model, terms, err := s.buildModel(ctx, buildInput{
		ActorID:        a.UserID,
		OrganisationID: a.OrganisationID, ReportID: reportID, ReportVersionID: versionID, Version: 1,
		Title: title, Engagement: e, Template: t, Preferences: defaults.ReportPreferences, Kind: kind,
	})
	if err != nil {
		return nil, err
	}
	var retainUntil *time.Time
	if days, ok := positiveDays(defaults.RetentionPolicy["reportDays"]); ok {
		v := s.now().Add(time.Duration(days) * 24 * time.Hour)
		retainUntil = &v
	}
	out := &Created{Model: model}
	err = s.DB.Tx(ctx, func(ctx context.Context) error {
		if err := s.lockWritableEngagement(ctx, a.OrganisationID, e.ID); err != nil {
			return err
		}
		r, err := scanReport(s.q(ctx).QueryRow(ctx, `insert into reports (id, organisation_id, client_id, engagement_id, template_id, template_version, title, kind, retain_until, created_by)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) returning `+reportCols,
			reportID, a.OrganisationID, e.ClientID, e.ID, t.ID, t.Version, title, kind, retainUntil, a.UserID))
		if err != nil {
			return err
		}
		content, _ := json.Marshal(model)
		v, err := scanVersion(s.q(ctx).QueryRow(ctx, `insert into report_versions (id, organisation_id, report_id, version, status, content, redaction_terms, created_by, template_id, template_version)
values ($1, $2, $3, 1, 'draft', $4, $5, $6, $7, $8) returning `+versionCols, versionID, a.OrganisationID, reportID, content, terms, a.UserID, t.ID, t.Version))
		if err != nil {
			return err
		}
		out.Report, out.Version = r, v
		return s.audit(ctx, meta, a, "report.created", "report", reportID,
			map[string]any{"engagementId": e.ID, "templateId": t.ID, "templateVersion": t.Version}, nil, nil)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SaveDraft mirrors saveReportDraft. A nil title keeps the current one.
func (s *Service) SaveDraft(ctx context.Context, meta audit.RequestMeta, a Actor, reportID, versionID, expectedRevision string, definition []byte, customCSS, title *string) (*DocumentModel, error) {
	def, err := ValidateTemplate(definition)
	if err != nil {
		return nil, err
	}
	var content *DocumentModel
	err = s.DB.Tx(ctx, func(ctx context.Context) error {
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		if !db.IsUUID(versionID) {
			return ScopeError("This is no longer the current report version")
		}
		v, err := scanVersion(s.q(ctx).QueryRow(ctx, `select `+versionCols+` from report_versions where id = $1 and report_id = $2 and organisation_id = $3 for update`, versionID, r.ID, a.OrganisationID))
		if db.IsNoRows(err) || (err == nil && v.Version != r.CurrentVersion) {
			return ScopeError("This is no longer the current report version")
		}
		if err != nil {
			return err
		}
		if err := s.reconcileStaleRender(ctx, a.OrganisationID, v, true); err != nil {
			return err
		}
		if v.Immutable || (v.Status != "draft" && v.Status != "changes_requested") {
			return domainErr("Only draft reports or requested changes can be edited")
		}
		if v.RenderStatus == "queued" || v.RenderStatus == "running" {
			return domainErr("Wait for report generation to finish before editing")
		}
		current, err := parseModel(v.Content)
		if err != nil {
			return err
		}
		if or(current.EditRevision, "initial") != expectedRevision {
			return domainErr("This draft changed in another window. Reload before saving.")
		}
		previous := map[string]ModelSection{}
		for _, sct := range current.Sections {
			previous[sct.Definition.ID] = sct
		}
		next := current.clone()
		next.EditRevision = ptr(uuid.NewString())
		next.Exam = def.Exam
		next.Classification = RedactReportText(def.Classification, v.RedactionTerms)
		if next.Classification != current.Classification {
			for i, row := range next.DocumentControl {
				if row.Field == documentClassificationLabel {
					next.DocumentControl[i].Value = next.Classification
				}
			}
		}
		if deref(def.Branding.OrganisationName) != "" {
			next.OrganisationName = *def.Branding.OrganisationName
		}
		next.Sections = []ModelSection{}
		for _, sd := range def.Sections {
			prev, hadPrev := previous[sd.ID]
			ms := ModelSection{}
			content := sd.Content
			if sd.Type == "executive_summary" {
				auto := strings.TrimSpace(deref(sd.Content)) == "" ||
					(hadPrev && deref(prev.Content) == deref(sd.Content) && prev.Content != nil == (sd.Content != nil) && isAutomaticSummary(prev, current))
				ms.AutoSummary = &auto
				if auto {
					content = ptr(DefaultExecutiveSummary(current.SeverityCounts, current.Findings))
				}
			}
			d := sd
			d.Content = nil
			if len(v.RedactionTerms) > 0 {
				if d.Title != nil && *d.Title != "" {
					d.Title = ptr(RedactReportText(*d.Title, v.RedactionTerms))
				}
				if content != nil && *content != "" {
					content = ptr(RedactReportText(*content, v.RedactionTerms))
				}
			}
			ms.Definition = d
			ms.Content = content
			next.Sections = append(next.Sections, ms)
		}
		next.Theme.PrimaryColour = def.Branding.PrimaryColour
		next.Theme.AccentColour = def.Branding.AccentColour
		next.Theme.HeaderLeft = def.Header.Left
		next.Theme.HeaderRight = def.Header.Right
		if next.Classification != current.Classification &&
			def.Header.Right != nil &&
			deref(def.Header.Right) == current.Classification &&
			deref(current.Theme.HeaderRight) == current.Classification {
			next.Theme.HeaderRight = ptr(next.Classification)
		}
		next.Theme.FooterLeft = def.Footer.Left
		next.Theme.CustomCSS = customCSS
		if def.Typography.PageSize != nil && (*def.Typography.PageSize == "A4" || *def.Typography.PageSize == "LETTER") {
			ps := *def.Typography.PageSize
			next.Theme.PageSize = &ps
		}
		if title != nil && *title != r.Title {
			next.Title = RedactReportText(*title, v.RedactionTerms)
			for i, row := range next.DocumentControl {
				if row.Field == documentTitleLabel {
					next.DocumentControl[i].Value = next.Title
				}
			}
			r.Title = *title
		}
		redactDocumentMetadata(next, v.RedactionTerms)
		if err := s.attachRecords(ctx, a.OrganisationID, r.EngagementID, next, current, v.RedactionTerms); err != nil {
			return err
		}
		stored, _ := json.Marshal(next)
		if _, err := s.q(ctx).Exec(ctx, `update report_versions set content = $1, template_switch_undo = null, render_status = 'not_requested', render_error = null, render_token = null, render_attempt_token = null, rendered_at = null,
export_keys = '{}'::jsonb, export_checksums = '{}'::jsonb, storage_key_pdf = null, storage_key_docx = null, checksum = null,
approved_by = null, approved_at = null, client_approved_by = null, client_approved_at = null where id = $2 and organisation_id = $3`, stored, v.ID, a.OrganisationID); err != nil {
			return err
		}
		if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded by a newer draft save"); err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `update reports set updated_at = $1, title = $4 where id = $2 and organisation_id = $3`, s.now(), r.ID, a.OrganisationID, r.Title); err != nil {
			return err
		}
		content = next
		return s.audit(ctx, meta, a, "report.draft_saved", "report", r.ID,
			map[string]any{"version": v.Version, "blocks": len(next.Sections)}, nil, nil)
	})
	return content, err
}

// documentTitleLabel and documentClassificationLabel are the document control
// rows that mirror the report title and classification.
const (
	documentTitleLabel          = "Document title"
	documentClassificationLabel = "Classification"
)

func isAutomaticSummary(sct ModelSection, model *DocumentModel) bool {
	if sct.Definition.Type != "executive_summary" {
		return false
	}
	if sct.AutoSummary != nil {
		return *sct.AutoSummary
	}
	return strings.TrimSpace(deref(sct.Content)) == "" || deref(sct.Content) == DefaultExecutiveSummary(model.SeverityCounts, model.Findings)
}

func redactSections(sections []ModelSection, terms []string) []ModelSection {
	if len(terms) == 0 {
		return sections
	}
	out := make([]ModelSection, len(sections))
	for i, sct := range sections {
		if sct.Definition.Title != nil && *sct.Definition.Title != "" {
			sct.Definition.Title = ptr(RedactReportText(*sct.Definition.Title, terms))
		}
		if sct.Content != nil && *sct.Content != "" {
			sct.Content = ptr(RedactReportText(*sct.Content, terms))
		}
		out[i] = sct
	}
	return out
}

func redactTheme(theme *Theme, terms []string) {
	if theme == nil || len(terms) == 0 {
		return
	}
	redactPtr := func(p *string) *string {
		if p == nil || *p == "" {
			return p
		}
		return ptr(RedactReportText(*p, terms))
	}
	theme.HeaderLeft = redactPtr(theme.HeaderLeft)
	theme.HeaderRight = redactPtr(theme.HeaderRight)
	theme.FooterLeft = redactPtr(theme.FooterLeft)
	theme.Watermark = redactPtr(theme.Watermark)
}

// redactDocumentMetadata scrubs every non-section document metadata field
// (cover page branding, document control, contacts, exam candidate details,
// and running headers/footers/watermark) so redaction terms cannot leak into
// any export format.
func redactDocumentMetadata(m *DocumentModel, terms []string) {
	if m == nil || len(terms) == 0 {
		return
	}
	redactPtr := func(p *string) *string {
		if p == nil || *p == "" {
			return p
		}
		return ptr(RedactReportText(*p, terms))
	}
	m.Title = RedactReportText(m.Title, terms)
	m.OrganisationName = RedactReportText(m.OrganisationName, terms)
	m.ClientName = RedactReportText(m.ClientName, terms)
	m.EngagementName = RedactReportText(m.EngagementName, terms)
	m.EngagementReference = RedactReportText(m.EngagementReference, terms)
	m.Classification = RedactReportText(m.Classification, terms)
	m.Tagline = redactPtr(m.Tagline)
	m.PreparedBy = redactPtr(m.PreparedBy)
	m.Address = redactPtr(m.Address)
	m.Website = redactPtr(m.Website)
	m.ContactEmail = redactPtr(m.ContactEmail)
	m.ContactPhone = redactPtr(m.ContactPhone)
	if m.Exam != nil {
		examCopy := *m.Exam
		examCopy.CandidateName = RedactReportText(examCopy.CandidateName, terms)
		// CandidateEmail is validated as an email address on subsequent draft saves,
		// so clear the optional field if redaction alters it rather than storing an
		// unparseable "[REDACTED]@..." address.
		if RedactReportText(examCopy.CandidateEmail, terms) != examCopy.CandidateEmail {
			examCopy.CandidateEmail = ""
		}
		examCopy.OSID = RedactReportText(examCopy.OSID, terms)
		m.Exam = &examCopy
	}
	for i := range m.DocumentControl {
		m.DocumentControl[i].Value = RedactReportText(m.DocumentControl[i].Value, terms)
	}
	for i := range m.Contacts {
		m.Contacts[i].Name = RedactReportText(m.Contacts[i].Name, terms)
		m.Contacts[i].Email = redactPtr(m.Contacts[i].Email)
		m.Contacts[i].Phone = redactPtr(m.Contacts[i].Phone)
	}
	for i := range m.Signatures {
		m.Signatures[i].Label = RedactReportText(m.Signatures[i].Label, terms)
		m.Signatures[i].Role = RedactReportText(m.Signatures[i].Role, terms)
	}
	redactTheme(&m.Theme, terms)
}

func modelConditionContext(m *DocumentModel, engagementStatus string) map[string]any {
	return map[string]any{
		"hasFindings": len(m.Findings) > 0,
		"hasEvidence": len(m.Evidence) > 0,
		"hasScope":    len(m.Scope) > 0,
		"status":      engagementStatus,
		"hasCritical": m.SeverityCounts.Get("critical") > 0,
		"hasHigh":     m.SeverityCounts.Get("high") > 0,
	}
}

func refreshSummarySections(current, fresh *DocumentModel, engagementStatus string) []ModelSection {
	prevCtx := modelConditionContext(current, engagementStatus)
	nextCtx := modelConditionContext(fresh, engagementStatus)
	out := []ModelSection{}
	present := map[string]bool{}
	for _, sct := range current.Sections {
		if sct.Definition.Condition != nil && !conditionMatches(sct.Definition.Condition, nextCtx) {
			continue
		}
		if isAutomaticSummary(sct, current) {
			sct.AutoSummary = ptr(true)
			sct.Content = ptr(DefaultExecutiveSummary(fresh.SeverityCounts, fresh.Findings))
		}
		out = append(out, sct)
		present[sct.Definition.ID] = true
	}
	for i, fs := range fresh.Sections {
		if fs.Definition.Condition == nil || present[fs.Definition.ID] {
			continue
		}
		// Only insert conditional sections that were omitted previously because
		// their condition was false; do not resurrect sections the author removed.
		if conditionMatches(fs.Definition.Condition, prevCtx) {
			continue
		}
		insertAt := 0
		for j := i - 1; j >= 0; j-- {
			prevID := fresh.Sections[j].Definition.ID
			if idx := slices.IndexFunc(out, func(s ModelSection) bool { return s.Definition.ID == prevID }); idx >= 0 {
				insertAt = idx + 1
				break
			}
		}
		out = slices.Insert(out, insertAt, fs)
		present[fs.Definition.ID] = true
	}
	return out
}

// CreateRevision mirrors createReportRevision.
func (s *Service) CreateRevision(ctx context.Context, meta audit.RequestMeta, a Actor, reportID string) (*VersionRow, error) {
	var out *VersionRow
	err := s.DB.Tx(ctx, func(ctx context.Context) error {
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		current, err := s.requireCurrentVersion(ctx, a.OrganisationID, r, true)
		if err != nil {
			return err
		}
		if r.Status == "archived" || current.Status == "archived" {
			return domainErr("Archived reports cannot be revised")
		}
		if !current.Immutable && r.Status != "published" {
			return domainErr("Create a revision only after a report has been published")
		}
		version := r.CurrentVersion + 1
		id := uuid.NewString()
		if r.TemplateID == nil {
			return domainErr("A report template is required to create a revision")
		}
		t, err := s.requireTemplate(ctx, a.OrganisationID, *r.TemplateID)
		if err != nil {
			return err
		}
		e, err := s.requireEngagement(ctx, a.OrganisationID, r.EngagementID)
		if err != nil {
			return err
		}
		content, terms, err := s.buildModel(ctx, buildInput{
			ActorID:       a.UserID,
			PreviousTerms: current.RedactionTerms, OrganisationID: a.OrganisationID, ReportID: r.ID,
			ReportVersionID: id, Version: version, Title: r.Title, Engagement: e, Template: t, Kind: r.Kind,
		})
		if err != nil {
			return err
		}
		previous, err := parseModel(current.Content)
		if err != nil {
			return err
		}
		if previous.EditRevision != nil {
			content.Sections = redactSections(refreshSummarySections(previous, content, deref(e.Status)), terms)
			content.Exam = previous.Exam
			content.Theme = previous.Theme
			redactTheme(&content.Theme, terms)
			content.Classification = RedactReportText(previous.Classification, terms)
			for i, row := range content.DocumentControl {
				if row.Field == documentClassificationLabel {
					content.DocumentControl[i].Value = content.Classification
				}
			}
			content.OrganisationName = previous.OrganisationName
			content.EditRevision = ptr(uuid.NewString())
			redactDocumentMetadata(content, terms)
			if err := s.attachRecords(ctx, a.OrganisationID, e.ID, content, nil, terms); err != nil {
				return err
			}
		} else {
			// Preserve an existing report's paper size across revisions so
			// previously issued US Letter reports (including legacy ones stored
			// without theme.pageSize or with an empty string) do not silently
			// flip to A4.
			if ps := deref(previous.Theme.PageSize); ps == "A4" || ps == "LETTER" {
				content.Theme.PageSize = &ps
			} else if ps == "" {
				content.Theme.PageSize = ptr("LETTER")
			}
		}
		if _, err := s.q(ctx).Exec(ctx, `update report_versions set status = 'superseded' where id = $1 and organisation_id = $2`, current.ID, a.OrganisationID); err != nil {
			return err
		}
		stored, _ := json.Marshal(content)
		out, err = scanVersion(s.q(ctx).QueryRow(ctx, `insert into report_versions (id, organisation_id, report_id, version, status, content, redaction_terms, created_by, template_id, template_version)
values ($1, $2, $3, $4, 'draft', $5, $6, $7, $8, $9) returning `+versionCols, id, a.OrganisationID, r.ID, version, stored, terms, a.UserID, r.TemplateID, r.TemplateVersion))
		if err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `update reports set current_version = $1, status = 'draft', updated_at = $2 where id = $3 and organisation_id = $4`, version, s.now(), r.ID, a.OrganisationID); err != nil {
			return err
		}
		return s.audit(ctx, meta, a, "report.revision_created", "report", r.ID,
			map[string]any{"previousVersion": current.Version, "version": version}, nil, nil)
	})
	return out, err
}

// discardable reports whether a version is a draft that has not left the
// team: not in review, never published or shared, and not being rendered.
func discardable(v *VersionRow) bool {
	return !v.Immutable && !v.ClientVisible && (v.Status == "draft" || v.Status == "changes_requested") &&
		v.RenderStatus != "queued" && v.RenderStatus != "running"
}

// DiscardDraft withdraws a draft. A revision is deleted and the report goes
// back to the version before it, as it was. A report that has only ever been
// a draft is archived, so what was written is kept.
func (s *Service) DiscardDraft(ctx context.Context, meta audit.RequestMeta, a Actor, reportID string, canPublish bool) error {
	return s.DB.Tx(ctx, func(ctx context.Context) error {
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		v, err := s.requireCurrentVersion(ctx, a.OrganisationID, r, true)
		if err != nil {
			return err
		}
		if err := s.reconcileStaleRender(ctx, a.OrganisationID, v, true); err != nil {
			return err
		}
		if !discardable(v) {
			return domainErr("Only a draft that has not been shared with the client can be discarded. If it is in review, request changes first.")
		}
		q := s.q(ctx)
		// Creating the revision marked its predecessor superseded. What it was
		// before that is its own last transition.
		// The title may have changed with the draft; a redacted copy cannot
		// tell what it was, so then it stays.
		var previousID, previousStatus, previousTitle string
		var previousVersion int
		var previousTemplateID *string
		var previousTemplateVersion *int
		err = q.QueryRow(ctx, `select v.id::text, v.version, coalesce((select t.to_status::text from report_transitions t
  where t.report_version_id = v.id and t.organisation_id = v.organisation_id order by t.created_at desc, t.id desc limit 1), 'published'),
  case when coalesce(cardinality(v.redaction_terms), 0) = 0 then coalesce(v.content->>'title', '') else '' end,
  v.template_id::text, v.template_version
from report_versions v where v.report_id = $1 and v.organisation_id = $2 and v.version < $3 order by v.version desc limit 1 for update of v`,
			r.ID, a.OrganisationID, v.Version).Scan(&previousID, &previousVersion, &previousStatus, &previousTitle, &previousTemplateID, &previousTemplateVersion)
		if db.IsNoRows(err) {
			for _, sql := range []string{
				`update report_versions set status = 'archived', template_switch_undo = null, review_baseline = null, render_token = null, render_attempt_token = null where report_id = $1 and organisation_id = $2`,
				`update reports set status = 'archived', updated_at = now() where id = $1 and organisation_id = $2`,
			} {
				if _, err := q.Exec(ctx, sql, r.ID, a.OrganisationID); err != nil {
					return err
				}
			}
			if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded because the draft was discarded"); err != nil {
				return err
			}
			return s.audit(ctx, meta, a, "report.draft_discarded", "report", r.ID, map[string]any{"version": v.Version, "archived": true}, nil, nil)
		}
		if err != nil {
			return err
		}
		if !canPublish {
			return apperr.PermissionDenied(string(authz.ReportPublish), "discarding a revision requires permission to publish reports")
		}
		if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded because the draft revision was discarded"); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `delete from report_versions where id = $1 and organisation_id = $2`, v.ID, a.OrganisationID); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update report_versions set status = $1 where id = $2 and organisation_id = $3`, previousStatus, previousID, a.OrganisationID); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update reports set current_version = $1, status = $2, title = coalesce(nullif($5, ''), title), template_id = $6, template_version = $7, updated_at = now() where id = $3 and organisation_id = $4`,
			previousVersion, previousStatus, r.ID, a.OrganisationID, previousTitle, previousTemplateID, previousTemplateVersion); err != nil {
			return err
		}
		return s.audit(ctx, meta, a, "report.draft_discarded", "report", r.ID, map[string]any{"version": v.Version, "restoredVersion": previousVersion}, nil, nil)
	})
}

// Transition mirrors transitionReport. Domain events are emitted after the
// caller's transaction commits via the returned emit func.
func (s *Service) Transition(ctx context.Context, meta audit.RequestMeta, a Actor, reportID, toStatus string, comment *string) (*ReportRow, func(context.Context), error) {
	var updated *ReportRow
	var printedTitle string
	var clientVisible bool
	err := s.DB.Tx(ctx, func(ctx context.Context) error {
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		v, err := s.requireCurrentVersion(ctx, a.OrganisationID, r, true)
		if err != nil {
			return err
		}
		clientVisible = v.ClientVisible
		printedTitle = r.Title
		model, modelErr := parseModel(v.Content)
		if modelErr == nil && model.Title != "" {
			printedTitle = model.Title
		}
		if !allowedTransition(r.Status, toStatus) {
			return domainErr(fmt.Sprintf("Report cannot transition from %s to %s", r.Status, toStatus))
		}
		if v.Immutable && toStatus != "superseded" && toStatus != "archived" {
			return domainErr("Published report versions are immutable")
		}
		if toStatus == "changes_requested" && strings.TrimSpace(deref(comment)) == "" {
			return domainErr("Changes requested requires a comment")
		}
		if toStatus == "qa_approved" && v.CreatedBy != nil && *v.CreatedBy == a.UserID {
			return domainErr("Report authors cannot complete QA approval")
		}
		if toStatus == "approved" && v.ApprovedBy != nil && *v.ApprovedBy == a.UserID {
			return domainErr("Final approval requires a different approver from QA")
		}
		if toStatus == "published" || toStatus == "client_review" || toStatus == "approved" {
			if modelErr != nil {
				return modelErr
			}
			if err := checkScreenshots(model); err != nil {
				return err
			}
		}
		if toStatus == "published" && v.RenderStatus != "completed" {
			return domainErr("Generate final exports before publication")
		}
		now := s.now()
		updated, err = scanReport(s.q(ctx).QueryRow(ctx, `update reports set status = $1, updated_at = $2 where id = $3 and organisation_id = $4 and status = $5 returning `+reportCols, toStatus, now, r.ID, a.OrganisationID, r.Status))
		if db.IsNoRows(err) {
			return domainErr("Report state changed; reload and retry")
		}
		if err != nil {
			return err
		}
		approvedBy := v.ApprovedBy
		var approvedAt, publishedAt any = nilTime(v.ApprovedAt), nilTime(v.PublishedAt)
		var clientApprovedBy any = v.ClientApprovedBy
		var clientApprovedAt any = nilTime(v.ClientApprovedAt)
		if toStatus == "changes_requested" || toStatus == "draft" {
			approvedBy, approvedAt = nil, nil
			clientApprovedBy, clientApprovedAt = nil, nil
		} else {
			if toStatus == "qa_approved" || toStatus == "approved" || toStatus == "published" {
				approvedBy = &a.UserID
			}
			if toStatus == "approved" {
				approvedAt = now
			}
			if toStatus == "published" {
				publishedAt = now
			}
		}
		clearTransient := toStatus == "published" || toStatus == "archived"
		clearRenderToken := clearTransient || toStatus == "superseded" || toStatus == "changes_requested" || toStatus == "draft" || v.RenderStatus == "failed"
		resetActiveRender := (toStatus == "changes_requested" || toStatus == "draft") && (v.RenderStatus == "queued" || v.RenderStatus == "running")
		snapshotBaseline := toStatus == "changes_requested"
		if _, err := s.q(ctx).Exec(ctx, `update report_versions set status = $1, immutable = $2, approved_by = $3, approved_at = $4, published_at = $5, client_approved_by = $6, client_approved_at = $7, template_switch_undo = case when $10 then null else template_switch_undo end, review_baseline = case when $10 then null when $11 then content else review_baseline end, render_token = case when $12 then null else render_token end, render_attempt_token = case when $12 then null else render_attempt_token end, render_status = case when $13 then 'not_requested' else render_status end, render_error = case when $13 then null else render_error end where id = $8 and organisation_id = $9`,
			toStatus, v.Immutable || toStatus == "published", approvedBy, approvedAt, publishedAt, clientApprovedBy, clientApprovedAt, v.ID, a.OrganisationID, clearTransient, snapshotBaseline, clearRenderToken, resetActiveRender); err != nil {
			return err
		}
		if clearRenderToken {
			if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded by report transition to "+toStatus); err != nil {
				return err
			}
		}
		if _, err := s.q(ctx).Exec(ctx, `insert into report_transitions (organisation_id, report_id, report_version_id, from_status, to_status, actor_id, comment)
values ($1, $2, $3, $4, $5, $6, $7)`, a.OrganisationID, r.ID, v.ID, r.Status, toStatus, a.UserID, comment); err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `insert into report_reviews (organisation_id, report_version_id, reviewer_id, decision, comment) values ($1, $2, $3, $4, $5)`,
			a.OrganisationID, v.ID, a.UserID, toStatus, comment); err != nil {
			return err
		}
		action := "report.transitioned"
		if toStatus == "published" {
			action = "report.published"
		}
		var c any
		if comment != nil {
			c = *comment
		}
		return s.audit(ctx, meta, a, action, "report", r.ID, map[string]any{"version": v.Version, "comment": c},
			map[string]any{"status": r.Status}, map[string]any{"status": toStatus})
	})
	if err != nil {
		return nil, nil, err
	}
	emit := func(ctx context.Context) {
		if s.Events == nil || s.Events() == nil {
			return
		}
		published := updated.Status == "published"
		e := events.Event{
			OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EngagementID: updated.EngagementID,
			ActionURL: "/reports/" + updated.ID,
			Payload:   map[string]any{"reportId": updated.ID, "status": updated.Status, "engagementId": updated.EngagementID},
		}
		if published {
			// The title as printed, because clients are told when the version is shared.
			safe := clientVisible
			e.EventType, e.Title, e.ClientSafe = "report.published", "Report published: "+printedTitle, &safe
		} else {
			e.EventType, e.Title = "report.transitioned", "Report transitioned to "+updated.Status+": "+printedTitle
		}
		s.Events().Emit(ctx, e)
	}
	return updated, emit, nil
}

func nilTime(t *db.Time) any {
	if t == nil {
		return nil
	}
	return t.Time
}

// MaxActiveReportGenerationsPerOrg caps concurrent queued or running report
// generation jobs per organisation so one user cannot flood the worker queue.
const MaxActiveReportGenerationsPerOrg = 4

// Authors can save unfinished screenshot blocks, but issuing a caption
// without its image makes a completed export look like the full report.
func checkScreenshots(m *DocumentModel) error {
	for _, section := range m.Sections {
		d := section.Definition
		if d.Type == "image" && SafeReportImage(d.Options["imageDataUri"]) == "" {
			return domainErr("A screenshot is missing. Upload an image or remove the empty block in the draft, then generate exports again.")
		}
	}
	return nil
}

// QueueGeneration mirrors queueReportGeneration.
func (s *Service) QueueGeneration(ctx context.Context, meta audit.RequestMeta, a Actor, reportID string, formats []string) (*VersionRow, error) {
	selected := []string{}
	for _, f := range formats {
		if IsFormat(f) && !slices.Contains(selected, f) {
			selected = append(selected, f)
		}
	}
	if len(formats) == 0 {
		selected = append(selected, Formats...)
	} else if len(selected) == 0 {
		return nil, domainErr("Select at least one valid export format")
	}
	var out *VersionRow
	err := s.DB.Tx(ctx, func(ctx context.Context) error {
		// Serialise queue admissions per organisation before taking report row
		// locks so concurrent requests across different reports cannot race
		// past MaxActiveReportGenerationsPerOrg or deadlock.
		if _, err := s.q(ctx).Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "report-gen-queue:"+a.OrganisationID); err != nil {
			return err
		}
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		v, err := scanVersion(s.q(ctx).QueryRow(ctx, `select `+versionCols+` from report_versions where report_id = $1 and version = $2 and organisation_id = $3 for update`, r.ID, r.CurrentVersion, a.OrganisationID))
		if db.IsNoRows(err) {
			return ScopeError("Report version was not found")
		}
		if err != nil {
			return err
		}
		if v.Status == "archived" || r.Status == "archived" {
			return domainErr("Archived report versions cannot generate exports")
		}
		if v.Status == "superseded" || r.Status == "superseded" {
			return domainErr("Superseded report versions cannot generate exports")
		}
		if v.Immutable {
			return domainErr("Published report versions are immutable")
		}
		if err := s.reconcileStaleRender(ctx, a.OrganisationID, v, true); err != nil {
			return err
		}
		if v.RenderStatus == "queued" || v.RenderStatus == "running" {
			return domainErr("Report generation is already in progress")
		}
		model, err := parseModel(v.Content)
		if err != nil {
			return err
		}
		if err := checkScreenshots(model); err != nil {
			return err
		}
		var active int
		if err := s.q(ctx).QueryRow(ctx, `select count(*)::int from report_versions rv
join reports r on r.id = rv.report_id and r.organisation_id = rv.organisation_id
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where rv.organisation_id = $1
  and rv.id <> $2
  and rv.status not in ('archived', 'superseded')
  and not rv.immutable
  and r.status not in ('archived', 'superseded')
  and e.deleted_at is null
  and e.archived_at is null
  and e.status not in ('archived', 'cancelled')
  and c.deleted_at is null
  and exists (
    select 1 from background_jobs bj
    where bj.organisation_id = rv.organisation_id
      and bj.type = 'report.generate'
      and bj.payload->>'reportVersionId' = rv.id::text
      and bj.status in ('queued', 'running', 'retrying')
  )`, a.OrganisationID, v.ID).Scan(&active); err != nil {
			return err
		}
		if active >= MaxActiveReportGenerationsPerOrg {
			return apperr.TooManyRequests(
				"report_generation_limit",
				fmt.Sprintf("At most %d reports can generate at once for this organisation. Wait for a current export to finish and try again.", MaxActiveReportGenerationsPerOrg),
				15,
			)
		}
		if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded by a newer report generation request"); err != nil {
			return err
		}
		renderToken := uuid.NewString()
		if _, err := s.q(ctx).Exec(ctx, `update report_versions set render_status = 'queued', render_error = null, render_token = $3, render_attempt_token = null where id = $1 and organisation_id = $2`, v.ID, a.OrganisationID, renderToken); err != nil {
			return err
		}
		v.RenderStatus = "queued"
		v.RenderError = nil
		anyFormats := make([]any, len(selected))
		for i, f := range selected {
			anyFormats[i] = f
		}
		if _, err := s.Enqueue(ctx, a.OrganisationID, "report.generate", map[string]any{"reportVersionId": v.ID, "formats": anyFormats, "renderToken": renderToken},
			"report.generate:"+v.ID+":"+renderToken); err != nil {
			return err
		}
		out = v
		return s.audit(ctx, meta, a, "report.generation_queued", "report", r.ID, map[string]any{"version": v.Version, "formats": selected}, nil, nil)
	})
	return out, err
}

// enqueueDirect inserts a background job row (same columns as the TS
// insert with onConflictDoNothing) when no Jobs port is installed.
func (s *Service) enqueueDirect(ctx context.Context, organisationID, jobType string, payload map[string]any, key string) (string, error) {
	body, _ := json.Marshal(payload)
	var id string
	err := s.q(ctx).QueryRow(ctx, `insert into background_jobs (organisation_id, type, payload, idempotency_key) values ($1, $2, $3, $4)
on conflict do nothing returning id::text`, organisationID, jobType, body, nullable(key)).Scan(&id)
	if db.IsNoRows(err) {
		return "", nil
	}
	return id, err
}

// cancelPendingReportJobs cancels any queued or retrying report.generate jobs
// for versionID so an older failed attempt cannot wake up after the draft was
// edited, replaced, discarded, or re-queued.
func (s *Service) cancelPendingReportJobs(ctx context.Context, organisationID, versionID, reason string) error {
	_, err := s.q(ctx).Exec(ctx, `update background_jobs
set status = 'cancelled', failed_at = now(), locked_at = null, last_error = $3
where organisation_id = $1
  and type = 'report.generate'
  and payload->>'reportVersionId' = $2
  and status in ('queued', 'retrying')`, organisationID, versionID, sliceUTF16(reason, 2000))
	return err
}

// GenerateJob mirrors generateReportJob. It runs on the system path
// (background job, no tenant scope; report_versions are reached by id).
func (s *Service) GenerateJob(ctx context.Context, reportVersionID string, formats []string) (retErr error) {
	return s.GenerateJobForOrg(ctx, "", reportVersionID, formats)
}

// GenerateJobForOrg runs generateReportJob scoped to organisationID when
// supplied by the background job dispatcher.
func (s *Service) GenerateJobForOrg(ctx context.Context, organisationID, reportVersionID string, formats []string) (retErr error) {
	return s.GenerateJobWithToken(ctx, organisationID, reportVersionID, "", formats)
}

// GenerateJobWithToken runs generateReportJob fenced by renderToken (when
// supplied in the queued job payload) and a per-attempt token so stale retries
// or slow workers whose lease expired cannot overwrite a newer render or draft.
func (s *Service) GenerateJobWithToken(ctx context.Context, organisationID, reportVersionID, renderToken string, formats []string) (retErr error) {
	return s.generateJobFenced(ctx, organisationID, reportVersionID, renderToken, false, formats)
}

func (s *Service) generateJobFenced(ctx context.Context, organisationID, reportVersionID, renderToken string, requireNoToken bool, formats []string) (retErr error) {
	ctx = db.WithoutScope(ctx)
	if !db.IsUUID(reportVersionID) || (organisationID != "" && !db.IsUUID(organisationID)) {
		return nil
	}
	attemptToken := uuid.NewString()
	var claimArgs db.Args
	attemptArg := claimArgs.Add(attemptToken)
	claimWhere := []string{
		"v.id = " + claimArgs.Add(reportVersionID),
		"r.id = v.report_id",
		"r.organisation_id = v.organisation_id",
		"not v.immutable",
		"v.status not in ('superseded', 'archived')",
		"e.deleted_at is null",
		"e.archived_at is null",
		"e.status not in ('archived', 'cancelled')",
		"c.deleted_at is null",
	}
	if organisationID != "" {
		claimWhere = append(claimWhere, "v.organisation_id = "+claimArgs.Add(organisationID))
	}
	if renderToken != "" {
		claimWhere = append(claimWhere, "v.render_token = "+claimArgs.Add(renderToken))
		claimWhere = append(claimWhere, "v.render_status in ('queued', 'running', 'failed')")
	} else if requireNoToken {
		claimWhere = append(claimWhere, "v.render_token is null")
		claimWhere = append(claimWhere, "v.render_status in ('queued', 'running', 'failed')")
	}
	// Atomically claim the version with a fresh attempt token and read its
	// fresh content/export maps so concurrent draft edits or overlapping
	// workers cannot produce a stale render or clobber keys.
	v, clientID, err := scanVersionWithClient(s.DB.System().QueryRow(ctx, `update report_versions v
set render_status = 'running', render_error = null, render_attempt_token = `+attemptArg+`
from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+db.And(claimWhere...)+`
returning `+versionColsV+`, r.client_id::text`, claimArgs.Values()...))
	if db.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	reportID := v.ReportID
	keys, sums := v.ExportKeys, v.ExportChecksums
	var stored []string
	provider := s.Storage()
	cleanupStored := func() {
		if provider == nil || len(stored) == 0 {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		for _, k := range stored {
			_ = provider.Delete(cleanupCtx, k)
		}
	}
	fail := func(cause error) error {
		cleanupStored()
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		msg := sliceUTF16(cause.Error(), 2000)
		var pathErr *os.PathError
		if errors.As(cause, &pathErr) {
			msg = "Could not save the export. Ask an administrator to check storage access and free space."
		}
		var failArgs db.Args
		msgArg := failArgs.Add(msg)
		failWhere := []string{
			"id = " + failArgs.Add(v.ID),
			"organisation_id = " + failArgs.Add(v.OrganisationID),
			"not immutable",
			"status not in ('superseded', 'archived')",
			"render_status = 'running'",
			"render_attempt_token = " + failArgs.Add(attemptToken),
		}
		if renderToken != "" {
			failWhere = append(failWhere, "render_token = "+failArgs.Add(renderToken))
		} else if requireNoToken {
			failWhere = append(failWhere, "render_token is null")
		}
		if _, err := s.DB.System().Exec(cleanupCtx, `update report_versions set render_status = 'failed', render_error = `+msgArg+`, render_attempt_token = null
where `+db.And(failWhere...), failArgs.Values()...); err != nil {
			logx.Error("report.render_failed_update", map[string]any{"reportVersionId": v.ID})
		}
		return cause
	}
	selected := make([]string, 0, len(formats))
	for _, format := range formats {
		if !IsFormat(format) {
			return fail(fmt.Errorf("Unsupported report export format: %s", format))
		}
		if !slices.Contains(selected, format) {
			selected = append(selected, format)
		}
	}
	if len(selected) == 0 {
		return fail(errors.New("No valid export formats were requested"))
	}
	if provider == nil {
		return fail(errors.New("Storage provider is not configured"))
	}
	model, err := parseModel(v.Content)
	if err != nil {
		return fail(err)
	}
	if err := checkScreenshots(model); err != nil {
		return fail(err)
	}
	for _, format := range selected {
		output, err := renderStored(v.Content, model, format)
		if err != nil {
			return fail(err)
		}
		ext := format
		if ext == "markdown" {
			ext = "md"
		}
		key := fmt.Sprintf("%s/%s/%s/v%d/%s.%s", v.OrganisationID, clientID, reportID, v.Version, uuid.NewString(), ext)
		obj, err := provider.Put(ctx, storage.PutInput{Key: key, Body: bytes.NewReader(output), MediaType: MediaTypes[format], ExpectedSize: int64(len(output))})
		if err != nil {
			return fail(err)
		}
		stored = append(stored, obj.Key)
		keys[format], sums[format] = obj.Key, obj.SHA256
	}
	kb, _ := json.Marshal(keys)
	sb, _ := json.Marshal(sums)
	checksum := sums["pdf"]
	if checksum == "" {
		checksum = sums["docx"]
	}
	var commitArgs db.Args
	kbArg := commitArgs.Add(kb)
	sbArg := commitArgs.Add(sb)
	pdfArg := commitArgs.Add(nullable(keys["pdf"]))
	docxArg := commitArgs.Add(nullable(keys["docx"]))
	sumArg := commitArgs.Add(nullable(checksum))
	nowArg := commitArgs.Add(s.now())
	commitWhere := []string{
		"v.id = " + commitArgs.Add(v.ID),
		"v.organisation_id = " + commitArgs.Add(v.OrganisationID),
		"r.id = v.report_id",
		"r.organisation_id = v.organisation_id",
		"not v.immutable",
		"v.status not in ('superseded', 'archived')",
		"v.render_status = 'running'",
		"v.render_attempt_token = " + commitArgs.Add(attemptToken),
		"e.deleted_at is null",
		"e.archived_at is null",
		"e.status not in ('archived', 'cancelled')",
		"c.deleted_at is null",
	}
	if renderToken != "" {
		commitWhere = append(commitWhere, "v.render_token = "+commitArgs.Add(renderToken))
	} else if requireNoToken {
		commitWhere = append(commitWhere, "v.render_token is null")
	}
	tag, err := s.DB.System().Exec(ctx, `update report_versions v
set export_keys = `+kbArg+`, export_checksums = `+sbArg+`, storage_key_pdf = `+pdfArg+`, storage_key_docx = `+docxArg+`,
checksum = `+sumArg+`, render_status = 'completed', rendered_at = `+nowArg+`, render_error = null,
render_token = null, render_attempt_token = null
from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+db.And(commitWhere...), commitArgs.Values()...)
	if err != nil {
		return fail(err)
	}
	if tag.RowsAffected() == 0 {
		cleanupStored()
		return nil
	}
	return nil
}

// Workspace mirrors getReportWorkspace.
type Workspace struct {
	Report      *ReportRow
	Current     *VersionRow
	Versions    []*VersionRow
	Transitions []TransitionRow
}

// GetWorkspace mirrors getReportWorkspace.
func (s *Service) GetWorkspace(ctx context.Context, organisationID, reportID string) (*Workspace, error) {
	r, err := s.requireReport(ctx, organisationID, reportID)
	if err != nil {
		return nil, err
	}
	rows, err := s.q(ctx).Query(ctx, `select `+versionCols+` from report_versions where organisation_id = $1 and report_id = $2 order by version desc`, organisationID, reportID)
	if err != nil {
		return nil, err
	}
	versions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*VersionRow, error) { return scanVersion(row) })
	if err != nil {
		return nil, err
	}
	rows, err = s.q(ctx).Query(ctx, `select id::text, organisation_id::text, report_id::text, report_version_id::text, from_status::text, to_status::text, actor_id::text, comment, created_at
from report_transitions where organisation_id = $1 and report_id = $2 order by created_at asc, id asc`, organisationID, reportID)
	if err != nil {
		return nil, err
	}
	transitions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (TransitionRow, error) {
		var t TransitionRow
		return t, row.Scan(&t.ID, &t.OrganisationID, &t.ReportID, &t.ReportVersionID, &t.FromStatus, &t.ToStatus, &t.ActorID, &t.Comment, &t.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	w := &Workspace{Report: r, Versions: versions, Transitions: emptyList(transitions)}
	for _, v := range versions {
		if v.Version == r.CurrentVersion {
			w.Current = v
		}
	}
	if w.Current == nil {
		return nil, ScopeError("Current report version is unavailable")
	}
	if err := s.reconcileStaleRender(ctx, organisationID, w.Current, false); err != nil {
		return nil, err
	}
	// A failed attempt can still be in backoff. Only the job for this
	// version and render token can complete the current export.
	if w.Current.RenderStatus == "failed" {
		var retrying bool
		err := s.q(ctx).QueryRow(ctx, `select exists (
  select 1 from report_versions rv join background_jobs j on j.organisation_id = rv.organisation_id
  where rv.organisation_id = $1 and rv.id = $2 and j.type = 'report.generate'
    and j.payload->>'reportVersionId' = rv.id::text
    and j.payload->>'renderToken' is not distinct from rv.render_token
    and j.status in ('retrying','running')
)`, organisationID, w.Current.ID).Scan(&retrying)
		if err != nil {
			return nil, err
		}
		if retrying {
			w.Current.RenderStatus = "retrying"
		}
	}
	return w, nil
}

// reconcileStaleRender detects a report_versions row stuck in queued/running
// after its report.generate background job moved to dead_letter/failed or
// disappeared, with no active (queued/running/retrying) job remaining. The
// query rechecks report_versions.render_status in the same snapshot so a
// read-only GetWorkspace call that overlaps a successful retry cannot surface
// an older dead-letter error. When persist is true (called inside a write
// transaction that already holds FOR UPDATE on v), it updates report_versions
// to failed so the version can be edited or regenerated cleanly.
func (s *Service) reconcileStaleRender(ctx context.Context, organisationID string, v *VersionRow, persist bool) error {
	if v == nil || (v.RenderStatus != "queued" && v.RenderStatus != "running") {
		return nil
	}
	var reason string
	err := s.q(ctx).QueryRow(ctx, `select coalesce(
  (select coalesce(nullif(btrim(bj.last_error), ''), 'Report generation was interrupted. Queue generation again.')
   from background_jobs bj
   where bj.organisation_id = rv.organisation_id
     and bj.type = 'report.generate'
     and bj.payload->>'reportVersionId' = rv.id::text
     and (rv.render_token is null or bj.payload->>'renderToken' = rv.render_token)
     and bj.status in ('dead_letter', 'failed')
   order by coalesce(bj.failed_at, bj.created_at) desc, bj.id desc
   limit 1),
  'Report generation job is no longer queued. Queue generation again.'
)
from report_versions rv
where rv.id = $2
  and rv.organisation_id = $1
  and rv.render_status in ('queued', 'running')
  and not exists (
    select 1 from background_jobs bj2
    where bj2.organisation_id = rv.organisation_id
      and bj2.type = 'report.generate'
      and bj2.payload->>'reportVersionId' = rv.id::text
      and (rv.render_token is null or bj2.payload->>'renderToken' = rv.render_token)
      and bj2.status in ('queued', 'running', 'retrying')
  )`, organisationID, v.ID).Scan(&reason)
	if db.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	v.RenderStatus = "failed"
	v.RenderError = &reason
	if persist {
		if _, err := s.q(ctx).Exec(ctx, `update report_versions set render_status = 'failed', render_error = $1, render_token = null, render_attempt_token = null
where id = $2 and organisation_id = $3 and render_status in ('queued', 'running')`, reason, v.ID, organisationID); err != nil {
			return err
		}
	}
	return nil
}

// ExportResult mirrors getReportExport's result.
type ExportResult struct {
	Version   *VersionRow
	Key       string
	MediaType string
}

// GetExport mirrors getReportExport (records report.export_downloaded).
func (s *Service) GetExport(ctx context.Context, meta audit.RequestMeta, a Actor, reportVersionID, format string) (*ExportResult, error) {
	if !db.IsUUID(reportVersionID) {
		return nil, ScopeError("Report export is unavailable")
	}
	v, err := scanVersion(s.q(ctx).QueryRow(ctx, `select `+versionColsV+` from report_versions v
join reports r on r.id = v.report_id and r.organisation_id = v.organisation_id
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where v.id = $1 and v.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, reportVersionID, a.OrganisationID))
	if db.IsNoRows(err) {
		return nil, ScopeError("Report export is unavailable")
	}
	if err != nil {
		return nil, err
	}
	key := v.ExportKeys[format]
	if key == "" {
		return nil, ScopeError("Report export is unavailable")
	}
	if err := s.audit(ctx, meta, a, "report.export_downloaded", "report", v.ReportID,
		map[string]any{"reportVersionId": v.ID, "version": v.Version, "format": format}, nil, nil); err != nil {
		return nil, err
	}
	return &ExportResult{Version: v, Key: key, MediaType: MediaTypes[format]}, nil
}

// RefreshFindings mirrors refreshReportFindings.
func (s *Service) RefreshFindings(ctx context.Context, meta audit.RequestMeta, a Actor, reportID string) (*DocumentModel, error) {
	var out *DocumentModel
	err := s.DB.Tx(ctx, func(ctx context.Context) error {
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		v, err := s.requireCurrentVersion(ctx, a.OrganisationID, r, true)
		if err != nil {
			return err
		}
		if err := s.reconcileStaleRender(ctx, a.OrganisationID, v, true); err != nil {
			return err
		}
		if v.Immutable || (v.Status != "draft" && v.Status != "changes_requested") {
			return domainErr("Only draft reports or requested changes can be edited")
		}
		if v.RenderStatus == "queued" || v.RenderStatus == "running" {
			return domainErr("Wait for report generation to finish before editing")
		}
		if r.TemplateID == nil {
			return domainErr("A report template is required to refresh findings")
		}
		t, err := s.requireTemplate(ctx, a.OrganisationID, *r.TemplateID)
		if err != nil {
			return err
		}
		e, err := s.requireEngagement(ctx, a.OrganisationID, r.EngagementID)
		if err != nil {
			return err
		}
		fresh, terms, err := s.buildModel(ctx, buildInput{
			ActorID:       a.UserID,
			PreviousTerms: v.RedactionTerms, OrganisationID: a.OrganisationID, ReportID: r.ID, ReportVersionID: v.ID,
			Version: v.Version, Title: r.Title, Engagement: e, Template: t, Kind: r.Kind,
		})
		if err != nil {
			return err
		}
		current, err := parseModel(v.Content)
		if err != nil {
			return err
		}
		next := current.clone()
		next.EditRevision = ptr(uuid.NewString())
		next.ClientName = fresh.ClientName
		next.Address = fresh.Address
		next.EngagementName = fresh.EngagementName
		next.EngagementReference = fresh.EngagementReference
		next.StartDate = fresh.StartDate
		next.EndDate = fresh.EndDate
		next.Contacts = fresh.Contacts
		next.DocumentControl = fresh.DocumentControl
		next.Classification = RedactReportText(current.Classification, terms)
		for i, row := range next.DocumentControl {
			if row.Field == documentClassificationLabel {
				next.DocumentControl[i].Value = next.Classification
			}
		}
		next.Findings, next.SeverityCounts, next.Recommendations = fresh.Findings, fresh.SeverityCounts, fresh.Recommendations
		next.RiskMatrix, next.Assets, next.Evidence, next.Scope = fresh.RiskMatrix, fresh.Assets, fresh.Evidence, fresh.Scope
		next.Sections = redactSections(refreshSummarySections(current, fresh, deref(e.Status)), terms)
		redactDocumentMetadata(next, terms)
		if err := s.attachRecords(ctx, a.OrganisationID, e.ID, next, nil, terms); err != nil {
			return err
		}
		stored, _ := json.Marshal(next)
		if _, err := s.q(ctx).Exec(ctx, `update report_versions set content = $1, redaction_terms = $2, template_switch_undo = null, render_status = 'not_requested', render_error = null,
render_token = null, render_attempt_token = null, rendered_at = null, export_keys = '{}'::jsonb, export_checksums = '{}'::jsonb, storage_key_pdf = null, storage_key_docx = null, checksum = null,
approved_by = null, approved_at = null, client_approved_by = null, client_approved_at = null where id = $3 and organisation_id = $4`,
			stored, terms, v.ID, a.OrganisationID); err != nil {
			return err
		}
		if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded by refreshed engagement findings"); err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `update reports set updated_at = $1 where id = $2 and organisation_id = $3`, s.now(), r.ID, a.OrganisationID); err != nil {
			return err
		}
		out = next
		return s.audit(ctx, meta, a, "report.findings_refreshed", "report", r.ID,
			map[string]any{"version": v.Version, "findings": len(next.Findings)}, nil, nil)
	})
	return out, err
}

// PresentClientReport mirrors presentClientReport.
func (s *Service) PresentClientReport(ctx context.Context, organisationID string, model *DocumentModel) (*DocumentModel, error) {
	if model == nil {
		return nil, errors.New("report model is required")
	}
	if !db.IsUUID(model.ReportID) || !db.IsUUID(organisationID) {
		return FilterClientReportModel(model, map[string]bool{}, map[string]bool{}), nil
	}
	var engagementID string
	err := s.q(ctx).QueryRow(ctx, `select r.engagement_id::text from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.id = $1 and r.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, model.ReportID, organisationID).Scan(&engagementID)
	if db.IsNoRows(err) {
		return FilterClientReportModel(model, map[string]bool{}, map[string]bool{}), nil
	}
	if err != nil {
		return nil, err
	}
	allowedIDs, err := s.clientFindingIdentifiers(ctx, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	// evidenceAccessCondition({ clientVisibleOnly: true }): no single viewer,
	// so evidence restricted to named users is excluded too.
	rows, err := s.q(ctx).Query(ctx, `select sha256 from evidence ev where ev.organisation_id = $1 and ev.engagement_id = $2
and ev.deleted_at is null and ev.quarantined_at is null and ev.malware_scan_status not in ('infected', 'pending')
and ev.classification = 'client_visible' and ev.classification <> 'restricted'
and (case when jsonb_typeof(ev.restrictions->'userIds') = 'array' then jsonb_array_length(ev.restrictions->'userIds') else 0 end) = 0`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	shas, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	allowedSHA := map[string]bool{}
	for _, sha := range shas {
		allowedSHA[sha] = true
	}
	allowedRecords := map[string]bool{}
	if model.Cleanup != nil {
		released, err := s.releasedCleanup(ctx, organisationID, engagementID)
		if err != nil {
			return nil, err
		}
		for _, item := range released {
			allowedRecords[item.ID] = true
		}
	}
	if model.Detection != nil {
		released, err := s.releasedDetection(ctx, organisationID, engagementID)
		if err != nil {
			return nil, err
		}
		for _, entry := range released {
			allowedRecords[entry.ID] = true
		}
	}
	return filterClientReportModel(model, allowedIDs, allowedSHA, allowedRecords), nil
}

// renderStored renders a stored version. JSON re-indents the stored jsonb
// so key order matches JSON.stringify of the drizzle-parsed object.
func renderStored(raw []byte, model *DocumentModel, format string) ([]byte, error) {
	if format == "json" {
		var b bytes.Buffer
		if err := json.Indent(&b, raw, "", "  "); err == nil {
			return b.Bytes(), nil
		}
	}
	return Render(model, format)
}
