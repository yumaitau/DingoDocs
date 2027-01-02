package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
	"dingodocs/internal/outbound"
)

// /api/app/findings/* — JSON replacements for src/server/actions/
// {findings,finding-assist,evidence}.ts and the server-component page data
// of the findings library and the engagement Findings/Evidence/QA sections.
// Bound arguments: the {id} path parameter is the record the action acts
// on; a second bound id (engagementId) travels in the body.

type actions struct {
	*handlers
	assist *Assist
}

// actionOK is the §8 success body {"ok":true,"data"?} in contract key order.
type actionOK struct {
	OK   bool `json:"ok"`
	Data any  `json:"data,omitempty"`
}

func ok(w http.ResponseWriter, data any) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, actionOK{OK: true, Data: data})
}

func readForm(r *http.Request) (form, error) {
	var raw map[string]any
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		raw = map[string]any{}
	}
	return form(raw), nil
}

func idValidation(field string) error {
	return apperr.Validation(apperr.Issue{Code: "invalid_format", Path: []any{field}, Message: "Invalid UUID"})
}

// engagementFromForm returns the bound engagementId (body field).
func engagementFromForm(f form) (string, error) {
	id, _ := f.get("engagementId")
	if !db.IsUUID(id) {
		return "", idValidation("engagementId")
	}
	return id, nil
}

func (x *actions) fail(w http.ResponseWriter, r *http.Request, err error, fallback string) {
	httpx.NoStore(w)
	httpx.WriteActionError(w, r, err, fallback)
}

func (x *actions) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
}

// run executes fn in the actor's tenant scope.
func (x *actions) run(r *http.Request, a authz.Actor, fn func(ctx context.Context) error) error {
	return x.auth.RunInOrganisation(r.Context(), a, fn)
}

// ---- findings library ------------------------------------------------------

type libraryClient struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// GET /api/app/findings/library
func (x *actions) library(w http.ResponseWriter, r *http.Request) {
	a, err := x.auth.InternalContext(w, r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	q := r.URL.Query()
	v := &validator{}
	page := parseListIntParam(v, q, "page", 1, 1, 1<<31-1)
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	var templates []Template
	var matrices []RiskMatrix
	var canManageTemplates bool
	clients := []libraryClient{}
	err = x.run(r, a, func(ctx context.Context) error {
		var err error
		if templates, err = x.svc.allTemplates(ctx, a.OrganisationID, q.Get("q")); err != nil {
			return err
		}
		var cargs db.Args
		cWhere := db.And("c.organisation_id = "+cargs.Add(a.OrganisationID), "c.deleted_at is null",
			authz.ClientVisibility(a, "c.id", &cargs))
		rows, err := x.db.Q(ctx).Query(ctx, `select c.id, c.name from clients c where `+cWhere+` order by c.name asc, c.id asc`, cargs.Values()...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c libraryClient
			if err := rows.Scan(&c.ID, &c.Name); err != nil {
				rows.Close()
				return err
			}
			clients = append(clients, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		matrices, err = x.svc.ListVisibleRiskMatrices(ctx, a)
		if err != nil {
			return err
		}
		if _, permErr := x.checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.TemplateManage, ""); permErr == nil {
			canManageTemplates = true
		}
		return nil
	})
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	// The filters read JSON and arrays, so they run here over every match.
	matches := FilterLibrary(templates, q.Get("severity"), q.Get("tag"), q.Get("framework"), q.Get("assessmentType"))
	matches = filterLibraryByReviewStatus(matches, q.Get("reviewStatus"))
	page = min(page, max(1, (len(matches)+libraryPageSize-1)/libraryPageSize))
	first := (page - 1) * libraryPageSize
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, LibraryData{
		Templates: matches[first:min(first+libraryPageSize, len(matches))],
		Clients:   clients, Matrices: matrices, TimeZone: a.TimeZone,
		CanManageTemplates: canManageTemplates,
		Pagination:         LibraryPagination{Page: page, PageSize: libraryPageSize, Total: len(matches)},
	})
}

const libraryPageSize = 25

// LibraryPagination describes the page of templates in LibraryData. A page
// past the end is answered with the last one.
type LibraryPagination struct {
	Page     int `json:"page"`
	PageSize int `json:"pageSize"`
	Total    int `json:"total"`
}

// LibraryData is what the findings-library page rendered from.
type LibraryData struct {
	Templates          []Template        `json:"templates"`
	Clients            []libraryClient   `json:"clients"`
	Matrices           []RiskMatrix      `json:"matrices"`
	TimeZone           string            `json:"timeZone"`
	CanManageTemplates bool              `json:"canManageTemplates"`
	Pagination         LibraryPagination `json:"pagination"`
}

// FilterLibrary mirrors the findings-library page's in-memory filters.
func FilterLibrary(rows []Template, severity, tag, framework, assessmentType string) []Template {
	sev, tg := strings.ToLower(strings.TrimSpace(severity)), strings.ToLower(strings.TrimSpace(tag))
	fw, at := strings.ToLower(strings.TrimSpace(framework)), strings.ToLower(strings.TrimSpace(assessmentType))
	out := []Template{}
	anyContains := func(list []string, needle string) bool {
		for _, item := range list {
			if strings.Contains(strings.ToLower(item), needle) {
				return true
			}
		}
		return false
	}
	for _, row := range rows {
		if sev != "" && row.Severity != sev {
			continue
		}
		if tg != "" && !anyContains(row.Tags, tg) {
			continue
		}
		if fw != "" {
			var mappings []Mapping
			_ = json.Unmarshal(row.Mappings, &mappings)
			pairs := make([]string, len(mappings))
			for i, m := range mappings {
				pairs[i] = m.Framework + " " + m.Reference
			}
			if !anyContains(pairs, fw) {
				continue
			}
		}
		if at != "" && !anyContains(row.AssessmentTypes, at) {
			continue
		}
		out = append(out, row)
	}
	return out
}

func filterLibraryByReviewStatus(rows []Template, reviewStatus string) []Template {
	st := strings.ToLower(strings.TrimSpace(reviewStatus))
	if st == "" {
		return rows
	}
	out := []Template{}
	for _, row := range rows {
		if row.ReviewStatus == st {
			out = append(out, row)
		}
	}
	return out
}

func templateFromForm(f form, includeStableKey bool) (TemplateInput, error) {
	v := &validator{}
	m := f.entries()
	optText := strRule{trim: true, max: 20_000}
	req := strRule{trim: true, min: 1, max: 20_000}
	var in TemplateInput
	if includeStableKey {
		in.StableKey = v.optStr(m, "stableKey", strRule{trim: true, max: 120})
	}
	title, _ := v.str(m, "title", strRule{trim: true, min: 2, max: 240})
	summary, _ := v.str(m, "summary", req)
	technical, _ := v.str(m, "technicalDescription", req)
	remediation, _ := v.str(m, "remediation", req)
	in.Title, in.Summary, in.TechnicalDescription, in.Remediation = &title, &summary, &technical, &remediation
	in.ExecutiveDescription = v.optStr(m, "executiveDescription", optText)
	in.BusinessImpact = v.optStr(m, "businessImpact", optText)
	in.TechnicalImpact = v.optStr(m, "technicalImpact", optText)
	in.Likelihood = v.optStr(m, "likelihood", strRule{trim: true, max: 120})
	if s, ok := v.enum(m, "severity", Severities, false); ok {
		in.Severity = &s
	}
	in.RiskRationale = v.optStr(m, "riskRationale", optText)
	in.VerificationSteps = v.optStr(m, "verificationSteps", optText)
	if err := v.err(); err != nil {
		return in, err
	}
	refs, _ := f.get("references")
	tags, _ := f.get("tags")
	types, _ := f.get("assessmentTypes")
	mappingText, _ := f.get("mappings")
	r1, t1, a1 := listValue(refs), listValue(tags), listValue(types)
	mappings, err := mappingsValue(mappingText)
	if err != nil {
		return in, err
	}
	in.References, in.Tags, in.AssessmentTypes, in.Mappings = &r1, &t1, &a1, &mappings
	return in, nil
}

// POST /api/app/findings/templates
func (x *actions) createTemplate(w http.ResponseWriter, r *http.Request) {
	a, _, err := x.auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	in, err := templateFromForm(f, true)
	if err == nil {
		err = x.run(r, a, func(ctx context.Context) error {
			_, err := x.svc.CreateTemplate(ctx, actorOf(a), in)
			return err
		})
	}
	if err != nil {
		x.fail(w, r, err, "Template could not be created")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/templates/{id}/revise
func (x *actions) reviseTemplate(w http.ResponseWriter, r *http.Request) {
	a, _, err := x.auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		x.writeErr(w, r, idValidation("templateId"))
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	in, err := templateFromForm(f, false)
	if err == nil {
		err = x.run(r, a, func(ctx context.Context) error {
			_, err := x.svc.ReviseTemplate(ctx, actorOf(a), id, in)
			return err
		})
	}
	if err != nil {
		x.fail(w, r, err, "Template could not be revised")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/templates/{id}/review
func (x *actions) reviewTemplate(w http.ResponseWriter, r *http.Request) {
	a, _, err := x.auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		x.writeErr(w, r, idValidation("templateId"))
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	m := f.entries()
	to, _ := v.enum(m, "toStatus", []string{"in_review", "changes_requested", "approved"}, false)
	reason := v.optStr(m, "reason", strRule{trim: true, max: 2_000})
	err = v.err()
	if err == nil {
		err = x.run(r, a, func(ctx context.Context) error {
			_, err := x.svc.TransitionTemplateReview(ctx, actorOf(a), id, to, reason)
			return err
		})
	}
	if err != nil {
		x.fail(w, r, err, "Template review could not be updated")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/risk-matrices
func (x *actions) createRiskMatrix(w http.ResponseWriter, r *http.Request) {
	a, _, err := x.auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	m := f.entries()
	name, _ := v.str(m, "name", strRule{trim: true, min: 2, max: 160})
	clientID := ""
	if c, present := m["clientId"].(string); present && c != "" {
		if !db.IsUUID(c) {
			v.add([]any{"clientId"}, "invalid_union", "Invalid input")
		}
		clientID = c
	}
	definition, _ := v.str(m, "definition", strRule{min: 2, max: 100_000})
	isDefault, _ := f.get("isDefault")
	err = v.err()
	if err == nil {
		// JSON.parse(input.definition): its SyntaxError message reached the
		// user through userFacingError.
		if perr := jsonParseError(definition); perr != nil {
			err = apperr.Domain(perr.Error())
		}
	}
	if err == nil {
		err = x.run(r, a, func(ctx context.Context) error {
			_, err := x.svc.CreateRiskMatrix(ctx, actorOf(a), clientID, name, json.RawMessage(definition), isDefault == "on")
			return err
		})
	}
	if err != nil {
		x.fail(w, r, err, "Risk matrix could not be saved")
		return
	}
	ok(w, nil)
}

// ---- engagement Findings section -------------------------------------------

type engagementAsset struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (x *actions) engagementAssets(ctx context.Context, org, engagementID string) ([]engagementAsset, error) {
	rows, err := x.db.Q(ctx).Query(ctx, `select id, name from assets where organisation_id = $1 and engagement_id = $2
and deleted_at is null order by name asc, id asc`, org, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []engagementAsset{}
	for rows.Next() {
		var a engagementAsset
		if err := rows.Scan(&a.ID, &a.Name); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// workspaceActor resolves the page context: internal session + engagement
// access (getEngagementWorkspace returned null => 404).
func rolesHavePermission(roles []authz.Role, p authz.Permission) bool {
	for _, r := range roles {
		if authz.HasPermission(r, p) {
			return true
		}
	}
	return false
}

func (x *actions) workspaceActor(w http.ResponseWriter, r *http.Request) (authz.Actor, string, bool, error) {
	a, err := x.auth.InternalContext(w, r)
	if err != nil {
		return a, "", false, err
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		return authz.Actor{}, "", false, apperr.EngagementAccess()
	}
	if _, err := x.checker.AssertEngagementAccess(r.Context(), a.UserID, a.OrganisationID, engagementID); err != nil {
		return a, "", false, err
	}
	// getEngagementWorkspace also returned null (notFound) when the row is
	// missing or soft-deleted: org-wide roles pass the access check for any
	// id.
	var writable bool
	if err := x.run(r, a, func(ctx context.Context) error {
		return x.db.Q(ctx).QueryRow(ctx, `select e.archived_at is null and e.status not in ('archived', 'cancelled')
from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null`, engagementID, a.OrganisationID).Scan(&writable)
	}); err != nil {
		if db.IsNoRows(err) {
			return a, "", false, apperr.EngagementAccess()
		}
		return a, "", false, err
	}
	return a, engagementID, writable, nil
}

// FindingsSectionData is what FindingsSection rendered from.
type FindingsSectionData struct {
	Findings           []FindingView             `json:"findings"`
	RemovedFindings    []RemovedFinding          `json:"removedFindings,omitempty"`
	Templates          []TemplateOption          `json:"templates"`
	Evidence           []EvidenceOption          `json:"evidence"`
	Assets             []engagementAsset         `json:"assets"`
	QaIssues           []QaLintIssue             `json:"qaIssues"`
	CaptionImages      map[string][]CaptionImage `json:"captionImages"`
	TimeZone           string                    `json:"timeZone"`
	CanAuthorFindings  bool                      `json:"canAuthorFindings"`
	CanApproveFindings bool                      `json:"canApproveFindings"`
}

// FindingView is a finding row plus its template comparison.
type FindingView struct {
	EngagementFinding
	Comparison *TemplateComparison `json:"comparison"`
	CvssCheck  *CvssCheck          `json:"cvssCheck"`
}

// TemplateOption is an approved template option.
type TemplateOption struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Version int    `json:"version"`
}

// EvidenceOption is a linkable evidence row.
type EvidenceOption struct {
	ID               string `json:"id"`
	OriginalFilename string `json:"originalFilename"`
	Version          int    `json:"version"`
	Classification   string `json:"classification"`
}

func qaInputs(rows []EngagementFinding) []QaFindingInput {
	out := make([]QaFindingInput, len(rows))
	for i, f := range rows {
		out[i] = QaFindingInput{ID: f.ID, Identifier: f.Identifier, Remediation: f.Remediation, TechnicalDetail: f.TechnicalDetail,
			ExecutiveSummary: f.ExecutiveSummary, ReproductionSteps: f.ReproductionSteps, ProofOfConcept: f.ProofOfConcept,
			BusinessImpact: f.BusinessImpact, TechnicalImpact: f.TechnicalImpact, VerificationGuidance: f.VerificationGuidance,
			References: f.References}
	}
	return out
}

// markCommentChanges records which comments the viewer may edit or remove.
func markCommentChanges(comments []FindingComment, userID string, roles []authz.Role) {
	replied := map[string]bool{}
	for _, c := range comments {
		if c.ParentID != nil {
			replied[*c.ParentID] = true
		}
	}
	for i := range comments {
		c := &comments[i]
		facts := authz.CommentFacts{FromClient: c.FromClient, Visibility: c.Visibility, HasReplies: replied[c.ID]}
		if c.AuthorID != nil {
			facts.AuthorID = *c.AuthorID
		}
		c.CanEdit, c.CanRemove = authz.CommentChanges(facts, userID, roles)
	}
}

// GET /api/app/findings/engagements/{id}/findings
func (x *actions) findingsSection(w http.ResponseWriter, r *http.Request) {
	a, engagementID, writable, err := x.workspaceActor(w, r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	data := FindingsSectionData{Findings: []FindingView{}, Templates: []TemplateOption{}, Evidence: []EvidenceOption{}, TimeZone: a.TimeZone}
	err = x.run(r, a, func(ctx context.Context) error {
		roles, err := x.checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, engagementID)
		if err != nil {
			return err
		}
		data.CanAuthorFindings = writable && rolesHavePermission(roles, authz.FindingCreate)
		data.CanApproveFindings = writable && rolesHavePermission(roles, authz.FindingApprove)
		actor, err := x.evidence.ScopedActor(ctx, a.OrganisationID, a.UserID, roles)
		if err != nil {
			return err
		}
		rows, err := x.svc.EngagementFindingsForActor(ctx, a.OrganisationID, engagementID, app.EvidenceViewer{
			UserID:            a.UserID,
			CanViewRestricted: actor.CanViewRestricted,
		})
		if err != nil {
			return err
		}
		if data.Templates, err = x.svc.approvedTemplateOptions(ctx, a.OrganisationID); err != nil {
			return err
		}
		evidence, err := x.evidence.ListEngagement(ctx, actor, engagementID)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(evidence))
		for _, e := range evidence {
			if e.QuarantinedAt != nil || e.MalwareScanStatus == "infected" || e.MalwareScanStatus == "pending" {
				continue
			}
			ids = append(ids, e.ID)
			data.Evidence = append(data.Evidence, EvidenceOption{e.ID, e.OriginalFilename, e.Version, e.Classification})
		}
		if data.CaptionImages, err = x.assist.ListCaptionImages(ctx, a.OrganisationID, a.UserID, actor.CanViewRestricted, engagementID); err != nil {
			return err
		}
		for _, f := range rows {
			cmp, err := x.svc.compareFor(ctx, a.OrganisationID, f.Finding)
			if err != nil {
				return err
			}
			if writable {
				markCommentChanges(f.Comments, a.UserID, roles)
			}
			data.Findings = append(data.Findings, FindingView{EngagementFinding: f, Comparison: cmp, CvssCheck: checkCvss(f.CvssVector, f.CvssScore)})
		}
		data.QaIssues = LintFindings(qaInputs(rows), ids)
		if data.RemovedFindings, err = x.svc.ListRemoved(ctx, a.OrganisationID, engagementID, data.CanAuthorFindings, data.CanApproveFindings); err != nil {
			return err
		}
		data.Assets, err = x.engagementAssets(ctx, a.OrganisationID, engagementID)
		return err
	})
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, data)
}

// GET /api/app/findings/engagements/{id}/qa
func (x *actions) qaSection(w http.ResponseWriter, r *http.Request) {
	a, engagementID, _, err := x.workspaceActor(w, r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	var rows []QaFinding
	err = x.run(r, a, func(ctx context.Context) error {
		var err error
		rows, err = x.svc.QaFindings(ctx, a.OrganisationID, engagementID)
		return err
	})
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	if rows == nil {
		rows = []QaFinding{}
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, struct {
		Findings []QaFinding `json:"findings"`
	}{rows})
}

// EvidenceRow is the subset of an evidence row EvidenceSection rendered
// (filename, media type for the icon/preview, classification, scan status,
// version, size, sha256). Storage locations, restrictions, encryption
// metadata and scanner results stay server-side, as they did in TS.
type EvidenceRow struct {
	ID                string   `json:"id"`
	OriginalFilename  string   `json:"originalFilename"`
	MediaType         string   `json:"mediaType"`
	Classification    string   `json:"classification"`
	MalwareScanStatus string   `json:"malwareScanStatus"`
	QuarantinedAt     *db.Time `json:"quarantinedAt,omitempty"`
	Version           int      `json:"version"`
	SizeBytes         int64    `json:"sizeBytes"`
	SHA256            string   `json:"sha256"`
	// ClassificationChoices are the classifications the viewer may set.
	ClassificationChoices []string `json:"classificationChoices"`
	CanAnnotate           bool     `json:"canAnnotate"`
}

// EvidenceSectionData is what EvidenceSection rendered from.
type EvidenceSectionData struct {
	Evidence              []EvidenceRow     `json:"evidence"`
	Assets                []engagementAsset `json:"assets"`
	CanUploadEvidence     bool              `json:"canUploadEvidence"`
	UploadClassifications []string          `json:"uploadClassifications,omitempty"`
	StorageWarning        string            `json:"storageWarning,omitempty"`
	UploadsPerMinute      int               `json:"uploadsPerMinute,omitempty"`
}

// GET /api/app/findings/engagements/{id}/evidence
func (x *actions) evidenceSection(w http.ResponseWriter, r *http.Request) {
	a, engagementID, writable, err := x.workspaceActor(w, r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	var rows []Evidence
	var assets []engagementAsset
	var canUpload bool
	var viewer EvidenceActor
	var data EvidenceSectionData
	err = x.run(r, a, func(ctx context.Context) error {
		roles, err := x.checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, engagementID)
		if err != nil {
			return err
		}
		canUpload = writable && rolesHavePermission(roles, authz.EvidenceUpload)
		actor, err := x.evidence.ScopedActor(ctx, a.OrganisationID, a.UserID, roles)
		if err != nil {
			return err
		}
		viewer = actor
		if canUpload {
			data.UploadsPerMinute, _ = MaxEvidenceUploadsPerMinute(x.evidence.getenv)
			data.StorageWarning, err = x.evidence.storageWarning(ctx, a.OrganisationID)
			if err != nil {
				return err
			}
		}
		if rows, err = x.evidence.ListEngagement(ctx, actor, engagementID); err != nil {
			return err
		}
		assets, err = x.engagementAssets(ctx, a.OrganisationID, engagementID)
		return err
	})
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	data.Evidence = make([]EvidenceRow, len(rows))
	data.Assets, data.CanUploadEvidence = assets, canUpload
	if canUpload {
		if viewer.CanViewRestricted {
			data.UploadClassifications = []string{"restricted", "internal", "client_visible"}
		} else {
			data.UploadClassifications = []string{"internal"}
		}
	}
	for i, e := range rows {
		blocked := e.QuarantinedAt != nil || e.MalwareScanStatus == "infected" || e.MalwareScanStatus == "pending"
		data.Evidence[i] = EvidenceRow{ID: e.ID, OriginalFilename: e.OriginalFilename, MediaType: e.MediaType,
			Classification: e.Classification, MalwareScanStatus: e.MalwareScanStatus, QuarantinedAt: e.QuarantinedAt,
			Version: e.Version, SizeBytes: e.SizeBytes, SHA256: e.SHA256,
			CanAnnotate: canUpload && !blocked && strings.HasPrefix(e.MediaType, "image/") && (e.Classification != "client_visible" || viewer.CanViewRestricted)}
		if canUpload && !blocked {
			data.Evidence[i].ClassificationChoices = classificationChoices(viewer, e.Classification)
		}
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, data)
}

// POST /api/app/findings/engagements/{id}/findings (createEngagementFindingAction)
func (x *actions) createEngagementFinding(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		x.writeErr(w, r, idValidation("engagementId"))
		return
	}
	a, _, err := x.auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	m := f.entries()
	templateID, _ := v.str(m, "templateId", strRule{format: "uuid"})
	identifier, _ := v.str(m, "identifier", strRule{trim: true, min: 1, max: 80})
	err = v.err()
	if err == nil {
		err = x.run(r, a, func(ctx context.Context) error {
			_, err := x.svc.CreateFromTemplate(ctx, actorOf(a), engagementID, templateID, identifier, f.all("assetIds"))
			return err
		})
	}
	if err != nil {
		// A duplicate identifier is a database error in TS too, so it
		// collapses to the fallback (userFacingError).
		x.fail(w, r, err, "Finding could not be created")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/engagements/{id}/custom-finding
func (x *actions) createCustomEngagementFinding(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		x.writeErr(w, r, idValidation("engagementId"))
		return
	}
	a, _, err := x.auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	m := f.entries()
	identifier, _ := v.str(m, "identifier", strRule{trim: true, min: 1, max: 80})
	title, _ := v.str(m, "title", strRule{trim: true, min: 2, max: 240})
	severity, _ := v.enum(m, "severity", Severities, false)
	if err := v.err(); err != nil {
		x.fail(w, r, err, "Finding could not be created")
		return
	}
	in := DraftInput{
		EngagementID: engagementID,
		Identifier:   identifier,
		AssetIDs:     f.all("assetIds"),
		NarrativeInput: NarrativeInput{
			Title:    title,
			Severity: severity,
		},
		SourceProvenance: map[string]any{"channel": "app"},
	}
	err = x.run(r, a, func(ctx context.Context) error {
		if err := x.checker.AssertActorEngagementAccess(ctx, a, engagementID); err != nil {
			return err
		}
		_, err := x.svc.CreateDraft(ctx, actorOf(a), in)
		return err
	})
	if err != nil {
		x.fail(w, r, err, "Finding could not be created")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/engagements/{id}/bulk-update
func (x *actions) bulkUpdate(w http.ResponseWriter, r *http.Request) {
	a, err := x.auth.InternalContext(w, r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		x.writeErr(w, r, idValidation("engagementId"))
		return
	}
	if err := x.run(r, a, func(ctx context.Context) error {
		return x.checker.AssertActorEngagementAccess(ctx, a, engagementID)
	}); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	m := f.entries()
	status, _ := v.enum(m, "status", append([]string{""}, FindingStatuses...), true)
	severity, _ := v.enum(m, "severity", append([]string{""}, Severities...), true)
	visible, _ := v.enum(m, "clientVisible", []string{"", "true", "false"}, true)
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	var clientVisible *bool
	if visible != "" {
		clientVisible = ptr(visible == "true")
	}
	for _, perm := range BulkUpdatePermissions(status, severity, clientVisible) {
		a, _, err = x.auth.RequirePermission(w, r, authz.Permission(perm), engagementID)
		if err != nil {
			x.writeErr(w, r, err)
			return
		}
	}
	ids := f.all("ids")
	if len(ids) > 100 {
		x.fail(w, r, fail("Bulk update is capped at 100 findings"), "Bulk update failed")
		return
	}
	err = x.run(r, a, func(ctx context.Context) error {
		for _, id := range ids {
			if _, err := x.svc.AssertFindingEngagement(ctx, a.OrganisationID, engagementID, id); err != nil {
				return err
			}
		}
		_, err := x.svc.BulkUpdate(ctx, actorOf(a), BulkInput{IDs: ids, Status: status, Severity: severity, ClientVisible: clientVisible})
		return err
	})
	if err != nil {
		x.fail(w, r, err, "Bulk update failed")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/engagements/{id}/qa-lint (runFindingQaLintAction)
func (x *actions) qaLint(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		x.writeErr(w, r, idValidation("engagementId"))
		return
	}
	a, _, err := x.auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	var rows []EngagementFinding
	err = x.run(r, a, func(ctx context.Context) error {
		roles, err := x.checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, engagementID)
		if err != nil {
			return err
		}
		actor, err := x.evidence.ScopedActor(ctx, a.OrganisationID, a.UserID, roles)
		if err != nil {
			return err
		}
		rows, err = x.svc.EngagementFindingsForActor(ctx, a.OrganisationID, engagementID, app.EvidenceViewer{
			UserID:            a.UserID,
			CanViewRestricted: actor.CanViewRestricted,
		})
		return err
	})
	if err != nil {
		x.fail(w, r, err, "QA lint failed")
		return
	}
	var evidenceIDs []string
	for _, f := range rows {
		for _, id := range f.EvidenceIDs {
			if !slices.Contains(evidenceIDs, id) {
				evidenceIDs = append(evidenceIDs, id)
			}
		}
	}
	issues := LintFindings(qaInputs(rows), evidenceIDs)
	issues = append(issues, x.svc.grammarIssues(r.Context(), rows)...)
	ok(w, struct {
		Issues []QaLintIssue `json:"issues"`
	}{issues})
}

// grammarIssues mirrors the LanguageTool part of runFindingQaLintAction. A
// finding that could not be checked is named in an issue of its own, because
// silence would read as "no grammar problems".
func (s *Service) grammarIssues(ctx context.Context, rows []EngagementFinding) []QaLintIssue {
	endpoint := strings.TrimSpace(s.d.Config.Get("LANGUAGE_TOOL_URL"))
	if endpoint == "" {
		return nil
	}
	type checkable struct {
		finding EngagementFinding
		text    string
	}
	var pending []checkable
	for _, f := range rows {
		var parts []string
		for _, p := range []*string{f.ExecutiveSummary, f.TechnicalDetail, f.Remediation} {
			if p != nil && *p != "" {
				parts = append(parts, *p)
			}
		}
		if text := strings.Join(parts, "\n\n"); strings.TrimSpace(text) != "" {
			pending = append(pending, checkable{f, text})
		}
	}
	if len(pending) == 0 {
		return nil
	}
	development := s.d.Config.Get("NODE_ENV") != "production"
	opts := outbound.Options{AllowHTTP: development, AllowLoopback: development, Lookup: s.OutboundLookup}
	client := s.HTTPClient
	if client == nil {
		client = outbound.Client(opts, 5*time.Second)
		defer client.CloseIdleConnections()
	}
	var issues []QaLintIssue
	reason, notChecked := "", 0
	if _, err := outbound.AssertPublicHTTPURL(ctx, endpoint, opts); err != nil {
		reason = "address_refused"
	}
	for _, c := range pending {
		add := func(code, message string) {
			issues = append(issues, QaLintIssue{FindingID: c.finding.ID, Identifier: c.finding.Identifier, Code: code, Message: c.finding.Identifier + ": " + message})
		}
		var result grammarResult
		// After a refused address or a failed connection the rest would fail
		// the same way, each after its own time limit.
		if reason != "address_refused" && reason != "no_answer" {
			result = checkGrammar(ctx, client, endpoint, c.text)
			if result.failure != "" {
				reason = result.failure
			}
		} else {
			result.failure = reason
		}
		if result.failure != "" {
			notChecked++
			add("grammar_not_checked", "Grammar was not checked. The LanguageTool service refused the request or gave no usable answer. Ask an administrator to check LANGUAGE_TOOL_URL.")
			continue
		}
		for _, m := range result.messages {
			add("grammar", m)
		}
		if result.cut {
			add("grammar_partly_checked", "Grammar was checked only in the first 20,000 characters.")
		}
		if result.incomplete {
			add("grammar_partly_checked", "Grammar was only partly checked, because LanguageTool did not finish.")
		}
	}
	if notChecked > 0 {
		logx.Warn("finding.grammar_check_failed", map[string]any{"reason": reason, "findings": notChecked})
	}
	return issues
}

// grammarResult is LanguageTool's answer about one text. It can be relied on
// when failure is "", and covers the whole text unless cut or incomplete.
type grammarResult struct {
	messages        []string
	cut, incomplete bool
	failure         string
}

func checkGrammar(ctx context.Context, client *http.Client, endpoint, text string) grammarResult {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sent := utf16Slice(text, 20_000)
	body := url.Values{"language": {"en-US"}, "text": {sent}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return grammarResult{failure: "address_refused"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return grammarResult{failure: "no_answer"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return grammarResult{failure: "status_" + strconv.Itoa(resp.StatusCode)}
	}
	var data struct {
		Warnings struct {
			IncompleteResults bool `json:"incompleteResults"`
		} `json:"warnings"`
		Matches *[]struct {
			Message string `json:"message"`
		} `json:"matches"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&data); err != nil || data.Matches == nil {
		return grammarResult{failure: "unreadable_answer"}
	}
	result := grammarResult{cut: len(sent) < len(text), incomplete: data.Warnings.IncompleteResults}
	for _, m := range *data.Matches {
		if m.Message != "" {
			result.messages = append(result.messages, m.Message)
		}
	}
	return result
}

// findingAction resolves the common (engagementId body, finding {id}) guard:
// requirePermission(permission, {engagementId}) + assertFindingEngagement.
func (x *actions) findingAction(w http.ResponseWriter, r *http.Request, f form, permission authz.Permission) (authz.Actor, string, string, error) {
	findingID := chi.URLParam(r, "id")
	engagementID, err := engagementFromForm(f)
	if err != nil {
		return authz.Actor{}, "", "", err
	}
	if !db.IsUUID(findingID) {
		return authz.Actor{}, "", "", idValidation("findingId")
	}
	a, _, err := x.auth.RequirePermission(w, r, permission, engagementID)
	if err != nil {
		return a, "", "", err
	}
	err = x.run(r, a, func(ctx context.Context) error {
		_, err := x.svc.AssertFindingEngagement(ctx, a.OrganisationID, engagementID, findingID)
		return err
	})
	return a, engagementID, findingID, err
}

var dateOnly = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// parseJSDate mirrors new Date(value) for the formats the UI sends.
func parseJSDate(value string) (*time.Time, error) {
	if dateOnly.MatchString(value) {
		t, err := time.Parse("2006-01-02", value)
		if err != nil {
			return nil, apperr.ValidationField("dueAt", "Invalid date")
		}
		return &t, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04"} {
		if t, err := time.Parse(layout, value); err == nil {
			return &t, nil
		}
	}
	return nil, apperr.ValidationField("dueAt", "Invalid date")
}

var complianceTags = []string{
	"PCI DSS", "ISO 27001", "SOC 2", "NIST CSF", "CMMC", "DORA",
	"ASD ISM", "Essential Eight", "Essential Eight ML1", "Essential Eight ML2", "Essential Eight ML3",
}

// POST /api/app/findings/findings/{id}/narrative (updateFindingNarrativeAction)
func (x *actions) updateNarrative(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err != nil {
		x.fail(w, r, err, "Finding could not be updated")
		return
	}
	v := &validator{}
	m := f.entries()
	opt := strRule{trim: true, max: 20_000}
	var in NarrativeInput
	in.Title, _ = v.str(m, "title", strRule{trim: true, min: 2, max: 240})
	in.Severity, _ = v.enum(m, "severity", Severities, false)
	locked, _ := m["severityLocked"].(string)
	in.SeverityLocked = locked == "on"
	in.Likelihood = v.optStr(m, "likelihood", opt)
	in.Impact = v.optStr(m, "impact", opt)
	in.CvssVector = v.optStr(m, "cvssVector", strRule{trim: true, max: 180})
	if score := v.optStr(m, "cvssScore", strRule{}); score != nil {
		if *score == "" {
			in.ClearCvssScore = true
		} else if !cvssScorePattern.MatchString(*score) {
			v.add([]any{"cvssScore"}, "invalid_union", "Invalid input")
		} else {
			in.CvssScore = score
		}
	}
	in.ExecutiveSummary = v.optStr(m, "executiveSummary", opt)
	in.TechnicalDetail = v.optStr(m, "technicalDetail", opt)
	in.ReproductionSteps = v.optStr(m, "reproductionSteps", opt)
	in.ProofOfConcept = v.optStr(m, "proofOfConcept", opt)
	in.BusinessImpact = v.optStr(m, "businessImpact", opt)
	in.TechnicalImpact = v.optStr(m, "technicalImpact", opt)
	in.Remediation = v.optStr(m, "remediation", opt)
	in.VerificationGuidance = v.optStr(m, "verificationGuidance", opt)
	in.Cwe = v.optStr(m, "cwe", strRule{trim: true, max: 120})
	in.Owasp = v.optStr(m, "owasp", strRule{trim: true, max: 120})
	v.optStr(m, "attackTechniques", strRule{trim: true, max: 2_000})
	in.Cve = v.optStr(m, "cve", strRule{trim: true, max: 40})
	in.ClientOwner = v.optStr(m, "clientOwner", strRule{trim: true, max: 240})
	due := v.optStr(m, "dueAt", strRule{})
	if evRaw := v.optStr(m, "expectedVersion", strRule{trim: true}); evRaw != nil && *evRaw != "" {
		ev, parseErr := strconv.Atoi(*evRaw)
		if parseErr != nil || ev < 1 {
			v.add([]any{"expectedVersion"}, "invalid_type", "Invalid input")
		} else {
			in.ExpectedVersion = &ev
		}
	}
	summary, _ := v.str(m, "changeSummary", strRule{trim: true, min: 3, max: 500})
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	if due != nil {
		if *due == "" {
			in.ClearDueAt = true
		} else if in.DueAt, err = parseJSDate(*due); err != nil {
			x.writeErr(w, r, err)
			return
		}
	}
	refs, _ := f.get("references")
	in.References = listValue(refs)
	mappingText, _ := f.get("mappings")
	mappings, err := mappingsValue(mappingText)
	if err != nil {
		x.fail(w, r, err, "Finding could not be updated")
		return
	}
	in.Mappings = &mappings
	techniques, _ := f.get("attackTechniques")
	in.AttackTechniques = listValue(techniques)
	in.ComplianceTags = []string{}
	for _, tag := range f.all("complianceTags") {
		if slices.Contains(complianceTags, tag) {
			in.ComplianceTags = append(in.ComplianceTags, tag)
		}
	}
	err = x.run(r, a, func(ctx context.Context) error {
		_, err := x.svc.UpdateNarrative(ctx, actorOf(a), findingID, in, summary)
		return err
	})
	if err != nil {
		x.fail(w, r, err, "Finding could not be updated")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/findings/{id}/transition (transitionFindingAction)
func (x *actions) transition(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID, err := engagementFromForm(f)
	findingID := chi.URLParam(r, "id")
	if err == nil && !db.IsUUID(findingID) {
		err = idValidation("findingId")
	}
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	m := f.entries()
	to, _ := v.enum(m, "toStatus", FindingStatuses, false)
	comment := v.optStr(m, "comment", strRule{trim: true, max: 4_000})
	override, _ := m["override"].(string)
	reason := v.optStr(m, "overrideReason", strRule{trim: true, max: 2_000})
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	permission := TransitionPermission(to)
	if override == "on" {
		permission = "finding:approve"
	}
	a, _, err := x.auth.RequirePermission(w, r, authz.Permission(permission), engagementID)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	err = x.run(r, a, func(ctx context.Context) error {
		if _, err := x.svc.AssertFindingEngagement(ctx, a.OrganisationID, engagementID, findingID); err != nil {
			return err
		}
		_, err := x.svc.TransitionFinding(ctx, actorOf(a), TransitionInput{FindingID: findingID, ToStatus: to, Comment: comment,
			CanOverride: override == "on" && permission == "finding:approve", OverrideReason: reason})
		return err
	})
	if err != nil {
		x.fail(w, r, err, "Transition failed")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/findings/{id}/comments (addFindingCommentAction)
func (x *actions) addComment(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err != nil {
		x.fail(w, r, err, "Comment could not be added")
		return
	}
	v := &validator{}
	m := f.entries()
	body, _ := v.str(m, "body", strRule{trim: true, min: 1, max: 20_000})
	parentID := ""
	if _, reply := m["parentId"]; reply {
		if parentID, _ = v.str(m, "parentId", strRule{trim: true, min: 1}); parentID != "" && !db.IsUUID(parentID) {
			v.add([]any{"parentId"}, "invalid_format", "Invalid UUID")
		}
	}
	visibility := ""
	if parentID == "" {
		visibility, _ = v.enum(m, "visibility", []string{"private", "team", "client"}, false)
	}
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	err = x.run(r, a, func(ctx context.Context) error {
		if parentID != "" {
			return x.svc.ReplyToComment(ctx, a, findingID, parentID, body)
		}
		_, err := x.svc.AddComment(ctx, actorOf(a), findingID, body, visibility)
		return err
	})
	if err != nil {
		x.fail(w, r, err, "Comment could not be added")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/findings/{id}/evidence-links (linkFindingEvidenceAction)
func (x *actions) linkEvidence(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err == nil {
		evidenceIDs := f.all("evidenceIds")
		if len(evidenceIDs) > 100 {
			x.writeErr(w, r, apperr.Validation(apperr.Issue{Code: "too_big", Origin: "array", Maximum: apperr.Int(100), Inclusive: apperr.Bool(true), Path: []any{"evidenceIds"}, Message: "A maximum of 100 evidence items is allowed"}))
			return
		}
		err = x.run(r, a, func(ctx context.Context) error {
			return x.svc.UpdateEvidenceLinks(ctx, actorOf(a), findingID, evidenceIDs, f.all("shownEvidenceIds"))
		})
	}
	if err != nil {
		x.fail(w, r, err, "Evidence could not be linked")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/findings/{id}/apply-template (updateFindingFromTemplateAction)
func (x *actions) applyTemplate(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err == nil {
		err = x.run(r, a, func(ctx context.Context) error {
			_, err := x.svc.UpdateFromLatestTemplate(ctx, actorOf(a), findingID)
			return err
		})
	}
	if err != nil {
		x.fail(w, r, err, "Template could not be applied")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/findings/{id}/accept-cvss-score
func (x *actions) acceptCvssScore(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err == nil {
		m := f.entries()
		version, _ := m["expectedVersion"].(string)
		score, _ := m["calculatedScore"].(string)
		expected, parseErr := strconv.Atoi(version)
		if parseErr != nil || !cvssScorePattern.MatchString(score) {
			err = apperr.ValidationField("calculatedScore", "Invalid input")
		} else {
			err = x.run(r, a, func(ctx context.Context) error {
				_, err := x.svc.AcceptCvssScore(ctx, actorOf(a), findingID, expected, score)
				return err
			})
		}
	}
	if err != nil {
		x.fail(w, r, err, "Score could not be changed")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/findings/{id}/enrich-intel (enrichFindingIntelAction)
func (x *actions) enrichIntel(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err != nil {
		x.fail(w, r, err, "Enrichment failed")
		return
	}
	if msg := x.svc.EnrichIntel(r.Context(), a, findingID, x.auth); msg != "" {
		ok(w, map[string]string{"error": msg})
		return
	}
	ok(w, struct{}{})
}

// EnrichIntel mirrors enrichFindingIntel ("" = ok). Network I/O runs outside
// the tenant transaction.
func (s *Service) EnrichIntel(ctx context.Context, a authz.Actor, findingID string, auth *authz.Resolver) string {
	var f Finding
	err := auth.RunInOrganisation(ctx, a, func(ctx context.Context) error {
		var err error
		f, err = s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		_, err = s.requireEngagement(ctx, a.OrganisationID, f.EngagementID)
		return err
	})
	if err != nil {
		return errorMessage(err, "Intel enrichment failed")
	}
	cve := NormaliseCve(deref(f.Cve))
	if cve == "" {
		return "Finding CVE must match CVE-YYYY-NNNN"
	}
	// Promise.all([outboundFetch(epss), outboundFetch(kev)]) sharing one
	// AbortSignal.timeout(8_000); bodies are read after both succeed.
	ctx8, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	type fetched struct {
		status int
		body   []byte
		err    error
	}
	opts := outbound.Options{Lookup: s.OutboundLookup}
	client := s.HTTPClient
	if client == nil {
		client = outbound.Client(opts, 8*time.Second)
		defer client.CloseIdleConnections()
	}
	fetch := func(target string) fetched {
		if _, err := outbound.AssertPublicHTTPURL(ctx8, target, opts); err != nil {
			return fetched{err: err}
		}
		req, err := http.NewRequestWithContext(ctx8, http.MethodGet, target, nil)
		if err != nil {
			return fetched{err: err}
		}
		resp, err := client.Do(req)
		if err != nil {
			return fetched{err: fetchError(ctx8, err)}
		}
		defer resp.Body.Close()
		out := fetched{status: resp.StatusCode}
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			if out.body, err = io.ReadAll(io.LimitReader(resp.Body, 64<<20)); err != nil {
				out.err = fetchError(ctx8, err)
			}
		}
		return out
	}
	results := make([]fetched, 2)
	var wg sync.WaitGroup
	for i, target := range []string{EpssURL(cve), KevURL} {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = fetch(target) }()
	}
	wg.Wait()
	epssRes, kevRes := results[0], results[1]
	for _, res := range results {
		if res.err != nil {
			return errorMessage(res.err, "Intel enrichment failed")
		}
	}
	if epssRes.status < 200 || epssRes.status > 299 {
		return fmt.Sprintf("Intel providers returned HTTP %d", epssRes.status)
	}
	if kevRes.status < 200 || kevRes.status > 299 {
		return fmt.Sprintf("Intel providers returned HTTP %d", kevRes.status)
	}
	// response.json(): the SyntaxError text of JSON.parse surfaced as-is.
	var epss EpssResponse
	var kev KevFeed
	for _, item := range []struct {
		body []byte
		into any
	}{{epssRes.body, &epss}, {kevRes.body, &kev}} {
		text := strings.TrimPrefix(string(item.body), "\ufeff")
		if err := jsonParseError(text); err != nil {
			return err.Error()
		}
		_ = json.Unmarshal([]byte(text), item.into)
	}
	score := ParseEpssScore(epss, cve)
	inKev := CveInKev(kev, cve)
	link := ExploitDBURL(cve)
	err = auth.RunInOrganisation(ctx, a, func(ctx context.Context) error {
		return s.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := s.d.DB.Q(ctx)
			if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
				return err
			}
			var currentRefs []string
			var currentEpss *string
			err := q.QueryRow(ctx, `select "references", epss_score from findings
where id = $1 and organisation_id = $2 and engagement_id = $3 and deleted_at is null limit 1 for update`, f.ID, a.OrganisationID, f.EngagementID).Scan(&currentRefs, &currentEpss)
			if db.IsNoRows(err) {
				return ScopeError("")
			}
			if err != nil {
				return err
			}
			finalScore := score
			if finalScore == nil {
				finalScore = currentEpss
			}
			refs := nonNil(currentRefs)
			if !slices.Contains(refs, link) {
				refs = append(slices.Clone(refs), link)
			}
			tag, err := q.Exec(ctx, `update findings set epss_score = $1, kev = $2, "references" = $3, updated_at = now()
where id = $4 and organisation_id = $5 and deleted_at is null`, finalScore, inKev, refs, f.ID, a.OrganisationID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ScopeError("")
			}
			return s.audit(ctx, actorOf(a), auditRow{Action: "finding.intel_enriched", TargetType: "finding", TargetID: f.ID,
				Metadata: map[string]any{"cve": cve, "epssScore": finalScore, "kev": inKev}})
		})
	})
	if err != nil {
		return errorMessage(err, "Intel enrichment failed")
	}
	return ""
}

// fetchError mirrors the messages undici/fetch threw: the abort reason of
// AbortSignal.timeout, outbound URL refusals as-is, else "fetch failed".
func fetchError(ctx context.Context, err error) error {
	var blocked *outbound.URLError
	var netErr net.Error
	switch {
	case errors.As(err, &blocked):
		return blocked
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return errors.New("The operation was aborted due to timeout")
	}
	return errors.New("fetch failed")
}

// errorMessage mirrors `error instanceof Error ? error.message : fallback`
// without leaking database errors.
func errorMessage(err error, fallback string) string {
	if err == nil || httpx.IsDatabaseError(err) || err.Error() == "" {
		return fallback
	}
	return err.Error()
}

// userFacing mirrors userFacingError (validation => first issue message).
func userFacing(err error, fallback string) string {
	if e, okE := apperr.As(err); okE {
		if issues, okI := e.Details.([]apperr.Issue); okI && len(issues) > 0 {
			return issues[0].Message
		}
	}
	return errorMessage(err, fallback)
}

// FindingAssistState mirrors the success FindingAssistState
// {draft, field, message} (field is null for executive_summary).
type FindingAssistState struct {
	Draft   string  `json:"draft"`
	Field   *string `json:"field"`
	Message string  `json:"message"`
}

// findingAssistError mirrors the failure state {error}.
type findingAssistError struct {
	Error string `json:"error"`
}

// POST /api/app/findings/findings/{id}/assist (requestFindingAssistAction)
// Always 200 with the state object for authenticated callers, like useActionState.
func (x *actions) requestAssist(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		if e, okE := apperr.As(err); okE && (e.Status == http.StatusUnauthorized || e.Code == "mfa_required") {
			x.writeErr(w, r, err)
			return
		}
		authz.RecordInBandRefusal(x.svc.auditLogger(), r, authz.Actor{}, err)
		ok(w, findingAssistError{Error: userFacing(err, "AI assist failed")})
		return
	}
	state := func() (FindingAssistState, error) {
		f, err := readForm(r)
		if err != nil {
			return FindingAssistState{}, err
		}
		engagementID, err := engagementFromForm(f)
		if err != nil {
			return FindingAssistState{}, err
		}
		findingID := chi.URLParam(r, "id")
		if !db.IsUUID(findingID) {
			return FindingAssistState{}, idValidation("findingId")
		}
		action, _ := f.get("action")
		if !slices.Contains(FindingAssistActions, action) {
			return FindingAssistState{}, apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{}, Message: enumMessage(FindingAssistActions)})
		}
		confirmation, _ := f.get("confirmation")
		if confirmation != AIConfirmation {
			return FindingAssistState{}, apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{}, Message: fmt.Sprintf("Invalid input: expected %q", AIConfirmation)})
		}
		a, _, err := x.auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
		if err != nil {
			return FindingAssistState{}, err
		}
		if err := x.run(r, a, func(ctx context.Context) error {
			_, err := x.svc.AssertFindingEngagement(ctx, a.OrganisationID, engagementID, findingID)
			return err
		}); err != nil {
			return FindingAssistState{}, err
		}
		evidenceID := ""
		if action == "vision_caption" {
			evidenceID, _ = f.get("evidenceId")
			if !db.IsUUID(evidenceID) {
				return FindingAssistState{}, idValidation("evidenceId")
			}
		}
		result, err := x.assist.RequestFindingAssist(r.Context(), a, findingID, action, evidenceID, confirmation)
		if err != nil {
			return FindingAssistState{}, err
		}
		return FindingAssistState{Draft: result.Draft, Field: result.Field, Message: "Untrusted draft generated. Review before accepting."}, nil
	}
	s, err := state()
	if err != nil {
		if e, okE := apperr.As(err); okE && (e.Status == http.StatusUnauthorized || e.Code == "mfa_required") {
			x.writeErr(w, r, err)
			return
		}
		authz.RecordInBandRefusal(x.svc.auditLogger(), r, authz.Actor{}, err)
		ok(w, findingAssistError{Error: userFacing(err, "AI assist failed")})
		return
	}
	ok(w, s)
}

// POST /api/app/findings/findings/{id}/assist/accept (acceptFindingAssistAction)
func (x *actions) acceptAssist(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	m := f.entries()
	field, _ := v.enum(m, "field", []string{"remediation", "executiveSummary", "reproductionSteps", "technicalDetail"}, false)
	draft, _ := v.str(m, "draft", strRule{trim: true, min: 1, max: 50_000})
	if _, err := engagementFromForm(f); err != nil {
		x.writeErr(w, r, err)
		return
	}
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err != nil {
		x.fail(w, r, err, "Draft could not be accepted")
		return
	}
	p := NarrativePatch{}
	switch field {
	case "remediation":
		p.Remediation = &draft
	case "executiveSummary":
		p.ExecutiveSummary = &draft
	case "reproductionSteps":
		p.ReproductionSteps = &draft
	case "technicalDetail":
		p.TechnicalDetail = &draft
	}
	err = x.run(r, a, func(ctx context.Context) error {
		_, err := x.svc.PatchNarrative(ctx, actorOf(a), findingID, p, "Accepted AI draft for "+field)
		return err
	})
	if err != nil {
		x.fail(w, r, err, "Draft could not be accepted")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/evidence/{id}/annotations (createEvidenceAnnotationAction)
func (x *actions) annotate(w http.ResponseWriter, r *http.Request) {
	// Annotation is staff-only; client roles also hold evidence:upload.
	org, err := x.auth.InternalContext(w, r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID, err := engagementFromForm(f)
	evidenceID := chi.URLParam(r, "id")
	if err == nil && !db.IsUUID(evidenceID) {
		err = idValidation("evidenceId")
	}
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	roles, err := x.checker.RequireActorPermission(r.Context(), org.UserID, org.OrganisationID, authz.EvidenceUpload, engagementID)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	op, err := parseAnnotation(f)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	var actor EvidenceActor
	err = x.run(r, org, func(ctx context.Context) error {
		var err error
		actor, err = x.evidence.ScopedActor(ctx, org.OrganisationID, org.UserID, roles)
		return err
	})
	if err == nil {
		_, err = x.evidence.CreateAnnotation(r.Context(), actor, evidenceID, engagementID, []AnnotationOperation{op})
	}
	if err != nil {
		x.fail(w, r, err, "Annotation failed")
		return
	}
	ok(w, nil)
}

// parseAnnotation mirrors the zod schemas in createEvidenceAnnotationAction.
func parseAnnotation(f form) (AnnotationOperation, error) {
	v := &validator{}
	types := []string{"crop", "blur", "redaction", "highlight", "rectangle", "ellipse", "drawing", "text", "callout"}
	raw := f.entries()
	kind, _ := f.get("type")
	if !slices.Contains(types, kind) {
		return AnnotationOperation{}, apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{}, Message: enumMessage(types)})
	}
	number := func(key string, optional, mustBePositive bool) *float64 {
		s, present := raw[key].(string)
		if !present || (optional && s == "") {
			if !optional {
				v.add([]any{key}, "invalid_type", "Invalid input: expected number, received NaN")
			}
			return nil
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if strings.TrimSpace(s) == "" {
			n, err = 0, nil // z.coerce.number(): Number("") === 0
		}
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			v.add([]any{key}, "invalid_type", "Invalid input: expected number, received NaN")
			return nil
		}
		if n < 0 || n > 100_000 {
			v.add([]any{key}, "too_big", "Number out of range")
		}
		if mustBePositive && n <= 0 {
			v.add([]any{key}, "custom", "Must be greater than zero")
		}
		return &n
	}
	colour := func() *string {
		s, present := raw["colour"].(string)
		if !present || s == "" {
			return nil
		}
		if !colourPattern.MatchString(s) {
			v.add([]any{"colour"}, "invalid_format", "Invalid string: must match pattern /^#[0-9a-f]{6}$/i")
		}
		return &s
	}
	op := AnnotationOperation{Type: kind}
	switch kind {
	case "crop":
		op.Left, op.Top, op.Width, op.Height = number("left", false, false), number("top", false, false), number("width", false, true), number("height", false, true)
	case "blur":
		op.Left, op.Top, op.Width, op.Height = number("left", true, false), number("top", true, false), number("width", true, true), number("height", true, true)
		if s, present := raw["sigma"].(string); present && s != "" {
			n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0.3 || n > 100 {
				v.add([]any{"sigma"}, "too_small", "Number out of range")
			}
			op.Sigma = &n
		}
	case "redaction", "highlight", "rectangle", "ellipse":
		op.Left, op.Top, op.Width, op.Height = number("left", false, false), number("top", false, false), number("width", false, true), number("height", false, true)
		op.Colour = colour()
	case "drawing":
		encoded, _ := f.get("points")
		if jsLen(encoded) < 3 {
			v.add([]any{}, "too_small", "Too small: expected string to have >=3 characters")
			break
		}
		if len(encoded) > 100_000 {
			v.add([]any{}, "too_big", "Drawing requires between 2 and 1000 points")
			break
		}
		pairs := strings.Fields(encoded)
		if len(pairs) < 2 || len(pairs) > 1_000 {
			v.add([]any{}, "too_small", "Drawing requires between 2 and 1000 points")
			break
		}
		for i, pair := range pairs {
			xy := strings.Split(pair, ",")
			if len(xy) != 2 {
				v.add([]any{i}, "invalid_type", "Invalid point")
				continue
			}
			px, errX := strconv.ParseFloat(xy[0], 64)
			py, errY := strconv.ParseFloat(xy[1], 64)
			if errX != nil || errY != nil || math.IsNaN(px) || math.IsInf(px, 0) || math.IsNaN(py) || math.IsInf(py, 0) || px < 0 || py < 0 || px > 100_000 || py > 100_000 {
				v.add([]any{i}, "invalid_type", "Invalid point")
			}
			op.Points = append(op.Points, Point{px, py})
		}
		op.Colour = colour()
	case "text":
		op.X, op.Y = number("x", false, false), number("y", false, false)
		text, _ := v.str(raw, "text", strRule{trim: true, min: 1, max: 500})
		op.Text = &text
		op.Colour = colour()
	case "callout":
		op.X, op.Y = number("x", false, false), number("y", false, false)
		n := number("number", false, false)
		if n != nil && (*n != float64(int(*n)) || *n < 1 || *n > 999) {
			v.add([]any{"number"}, "too_small", "Number out of range")
		}
		op.Number = n
		op.Colour = colour()
	}
	return op, v.err()
}
