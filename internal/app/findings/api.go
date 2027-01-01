package findings

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
	"dingodocs/internal/storage"
)

func regexpMust(p string) *regexp.Regexp { return regexp.MustCompile(p) }

func urlValues(body string) (map[string][]string, error) { return url.ParseQuery(body) }

// /api/v1 handlers. Ports src/app/api/v1/{findings,templates,evidence}/**
// and /api/v1/engagements/[id]/evidence.

type handlers struct {
	svc      *Service
	evidence *EvidenceService
	auth     *authz.Resolver
	checker  *authz.Checker
	db       *db.DB
}

func (h *handlers) writeJSON(w http.ResponseWriter, status int, data any, r *http.Request) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, status, struct {
		Data      any `json:"data"`
		RequestID any `json:"requestId"`
	}{data, httpx.RequestIDOrNil(r)})
}

func (h *handlers) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
}

func (h *handlers) writeNotFound(w http.ResponseWriter, r *http.Request, msg string) {
	httpx.NoStore(w)
	httpx.WriteNotFound(w, r, msg)
}

func uuidParam(r *http.Request) (string, error) {
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		return "", apperr.Validation(apperr.Issue{Code: "invalid_format", Path: []any{}, Message: "Invalid UUID"})
	}
	return id, nil
}

func requireOwner(a authz.Actor) error {
	if a.UserID == "" {
		return apperr.Domain("API key does not have an attributable owner")
	}
	return nil
}

func actorOf(a authz.Actor) Actor {
	return Actor{OrganisationID: a.OrganisationID, UserID: a.UserID, ServiceAccountID: a.ServiceAccountID}
}

var findingSorts = map[string]string{"createdAt": "created_at", "severity": "severity", "title": "title"}

func parseListIntParam(v *validator, q url.Values, key string, def, lo, hi int) int {
	raw, ok := q[key]
	if !ok || len(raw) == 0 {
		return def
	}
	s := strings.TrimSpace(raw[len(raw)-1])
	var n float64
	if s == "" {
		n = 0 // Number("") === 0
	} else {
		var err error
		n, err = strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) {
			v.add([]any{key}, "invalid_type", "Invalid input: expected number, received NaN")
			return def
		}
	}
	if n < float64(lo) {
		v.add([]any{key}, "too_small", "Number out of range")
		return def
	}
	if n > float64(hi) {
		v.add([]any{key}, "too_big", "Number out of range")
		return def
	}
	return int(n)
}

func uploadErrorMessage(err error) (msg string, duplicateID *string, internal bool) {
	var dup *DuplicateError
	if errors.As(err, &dup) {
		return dup.Error(), &dup.EvidenceID, false
	}
	if e, ok := apperr.As(err); ok && e.Message != "" && !httpx.IsDatabaseError(err) {
		return e.Message, nil, false
	}
	return "Evidence upload failed", nil, true
}

// GET /api/v1/findings
func (h *handlers) listFindings(w http.ResponseWriter, r *http.Request) {
	a, err := h.auth.APIRead(w, r, "findings:read")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	q := r.URL.Query()
	v := &validator{}
	page := parseListIntParam(v, q, "page", 1, 1, 1<<31-1)
	pageSize := parseListIntParam(v, q, "pageSize", 25, 1, 100)
	params := map[string]any{}
	for k, vals := range q {
		params[k] = vals[len(vals)-1]
	}
	engagementID := v.optStr(params, "engagementId", strRule{format: "uuid"})
	status, _ := v.enum(params, "status", FindingStatuses, true)
	severity, _ := v.enum(params, "severity", Severities, true)
	sort, hasSort := v.enum(params, "sort", []string{"createdAt", "severity", "title"}, true)
	order, hasOrder := v.enum(params, "order", []string{"asc", "desc"}, true)
	if err := v.err(); err != nil {
		h.writeErr(w, r, err)
		return
	}
	if !hasSort {
		sort = "createdAt"
	}
	if !hasOrder {
		order = "desc"
	}
	var args db.Args
	where := []string{"f.organisation_id = " + args.Add(a.OrganisationID), "f.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null"}
	if engagementID != nil {
		where = append(where, "f.engagement_id = "+args.Add(*engagementID))
	}
	if status != "" {
		where = append(where, "f.status::text = "+args.Add(status))
	}
	where = append(where, authz.EngagementVisibility(a, "f.engagement_id", &args))
	if severity != "" {
		where = append(where, "f.severity::text = "+args.Add(severity))
	}
	cond := db.And(where...)
	data := []Finding{}
	var total int
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		qq := h.db.Q(ctx)
		limit, offset := args.Add(pageSize), args.Add(int64(page-1)*int64(pageSize))
		rows, err := qq.Query(ctx, `select `+findingColumns("f")+` from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+cond+` order by f.`+findingSorts[sort]+` `+order+`, f.id `+order+` limit `+limit+` offset `+offset, args.Values()...)
		if err != nil {
			return err
		}
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				rows.Close()
				return err
			}
			data = append(data, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		countArgs := args.Values()[:len(args.Values())-2]
		return qq.QueryRow(ctx, `select count(*)::int from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+cond, countArgs...).Scan(&total)
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, struct {
		Data       []Finding `json:"data"`
		Pagination struct {
			Page     int `json:"page"`
			PageSize int `json:"pageSize"`
			Total    int `json:"total"`
		} `json:"pagination"`
		RequestID any `json:"requestId"`
	}{Data: data, Pagination: struct {
		Page     int `json:"page"`
		PageSize int `json:"pageSize"`
		Total    int `json:"total"`
	}{page, pageSize, total}, RequestID: httpx.RequestIDOrNil(r)})
}

// parseCreateFinding mirrors createFindingInput.
func parseCreateFinding(raw any) (DraftInput, error) {
	v := &validator{}
	m := v.object(raw)
	in := DraftInput{}
	in.EngagementID, _ = v.str(m, "engagementId", strRule{format: "uuid"})
	in.Identifier, _ = v.str(m, "identifier", strRule{trim: true, min: 1, max: 80})
	parseNarrativeFields(v, m, &in.NarrativeInput, false)
	if ids, ok := v.strArray(m, "assetIds", 100, strRule{format: "uuid"}, 0, true); ok {
		in.AssetIDs = ids
	}
	return in, v.err()
}

var cvssScorePattern = regexpMust(`^\d{1,2}(\.\d)?$`)

// parseNarrativeFields covers the createFindingInput narrative fields;
// partial=true makes title/severity optional (patchFindingInput).
func parseNarrativeFields(v *validator, m map[string]any, in *NarrativeInput, partial bool) (title, severity *string, dueAt *string, references, mappingsSet bool) {
	text := strRule{trim: true, min: 1, max: 20_000}
	if partial {
		title = v.optStr(m, "title", strRule{trim: true, min: 2, max: 240})
		if s, ok := v.enum(m, "severity", Severities, true); ok {
			severity = &s
		}
	} else {
		in.Title, _ = v.str(m, "title", strRule{trim: true, min: 2, max: 240})
		in.Severity, _ = v.enum(m, "severity", Severities, false)
	}
	in.Likelihood = v.optStr(m, "likelihood", strRule{trim: true, min: 1, max: 120})
	in.Impact = v.optStr(m, "impact", strRule{trim: true, min: 1, max: 120})
	in.CvssVector = v.optStr(m, "cvssVector", strRule{trim: true, min: 1, max: 180})
	in.CvssScore = v.optStr(m, "cvssScore", strRule{pattern: cvssScorePattern})
	in.ExecutiveSummary = v.optStr(m, "executiveSummary", text)
	in.TechnicalDetail = v.optStr(m, "technicalDetail", text)
	in.ReproductionSteps = v.optStr(m, "reproductionSteps", text)
	in.ProofOfConcept = v.optStr(m, "proofOfConcept", text)
	in.BusinessImpact = v.optStr(m, "businessImpact", text)
	in.TechnicalImpact = v.optStr(m, "technicalImpact", text)
	in.Remediation = v.optStr(m, "remediation", text)
	in.VerificationGuidance = v.optStr(m, "verificationGuidance", text)
	if refs, ok := v.strArray(m, "references", 100, strRule{trim: true, max: 2_000, format: "url"}, 0, true); ok {
		in.References, references = refs, true
	}
	if mp := v.mappingArray(m, "mappings"); mp != nil {
		in.Mappings, mappingsSet = mp, true
	}
	in.Cwe = v.optStr(m, "cwe", strRule{trim: true, min: 1, max: 120})
	in.Owasp = v.optStr(m, "owasp", strRule{trim: true, min: 1, max: 120})
	in.Cve = v.optStr(m, "cve", strRule{trim: true, min: 1, max: 40})
	in.ClientOwner = v.optStr(m, "clientOwner", strRule{trim: true, min: 1, max: 240})
	dueAt = v.optStr(m, "dueAt", strRule{format: "date"})
	if dueAt != nil {
		t, _ := time.Parse("2006-01-02T15:04:05.000Z", *dueAt+"T23:59:59.999Z")
		in.DueAt = &t
	}
	return
}

// POST /api/v1/findings
func (h *handlers) createFinding(w http.ResponseWriter, r *http.Request) {
	// Authenticate before reading the body; the permission check needs the
	// engagement named in it.
	if _, err := h.auth.APIRead(w, r, "findings:write"); err != nil {
		h.writeErr(w, r, err)
		return
	}
	in, err := readJSON(r, parseCreateFinding)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.FindingCreate, in.EngagementID)
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	channel := "api"
	if r.Header.Get("X-Dingodocs-Source") == "mcp" {
		channel = "mcp"
	}
	in.SourceProvenance = map[string]any{"channel": channel}
	var created Finding
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		if err := h.checker.AssertActorEngagementAccess(ctx, a, in.EngagementID); err != nil {
			return err
		}
		var err error
		created, err = h.svc.CreateDraft(ctx, actorOf(a), in)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 201, created, r)
}

func readJSON[T any](r *http.Request, parse func(any) (T, error)) (T, error) {
	var raw any
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &raw); err != nil {
		var zero T
		return zero, err
	}
	return parse(raw)
}

func readOptionalJSON[T any](r *http.Request, parse func(any) (T, error)) (T, error) {
	var raw any
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &raw); err != nil {
		var zero T
		return zero, err
	}
	return parse(raw)
}

// visibleEngagement looks up a finding's engagement with engagementVisibility.
func (h *handlers) visibleFindingEngagement(ctx context.Context, a authz.Actor, id string) (string, error) {
	var engagementID string
	err := h.auth.RunInOrganisation(ctx, a, func(ctx context.Context) error {
		var args db.Args
		cond := db.And("f.id = "+args.Add(id), "f.organisation_id = "+args.Add(a.OrganisationID), "f.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(a, "f.engagement_id", &args))
		err := h.db.Q(ctx).QueryRow(ctx, `select f.engagement_id from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+cond+` limit 1`, args.Values()...).Scan(&engagementID)
		if db.IsNoRows(err) {
			return nil
		}
		return err
	})
	return engagementID, err
}

// GET /api/v1/findings/{id}
func (h *handlers) getFinding(w http.ResponseWriter, r *http.Request) {
	a, err := h.auth.APIRead(w, r, "findings:read")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := uuidParam(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var finding *Finding
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var args db.Args
		cond := db.And("f.id = "+args.Add(id), "f.organisation_id = "+args.Add(a.OrganisationID), "f.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(a, "f.engagement_id", &args))
		f, err := scanFinding(h.db.Q(ctx).QueryRow(ctx, `select `+findingColumns("f")+` from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+cond+` limit 1`, args.Values()...))
		if db.IsNoRows(err) {
			return nil
		}
		finding = &f
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if finding == nil {
		h.writeNotFound(w, r, "Finding was not found")
		return
	}
	h.writeJSON(w, 200, finding, r)
}

func parsePatchFinding(raw any) (NarrativePatch, string, error) {
	v := &validator{}
	m := v.object(raw)
	var in NarrativeInput
	title, severity, _, refsSet, _ := parseNarrativeFields(v, m, &in, true)
	summary, _ := v.str(m, "changeSummary", strRule{trim: true, min: 1, max: 500})
	var expectedVersion *int
	if rawEV, ok := m["expectedVersion"]; ok && rawEV != nil {
		if n, ok := rawEV.(float64); !ok || n < 1 || n != float64(int(n)) {
			v.add([]any{"expectedVersion"}, "invalid_type", "Invalid input: expected positive integer")
		} else {
			ev := int(n)
			expectedVersion = &ev
		}
	}
	p := NarrativePatch{
		Title: title, Severity: severity, Likelihood: in.Likelihood, Impact: in.Impact, CvssVector: in.CvssVector,
		CvssScore: in.CvssScore, ExecutiveSummary: in.ExecutiveSummary, TechnicalDetail: in.TechnicalDetail,
		ReproductionSteps: in.ReproductionSteps, ProofOfConcept: in.ProofOfConcept, BusinessImpact: in.BusinessImpact,
		TechnicalImpact: in.TechnicalImpact, Remediation: in.Remediation, VerificationGuidance: in.VerificationGuidance,
		Cwe: in.Cwe, Owasp: in.Owasp, Cve: in.Cve,
		ClientOwner: in.ClientOwner, Mappings: in.Mappings, DueAt: in.DueAt,
		ExpectedVersion: expectedVersion,
	}
	if refsSet {
		refs := in.References
		p.References = &refs
	}
	return p, summary, v.err()
}

// PATCH /api/v1/findings/{id}
func (h *handlers) patchFinding(w http.ResponseWriter, r *http.Request) {
	reader, err := h.auth.APIRead(w, r, "findings:write")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := uuidParam(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	engagementID, err := h.visibleFindingEngagement(r.Context(), reader, id)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if engagementID == "" {
		h.writeNotFound(w, r, "Finding was not found")
		return
	}
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.FindingCreate, engagementID)
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	type patch struct {
		p       NarrativePatch
		summary string
	}
	in, err := readJSON(r, func(raw any) (patch, error) {
		p, s, err := parsePatchFinding(raw)
		return patch{p, s}, err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var updated Finding
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		updated, err = h.svc.PatchNarrative(ctx, actorOf(a), id, in.p, in.summary)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 200, updated, r)
}

// POST /api/v1/findings/{id}/transition
func (h *handlers) transitionFinding(w http.ResponseWriter, r *http.Request) {
	reader, err := h.auth.APIRead(w, r, "findings:write")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := uuidParam(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	engagementID, err := h.visibleFindingEngagement(r.Context(), reader, id)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if engagementID == "" {
		h.writeNotFound(w, r, "Finding was not found")
		return
	}
	type body struct {
		status string
		reason *string
	}
	in, err := readJSON(r, func(raw any) (body, error) {
		v := &validator{}
		m := v.object(raw)
		status, _ := v.enum(m, "status", FindingStatuses, false)
		reason := v.optStr(m, "reason", strRule{trim: true, max: 4_000})
		return body{status, reason}, v.err()
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	// Approval, publication and closure targets need finding:approve, which
	// service-account keys never hold.
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.Permission(TransitionPermission(in.status)), engagementID)
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var updated Finding
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		updated, err = h.svc.TransitionFinding(ctx, actorOf(a), TransitionInput{FindingID: id, ToStatus: in.status, Comment: in.reason})
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 200, updated, r)
}

// POST /api/v1/findings/{id}/retest
func (h *handlers) retestFinding(w http.ResponseWriter, r *http.Request) {
	reader, err := h.auth.APIRead(w, r, "findings:write")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := uuidParam(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	engagementID, err := h.visibleFindingEngagement(r.Context(), reader, id)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if engagementID == "" {
		h.writeNotFound(w, r, "Finding was not found")
		return
	}
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.FindingCreate, engagementID)
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	notes, err := readOptionalJSON(r, func(raw any) (*string, error) {
		v := &validator{}
		m := v.object(raw)
		n := v.optStr(m, "notes", strRule{trim: true, max: 10_000})
		return n, v.err()
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var attempt RetestAttempt
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		attempt, err = h.svc.RequestRetestForAPI(ctx, actorOf(a), id, notes)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 201, attempt, r)
}

// POST /api/v1/findings/{id}/evidence
func (h *handlers) linkFindingEvidence(w http.ResponseWriter, r *http.Request) {
	reader, err := h.auth.APIRead(w, r, "findings:write")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := uuidParam(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	ids, err := readJSON(r, func(raw any) ([]string, error) {
		v := &validator{}
		m := v.object(raw)
		ids, _ := v.strArray(m, "evidenceIds", 100, strRule{format: "uuid"}, 1, false)
		return ids, v.err()
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	engagementID, err := h.visibleFindingEngagement(r.Context(), reader, id)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if engagementID == "" {
		h.writeNotFound(w, r, "Finding was not found")
		return
	}
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.FindingCreate, engagementID)
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var linked []IDRow
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		linked, err = h.svc.LinkEvidence(ctx, actorOf(a), id, ids)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 200, linked, r)
}

// POST /api/v1/findings/from-template
func (h *handlers) createFromTemplate(w http.ResponseWriter, r *http.Request) {
	if _, err := h.auth.APIRead(w, r, "findings:write"); err != nil {
		h.writeErr(w, r, err)
		return
	}
	type body struct {
		engagementID, templateID, identifier string
		assetIDs                             []string
	}
	in, err := readJSON(r, func(raw any) (body, error) {
		v := &validator{}
		m := v.object(raw)
		var b body
		b.engagementID, _ = v.str(m, "engagementId", strRule{format: "uuid"})
		b.templateID, _ = v.str(m, "templateId", strRule{format: "uuid"})
		b.identifier, _ = v.str(m, "identifier", strRule{trim: true, min: 1, max: 80})
		b.assetIDs, _ = v.strArray(m, "assetIds", 100, strRule{format: "uuid"}, 0, true)
		return b, v.err()
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.FindingCreate, in.engagementID)
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var created Finding
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		if err := h.checker.AssertActorEngagementAccess(ctx, a, in.engagementID); err != nil {
			return err
		}
		var err error
		created, err = h.svc.CreateFromTemplate(ctx, actorOf(a), in.engagementID, in.templateID, in.identifier, in.assetIDs)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 201, created, r)
}

// parseTemplate mirrors templates/route.ts createSchema (partial=false) and
// templates/[id]/route.ts reviseSchema (partial=true, no stableKey/mappings).
func parseTemplate(raw any, partial bool) (TemplateInput, error) {
	v := &validator{}
	m := v.object(raw)
	long := strRule{trim: true, max: 20_000}
	req := strRule{trim: true, min: 1, max: 20_000}
	var in TemplateInput
	get := func(key string, r strRule, required bool) *string {
		if required && !partial {
			s, _ := v.str(m, key, r)
			return &s
		}
		return v.optStr(m, key, r)
	}
	if !partial {
		in.StableKey = v.optStr(m, "stableKey", strRule{trim: true, max: 120})
	}
	in.Title = get("title", strRule{trim: true, min: 2, max: 240}, true)
	in.Summary = get("summary", req, true)
	in.ExecutiveDescription = get("executiveDescription", long, false)
	in.TechnicalDescription = get("technicalDescription", req, true)
	in.BusinessImpact = get("businessImpact", long, false)
	in.TechnicalImpact = get("technicalImpact", long, false)
	in.Likelihood = get("likelihood", strRule{trim: true, max: 120}, false)
	if s, ok := v.enum(m, "severity", Severities, partial); ok {
		in.Severity = &s
	}
	in.RiskRationale = get("riskRationale", long, false)
	in.Remediation = get("remediation", req, true)
	in.VerificationSteps = get("verificationSteps", long, false)
	if refs, ok := v.strArray(m, "references", 100, strRule{trim: true, min: 1, max: 2_000}, 0, true); ok {
		in.References = &refs
	}
	if tags, ok := v.strArray(m, "tags", 50, strRule{trim: true, min: 1, max: 80}, 0, true); ok {
		in.Tags = &tags
	}
	if types, ok := v.strArray(m, "assessmentTypes", 50, strRule{trim: true, min: 1, max: 80}, 0, true); ok {
		in.AssessmentTypes = &types
	}
	if !partial {
		in.Mappings = v.mappingArray(m, "mappings")
	} else {
		known := 0
		for _, k := range []string{"title", "summary", "executiveDescription", "technicalDescription", "businessImpact",
			"technicalImpact", "likelihood", "severity", "riskRationale", "remediation", "verificationSteps", "references",
			"tags", "assessmentTypes"} {
			if _, ok := m[k]; ok {
				known++
			}
		}
		if known == 0 {
			v.add([]any{}, "custom", "Provide at least one field to revise")
		}
	}
	return in, v.err()
}

// GET /api/v1/templates
func (h *handlers) listTemplates(w http.ResponseWriter, r *http.Request) {
	a, err := h.auth.APIRead(w, r, "findings:read")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	params := map[string]any{}
	for k, vals := range r.URL.Query() {
		params[k] = vals[len(vals)-1]
	}
	v := &validator{}
	page := parseListIntParam(v, r.URL.Query(), "page", 1, 1, 1<<31-1)
	q := v.optStr(params, "q", strRule{trim: true, max: 200})
	approved, _ := v.enum(params, "approvedOnly", []string{"true", "false"}, true)
	if err := v.err(); err != nil {
		h.writeErr(w, r, err)
		return
	}
	var data []Template
	var total int
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		if data, err = h.svc.SearchTemplates(ctx, a.OrganisationID, deref(q), approved == "true", page); err != nil {
			return err
		}
		total, err = h.svc.countTemplates(ctx, a.OrganisationID, deref(q), approved == "true")
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, struct {
		Data       []Template        `json:"data"`
		Pagination LibraryPagination `json:"pagination"`
		RequestID  any               `json:"requestId"`
	}{data, LibraryPagination{page, TemplatePageSize, total}, httpx.RequestIDOrNil(r)})
}

// POST /api/v1/templates
func (h *handlers) createTemplate(w http.ResponseWriter, r *http.Request) {
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.TemplateManage, "")
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	in, err := readJSON(r, func(raw any) (TemplateInput, error) { return parseTemplate(raw, false) })
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var t Template
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		t, err = h.svc.CreateTemplate(ctx, actorOf(a), in)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 201, t, r)
}

// GET /api/v1/templates/{id}
func (h *handlers) getTemplate(w http.ResponseWriter, r *http.Request) {
	a, err := h.auth.APIRead(w, r, "findings:read")
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := uuidParam(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var t *Template
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		row, err := scanTemplate(h.db.Q(ctx).QueryRow(ctx, `select `+templateColumns("")+` from finding_templates
where id = $1 and organisation_id = $2 limit 1`, id, a.OrganisationID))
		if db.IsNoRows(err) {
			return nil
		}
		t = &row
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if t == nil {
		h.writeNotFound(w, r, "Template was not found")
		return
	}
	h.writeJSON(w, 200, t, r)
}

// POST /api/v1/templates/{id}
func (h *handlers) reviseTemplate(w http.ResponseWriter, r *http.Request) {
	a, err := h.auth.APIWrite(w, r, "findings:write", authz.TemplateManage, "")
	if err == nil {
		err = requireOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id, err := uuidParam(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	in, err := readJSON(r, func(raw any) (TemplateInput, error) { return parseTemplate(raw, true) })
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	var t Template
	err = h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		t, err = h.svc.ReviseTemplate(ctx, actorOf(a), id, in)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.writeJSON(w, 201, t, r)
}

// ---- evidence routes -------------------------------------------------------

func writeEvidenceNotFound(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
	httpx.WriteJSON(w, 404, map[string]string{"error": "Evidence was not found"})
}

func isSafeRedirectURL(raw string) bool {
	if raw == "" {
		return false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")
}

// authoriseEvidenceAccess runs the shared download/preview authorisation.
func (h *handlers) authoriseEvidenceAccess(w http.ResponseWriter, r *http.Request, action string) (Evidence, error) {
	org, err := h.auth.OrganisationContext(w, r)
	if err != nil {
		return Evidence{}, err
	}
	id, err := uuidParam(r)
	if err != nil {
		return Evidence{}, err
	}
	// Authorisation and the audit row run scoped; storage I/O happens after
	// the tenant transaction commits.
	var row Evidence
	err = h.auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		engagementID, err := h.evidence.Locator(ctx, org.OrganisationID, id)
		if err != nil {
			return err
		}
		roles, err := h.checker.RolesForOperation(ctx, org.UserID, org.OrganisationID, engagementID)
		if err != nil {
			return err
		}
		if len(roles) == 0 {
			return EvidenceScopeError("")
		}
		actor, err := h.evidence.ScopedActor(ctx, org.OrganisationID, org.UserID, roles)
		if err != nil {
			return err
		}
		row, err = h.evidence.GetForAccess(ctx, actor, id)
		if err != nil {
			return err
		}
		return h.evidence.AuditDownload(ctx, actor, row, action)
	})
	return row, err
}

func (h *handlers) evidenceError(w http.ResponseWriter, r *http.Request, err error) {
	if IsEvidenceScopeError(err) {
		writeEvidenceNotFound(w)
		return
	}
	h.writeErr(w, r, err)
}

// POST /api/v1/evidence/{id}/download
func (h *handlers) downloadEvidence(w http.ResponseWriter, r *http.Request) {
	row, err := h.authoriseEvidenceAccess(w, r, "evidence.downloaded")
	if err != nil {
		h.evidenceError(w, r, err)
		return
	}
	provider, err := h.evidence.provider()
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if signer, ok := provider.(storage.Presigner); ok {
		downloadURL, err := signer.CreateDownloadURL(r.Context(), row.StorageKey, 120*time.Second,
			storage.DownloadURLOptions{Filename: row.OriginalFilename, ContentType: row.MediaType})
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
		if downloadURL != "" {
			if !isSafeRedirectURL(downloadURL) {
				h.writeErr(w, r, errors.New("storage provider returned an invalid download URL"))
				return
			}
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Location", downloadURL)
			w.WriteHeader(http.StatusSeeOther)
			return
		}
	}
	body, err := provider.Get(r.Context(), row.StorageKey)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	defer body.Close()
	hd := w.Header()
	hd.Set("Content-Type", row.MediaType)
	hd.Set("Content-Length", strconv.FormatInt(row.SizeBytes, 10))
	hd.Set("Content-Disposition", AttachmentDisposition(row.OriginalFilename))
	hd.Set("Cache-Control", "private, no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(200)
	_, _ = io.Copy(w, body)
}

// GET /api/v1/evidence/{id}/preview
func (h *handlers) previewEvidence(w http.ResponseWriter, r *http.Request) {
	row, err := h.authoriseEvidenceAccess(w, r, "evidence.previewed")
	if err != nil {
		h.evidenceError(w, r, err)
		return
	}
	provider, err := h.evidence.provider()
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	body, err := provider.Get(r.Context(), row.StorageKey)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	defer body.Close()
	hd := w.Header()
	if IsSafeInlinePreview(row.MediaType) {
		hd.Set("Content-Type", PreviewContentType(row.MediaType))
		hd.Set("Content-Disposition", InlineDisposition(row.OriginalFilename))
	} else {
		// Active document formats (PDF) and binary archives (ZIP, PCAP, octet-stream)
		// must download rather than execute active content or dump raw binary inline.
		hd.Set("Content-Type", row.MediaType)
		hd.Set("Content-Disposition", AttachmentDisposition(row.OriginalFilename))
	}
	hd.Set("Content-Length", strconv.FormatInt(row.SizeBytes, 10))
	hd.Set("Cache-Control", "private, no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(200)
	_, _ = io.Copy(w, body)
}

type uploadResult struct {
	OK          bool    `json:"ok"`
	ID          string  `json:"id,omitempty"`
	Filename    string  `json:"filename"`
	SHA256      string  `json:"sha256,omitempty"`
	Version     int     `json:"version,omitempty"`
	Error       string  `json:"error,omitempty"`
	DuplicateID *string `json:"duplicateId,omitempty"`
}

// POST /api/v1/engagements/{id}/evidence
func (h *handlers) uploadEvidence(w http.ResponseWriter, r *http.Request) {
	err := h.handleUpload(w, r)
	if err == nil {
		return
	}
	if e, ok := apperr.As(err); ok && e.Code == "payload_too_large" {
		httpx.NoStore(w)
		httpx.WriteJSON(w, 413, map[string]any{
			"error":     map[string]string{"code": "payload_too_large", "message": e.Message},
			"requestId": httpx.RequestID(r),
		})
		return
	}
	h.writeErr(w, r, err)
}

func (h *handlers) handleUpload(w http.ResponseWriter, r *http.Request) error {
	if _, err := h.auth.APIRead(w, r, "evidence:write"); err != nil {
		return err
	}
	engagementID, err := uuidParam(r)
	if err != nil {
		return err
	}
	a, err := h.auth.APIWrite(w, r, "evidence:write", authz.EvidenceUpload, engagementID)
	if err != nil {
		return err
	}
	if err := requireOwner(a); err != nil {
		return err
	}
	// uploadEvidence opens its own tenant transactions around each storage
	// write, so only the actor lookup is scoped here. Personal API keys resolve
	// their owner's roles (including evidence:view_restricted); service-account
	// keys stay restricted to CanViewRestricted=false.
	actor := EvidenceActor{OrganisationID: a.OrganisationID, UserID: a.UserID, ServiceAccountID: a.ServiceAccountID}
	if a.ServiceAccountID == "" {
		err := h.auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
			roles, err := h.checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, engagementID)
			if err != nil {
				return err
			}
			actor, err = h.evidence.ScopedActor(ctx, a.OrganisationID, a.UserID, roles)
			return err
		})
		if err != nil {
			return err
		}
	}
	actorKey := "user:" + a.UserID
	if a.ServiceAccountID != "" {
		actorKey = "sa:" + a.ServiceAccountID
	}
	// Consume 1 upload slot BEFORE reading/buffering the multipart body so
	// invalid, oversized-batch, or concurrent requests cannot bypass the limit.
	if ok, retryAfter, err := h.evidence.ConsumeUploadRateLimit(a.OrganisationID, actorKey, 1); err != nil {
		return err
	} else if !ok {
		return UploadRateLimitedError(retryAfter)
	}
	getenv := h.evidence.getenv
	limit, err := MaxUploadRequestBytes(getenv)
	if err != nil {
		return err
	}
	// Enforce streamed bytes before multipart parsing buffers the body.
	body, err := httpx.ReadBody(r, limit)
	if err != nil {
		return err
	}
	fields, files, err := parseMultipart(r.Header.Get("Content-Type"), body)
	if err != nil {
		return err
	}
	reason := ""
	if values := fields["restrictionReason"]; len(values) > 0 {
		reason = strings.TrimSpace(values[0])
		if jsLen(reason) > 500 {
			return apperr.Validation(apperr.Issue{Code: "too_big", Origin: "string", Maximum: apperr.Int(500), Inclusive: apperr.Bool(true), Path: []any{"restrictionReason"}, Message: "Restriction reason must be at most 500 characters"})
		}
	}
	restrictedUsers := nonNil(fields["restrictedUserIds"])
	if len(restrictedUsers) > 100 {
		return apperr.Validation(apperr.Issue{Code: "too_big", Origin: "array", Maximum: apperr.Int(100), Inclusive: apperr.Bool(true), Path: []any{"restrictedUserIds"}, Message: "A maximum of 100 restricted users is allowed"})
	}
	for i, u := range restrictedUsers {
		u = strings.TrimSpace(u)
		if u == "" || jsLen(u) > 128 {
			return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{"restrictedUserIds", i}, Message: "Invalid restricted user identifier"})
		}
		restrictedUsers[i] = u
	}
	classification := "restricted"
	if !actor.CanViewRestricted && reason == "" && len(restrictedUsers) == 0 {
		classification = "internal"
	}
	if values, ok := fields["classification"]; ok && len(values) > 0 && values[0] != "" {
		classification = values[0]
	}
	switch classification {
	case "internal", "restricted", "client_visible":
	default:
		return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{}, Message: enumMessage([]string{"internal", "restricted", "client_visible"})})
	}
	// Releasing evidence to the client portal is a human decision.
	if classification == "client_visible" && a.ServiceAccountID != "" {
		return apperr.APIAuth("Service account API keys cannot upload client-visible evidence; a human reviewer must release it", 403, "service_account_forbidden")
	}
	var retention *time.Time
	if values := fields["retentionUntil"]; len(values) > 0 && values[0] != "" {
		if !isISODate(values[0]) {
			return apperr.Validation(apperr.Issue{Code: "invalid_format", Path: []any{}, Message: "Invalid ISO date"})
		}
		t, _ := time.Parse("2006-01-02T15:04:05.000Z", values[0]+"T23:59:59.999Z")
		retention = &t
	}
	if len(files) < 1 {
		return apperr.Validation(apperr.Issue{Code: "too_small", Origin: "array", Minimum: apperr.Int(1), Inclusive: apperr.Bool(true), Path: []any{}, Message: "At least one file is required"})
	}
	if len(files) > 25 {
		return apperr.Validation(apperr.Issue{Code: "too_big", Origin: "array", Maximum: apperr.Int(25), Inclusive: apperr.Bool(true), Path: []any{}, Message: "A maximum of 25 files is allowed"})
	}
	maxBytes, err := MaxUploadBytes(getenv)
	if err != nil {
		return err
	}
	for _, f := range files {
		if int64(len(f.data)) > maxBytes {
			return apperr.Domain("File must be between 1 byte and " + strconv.FormatInt(maxBytes, 10) + " bytes")
		}
	}
	assetIDs := nonNil(fields["assetIds"])
	if len(assetIDs) > 100 {
		return apperr.Validation(apperr.Issue{Code: "too_big", Origin: "array", Maximum: apperr.Int(100), Inclusive: apperr.Bool(true), Path: []any{"assetIds"}, Message: "A maximum of 100 assets is allowed"})
	}
	if rateLimit, err := MaxEvidenceUploadsPerMinute(getenv); err != nil {
		return apperr.ServerFault(err.Error())
	} else if rateLimit > 0 && len(files) > rateLimit {
		return apperr.Validation(apperr.Issue{
			Code: "too_big", Origin: "array", Maximum: apperr.Int(int64(rateLimit)), Inclusive: apperr.Bool(true),
			Path: []any{}, Message: fmt.Sprintf("A maximum of %d files per minute is allowed (MAX_EVIDENCE_UPLOADS_PER_MINUTE)", rateLimit),
		})
	}
	if len(files) > 1 {
		if ok, retryAfter, err := h.evidence.ConsumeUploadRateLimit(a.OrganisationID, actorKey, len(files)-1); err != nil {
			return err
		} else if !ok {
			return UploadRateLimitedError(retryAfter)
		}
	}
	results := []uploadResult{}
	allQuotaExceeded := true
	for _, f := range files {
		row, err := h.evidence.UploadBytes(r.Context(), actor, UploadInput{
			EngagementID: engagementID, Filename: f.name, MediaType: f.mediaType, Bytes: f.data,
			Classification: classification, RestrictionReason: reason,
			RestrictedUserIDs: restrictedUsers, RetentionUntil: retention,
			AssetIDs: assetIDs,
		}, nil)
		if err != nil {
			if ae, ok := apperr.As(err); !ok || ae.Status != http.StatusRequestEntityTooLarge {
				allQuotaExceeded = false
			}
			msg, dupID, internal := uploadErrorMessage(err)
			if internal {
				logx.Warn("evidence.upload_failed", map[string]any{"filename": f.name, "errorType": fmt.Sprintf("%T", err)})
			}
			results = append(results, uploadResult{OK: false, Filename: f.name, Error: msg, DuplicateID: dupID})
			continue
		}
		allQuotaExceeded = false
		results = append(results, uploadResult{OK: true, ID: row.ID, Filename: row.OriginalFilename, SHA256: row.SHA256, Version: row.Version})
	}
	failed, succeeded := false, false
	for _, res := range results {
		if res.OK {
			succeeded = true
		} else {
			failed = true
		}
	}
	status := 201
	if failed && succeeded {
		status = 207
	} else if failed {
		if allQuotaExceeded {
			status = http.StatusRequestEntityTooLarge
		} else {
			status = 400
		}
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, status, map[string]any{"results": results})
	return nil
}

type multipartFile struct {
	name, mediaType string
	data            []byte
}

// parseMultipart mirrors Response.formData() for multipart/form-data and
// x-www-form-urlencoded bodies. "files" entries that are not File objects
// fail validation like z.instanceof(File).
func parseMultipart(contentType string, body []byte) (map[string][]string, []multipartFile, error) {
	fields := map[string][]string{}
	var files []multipartFile
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, nil, apperr.Domain("Failed to parse body as FormData.")
	}
	switch mt {
	case "multipart/form-data":
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, nil, apperr.Domain("Failed to parse body as FormData.")
			}
			data, err := io.ReadAll(part)
			_ = part.Close()
			if err != nil {
				return nil, nil, apperr.Domain("Failed to parse body as FormData.")
			}
			name := part.FormName()
			if part.FileName() != "" || (part.Header.Get("Content-Type") != "" && name == "files") {
				if name == "files" {
					mediaType := part.Header.Get("Content-Type")
					if mediaType == "" {
						mediaType = "application/octet-stream"
					}
					files = append(files, multipartFile{name: part.FileName(), mediaType: mediaType, data: data})
				}
				continue
			}
			if name == "files" {
				return nil, nil, apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{0}, Message: "Invalid input: expected File, received string"})
			}
			fields[name] = append(fields[name], string(data))
		}
	case "application/x-www-form-urlencoded":
		values, err := urlValues(string(body))
		if err != nil {
			return nil, nil, apperr.Domain("Failed to parse body as FormData.")
		}
		for k, v := range values {
			if k == "files" {
				return nil, nil, apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{0}, Message: "Invalid input: expected File, received string"})
			}
			fields[k] = v
		}
	default:
		return nil, nil, apperr.Domain("Failed to parse body as FormData.")
	}
	return fields, files, nil
}
