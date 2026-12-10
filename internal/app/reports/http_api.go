package reports

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/text/unicode/norm"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/storage"
)

// /api/v1/reports/** — ports of src/app/api/v1/reports/**/route.ts.

type handlers struct {
	d   *app.Deps
	svc *Service
}

func actorOf(a authz.Actor) Actor { return Actor{OrganisationID: a.OrganisationID, UserID: a.UserID} }

func zodUUID(field, value string) error {
	if !db.IsUUID(value) {
		return apperr.Validation(apperr.Issue{Code: "invalid_format", Path: []any{field}, Message: "Invalid UUID"})
	}
	return nil
}

type listResponse struct {
	Data       []*ReportRow `json:"data"`
	Pagination struct {
		Page     int `json:"page"`
		PageSize int `json:"pageSize"`
		Total    int `json:"total"`
	} `json:"pagination"`
	RequestID any `json:"requestId"`
}

func intParam(r *http.Request, name string, def, minV, maxV int) (int, error) {
	raw, ok := r.URL.Query()[name]
	if !ok {
		return def, nil
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(raw[0]), 64)
	if err != nil || n != float64(int(n)) || int(n) < minV || (maxV > 0 && int(n) > maxV) {
		return 0, apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{name}, Message: "Invalid " + name})
	}
	return int(n), nil
}

// GET /api/v1/reports
func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "reports:read")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	page, err := intParam(r, "page", 1, 1, 0)
	if err == nil {
		var size int
		size, err = intParam(r, "pageSize", 25, 1, 100)
		if err == nil {
			err = h.listFor(w, r, actor, page, size)
		}
	}
	if err != nil {
		httpx.WriteError(w, r, err)
	}
}

func (h *handlers) listFor(w http.ResponseWriter, r *http.Request, actor authz.Actor, page, size int) error {
	q := r.URL.Query()
	engagementID, status := q.Get("engagementId"), q.Get("status")
	if _, ok := q["engagementId"]; ok {
		if err := zodUUID("engagementId", engagementID); err != nil {
			return err
		}
	}
	if _, ok := q["status"]; ok && !IsStatus(status) {
		return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{"status"}, Message: "Invalid option"})
	}
	var args db.Args
	where := db.And(
		"organisation_id = "+args.Add(actor.OrganisationID),
		cond(engagementID != "", func() string { return "engagement_id = " + args.Add(engagementID) }),
		cond(status != "", func() string { return "status::text = " + args.Add(status) }),
		authz.EngagementVisibility(actor, "reports.engagement_id", &args),
	)
	out := listResponse{Data: []*ReportRow{}, RequestID: httpx.RequestIDOrNil(r)}
	out.Pagination.Page, out.Pagination.PageSize = page, size
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		values := args.Values()
		rows, err := q.Query(ctx, `select `+reportCols+` from reports where `+where+
			` order by updated_at desc limit `+strconv.Itoa(size)+` offset `+strconv.Itoa((page-1)*size), values...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rr, err := scanReport(rows)
			if err != nil {
				return err
			}
			out.Data = append(out.Data, rr)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return q.QueryRow(ctx, `select count(*)::int from reports where `+where, values...).Scan(&out.Pagination.Total)
	})
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, out)
	return nil
}

func cond(ok bool, f func() string) string {
	if !ok {
		return ""
	}
	return f()
}

type createBody struct {
	EngagementID *string `json:"engagementId"`
	Title        *string `json:"title"`
	TemplateID   *string `json:"templateId"`
	Kind         *string `json:"kind"`
}

// POST /api/v1/reports
func (h *handlers) create(w http.ResponseWriter, r *http.Request) {
	if err := h.createFor(w, r); err != nil {
		httpx.WriteError(w, r, err)
	}
}

func (h *handlers) createFor(w http.ResponseWriter, r *http.Request) error {
	if _, err := h.d.Auth.APIRead(w, r, "findings:write"); err != nil {
		return err
	}
	var body createBody
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		return err
	}
	var issues []apperr.Issue
	if body.EngagementID == nil || !db.IsUUID(*body.EngagementID) {
		issues = append(issues, apperr.Issue{Code: "invalid_format", Path: []any{"engagementId"}, Message: "Invalid UUID"})
	}
	title := ""
	if body.Title != nil {
		title = strings.TrimSpace(*body.Title)
	}
	if body.Title == nil || utf16Len(title) < 2 || utf16Len(title) > 240 {
		issues = append(issues, apperr.Issue{Code: "too_small", Path: []any{"title"}, Message: "Too small: expected string to have >=2 characters"})
	}
	if body.TemplateID == nil || !db.IsUUID(*body.TemplateID) {
		issues = append(issues, apperr.Issue{Code: "invalid_format", Path: []any{"templateId"}, Message: "Invalid UUID"})
	}
	kind := ""
	if body.Kind != nil {
		kind = strings.TrimSpace(*body.Kind)
		if kind == "" || utf16Len(kind) > 80 {
			issues = append(issues, apperr.Issue{Code: "too_small", Path: []any{"kind"}, Message: "Invalid kind"})
		}
	}
	if len(issues) > 0 {
		return apperr.Validation(issues...)
	}
	principal, err := h.d.Auth.APIWrite(w, r, "findings:write", authz.FindingCreate, *body.EngagementID)
	if err != nil {
		return err
	}
	if principal.UserID == "" {
		return errors.New("API key does not have an attributable owner")
	}
	var created *Created
	err = h.d.Auth.RunInOrganisation(r.Context(), principal, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, principal, *body.EngagementID); err != nil {
			return err
		}
		created, err = h.svc.CreateReport(ctx, audit.MetaFrom(r), actorOf(principal), *body.EngagementID, *body.TemplateID, title, "")
		if err != nil {
			return err
		}
		if kind != "" {
			updated, err := scanReport(h.d.DB.Q(ctx).QueryRow(ctx, `update reports set kind = $1, updated_at = $2 where id = $3 and organisation_id = $4 returning `+reportCols,
				kind, time.Now(), created.Report.ID, principal.OrganisationID))
			if err == nil {
				created.Report = updated
			} else if !db.IsNoRows(err) {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, struct {
		Data      *Created `json:"data"`
		RequestID any      `json:"requestId"`
	}{created, httpx.RequestIDOrNil(r)})
	return nil
}

// visibleReportEngagement mirrors the `existing` lookup used by the transition
// and export routes ("" when invisible/absent).
func (h *handlers) visibleReportEngagement(r *http.Request, actor authz.Actor, id string) (string, error) {
	var engagementID string
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var args db.Args
		where := db.And("id = "+args.Add(id), "organisation_id = "+args.Add(actor.OrganisationID),
			authz.EngagementVisibility(actor, "reports.engagement_id", &args))
		err := h.d.DB.Q(ctx).QueryRow(ctx, `select engagement_id::text from reports where `+where+` limit 1`, args.Values()...).Scan(&engagementID)
		if db.IsNoRows(err) {
			return nil
		}
		return err
	})
	return engagementID, err
}

// POST /api/v1/reports/{id}/transition
func (h *handlers) transition(w http.ResponseWriter, r *http.Request) {
	if err := h.transitionFor(w, r); err != nil {
		httpx.WriteError(w, r, err)
	}
}

func (h *handlers) transitionFor(w http.ResponseWriter, r *http.Request) error {
	id := chi.URLParam(r, "id")
	if err := zodUUID("id", id); err != nil {
		return err
	}
	principal, err := h.d.Auth.APIRead(w, r, "findings:write")
	if err != nil {
		return err
	}
	engagementID, err := h.visibleReportEngagement(r, principal, id)
	if err != nil {
		return err
	}
	if engagementID == "" {
		return apperr.NotFound("Report was not found")
	}
	var body struct {
		Status *string `json:"status"`
	}
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		return err
	}
	if body.Status == nil || !IsStatus(*body.Status) {
		return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{"status"}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Statuses), "|")})
	}
	writer, err := h.d.Auth.APIWrite(w, r, "findings:write", TransitionPermission(*body.Status), engagementID)
	if err != nil {
		return err
	}
	if writer.UserID == "" {
		return errors.New("API key does not have an attributable owner")
	}
	var updated *ReportRow
	var emit func(context.Context)
	err = h.d.Auth.RunInOrganisation(r.Context(), writer, func(ctx context.Context) error {
		updated, emit, err = h.svc.Transition(ctx, audit.MetaFrom(r), actorOf(writer), id, *body.Status, nil)
		return err
	})
	if err != nil {
		return err
	}
	emit(r.Context())
	httpx.WriteJSON(w, http.StatusOK, struct {
		Data      *ReportRow `json:"data"`
		RequestID any        `json:"requestId"`
	}{updated, httpx.RequestIDOrNil(r)})
	return nil
}

type exportData struct {
	ReportID     string  `json:"reportId"`
	VersionID    string  `json:"versionId"`
	Version      int     `json:"version"`
	Format       string  `json:"format"`
	RenderStatus string  `json:"renderStatus"`
	MediaType    *string `json:"mediaType"`
	DownloadPath string  `json:"downloadPath"`
}

// POST /api/v1/reports/{id}/export
func (h *handlers) export(w http.ResponseWriter, r *http.Request) {
	if err := h.exportFor(w, r); err != nil {
		httpx.WriteError(w, r, err)
	}
}

func (h *handlers) exportFor(w http.ResponseWriter, r *http.Request) error {
	id := chi.URLParam(r, "id")
	if err := zodUUID("id", id); err != nil {
		return err
	}
	principal, err := h.d.Auth.APIRead(w, r, "findings:write")
	if err != nil {
		return err
	}
	engagementID, err := h.visibleReportEngagement(r, principal, id)
	if err != nil {
		return err
	}
	if engagementID == "" {
		return apperr.NotFound("Report was not found")
	}
	writer, err := h.d.Auth.APIWrite(w, r, "findings:write", authz.DataExport, engagementID)
	if err != nil {
		return err
	}
	if writer.UserID == "" {
		return errors.New("API key does not have an attributable owner")
	}
	var body struct {
		Format *string `json:"format"`
	}
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		return err
	}
	if body.Format == nil || !IsFormat(*body.Format) {
		return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{"format"}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Formats), "|")})
	}
	format := *body.Format
	actor := actorOf(writer)
	out := exportData{ReportID: id, Format: format, DownloadPath: "/api/v1/reports/" + id + "/exports/" + format}
	queued := false
	var versionID string
	err = h.d.Auth.RunInOrganisation(r.Context(), writer, func(ctx context.Context) error {
		ws, err := h.svc.GetWorkspace(ctx, writer.OrganisationID, id)
		if err != nil {
			return err
		}
		if ws.Current.ExportKeys[format] == "" {
			if _, err := h.svc.QueueGeneration(ctx, audit.MetaFrom(r), actor, id, []string{format}); err != nil {
				return err
			}
			queued, versionID = true, ws.Current.ID
			out.VersionID, out.Version, out.RenderStatus = ws.Current.ID, ws.Current.Version, "queued"
			return nil
		}
		res, err := h.svc.GetExport(ctx, audit.MetaFrom(r), actor, ws.Current.ID, format)
		if err != nil {
			return err
		}
		out.VersionID, out.Version, out.RenderStatus, out.MediaType = res.Version.ID, res.Version.Version, res.Version.RenderStatus, &res.MediaType
		return nil
	})
	if err != nil {
		if IsScopeError(err) {
			e, _ := apperr.As(err)
			return apperr.NotFound(e.Message)
		}
		return err
	}
	if queued {
		h.afterQueue(versionID)
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Data      exportData `json:"data"`
		RequestID any        `json:"requestId"`
	}{out, httpx.RequestIDOrNil(r)})
	return nil
}

// afterQueue runs the inline fallback worker when no Jobs port exists.
func (h *handlers) afterQueue(versionID string) {
	if h.d.Services.Jobs() == nil {
		h.svc.runQueuedJobInline(versionID)
	}
}

// sessionWorkspace mirrors the preview/download preamble:
// requireInternalOrganisationContext → workspace (tenant scope) →
// assertEngagementAccess → requirePermission("data:export").
func (h *handlers) sessionWorkspace(w http.ResponseWriter, r *http.Request, id string) (authz.Actor, *Workspace, error) {
	org, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		return authz.Actor{}, nil, err
	}
	var ws *Workspace
	err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		ws, err = h.svc.GetWorkspace(ctx, org.OrganisationID, id)
		if err != nil {
			return err
		}
		_, err = h.d.Checker.AssertEngagementAccess(ctx, org.UserID, org.OrganisationID, ws.Report.EngagementID)
		return err
	})
	if err != nil {
		return authz.Actor{}, nil, err
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.DataExport, ws.Report.EngagementID)
	return actor, ws, err
}

func writeBareError(w http.ResponseWriter, status int, message string) {
	httpx.WriteJSON(w, status, struct {
		Error string `json:"error"`
	}{message})
}

// GET /api/v1/reports/{id}/preview
func (h *handlers) preview(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := zodUUID("id", id); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	_, ws, err := h.sessionWorkspace(w, r, id)
	if err != nil {
		if IsScopeError(err) {
			writeBareError(w, http.StatusNotFound, "Report was not found")
			return
		}
		httpx.WriteError(w, r, err)
		return
	}
	model, err := parseModel(ws.Current.Content)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, RenderHTML(model))
}

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func safeName(v string) string {
	out := sliceUTF16(unsafeName.ReplaceAllString(norm.NFKC.String(v), "-"), 100)
	if out == "" {
		return "report"
	}
	return out
}

// POST /api/v1/reports/{id}/exports/{format}
func (h *handlers) download(w http.ResponseWriter, r *http.Request) {
	id, format := chi.URLParam(r, "id"), chi.URLParam(r, "format")
	fail := func(err error) {
		if IsScopeError(err) {
			writeBareError(w, http.StatusNotFound, "Report export was not found")
			return
		}
		httpx.WriteError(w, r, err)
	}
	if err := zodUUID("id", id); err != nil {
		fail(err)
		return
	}
	if !IsFormat(format) {
		fail(apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Formats), "|")}))
		return
	}
	permission, ws, err := h.sessionWorkspace(w, r, id)
	if err != nil {
		fail(err)
		return
	}
	var res *ExportResult
	err = h.d.Auth.RunInOrganisation(r.Context(), permission, func(ctx context.Context) error {
		res, err = h.svc.GetExport(ctx, audit.MetaFrom(r), actorOf(permission), ws.Current.ID, format)
		return err
	})
	if err != nil {
		fail(err)
		return
	}
	model, err := parseModel(ws.Current.Content)
	if err != nil {
		fail(err)
		return
	}
	examName := ""
	if model.Exam != nil && format == "pdf" {
		stem, err := OSAIFileStem(model.Exam.OSID)
		if err != nil {
			writeBareError(w, 422, "Enter a valid OSID in the report draft before downloading the exam PDF")
			return
		}
		examName = stem + ".pdf"
	}
	provider := h.svc.Storage()
	if provider == nil {
		fail(errors.New("storage provider is not configured"))
		return
	}
	ext := format
	if ext == "markdown" {
		ext = "md"
	}
	filename := examName
	if filename == "" {
		filename = safeName(ws.Report.Title) + "-v" + strconv.Itoa(ws.Current.Version) + "." + ext
	}
	if presigner, ok := provider.(storage.Presigner); ok && examName == "" {
		if url, err := presigner.CreateDownloadURL(r.Context(), res.Key, 120*time.Second, storage.DownloadURLOptions{Filename: filename, ContentType: res.MediaType}); err == nil && url != "" {
			http.Redirect(w, r, url, http.StatusSeeOther)
			return
		} else if err != nil {
			fail(err)
			return
		}
	}
	body, err := provider.Get(r.Context(), res.Key)
	if err != nil {
		fail(err)
		return
	}
	defer body.Close()
	w.Header().Set("Content-Type", res.MediaType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, body)
}
