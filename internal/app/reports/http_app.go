package reports

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
)

// /api/app/reports/** — server-action replacements and page data for the
// SPA pages /reports, /reports/:id, /reports/:id/edit, /templates,
// /templates/new and /templates/:id (ARCHITECTURE.md §8).

// actionBodyLimit mirrors next.config.ts serverActions.bodySizeLimit
// ("16mb"); layouts carry inline screenshots.
const actionBodyLimit int64 = 16 << 20

const actionFallback = "Could not save. Check the highlighted settings and try again; your edits remain in the editor."

type actionOK struct {
	OK       bool   `json:"ok"`
	Redirect string `json:"redirect,omitempty"`
	Data     any    `json:"data,omitempty"`
}

func writeOK(w http.ResponseWriter, redirect string, data any) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, actionOK{OK: true, Redirect: redirect, Data: data})
}

// formFields decodes the SPA's formObject(form) JSON: values are strings or
// arrays of strings.
type formFields map[string]any

func (f formFields) str(name string) (string, bool) {
	v, ok := f[name]
	if !ok {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, true
	case []any:
		if len(x) > 0 {
			s, _ := x[len(x)-1].(string)
			return s, true
		}
	}
	return "", true
}

func (f formFields) all(name string) []string {
	switch x := f[name].(type) {
	case string:
		return []string{x}
	case []any:
		out := []string{}
		for _, v := range x {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func decodeForm(r *http.Request, limit int64) (formFields, error) {
	var f formFields
	if err := httpx.DecodeOptionalJSON(r, limit, &f); err != nil {
		return nil, err
	}
	if f == nil {
		f = formFields{}
	}
	return f, nil
}

func templateVisibilityWhere(actor authz.Actor, args *db.Args) string {
	org := "t.organisation_id = " + args.Add(actor.OrganisationID)
	clientAllowed := db.And("c.id is not null", "c.deleted_at is null", authz.ClientVisibility(actor, "t.client_id", args))
	return db.And(org, "t.client_id is null or ("+clientAllowed+")")
}

func issue(field, message string) error {
	return apperr.Validation(apperr.Issue{Code: "custom", Path: []any{field}, Message: message})
}

func (h *handlers) actionError(w http.ResponseWriter, r *http.Request, err error) {
	attrs := map[string]any{"requestId": httpx.RequestID(r), "path": r.URL.Path}
	if e, ok := apperr.As(err); ok && !httpx.IsDatabaseError(err) {
		attrs["errorType"], attrs["errorMessage"] = e.Name, e.Message
	} else {
		attrs["errorType"] = "UnknownError"
	}
	logx.Warn("reports.action_failed", attrs)
	httpx.NoStore(w)
	httpx.WriteActionError(w, r, err, actionFallback)
}

// internalWorkspaceEngagement mirrors the action preamble:
// requireInternalOrganisationContext + getReportWorkspace (owner pool in TS;
// tenant scope here, same rows for the active organisation).
func (h *handlers) reportEngagement(w http.ResponseWriter, r *http.Request, reportID string) (authz.Actor, *Workspace, error) {
	org, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		return authz.Actor{}, nil, err
	}
	if err := zodUUID("reportId", reportID); err != nil {
		return authz.Actor{}, nil, err
	}
	var ws *Workspace
	err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		ws, err = h.svc.GetWorkspace(ctx, org.OrganisationID, reportID)
		return err
	})
	return org, ws, err
}

// ---- actions --------------------------------------------------------------

// POST /api/app/reports/create-report-template
func (h *handlers) createTemplateAction(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	f, err := decodeForm(r, actionBodyLimit)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	name, _ := f.str("name")
	name = jsTrim(name)
	clientID, _ := f.str("clientId")
	definition, _ := f.str("definition")
	css, hasCSS := f.str("customCss")
	switch {
	case zodLen(name) < 2:
		err = issue("name", "Too small: expected string to have >=2 characters")
	case zodLen(name) > 200:
		err = issue("name", "Too big: expected string to have <=200 characters")
	case clientID != "" && !zodUUIDPattern.MatchString(clientID):
		err = issue("clientId", "Invalid UUID")
	case len(definition) < 2:
		err = issue("definition", "Too small: expected string to have >=2 characters")
	case hasCSS && zodLen(css) > 50_000:
		err = issue("customCss", "Too big: expected string to have <=50000 characters")
	}
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	var cssPtr *string
	if hasCSS {
		cssPtr = &css
	}
	var row *TemplateRow
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		row, err = h.svc.CreateTemplate(ctx, audit.MetaFrom(r), actorOf(actor), name, clientID, []byte(definition), cssPtr)
		return err
	})
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	writeOK(w, "/templates/"+row.ID, nil)
}

// POST /api/app/reports/templates/{id}/revise
func (h *handlers) reviseTemplateAction(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := zodUUID("templateId", id); err != nil {
		h.actionError(w, r, err)
		return
	}
	f, err := decodeForm(r, actionBodyLimit)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	definition, _ := f.str("definition")
	css, hasCSS := f.str("customCss")
	if len(definition) < 2 {
		h.actionError(w, r, issue("definition", "Too small: expected string to have >=2 characters"))
		return
	}
	if hasCSS && zodLen(css) > 50_000 {
		h.actionError(w, r, issue("customCss", "Too big: expected string to have <=50000 characters"))
		return
	}
	var cssPtr *string
	if hasCSS {
		cssPtr = &css
	}
	var row *TemplateRow
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		row, err = h.svc.ReviseTemplate(ctx, audit.MetaFrom(r), actorOf(actor), id, []byte(definition), cssPtr)
		return err
	})
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	writeOK(w, "/templates/"+row.ID, nil)
}

// POST /api/app/reports/create-report
func (h *handlers) createReportAction(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		h.actionError(w, r, err)
		return
	}
	f, err := decodeForm(r, httpx.DefaultJSONBodyLimit)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	engagementID, _ := f.str("engagementId")
	templateID, _ := f.str("templateId")
	title, _ := f.str("title")
	title = jsTrim(title)
	kind, hasKind := f.str("kind")
	switch {
	case !zodUUIDPattern.MatchString(engagementID):
		err = issue("engagementId", "Invalid UUID")
	case !zodUUIDPattern.MatchString(templateID):
		err = issue("templateId", "Invalid UUID")
	case zodLen(title) < 2:
		err = issue("title", "Too small: expected string to have >=2 characters")
	case zodLen(title) > 240:
		err = issue("title", "Too big: expected string to have <=240 characters")
	case hasKind && !contains(Kinds, kind):
		err = issue("kind", "Invalid option")
	}
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		_, err := h.svc.CreateReport(ctx, audit.MetaFrom(r), actorOf(actor), engagementID, templateID, title, kind)
		return err
	})
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	writeOK(w, "", nil)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// withReportPermission runs fn for a report-bound action after the
// workspace lookup and permission/access check. Fixed permissions are checked
// before decoding request bodies; dynamic-permission actions verify engagement
// access before decoding so unauthorised actors cannot trigger large JSON
// decodes or validation oracles.
func (h *handlers) withReportPermission(w http.ResponseWriter, r *http.Request, fixedPerm authz.Permission, dynamicPerm func(f formFields) (authz.Permission, error), limit int64,
	fn func(ctx context.Context, actor authz.Actor, ws *Workspace, f formFields) (redirect string, data any, after func(context.Context), err error)) {
	id := chi.URLParam(r, "id")
	org, ws, err := h.reportEngagement(w, r, id)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	var actor authz.Actor
	if fixedPerm != "" {
		actor, _, err = h.d.Auth.RequirePermission(w, r, fixedPerm, ws.Report.EngagementID)
		if err != nil {
			h.actionError(w, r, err)
			return
		}
	} else {
		err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
			return h.d.Checker.AssertActorEngagementAccess(ctx, org, ws.Report.EngagementID)
		})
		if err != nil {
			h.actionError(w, r, err)
			return
		}
	}
	f, err := decodeForm(r, limit)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	if dynamicPerm != nil {
		p, err := dynamicPerm(f)
		if err != nil {
			h.actionError(w, r, err)
			return
		}
		actor, _, err = h.d.Auth.RequirePermission(w, r, p, ws.Report.EngagementID)
		if err != nil {
			h.actionError(w, r, err)
			return
		}
	}
	var redirect string
	var data any
	var after func(context.Context)
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		redirect, data, after, err = fn(ctx, actor, ws, f)
		return err
	})
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	if after != nil {
		after(r.Context())
	}
	writeOK(w, redirect, data)
}

// POST /api/app/reports/reports/{id}/refresh-findings
func (h *handlers) refreshFindingsAction(w http.ResponseWriter, r *http.Request) {
	h.withReportPermission(w, r, authz.FindingCreate, nil, httpx.DefaultJSONBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, _ formFields) (string, any, func(context.Context), error) {
			_, err := h.svc.RefreshFindings(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID)
			return "", nil, nil, err
		})
}

const maxTransitionComment = 4000

func errTransitionComment() error {
	return issue("comment", "Too big: expected string to have <=4000 characters")
}

// POST /api/app/reports/reports/{id}/transition
func (h *handlers) transitionAction(w http.ResponseWriter, r *http.Request) {
	var toStatus string
	var comment *string
	permission := func(f formFields) (authz.Permission, error) {
		toStatus, _ = f.str("toStatus")
		if !IsStatus(toStatus) {
			return "", issue("toStatus", "Invalid option")
		}
		if c, ok := f.str("comment"); ok {
			c = jsTrim(c)
			if zodLen(c) > maxTransitionComment {
				return "", errTransitionComment()
			}
			comment = &c
		}
		return TransitionPermission(toStatus), nil
	}
	h.withReportPermission(w, r, "", permission, httpx.DefaultJSONBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, _ formFields) (string, any, func(context.Context), error) {
			_, emit, err := h.svc.Transition(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID, toStatus, comment)
			return "", nil, emit, err
		})
}

// POST /api/app/reports/reports/{id}/queue-generation
func (h *handlers) queueGenerationAction(w http.ResponseWriter, r *http.Request) {
	h.withReportPermission(w, r, authz.DataExport, nil, httpx.DefaultJSONBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, f formFields) (string, any, func(context.Context), error) {
			v, err := h.svc.QueueGeneration(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID, f.all("formats"))
			if err != nil {
				return "", nil, nil, err
			}
			id := v.ID
			return "", nil, func(context.Context) { h.afterQueue(id) }, nil
		})
}

// POST /api/app/reports/reports/{id}/create-revision
func (h *handlers) createRevisionAction(w http.ResponseWriter, r *http.Request) {
	h.withReportPermission(w, r, authz.ReportPublish, nil, httpx.DefaultJSONBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, _ formFields) (string, any, func(context.Context), error) {
			_, err := h.svc.CreateRevision(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID)
			return "", nil, nil, err
		})
}

// POST /api/app/reports/reports/{id}/discard-draft
func (h *handlers) discardDraftAction(w http.ResponseWriter, r *http.Request) {
	h.withReportPermission(w, r, authz.FindingCreate, nil, httpx.DefaultJSONBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, _ formFields) (string, any, func(context.Context), error) {
			roles, err := h.d.Checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, ws.Report.EngagementID)
			if err != nil {
				return "", nil, nil, err
			}
			return "", nil, nil, h.svc.DiscardDraft(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID, hasAnyPermission(roles, authz.ReportPublish))
		})
}

// GET /api/app/reports/reports/{id}/template-switch-preview?templateId=...
func (h *handlers) previewTemplateSwitchAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	org, ws, err := h.reportEngagement(w, r, id)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, ws.Report.EngagementID)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	templateID := strings.TrimSpace(r.URL.Query().Get("templateId"))
	if !zodUUIDPattern.MatchString(templateID) {
		h.actionError(w, r, issue("templateId", "Invalid UUID"))
		return
	}
	var preview *TemplateSwitchPreview
	err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		preview, err = h.svc.PreviewTemplateSwitch(ctx, actorOf(actor), ws.Report.ID, templateID)
		return err
	})
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, preview)
}

// POST /api/app/reports/reports/{id}/switch-template
func (h *handlers) switchTemplateAction(w http.ResponseWriter, r *http.Request) {
	h.withReportPermission(w, r, authz.FindingCreate, nil, httpx.DefaultJSONBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, f formFields) (string, any, func(context.Context), error) {
			templateID, _ := f.str("templateId")
			expected, _ := f.str("expectedRevision")
			switch {
			case !zodUUIDPattern.MatchString(templateID):
				return "", nil, nil, issue("templateId", "Invalid UUID")
			case zodLen(expected) < 1 || zodLen(expected) > 100:
				return "", nil, nil, issue("expectedRevision", "Expected draft revision is required")
			}
			_, err := h.svc.SwitchTemplate(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID, templateID, expected)
			return "", nil, nil, err
		})
}

// POST /api/app/reports/reports/{id}/undo-template-switch
func (h *handlers) undoTemplateSwitchAction(w http.ResponseWriter, r *http.Request) {
	h.withReportPermission(w, r, authz.FindingCreate, nil, httpx.DefaultJSONBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, f formFields) (string, any, func(context.Context), error) {
			expected, _ := f.str("expectedRevision")
			if zodLen(expected) < 1 || zodLen(expected) > 100 {
				return "", nil, nil, issue("expectedRevision", "Expected draft revision is required")
			}
			_, err := h.svc.UndoTemplateSwitch(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID, expected)
			return "", nil, nil, err
		})
}

// POST /api/app/reports/reports/{id}/save-draft
func (h *handlers) saveDraftAction(w http.ResponseWriter, r *http.Request) {
	h.withReportPermission(w, r, authz.FindingCreate, nil, actionBodyLimit,
		func(ctx context.Context, a authz.Actor, ws *Workspace, f formFields) (string, any, func(context.Context), error) {
			versionID, _ := f.str("versionId")
			expected, _ := f.str("expectedRevision")
			definition, hasDef := f.str("definition")
			css, hasCSS := f.str("customCss")
			title, hasTitle := f.str("title")
			title = jsTrim(title)
			switch {
			case hasTitle && zodLen(title) < 2:
				return "", nil, nil, issue("title", "Too small: expected string to have >=2 characters")
			case hasTitle && zodLen(title) > 240:
				return "", nil, nil, issue("title", "Too big: expected string to have <=240 characters")
			case !zodUUIDPattern.MatchString(versionID):
				return "", nil, nil, issue("versionId", "Invalid UUID")
			case zodLen(expected) > 100:
				return "", nil, nil, issue("expectedRevision", "Too big: expected string to have <=100 characters")
			case !hasDef:
				return "", nil, nil, issue("definition", "Invalid input: expected string, received undefined")
			case hasCSS && zodLen(css) > 50_000:
				return "", nil, nil, issue("customCss", "Too big: expected string to have <=50000 characters")
			}
			var cssPtr, titlePtr *string
			if hasCSS {
				cssPtr = &css
			}
			if hasTitle {
				titlePtr = &title
			}
			_, err := h.svc.SaveDraft(ctx, audit.MetaFrom(r), actorOf(a), ws.Report.ID, versionID, expected, []byte(definition), cssPtr, titlePtr)
			return "", nil, nil, err
		})
}

func hasAnyPermission(roles []authz.Role, perms ...authz.Permission) bool {
	for _, r := range roles {
		for _, p := range perms {
			if authz.HasPermission(r, p) {
				return true
			}
		}
	}
	return false
}

// POST /api/app/reports/reports/{id}/comments
func (h *handlers) addCommentAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	org, ws, err := h.reportEngagement(w, r, id)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	var roles []authz.Role
	err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		roles, err = h.d.Checker.AssertEngagementAccess(ctx, org.UserID, org.OrganisationID, ws.Report.EngagementID)
		return err
	})
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	if !hasAnyPermission(roles, authz.FindingCreate, authz.FindingApprove, authz.ReportPublish) {
		h.actionError(w, r, apperr.PermissionDenied(string(authz.FindingCreate), "you cannot comment on this report"))
		return
	}
	f, err := decodeForm(r, httpx.DefaultJSONBodyLimit)
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	body, _ := f.str("body")
	body = jsTrim(body)
	visibility, _ := f.str("visibility")
	parentID, _ := f.str("parentId")
	parentID = jsTrim(parentID)
	switch {
	case zodLen(body) < 1:
		err = issue("body", "Comment body is required")
	case zodLen(body) > 5_000:
		err = issue("body", "Too big: expected string to have <=5000 characters")
	case parentID != "" && !zodUUIDPattern.MatchString(parentID):
		err = issue("parentId", "Invalid UUID")
	case parentID == "" && visibility != "private" && visibility != "team" && visibility != "client":
		err = issue("visibility", "Invalid option")
	}
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	if parentID == "" && visibility == "client" && !hasAnyPermission(roles, authz.FindingApprove) {
		h.actionError(w, r, apperr.PermissionDenied(string(authz.FindingApprove), "client-visible comments require approval permission"))
		return
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		eng, err := h.svc.requireEngagement(ctx, org.OrganisationID, ws.Report.EngagementID)
		if err != nil {
			return err
		}
		if err := assertWritable(deref(eng.Status), eng.ArchivedAt); err != nil {
			return err
		}
		q := h.d.DB.Q(ctx)
		if parentID != "" {
			var pVis string
			var pParent, pAuthor *string
			err := q.QueryRow(ctx, `select visibility::text, parent_id::text, author_id::text from comments
where id = $1 and organisation_id = $2 and target_type = 'report' and target_id = $3 and deleted_at is null limit 1`,
				parentID, org.OrganisationID, ws.Report.ID).Scan(&pVis, &pParent, &pAuthor)
			if db.IsNoRows(err) {
				return apperr.NotFound("Comment was not found")
			}
			if err != nil {
				return err
			}
			rootID := parentID
			rootVis := pVis
			rootAuthor := pAuthor
			if pParent != nil {
				rootID = *pParent
				err := q.QueryRow(ctx, `select visibility::text, author_id::text from comments
where id = $1 and organisation_id = $2 and target_type = 'report' and target_id = $3 and deleted_at is null limit 1`,
					rootID, org.OrganisationID, ws.Report.ID).Scan(&rootVis, &rootAuthor)
				if db.IsNoRows(err) {
					return apperr.NotFound("Comment was not found")
				}
				if err != nil {
					return err
				}
			}
			if rootVis == "private" && (rootAuthor == nil || *rootAuthor != org.UserID) {
				return apperr.NotFound("Comment was not found")
			}
			if rootVis == "client" && !hasAnyPermission(roles, authz.FindingApprove) {
				return apperr.PermissionDenied(string(authz.FindingApprove), "replying to client-visible comments require approval permission")
			}
			if port := h.d.Services.Comments(); port != nil {
				_, err := port.Reply(ctx, org, rootID, body)
				return err
			}
			_, err = q.Exec(ctx, `insert into comments (organisation_id, target_type, target_id, body, visibility, parent_id, author_id)
values ($1, 'report', $2, $3, $4, $5, $6)`,
				org.OrganisationID, ws.Report.ID, body, rootVis, rootID, org.UserID)
			return err
		}
		if port := h.d.Services.Comments(); port != nil {
			_, err := port.Create(ctx, org, app.CommentInput{
				TargetType: "report",
				TargetID:   ws.Report.ID,
				Body:       body,
				Visibility: visibility,
				Title:      "Comment on " + ws.Report.Title,
				ActionURL:  "/reports/" + ws.Report.ID,
			})
			return err
		}
		_, err = q.Exec(ctx, `insert into comments (organisation_id, target_type, target_id, body, visibility, author_id)
values ($1, 'report', $2, $3, $4, $5)`,
			org.OrganisationID, ws.Report.ID, body, visibility, org.UserID)
		return err
	})
	if err != nil {
		h.actionError(w, r, err)
		return
	}
	writeOK(w, "", nil)
}

// ---- page data -------------------------------------------------------------

const reportsPageSize = 25

type reportPageMeta struct {
	Page     int `json:"page"`
	PageSize int `json:"pageSize"`
	Total    int `json:"total"`
}

func parseReportPageParam(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 {
		return 1
	}
	return n
}

func clampReportPage(page, total, pageSize int) int {
	last := max(1, (total+pageSize-1)/pageSize)
	if page > last {
		return last
	}
	return page
}

var reportLikeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func reportIlikePattern(q string) string {
	return "%" + reportLikeEscaper.Replace(q) + "%"
}

type optionRow struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type templateOption struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
}

func rolesWithPermission(p authz.Permission) []string {
	var out []string
	for _, r := range authz.Roles {
		if authz.HasPermission(r, p) {
			out = append(out, string(r))
		}
	}
	return out
}

type listPage struct {
	TimeZone        string           `json:"timeZone"`
	Reports         []listReport     `json:"reports"`
	Engagements     []optionRow      `json:"engagements"`
	Templates       []templateOption `json:"templates"`
	Query           string           `json:"query"`
	Status          string           `json:"status"`
	Statuses        []string         `json:"statuses"`
	Pagination      reportPageMeta   `json:"pagination"`
	CanCreateReport bool             `json:"canCreateReport"`
}

type listReport struct {
	ID                  string  `json:"id"`
	Title               string  `json:"title"`
	Status              string  `json:"status"`
	CurrentVersion      int     `json:"currentVersion"`
	UpdatedAt           db.Time `json:"updatedAt"`
	EngagementID        string  `json:"engagementId"`
	EngagementName      string  `json:"engagementName"`
	EngagementReference string  `json:"engagementReference"`
	ClientName          string  `json:"clientName"`
	ClientVisible       bool    `json:"clientVisible"`
}

// GET /api/app/reports/reports (ReportsPage)
func (h *handlers) listPageData(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	if !IsStatus(statusFilter) {
		statusFilter = ""
	}
	reqPage := parseReportPageParam(r.URL.Query().Get("page"))
	out := listPage{
		TimeZone:    actor.TimeZone,
		Reports:     []listReport{},
		Engagements: []optionRow{},
		Templates:   []templateOption{},
		Query:       query,
		Status:      statusFilter,
		Statuses:    Statuses,
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var a db.Args
		parts := []string{
			"r.organisation_id = " + a.Add(actor.OrganisationID),
			"e.deleted_at is null",
			"c.deleted_at is null",
			authz.EngagementVisibility(actor, "r.engagement_id", &a),
		}
		if statusFilter != "" {
			parts = append(parts, "r.status::text = "+a.Add(statusFilter))
		}
		if query != "" {
			pat := a.Add(reportIlikePattern(query))
			parts = append(parts, "(r.title ilike "+pat+` escape '\' or e.name ilike `+pat+` escape '\' or e.reference ilike `+pat+` escape '\' or c.name ilike `+pat+` escape '\')`)
		}
		where := db.And(parts...)
		from := ` from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ` + where
		var total int
		if err := q.QueryRow(ctx, `select count(*)`+from, a.Values()...).Scan(&total); err != nil {
			return err
		}
		pageNum := clampReportPage(reqPage, total, reportsPageSize)
		offset := (pageNum - 1) * reportsPageSize
		limitArg := a.Add(reportsPageSize)
		offsetArg := a.Add(offset)
		rows, err := q.Query(ctx, `select r.id::text, r.title, r.status::text, r.current_version, r.updated_at,
  r.engagement_id::text, e.name, e.reference, c.name,
  exists (
    select 1 from report_versions rv
    where rv.organisation_id = r.organisation_id and rv.report_id = r.id and rv.client_visible = true
  ) as client_visible`+from+` order by r.updated_at desc, r.id desc limit `+limitArg+` offset `+offsetArg, a.Values()...)
		if err != nil {
			return err
		}
		if out.Reports, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (listReport, error) {
			var x listReport
			return x, row.Scan(&x.ID, &x.Title, &x.Status, &x.CurrentVersion, &x.UpdatedAt,
				&x.EngagementID, &x.EngagementName, &x.EngagementReference, &x.ClientName, &x.ClientVisible)
		}); err != nil {
			return err
		}
		out.Pagination = reportPageMeta{Page: pageNum, PageSize: reportsPageSize, Total: total}
		var b db.Args
		engParts := []string{
			"e.organisation_id = " + b.Add(actor.OrganisationID),
			"e.deleted_at is null",
			"e.archived_at is null",
			"e.status not in ('archived', 'cancelled')",
			authz.EngagementVisibility(actor, "e.id", &b),
		}
		if !authz.IsOrganisationWideRole(actor.Role) {
			engParts = append(engParts, `exists (
  select 1 from engagement_members em
  where em.organisation_id = e.organisation_id
    and em.engagement_id = e.id
    and em.user_id = `+b.Add(actor.UserID)+`
    and em.deleted_at is null
    and em.role::text = any(`+b.Add(rolesWithPermission(authz.FindingCreate))+`::text[])
)`)
		}
		where = db.And(engParts...)
		rows, err = q.Query(ctx, `select e.id::text, e.name from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id and c.deleted_at is null
where `+where+` order by e.created_at desc, e.id desc`, b.Values()...)
		if err != nil {
			return err
		}
		if out.Engagements, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (optionRow, error) {
			var x optionRow
			return x, row.Scan(&x.ID, &x.Name)
		}); err != nil {
			return err
		}
		out.CanCreateReport = authz.IsOrganisationWideRole(actor.Role) || len(out.Engagements) > 0
		var targs db.Args
		tWhere := db.And(templateVisibilityWhere(actor, &targs), "t.superseded_at is null")
		rows, err = q.Query(ctx, `select t.id::text, t.name, t.version from report_templates t
left join clients c on c.id = t.client_id and c.organisation_id = t.organisation_id
where `+tWhere+` order by t.version desc, t.id desc`, targs.Values()...)
		if err != nil {
			return err
		}
		out.Templates, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (templateOption, error) {
			var x templateOption
			return x, row.Scan(&x.ID, &x.Name, &x.Version)
		})
		return err
	})
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	out.Reports, out.Engagements, out.Templates = emptyList(out.Reports), emptyList(out.Engagements), emptyList(out.Templates)
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, out)
}

type versionSummary struct {
	ID               string            `json:"id"`
	Version          int               `json:"version"`
	Status           string            `json:"status"`
	Immutable        bool              `json:"immutable"`
	ClientVisible    bool              `json:"clientVisible"`
	RenderStatus     string            `json:"renderStatus"`
	RenderError      *string           `json:"renderError"`
	RenderedAt       *db.Time          `json:"renderedAt"`
	Checksum         *string           `json:"checksum"`
	ApprovedAt       *db.Time          `json:"approvedAt"`
	ClientApprovedAt *db.Time          `json:"clientApprovedAt,omitempty"`
	CreatedAt        db.Time           `json:"createdAt"`
	ExportKeys       map[string]string `json:"exportFormats"`
}

func summarise(v *VersionRow) versionSummary {
	formats := map[string]string{}
	for k := range v.ExportKeys {
		formats[k] = "available" // never hand storage keys to the browser
	}
	return versionSummary{ID: v.ID, Version: v.Version, Status: v.Status, Immutable: v.Immutable, ClientVisible: v.ClientVisible,
		RenderStatus: v.RenderStatus, RenderError: v.RenderError, RenderedAt: v.RenderedAt, Checksum: v.Checksum,
		ApprovedAt: v.ApprovedAt, ClientApprovedAt: v.ClientApprovedAt, CreatedAt: v.CreatedAt, ExportKeys: formats}
}

type reportComment struct {
	ID         string   `json:"id"`
	Body       string   `json:"body"`
	Visibility string   `json:"visibility"`
	ParentID   *string  `json:"parentId"`
	AuthorName *string  `json:"authorName,omitempty"`
	CreatedAt  db.Time  `json:"createdAt"`
	EditedAt   *db.Time `json:"editedAt"`
	CanEdit    bool     `json:"canEdit"`
	CanRemove  bool     `json:"canRemove"`
}

type reportPage struct {
	TimeZone    string           `json:"timeZone"`
	Report      *ReportRow       `json:"report"`
	Current     versionSummary   `json:"current"`
	Versions    []versionSummary `json:"versions"`
	Transitions []TransitionRow  `json:"transitions"`
	Diff        *VersionDiff     `json:"diff"`
	ReviewDiff  *VersionDiff     `json:"reviewDiff,omitempty"`
	Exam        *ReportExam      `json:"exam"`
	ExamIssues  []string         `json:"examIssues"`
	ExamStem    string           `json:"examStem"`
	GuideURL    string           `json:"guideUrl"`
	Formats     []string         `json:"formats"`
	// NextStatuses are the workflow moves this person may make now.
	NextStatuses         []string                   `json:"nextStatuses"`
	WorkflowNotes        []string                   `json:"workflowNotes,omitempty"`
	Comments             []reportComment            `json:"comments"`
	Findings             findingCoverage            `json:"findings"`
	Cleanup              *cleanupCoverage           `json:"cleanup,omitempty"`
	Detection            *detectionCoverage         `json:"detection,omitempty"`
	CanEdit              bool                       `json:"canEdit"`
	CanExport            bool                       `json:"canExport"`
	CanQueueGeneration   bool                       `json:"canQueueGeneration"`
	CanCreateRevision    bool                       `json:"canCreateRevision"`
	CanDiscard           bool                       `json:"canDiscard"`
	CanComment           bool                       `json:"canComment"`
	CanPostClientComment bool                       `json:"canPostClientComment"`
	CurrentTemplate      *TemplateRef               `json:"currentTemplate,omitempty"`
	AvailableTemplates   []templateOption           `json:"availableTemplates,omitempty"`
	ExpectedRevision     string                     `json:"expectedRevision,omitempty"`
	TemplateSwitchUndo   *TemplateSwitchUndoSummary `json:"templateSwitchUndo,omitempty"`
}

// GET /api/app/reports/reports/{id} (ReportPage)
func (h *handlers) reportPageData(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	if !zodUUIDPattern.MatchString(id) {
		// TS: getReportWorkspace hit Postgres with a non-uuid id and threw
		// a DB error → (app)/error.tsx, not notFound(). Any non-404 error
		// renders the SPA route error ("Something went wrong").
		writeV1Error(w, r, zodUUID("id", id))
		return
	}
	var ws *Workspace
	var roles []authz.Role
	var comments []reportComment
	var model *DocumentModel
	var coverage findingCoverage
	var cleanup *cleanupCoverage
	var detected *detectionCoverage
	var currentTemplate *TemplateRef
	var availableTemplates []templateOption
	writable := false
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		ws, err = h.svc.GetWorkspace(ctx, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		roles, err = h.d.Checker.AssertEngagementAccess(ctx, actor.UserID, actor.OrganisationID, ws.Report.EngagementID)
		if err != nil {
			return err
		}
		eng, err := h.svc.requireEngagement(ctx, actor.OrganisationID, ws.Report.EngagementID)
		if err != nil {
			return err
		}
		writable = assertWritable(deref(eng.Status), eng.ArchivedAt) == nil
		currentTemplate = h.svc.loadTemplateRef(ctx, actor.OrganisationID, ws.Report.TemplateID, ws.Report.TemplateVersion)
		if writable && hasAnyPermission(roles, authz.FindingCreate) && assertTemplateSwitchable(ws.Report, ws.Current) == nil {
			var targs db.Args
			tWhere := db.And(
				"t.organisation_id = "+targs.Add(actor.OrganisationID),
				"t.superseded_at is null",
				"(t.client_id is null or t.client_id = "+targs.Add(ws.Report.ClientID)+")",
			)
			if ws.Report.TemplateID != nil && *ws.Report.TemplateID != "" {
				tWhere = db.And(tWhere, "t.id <> "+targs.Add(*ws.Report.TemplateID))
			}
			tRows, err := h.d.DB.Q(ctx).Query(ctx, `select t.id::text, t.name, t.version from report_templates t where `+tWhere+` order by t.name asc, t.version desc, t.id asc`, targs.Values()...)
			if err != nil {
				return err
			}
			availableTemplates, err = pgx.CollectRows(tRows, func(row pgx.CollectableRow) (templateOption, error) {
				var x templateOption
				return x, row.Scan(&x.ID, &x.Name, &x.Version)
			})
			if err != nil {
				return err
			}
		}
		rows, err := h.d.DB.Q(ctx).Query(ctx, `select c.id::text, c.body, c.visibility::text, c.parent_id::text, u.name, c.created_at, c.edited_at,
  coalesce(c.author_id::text, ''), coalesce(m.role::text = any($4), false),
  exists (select 1 from comments r where r.organisation_id = c.organisation_id and r.parent_id = c.id and r.deleted_at is null)
from comments c
left join users u on u.id = c.author_id
left join organisation_members m on m.user_id = c.author_id and m.organisation_id = c.organisation_id
where c.organisation_id = $1 and c.target_type = 'report' and c.target_id = $2
  and c.deleted_at is null and (c.visibility <> 'private' or c.author_id = $3)
order by c.created_at asc, c.id asc`, actor.OrganisationID, ws.Report.ID, actor.UserID, []string{string(authz.ClientUser), string(authz.ClientAdministrator)})
		if err != nil {
			return err
		}
		comments, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (reportComment, error) {
			var c reportComment
			var facts authz.CommentFacts
			err := row.Scan(&c.ID, &c.Body, &c.Visibility, &c.ParentID, &c.AuthorName, &c.CreatedAt, &c.EditedAt, &facts.AuthorID, &facts.FromClient, &facts.HasReplies)
			if facts.Visibility = c.Visibility; writable {
				c.CanEdit, c.CanRemove = authz.CommentChanges(facts, actor.UserID, roles)
			}
			return c, err
		})
		if err != nil {
			return err
		}
		if model, err = parseModel(ws.Current.Content); err != nil {
			return err
		}
		if coverage, err = h.svc.findingCoverage(ctx, actor.OrganisationID, ws.Report.EngagementID, model); err != nil {
			return err
		}
		if port := h.d.Services.Findings(); port != nil {
			coverage.Scores = scoreDifferences(model, port.CheckCvss)
		}
		if cleanup, err = h.svc.cleanupCoverage(ctx, actor.OrganisationID, ws.Report.EngagementID, model, ws.Current.RedactionTerms); err != nil {
			return err
		}
		detected, err = h.svc.detectionCoverage(ctx, actor.OrganisationID, ws.Report.EngagementID, model, ws.Current.RedactionTerms)
		return err
	})
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	var next, notes []string
	if writable {
		next, notes = permittedNextStatusesForActor(ws.Report.Status, roles, actor.UserID, ws.Current)
	} else {
		next = []string{}
		notes = []string{"This engagement is read-only. Reopen it to edit, generate, or transition this report."}
	}
	canExport := hasAnyPermission(roles, authz.DataExport)
	out := reportPage{
		TimeZone: actor.TimeZone, Report: ws.Report, Current: summarise(ws.Current), Versions: []versionSummary{},
		Transitions: ws.Transitions, Exam: model.Exam, ExamIssues: []string{}, ExamStem: "OSAI-OS-XXXXX-Exam-Report",
		GuideURL: OSAIGuideURL, Formats: Formats, NextStatuses: next, WorkflowNotes: notes,
		Comments:  emptyList(comments),
		Findings:  coverage,
		Cleanup:   cleanup,
		Detection: detected,
		CanEdit:   writable && hasAnyPermission(roles, authz.FindingCreate),
		CanExport: canExport,
		CanQueueGeneration: writable && canExport &&
			ws.Current.Status != "archived" && ws.Current.Status != "superseded" &&
			ws.Report.Status != "archived" && ws.Report.Status != "superseded",
		CanCreateRevision: writable && hasAnyPermission(roles, authz.ReportPublish) &&
			ws.Report.Status != "archived" && ws.Current.Status != "archived",
		CanDiscard: writable && discardable(ws.Current) && hasAnyPermission(roles, authz.FindingCreate) &&
			(len(ws.Versions) < 2 || hasAnyPermission(roles, authz.ReportPublish)),
		CanComment:           writable && hasAnyPermission(roles, authz.FindingCreate, authz.FindingApprove, authz.ReportPublish),
		CanPostClientComment: writable && hasAnyPermission(roles, authz.FindingApprove),
		CurrentTemplate:      currentTemplate,
		AvailableTemplates:   availableTemplates,
		ExpectedRevision:     or(model.EditRevision, "initial"),
	}
	if out.CanEdit && assertTemplateSwitchable(ws.Report, ws.Current) == nil {
		if undo := parseTemplateSwitchUndo(ws.Current.TemplateSwitchUndo); undo != nil && undo.AppliedEditRevision == out.ExpectedRevision {
			out.TemplateSwitchUndo = summariseTemplateSwitchUndo(ws.Current.TemplateSwitchUndo)
		}
	}
	if ws.Current.Status != "published" && ws.Current.Status != "archived" && !ws.Current.Immutable &&
		len(ws.Current.ReviewBaseline) > 0 && string(ws.Current.ReviewBaseline) != "null" {
		if base, err := parseModel(ws.Current.ReviewBaseline); err == nil {
			rd := DiffReportVersions(base, model)
			out.ReviewDiff = &rd
		}
	}
	for _, v := range ws.Versions {
		out.Versions = append(out.Versions, summarise(v))
		if v.Version == ws.Current.Version-1 {
			if prev, err := parseModel(v.Content); err == nil {
				d := DiffReportVersions(prev, model)
				out.Diff = &d
			}
		}
	}
	if model.Exam != nil {
		sections := []SectionDefinition{}
		for _, s := range model.Sections {
			d := s.Definition
			d.Content = s.Content
			sections = append(sections, d)
		}
		out.ExamIssues = OSAIReadiness(sections, model.Exam.OSID)
		if stem, err := OSAIFileStem(model.Exam.OSID); err == nil {
			out.ExamStem = stem
		}
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, out)
}

type editPage struct {
	Report           *ReportRow          `json:"report"`
	VersionID        string              `json:"versionId"`
	ExpectedRevision string              `json:"expectedRevision"`
	Editable         bool                `json:"editable"`
	Definition       *TemplateDefinition `json:"definition"`
	CustomCSS        string              `json:"customCss"`
	Cleanup          *cleanupCoverage    `json:"cleanup,omitempty"`
	Detection        *detectionCoverage  `json:"detection,omitempty"`
}

// GET /api/app/reports/reports/{id}/edit (EditReportPage)
func (h *handlers) editPageData(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	org, ws, err := h.reportEngagement(w, r, id)
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	if _, _, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, ws.Report.EngagementID); err != nil {
		writeV1Error(w, r, err)
		return
	}
	writable := false
	model, err := parseModel(ws.Current.Content)
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	var cleanup *cleanupCoverage
	var detected *detectionCoverage
	err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		e, err := h.svc.requireEngagement(ctx, org.OrganisationID, ws.Report.EngagementID)
		if err != nil {
			return err
		}
		writable = assertWritable(deref(e.Status), e.ArchivedAt) == nil
		if cleanup, err = h.svc.cleanupCoverage(ctx, org.OrganisationID, e.ID, model, ws.Current.RedactionTerms); err != nil {
			return err
		}
		detected, err = h.svc.detectionCoverage(ctx, org.OrganisationID, e.ID, model, ws.Current.RedactionTerms)
		return err
	})
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	layout := LayoutFromReport(model)
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, editPage{
		Report: ws.Report, VersionID: ws.Current.ID, ExpectedRevision: or(model.EditRevision, "initial"),
		Editable:   writable && !ws.Current.Immutable && (ws.Current.Status == "draft" || ws.Current.Status == "changes_requested"),
		Definition: &layout, CustomCSS: deref(model.Theme.CustomCSS), Cleanup: cleanup, Detection: detected,
	})
}

type templateCard struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Version      int        `json:"version"`
	ClientID     *string    `json:"clientId"`
	ClientName   *string    `json:"clientName,omitempty"`
	SupersededAt *db.Time   `json:"supersededAt"`
	Sections     []idAndTyp `json:"sections"`
}

type idAndTyp struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// GET /api/app/reports/templates (TemplatesPage)
func (h *handlers) templatesPageData(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	cards := []templateCard{}
	var canManageTemplates bool
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var targs db.Args
		tWhere := templateVisibilityWhere(actor, &targs)
		rows, err := h.d.DB.Q(ctx).Query(ctx, `select t.id::text, t.name, t.version, t.client_id::text, c.name, t.superseded_at, t.definition from report_templates t
left join clients c on c.id = t.client_id and c.organisation_id = t.organisation_id
where `+tWhere+` order by t.created_at desc, t.id desc`, targs.Values()...)
		if err != nil {
			return err
		}
		type templateListRow struct {
			ID           string
			Name         string
			Version      int
			ClientID     *string
			ClientName   *string
			SupersededAt *db.Time
			Definition   json.RawMessage
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (templateListRow, error) {
			var t templateListRow
			err := row.Scan(&t.ID, &t.Name, &t.Version, &t.ClientID, &t.ClientName, &t.SupersededAt, &t.Definition)
			return t, err
		})
		if err != nil {
			return err
		}
		for _, t := range list {
			c := templateCard{
				ID: t.ID, Name: t.Name, Version: t.Version,
				ClientID: t.ClientID, ClientName: t.ClientName,
				SupersededAt: t.SupersededAt, Sections: []idAndTyp{},
			}
			var def struct {
				Sections []idAndTyp `json:"sections"`
			}
			_ = json.Unmarshal(t.Definition, &def)
			c.Sections = emptyList(def.Sections)
			cards = append(cards, c)
		}
		if _, permErr := h.d.Checker.RequireActorPermission(ctx, actor.UserID, actor.OrganisationID, authz.TemplateManage, ""); permErr == nil {
			canManageTemplates = true
		}
		return nil
	})
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Templates          []templateCard `json:"templates"`
		CanManageTemplates bool           `json:"canManageTemplates"`
	}{cards, canManageTemplates})
}

type newTemplatePage struct {
	Clients    []optionRow                   `json:"clients"`
	Source     *TemplateRow                  `json:"source"`
	Definition json.RawMessage               `json:"definition"`
	Starters   map[string]TemplateDefinition `json:"starters"`
}

// GET /api/app/reports/templates/new?copy= (NewTemplatePage)
func (h *handlers) newTemplatePageData(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	copyID := r.URL.Query().Get("copy")
	out := newTemplatePage{Clients: []optionRow{}, Starters: Starters()}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var cargs db.Args
		cWhere := db.And("organisation_id = "+cargs.Add(actor.OrganisationID), "deleted_at is null", authz.ClientVisibility(actor, "id", &cargs))
		rows, err := h.d.DB.Q(ctx).Query(ctx, `select id::text, name from clients where `+cWhere+` order by name asc, id asc`, cargs.Values()...)
		if err != nil {
			return err
		}
		if out.Clients, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (optionRow, error) {
			var x optionRow
			return x, row.Scan(&x.ID, &x.Name)
		}); err != nil {
			return err
		}
		if copyID == "" {
			return nil
		}
		if !zodUUIDPattern.MatchString(copyID) {
			return apperr.NotFound("")
		}
		var targs db.Args
		tWhere := db.And("t.id = "+targs.Add(copyID), templateVisibilityWhere(actor, &targs))
		t, err := scanTemplate(h.d.DB.Q(ctx).QueryRow(ctx, `select `+templateColsT+` from report_templates t
left join clients c on c.id = t.client_id and c.organisation_id = t.organisation_id
where `+tWhere+` limit 1`, targs.Values()...))
		if db.IsNoRows(err) {
			return apperr.NotFound("")
		}
		out.Source = t
		return err
	})
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	out.Clients = emptyList(out.Clients)
	if out.Source != nil {
		out.Definition = out.Source.Definition
	} else {
		out.Definition, _ = json.Marshal(ProfessionalPentestTemplate())
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/app/reports/templates/{id} (TemplatePage)
func (h *handlers) templatePageData(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !zodUUIDPattern.MatchString(id) {
		writeV1Error(w, r, apperr.NotFound(""))
		return
	}
	var t *TemplateRow
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var targs db.Args
		tWhere := db.And("t.id = "+targs.Add(id), templateVisibilityWhere(actor, &targs))
		t, err = scanTemplate(h.d.DB.Q(ctx).QueryRow(ctx, `select `+templateColsT+` from report_templates t
left join clients c on c.id = t.client_id and c.organisation_id = t.organisation_id
where `+tWhere+` limit 1`, targs.Values()...))
		if db.IsNoRows(err) {
			return apperr.NotFound("")
		}
		return err
	})
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Template *TemplateRow `json:"template"`
	}{t})
}

type engagementReport struct {
	ID             string  `json:"id"`
	Title          string  `json:"title"`
	Status         string  `json:"status"`
	CurrentVersion int     `json:"currentVersion"`
	ClientVisible  bool    `json:"clientVisible"`
	CreatedAt      db.Time `json:"createdAt"`
	UpdatedAt      db.Time `json:"updatedAt"`
}

// GET /api/app/reports/engagements/{id}/reports (EngagementReportsSection)
func (h *handlers) engagementReportsData(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		writeV1Error(w, r, apperr.EngagementAccess())
		return
	}
	out := []engagementReport{}
	canCreateReport := false
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		roles, err := h.d.Checker.AssertEngagementAccess(ctx, actor.UserID, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		eng, err := h.svc.requireEngagement(ctx, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		canCreateReport = assertWritable(deref(eng.Status), eng.ArchivedAt) == nil && hasAnyPermission(roles, authz.FindingCreate)
		rows, err := h.d.DB.Q(ctx).Query(ctx, `select r.id::text, r.title, r.status::text, r.current_version,
  exists (
    select 1 from report_versions rv
    where rv.organisation_id = r.organisation_id and rv.report_id = r.id and rv.client_visible = true
  ) as client_visible,
  r.created_at, r.updated_at from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.organisation_id = $1 and r.engagement_id = $2 and e.deleted_at is null and c.deleted_at is null order by r.updated_at desc, r.id desc`, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (engagementReport, error) {
			var x engagementReport
			return x, row.Scan(&x.ID, &x.Title, &x.Status, &x.CurrentVersion, &x.ClientVisible, &x.CreatedAt, &x.UpdatedAt)
		})
		return err
	})
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Reports         []engagementReport `json:"reports"`
		CanCreateReport bool               `json:"canCreateReport"`
	}{emptyList(out), canCreateReport})
}
