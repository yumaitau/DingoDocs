package portal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
)

type handlers struct {
	d   *app.Deps
	svc *Service
}

const actionFallback = "The portal action could not be completed"

type actionResponse struct {
	OK       bool   `json:"ok"`
	Redirect string `json:"redirect,omitempty"`
	Data     any    `json:"data,omitempty"`
}

func writeOK(w http.ResponseWriter, data any) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, actionResponse{OK: true, Data: data})
}

func writeData(w http.ResponseWriter, data any) {
	w.Header().Set("Cache-Control", "private, no-store")
	httpx.WriteJSON(w, http.StatusOK, data)
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
}

func writeActionErr(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteActionError(w, r, err, actionFallback)
}

func (h *handlers) emit(ctx context.Context, evs []events.Event) { emitAll(ctx, h.d, evs) }

// requireClientActor mirrors requireClientActor in the actions file.
func (h *handlers) requireClientActor(w http.ResponseWriter, r *http.Request) (authz.Actor, error) {
	a, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		return a, err
	}
	if !a.IsClient() {
		// Answered with 422, which the refusal middleware does not record.
		authz.RecordInBandRefusal(h.svc.auditLogger(), r, a, apperr.PermissionDenied(string(authz.DataExport), "the client portal is only available to client accounts"))
		return a, apperr.Domain("Client portal access is required")
	}
	return a, nil
}

// requireClientPage is the (portal) layout + page guard for GET data: a
// non-client gets 403 (the SPA guard already redirected to /dashboard).
func (h *handlers) requireClientPage(w http.ResponseWriter, r *http.Request) (authz.Actor, error) {
	a, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		return a, err
	}
	if !a.IsClient() {
		return a, apperr.PermissionDenied(string(authz.DataExport), "the client portal is only available to client accounts")
	}
	return a, nil
}

func readForm(r *http.Request) (form, error) {
	f := form{}
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &f); err != nil {
		return nil, err
	}
	return f, nil
}

func pathUUID(r *http.Request, name string) (string, error) {
	return requireUUIDValue(name, chi.URLParam(r, name))
}

func isPortalNotFound(err error) bool {
	var e *apperr.Error
	return errors.As(err, &e) && e.Name == "PortalNotFoundError"
}

// ---- page data -------------------------------------------------------------

type listPageResponse struct {
	Query       string           `json:"query"`
	Engagements []EngagementView `json:"engagements"`
	Results     []SearchResult   `json:"results"`
	Posture     *PortalPosture   `json:"posture,omitempty"`
}

// listPage: GET /api/app/portal/engagements?q= (src/app/(portal)/portal/page.tsx).
func (h *handlers) listPage(w http.ResponseWriter, r *http.Request) {
	a, err := h.requireClientPage(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	out := listPageResponse{Query: query, Engagements: []EngagementView{}, Results: []SearchResult{}}
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		grants, err := h.svc.ListEngagements(ctx, actorOf(a))
		if err != nil {
			return err
		}
		posture, perEngagement, err := h.svc.GetPosture(ctx, actorOf(a), grants, 50)
		if err != nil {
			return err
		}
		out.Posture = posture
		for _, g := range grants {
			view := viewOf(g)
			if summary, ok := perEngagement[g.ID]; ok {
				s := summary
				view.FindingSummary = &s
			}
			out.Engagements = append(out.Engagements, view)
		}
		if len([]rune(query)) >= 2 {
			out.Results, err = h.svc.ClientSearch(ctx, actorOf(a), query)
		}
		return err
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeData(w, out)
}

// exportPosture: GET /api/portal/posture/export (CSV board summary across the
// contact's shared engagements).
func (h *handlers) exportPosture(w http.ResponseWriter, r *http.Request) {
	a, err := h.requireClientActor(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	var csvText string
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		grants, err := h.svc.ListEngagements(ctx, actorOf(a))
		if err != nil {
			return err
		}
		posture, perEngagement, err := h.svc.GetPosture(ctx, actorOf(a), grants, 0)
		if err != nil {
			return err
		}
		views := make([]EngagementView, 0, len(grants))
		for _, g := range grants {
			view := viewOf(g)
			if summary, ok := perEngagement[g.ID]; ok {
				s := summary
				view.FindingSummary = &s
			}
			views = append(views, view)
		}
		csvText = PostureToCSV(posture, views)
		return h.d.Audit.Record(ctx, audit.MetaFrom(r), audit.Event{
			OrganisationID: a.OrganisationID,
			ActorID:        a.UserID,
			Action:         "portal.posture.exported",
			TargetType:     "portal_posture",
			Metadata:       map[string]any{"sharedEngagements": len(grants)},
		})
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="security-posture-summary.csv"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(csvText)))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, csvText)
}

// engagementPage: GET /api/app/portal/engagements/{id}.
func (h *handlers) engagementPage(w http.ResponseWriter, r *http.Request) {
	a, err := h.requireClientPage(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		writeErr(w, r, authz.PortalNotFound())
		return
	}
	var data *EngagementData
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		data, err = h.svc.GetEngagement(ctx, actorOf(a), id)
		return err
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeData(w, data)
}

type device struct {
	ID        string  `json:"id"`
	UserAgent *string `json:"userAgent"`
	IPAddress *string `json:"ipAddress"`
	CreatedAt db.Time `json:"createdAt"`
	UpdatedAt db.Time `json:"updatedAt"`
	ExpiresAt db.Time `json:"expiresAt"`
}

type passkeySummary struct {
	ID         string  `json:"id"`
	Name       *string `json:"name"`
	DeviceType *string `json:"deviceType"`
	BackedUp   bool    `json:"backedUp"`
	CreatedAt  db.Time `json:"createdAt"`
}

// securityPage: GET /api/app/portal/security (listUserDevices + user passkeys).
func (h *handlers) securityPage(w http.ResponseWriter, r *http.Request) {
	a, err := h.requireClientPage(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	// sessions: no RLS (Better Auth table), system path.
	rows, err := h.d.DB.System().Query(r.Context(), `select id, user_agent, ip_address, created_at, updated_at, expires_at
from sessions where user_id = $1 and impersonated_by is null and expires_at > now() and absolute_expires_at > now() order by updated_at desc, id desc`, a.UserID)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	defer rows.Close()
	devices := []device{}
	for rows.Next() {
		var dv device
		if err := rows.Scan(&dv.ID, &dv.UserAgent, &dv.IPAddress, &dv.CreatedAt, &dv.UpdatedAt, &dv.ExpiresAt); err != nil {
			writeErr(w, r, err)
			return
		}
		devices = append(devices, dv)
	}
	if err := rows.Err(); err != nil {
		writeErr(w, r, err)
		return
	}
	pkRows, err := h.d.DB.System().Query(r.Context(), `select id::text, name, device_type, backed_up, created_at
from passkeys where user_id = $1 order by created_at desc, id desc`, a.UserID)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	defer pkRows.Close()
	passkeys := []passkeySummary{}
	for pkRows.Next() {
		var pk passkeySummary
		if err := pkRows.Scan(&pk.ID, &pk.Name, &pk.DeviceType, &pk.BackedUp, &pk.CreatedAt); err != nil {
			writeErr(w, r, err)
			return
		}
		passkeys = append(passkeys, pk)
	}
	if err := pkRows.Err(); err != nil {
		writeErr(w, r, err)
		return
	}
	writeData(w, map[string]any{"devices": devices, "passkeys": passkeys, "currentSessionId": a.SessionID})
}

// revokeOwnSession mirrors revokeOwnSessionAction (src/server/actions/security.ts,
// auth-core) for the portal security page. TODO(auth-core): share at integration.
func (h *handlers) revokeOwnSession(w http.ResponseWriter, r *http.Request) {
	a, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	sessionID, err := f.uuid("sessionId")
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	// sessions/audit_events: no RLS, system path.
	err = h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
		var revoked string
		err := h.d.DB.Q(ctx).QueryRow(ctx, `delete from sessions where id = $1 and user_id = $2 and impersonated_by is null returning id`, sessionID, a.UserID).Scan(&revoked)
		if db.IsNoRows(err) {
			return apperr.Domain("Session was not found")
		}
		if err != nil {
			return err
		}
		return h.svc.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "authentication.session.revoked",
			TargetType: "session", TargetID: revoked, Metadata: map[string]any{"initiatedBy": "user"},
		})
	})
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	writeOK(w, nil)
}

// ---- client actions ----------------------------------------------------------

// clientAction runs the common shape: client actor, engagement path id,
// form body, then fn inside the tenant scope; events are emitted after commit.
func (h *handlers) clientAction(w http.ResponseWriter, r *http.Request, fn func(ctx context.Context, a authz.Actor, engagementID string, f form) ([]events.Event, error)) {
	a, err := h.requireClientActor(w, r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	engagementID, err := pathUUID(r, "id")
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	var evs []events.Event
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		evs, err = fn(ctx, a, engagementID, f)
		return err
	})
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	h.emit(r.Context(), evs)
	writeOK(w, nil)
}

// addComment: addPortalCommentAction(engagementId, targetType, targetId, formData).
func (h *handlers) addComment(w http.ResponseWriter, r *http.Request) {
	h.clientAction(w, r, func(ctx context.Context, a authz.Actor, engagementID string, f form) ([]events.Event, error) {
		targetType, err := f.enum("targetType", []string{"finding", "report"})
		if err != nil {
			return nil, err
		}
		parentID := ""
		if raw, ok := f.str("parentId"); ok && strings.TrimSpace(raw) != "" {
			if parentID, err = requireUUIDValue("parentId", raw); err != nil {
				return nil, err
			}
		}
		targetID, err := f.uuid("targetId")
		if err != nil {
			return nil, err
		}
		body, err := f.text("body", 5_000)
		if err != nil {
			return nil, err
		}
		_, evs, err := h.svc.AddComment(ctx, actorOf(a), CommentInput{TargetType: targetType, TargetID: targetID, Body: body, ParentID: parentID, ExpectedEngagementID: engagementID})
		return evs, err
	})
}

func (h *handlers) editComment(w http.ResponseWriter, r *http.Request) {
	h.changeComment(w, r, func(a authz.Actor, f form) (*string, error) {
		limit := 20_000
		if a.IsClient() {
			limit = 5_000
		}
		body, err := f.text("body", limit)
		return &body, err
	})
}

func (h *handlers) removeComment(w http.ResponseWriter, r *http.Request) {
	h.changeComment(w, r, func(authz.Actor, form) (*string, error) { return nil, nil })
}

func (h *handlers) changeComment(w http.ResponseWriter, r *http.Request, read func(a authz.Actor, f form) (*string, error)) {
	a, err := h.d.Auth.OrganisationContext(w, r)
	if err == nil && !a.IsClient() {
		a, err = h.d.Auth.InternalContext(w, r)
	}
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	id, err := pathUUID(r, "id")
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	body, err := read(a, f)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	if err := h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		return h.svc.ChangeComment(ctx, a, id, body)
	}); err != nil {
		writeActionErr(w, r, err)
		return
	}
	writeOK(w, nil)
}

// submitRemediation: submitRemediationAction(engagementId, findingId, formData).
func (h *handlers) submitRemediation(w http.ResponseWriter, r *http.Request) {
	h.clientAction(w, r, func(ctx context.Context, a authz.Actor, engagementID string, f form) ([]events.Event, error) {
		findingID, err := f.uuid("findingId")
		if err != nil {
			return nil, err
		}
		status, err := f.enum("status", RemediationStatuses)
		if err != nil {
			return nil, err
		}
		owner, err := f.optionalText("owner", 200)
		if err != nil {
			return nil, err
		}
		note, err := f.optionalText("note", 5_000)
		if err != nil {
			return nil, err
		}
		_, evs, err := h.svc.SubmitRemediation(ctx, actorOf(a), RemediationInput{FindingID: findingID, Status: status, Owner: owner, Note: note, ExpectedEngagementID: engagementID})
		return evs, err
	})
}

// requestRetest: requestRetestAction(engagementId, findingId, formData).
func (h *handlers) requestRetest(w http.ResponseWriter, r *http.Request) {
	h.clientAction(w, r, func(ctx context.Context, a authz.Actor, engagementID string, f form) ([]events.Event, error) {
		findingID, err := f.uuid("findingId")
		if err != nil {
			return nil, err
		}
		note, err := f.optionalText("note", 5_000)
		if err != nil {
			return nil, err
		}
		_, evs, err := h.svc.requestRetest(ctx, actorOf(a), engagementID, findingID, note)
		return evs, err
	})
}

// approveReport: approvePortalReportAction(engagementId, reportId, versionId, revision).
func (h *handlers) approveReport(w http.ResponseWriter, r *http.Request) {
	h.clientAction(w, r, func(ctx context.Context, a authz.Actor, engagementID string, f form) ([]events.Event, error) {
		reportID, err := f.uuid("reportId")
		if err != nil {
			return nil, err
		}
		versionID, err := f.uuid("versionId")
		if err != nil {
			return nil, err
		}
		revision, ok := f.str("revision")
		if !ok {
			return nil, invalidType("revision")
		}
		if _, err := checkText("revision", revision, 1, 100); err != nil {
			return nil, err
		}
		_, err = h.svc.ApproveReport(ctx, actorOf(a), reportID, ApproveExpected{EngagementID: engagementID, VersionID: versionID, Revision: revision})
		return nil, err
	})
}

// requirePortalFinding verifies writable portal access to engagementID and
// that findingID is a published, client-visible finding belonging to it,
// returning the finding's current status.
func (h *handlers) requirePortalFinding(ctx context.Context, a authz.Actor, engagementID, findingID string) (string, error) {
	pa := actorOf(a)
	if _, err := h.svc.requireWritablePortalEngagement(ctx, pa, engagementID); err != nil {
		return "", err
	}
	var status string
	err := h.d.DB.Q(ctx).QueryRow(ctx, `select status::text from findings
where id = $1 and organisation_id = $2 and engagement_id = $3 and client_visible = true
  and published_at is not null and status::text = any($4) and deleted_at is null`,
		findingID, pa.OrganisationID, engagementID, visibleFindingStatuses).Scan(&status)
	if db.IsNoRows(err) {
		return "", apperr.Domain("The requested portal resource was not found")
	}
	if err != nil {
		return "", err
	}
	return status, nil
}

var jiraNotConnectedPattern = regexp.MustCompile(`(?i)not (connected|configured)`)

// pushToJira: pushFindingToJiraAction(engagementId, findingId). Returns
// data "Jira is not connected" when Jira is not configured (the TS return value).
func (h *handlers) pushToJira(w http.ResponseWriter, r *http.Request) {
	a, err := h.requireClientActor(w, r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	engagementID, err := pathUUID(r, "id")
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	findingID, err := f.uuid("findingId")
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	pa := actorOf(a)
	var cfg jiraConfig
	var finding jiraFinding
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		if _, err := h.requirePortalFinding(ctx, a, engagementID, findingID); err != nil {
			return err
		}
		cfg, finding, err = h.svc.loadJira(ctx, pa, findingID)
		return err
	})
	if err != nil {
		if jiraNotConnectedPattern.MatchString(err.Error()) {
			writeOK(w, "Jira is not connected")
			return
		}
		writeActionErr(w, r, err)
		return
	}
	// Outbound I/O stays outside the tenant transaction.
	key, _, err := createJiraIssue(r.Context(), cfg, finding)
	if err == nil {
		err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
			return h.svc.recordJiraIssue(ctx, pa, finding, key)
		})
	}
	if err != nil {
		if jiraNotConnectedPattern.MatchString(err.Error()) {
			writeOK(w, "Jira is not connected")
			return
		}
		writeActionErr(w, r, err)
		return
	}
	writeOK(w, nil)
}

// serverActionBodyLimit mirrors next.config.ts serverActions.bodySizeLimit.
const serverActionBodyLimit = 16 << 20

// uploadEvidence: uploadRemediationEvidenceAction(engagementId, findingId,
// formData) as multipart/form-data with fields findingId and file.
func (h *handlers) uploadEvidence(w http.ResponseWriter, r *http.Request) {
	a, err := h.requireClientActor(w, r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	engagementID, err := pathUUID(r, "id")
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	// Verify a writable portal grant on engagementID before buffering up to
	// 16 MiB of multipart upload data.
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		_, err := h.svc.requireWritablePortalEngagement(ctx, actorOf(a), engagementID)
		return err
	})
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	type evidenceRateLimiter interface {
		ConsumeUploadRateLimit(organisationID, actorKey string, count int) (allowed bool, retryAfter int, err error)
	}
	rateActorKey := "user:" + a.UserID
	if limiter, ok := h.d.Services.Evidence().(evidenceRateLimiter); ok {
		allowed, retryAfter, err := limiter.ConsumeUploadRateLimit(a.OrganisationID, rateActorKey, 1)
		if err != nil {
			writeActionErr(w, r, err)
			return
		}
		if !allowed {
			writeActionErr(w, r, apperr.TooManyRequests("upload_rate_limited", "Too many evidence uploads. Please wait before uploading more files.", retryAfter))
			return
		}
	}
	if r.ContentLength > serverActionBodyLimit {
		writeActionErr(w, r, apperr.PayloadTooLarge(serverActionBodyLimit))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, serverActionBodyLimit)
	// The body must be read to reach the bound findingId; only the size
	// limit fails here (Next rejected oversized action bodies up front). A
	// malformed body is reported as a missing file AFTER the grant/finding
	// checks, in the order uploadRemediationEvidenceAction validated.
	parseErr := r.ParseMultipartForm(serverActionBodyLimit)
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	var tooLarge *http.MaxBytesError
	if errors.As(parseErr, &tooLarge) {
		writeActionErr(w, r, apperr.PayloadTooLarge(serverActionBodyLimit))
		return
	}
	findingID, err := requireUUIDValue("findingId", r.FormValue("findingId"))
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		status, err := h.requirePortalFinding(ctx, a, engagementID, findingID)
		if err != nil {
			return err
		}
		if status == "closed" || status == "resolved" {
			return apperr.Domain("Remediation evidence cannot be uploaded for a " + status + " finding")
		}
		return nil
	})
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	// z.instanceof(File).parse(formData.get("file")) under zod 4: a
	// missing field is null, a text field is a string.
	notFile := func(received string) error {
		return apperr.Validation(apperr.Issue{Code: "invalid_type", Expected: "File", Path: []any{}, Message: "Invalid input: expected File, received " + received})
	}
	if parseErr != nil {
		writeActionErr(w, r, notFile("null"))
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		received := "null"
		if r.MultipartForm != nil && len(r.MultipartForm.Value["file"]) > 0 {
			received = "string"
		}
		writeActionErr(w, r, notFile(received))
		return
	}
	defer file.Close()
	evidence := h.d.Services.Evidence()
	if evidence == nil {
		// Defensive: findings installs the Evidence port at startup.
		writeActionErr(w, r, apperr.ServerFault("Evidence service is not available"))
		return
	}
	actor, err := evidence.ScopedActor(r.Context(), a.OrganisationID, a.UserID, []authz.Role{authz.Role(a.Role)})
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	mediaType := header.Header.Get("Content-Type")
	if mediaType == "" {
		mediaType = "application/octet-stream"
	}
	type evidenceUploader interface {
		UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
			onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error)
	}
	uploadIn := app.EvidenceUpload{
		EngagementID: engagementID, Filename: header.Filename, MediaType: mediaType,
		Body: io.Reader(file), Size: header.Size, Classification: "client_visible",
	}
	var identifier string
	linkFinding := func(ctx context.Context, row app.EvidenceRecord) error {
		q := h.d.DB.Q(ctx)
		var status string
		err := q.QueryRow(ctx, `select identifier, status::text from findings
where id = $1 and organisation_id = $2 and engagement_id = $3 and client_visible = true
  and published_at is not null and status::text = any($4) and deleted_at is null limit 1 for share`,
			findingID, a.OrganisationID, engagementID, visibleFindingStatuses).Scan(&identifier, &status)
		if db.IsNoRows(err) {
			return apperr.Domain("The requested portal resource was not found")
		}
		if err != nil {
			return err
		}
		if status == "closed" || status == "resolved" {
			return apperr.Domain("Remediation evidence cannot be uploaded for a " + status + " finding")
		}
		_, err = q.Exec(ctx, `insert into evidence_findings (organisation_id, evidence_id, finding_id) values ($1, $2, $3) on conflict do nothing`,
			a.OrganisationID, row.ID, findingID)
		return err
	}
	var uploaded app.EvidenceRecord
	if up, ok := evidence.(evidenceUploader); ok {
		uploaded, err = up.UploadWith(r.Context(), actor, uploadIn, linkFinding)
	} else {
		uploaded, err = evidence.Upload(r.Context(), actor, uploadIn)
		if err == nil {
			err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
				return h.d.DB.Tx(ctx, func(ctx context.Context) error {
					return linkFinding(ctx, uploaded)
				})
			})
		}
	}
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	// The file name stays out of the title: it travels to chat channels.
	h.emit(r.Context(), []events.Event{{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "remediation.evidence_uploaded",
		Title: "Remediation evidence for " + identifier, EngagementID: engagementID,
		ActionURL: "/engagements/" + engagementID + "?view=findings&finding=" + findingID,
		Payload:   map[string]any{"findingId": findingID, "identifier": identifier, "evidenceId": uploaded.ID},
	}})
	writeOK(w, nil)
}

// ---- internal (workspace) ----------------------------------------------------

// internalEngagement mirrors the engagement page guard (organisation context
// + client redirect + getEngagementWorkspace's assertEngagementAccess).
func (h *handlers) internalEngagement(w http.ResponseWriter, r *http.Request) (authz.Actor, string, error) {
	a, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		return a, "", err
	}
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		return a, "", apperr.EngagementAccess()
	}
	return a, id, h.d.Checker.AssertActorEngagementAccess(r.Context(), a, id)
}

func (h *handlers) retestsSection(w http.ResponseWriter, r *http.Request) {
	a, id, err := h.internalEngagement(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	var out *EngagementRetests
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		out, err = h.svc.GetEngagementRetestsForActor(ctx, a, id)
		return err
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeData(w, out)
}

func (h *handlers) administrationSection(w http.ResponseWriter, r *http.Request) {
	a, id, err := h.internalEngagement(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	var out *Administration
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		out, err = h.svc.GetAdministrationForActor(ctx, a, id)
		return err
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	writeData(w, out)
}

// internalRetestAction: the four FormData-only retest actions. engagementId
// is validated first (it only selected the page to refresh in TS).
func (h *handlers) internalRetestAction(w http.ResponseWriter, r *http.Request, fn func(ctx context.Context, a authz.Actor, f form) ([]events.Event, error)) {
	a, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	if _, err := f.uuid("engagementId"); err != nil {
		writeActionErr(w, r, err)
		return
	}
	var evs []events.Event
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		evs, err = fn(ctx, a, f)
		return err
	})
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	h.emit(r.Context(), evs)
	writeOK(w, nil)
}

func (h *handlers) scheduleRetest(w http.ResponseWriter, r *http.Request) {
	h.internalRetestAction(w, r, func(ctx context.Context, a authz.Actor, f form) ([]events.Event, error) {
		scheduledFor, ok := f.str("scheduledFor")
		if !ok {
			return nil, invalidType("scheduledFor")
		}
		attemptID, err := f.uuid("attemptId")
		if err != nil {
			return nil, err
		}
		assignedTo, err := f.uuid("assignedTo")
		if err != nil {
			return nil, err
		}
		at, err := ParseDateTimeInTimeZone(scheduledFor, a.TimeZone)
		if err != nil {
			return nil, err
		}
		_, evs, err := h.svc.ScheduleRetest(ctx, actorOf(a), ScheduleInput{AttemptID: attemptID, AssignedTo: assignedTo, ScheduledFor: at})
		return evs, err
	})
}

func (h *handlers) addRetestNote(w http.ResponseWriter, r *http.Request) {
	h.internalRetestAction(w, r, func(ctx context.Context, a authz.Actor, f form) ([]events.Event, error) {
		attemptID, err := f.uuid("attemptId")
		if err != nil {
			return nil, err
		}
		body, err := f.text("body", 5_000)
		if err != nil {
			return nil, err
		}
		visibility, err := f.enum("visibility", []string{"internal", "client"})
		if err != nil {
			return nil, err
		}
		_, err = h.svc.AddRetestNote(ctx, actorOf(a), attemptID, body, visibility)
		return nil, err
	})
}

func (h *handlers) attachRetestEvidence(w http.ResponseWriter, r *http.Request) {
	h.internalRetestAction(w, r, func(ctx context.Context, a authz.Actor, f form) ([]events.Event, error) {
		attemptID, err := f.uuid("attemptId")
		if err != nil {
			return nil, err
		}
		evidenceID, err := f.uuid("evidenceId")
		if err != nil {
			return nil, err
		}
		return nil, h.svc.AttachRetestEvidence(ctx, actorOf(a), attemptID, evidenceID)
	})
}

func (h *handlers) cancelRetest(w http.ResponseWriter, r *http.Request) {
	h.internalRetestAction(w, r, func(ctx context.Context, a authz.Actor, f form) ([]events.Event, error) {
		return h.cancelRetestForm(ctx, a, "", f)
	})
}

func (h *handlers) cancelOwnRetest(w http.ResponseWriter, r *http.Request) {
	h.clientAction(w, r, h.cancelRetestForm)
}

func (h *handlers) cancelRetestForm(ctx context.Context, a authz.Actor, engagementID string, f form) ([]events.Event, error) {
	attemptID, err := f.uuid("attemptId")
	if err != nil {
		return nil, err
	}
	reason, err := f.optionalText("reason", 5_000)
	if err != nil {
		return nil, err
	}
	return h.svc.CancelRetest(ctx, a, engagementID, attemptID, reason)
}

func (h *handlers) completeRetest(w http.ResponseWriter, r *http.Request) {
	a, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	if _, err := f.uuid("engagementId"); err != nil {
		writeActionErr(w, r, err)
		return
	}
	attemptID, err := f.uuid("attemptId")
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	outcome, err := f.enum("outcome", RetestOutcomes)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	notes, err := f.optionalText("notes", 5_000)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	summary, err := f.text("comparison", 5_000)
	if err != nil {
		writeActionErr(w, r, err)
		return
	}
	// Completion commits (and its event is emitted) before the report
	// revision runs, exactly like completeRetest; a revision failure is
	// reported but does not undo the completion.
	if _, _, err := h.svc.CompleteRetestFlow(r.Context(), a, CompleteInput{AttemptID: attemptID, Outcome: outcome, Notes: notes,
		Comparison: map[string]any{"summary": summary}}); err != nil {
		writeActionErr(w, r, err)
		return
	}
	writeOK(w, nil)
}

// adminAction: grant/revoke/visibility actions guarded by requirePermission.
// It reports whether the change was committed.
func (h *handlers) adminAction(w http.ResponseWriter, r *http.Request, permission authz.Permission, fn func(ctx context.Context, a authz.Actor, engagementID string, f form) error) bool {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		writeActionErr(w, r, err)
		return false
	}
	engagementID, err := requireUUIDValue("engagementId", chi.URLParam(r, "id"))
	if err != nil {
		writeActionErr(w, r, err)
		return false
	}
	a, _, err := h.d.Auth.RequirePermission(w, r, permission, engagementID)
	if err != nil {
		writeActionErr(w, r, err)
		return false
	}
	f, err := readForm(r)
	if err != nil {
		writeActionErr(w, r, err)
		return false
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		return fn(ctx, a, engagementID, f)
	})
	if err != nil {
		writeActionErr(w, r, err)
		return false
	}
	writeOK(w, nil)
	return true
}

func (h *handlers) grantAccess(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, authz.ClientManage, func(ctx context.Context, a authz.Actor, engagementID string, f form) error {
		contactID, err := f.uuid("contactId")
		if err != nil {
			return err
		}
		level, err := f.enum("accessLevel", []string{"standard", "administrator", "read_only"})
		if err != nil {
			return err
		}
		_, err = h.svc.GrantAccess(ctx, actorOf(a), engagementID, contactID, level)
		return err
	})
}

func (h *handlers) revokeAccess(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, authz.ClientManage, func(ctx context.Context, a authz.Actor, engagementID string, f form) error {
		grantID, err := f.uuid("grantId")
		if err != nil {
			return err
		}
		_, err = h.svc.RevokeAccess(ctx, actorOf(a), engagementID, grantID)
		return err
	})
}

func visibleFlag(f form) bool {
	v, _ := f.str("visible")
	return v == "true"
}

func (h *handlers) setFindingVisibility(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, authz.FindingApprove, func(ctx context.Context, a authz.Actor, engagementID string, f form) error {
		findingID, err := f.uuid("findingId")
		if err != nil {
			return err
		}
		return h.svc.SetFindingVisibility(ctx, actorOf(a), engagementID, findingID, visibleFlag(f))
	})
}

func (h *handlers) setReportVisibility(w http.ResponseWriter, r *http.Request) {
	var evs []events.Event
	committed := h.adminAction(w, r, authz.FindingApprove, func(ctx context.Context, a authz.Actor, engagementID string, f form) error {
		versionID, err := f.uuid("reportVersionId")
		if err != nil {
			return err
		}
		evs, err = h.svc.SetReportVisibility(ctx, actorOf(a), engagementID, versionID, visibleFlag(f))
		return err
	})
	if committed {
		emitAll(r.Context(), h.d, evs)
	}
}

// ---- /api/portal/* -----------------------------------------------------------

func writePortalNotFound(w http.ResponseWriter, message string) {
	w.Header().Set("Cache-Control", "private, no-store")
	httpx.WriteJSON(w, http.StatusNotFound, map[string]string{"error": message})
}

func (h *handlers) exportHeaders(w http.ResponseWriter, contentType, filename string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

// exportFindings: GET /api/portal/engagements/{id}/findings/export?format=csv|xlsx.
func (h *handlers) exportFindings(w http.ResponseWriter, r *http.Request) {
	a, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if !a.IsClient() {
		writePortalNotFound(w, "Engagement was not found")
		return
	}
	engagementID, err := pathUUID(r, "id")
	if err != nil {
		writeErr(w, r, err)
		return
	}
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "xlsx" {
		writeErr(w, r, formatError(r, []string{"csv", "xlsx"}))
		return
	}
	var portal *EngagementData
	err = h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var loadErr error
		portal, loadErr = h.svc.GetEngagement(ctx, actorOf(a), engagementID)
		if loadErr != nil {
			return loadErr
		}
		return h.svc.auditLogger().Record(ctx, audit.MetaFrom(r), audit.Event{
			OrganisationID: a.OrganisationID,
			ActorID:        a.UserID,
			Action:         "portal.findings.exported",
			TargetType:     "engagement",
			TargetID:       engagementID,
			Metadata: map[string]any{
				"format":       format,
				"findingCount": len(portal.Findings),
			},
		})
	})
	if isPortalNotFound(err) {
		writePortalNotFound(w, "Engagement was not found")
		return
	}
	if err != nil {
		writeErr(w, r, err)
		return
	}
	latest := LatestRemediation(portal.RemediationUpdates)
	rows := make([]SheetRow, 0, len(portal.Findings))
	for _, f := range portal.Findings {
		row := SheetRow{Identifier: f.Identifier, Title: f.Title, Severity: f.Severity, Status: f.Status, AffectedAssets: f.AffectedAssets}
		if f.ClientOwner != nil {
			row.ClientOwner = *f.ClientOwner
		}
		if f.DueAt != nil {
			row.DueAt = db.JSTime(f.DueAt.Time)
		}
		if f.RetestStatus != nil {
			row.RetestStatus = *f.RetestStatus
		}
		latestStatus, hasUpdate := latest[f.ID]
		row.RemediationStatus = EffectiveRemediationStatus(f.Status, latestStatus, hasUpdate)
		rows = append(rows, row)
	}
	if format == "csv" {
		csv := FindingsToCSV(rows)
		h.exportHeaders(w, "text/csv; charset=utf-8", "portal-findings-"+engagementID+".csv")
		w.Header().Set("Content-Length", strconv.Itoa(len(csv)))
		_, _ = io.WriteString(w, csv)
		return
	}
	xlsx := FindingsToXLSX(rows)
	h.exportHeaders(w, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "portal-findings-"+engagementID+".xlsx")
	w.Header().Set("Content-Length", strconv.Itoa(len(xlsx)))
	_, _ = w.Write(xlsx)
}

// formatError mirrors the zod enum failure on searchParams.get("format").
func formatError(r *http.Request, allowed []string) error {
	f := form{}
	if r.URL.Query().Has("format") {
		f["format"] = r.URL.Query().Get("format")
	}
	_, err := f.enum("format", allowed)
	var e *apperr.Error
	if errors.As(err, &e) {
		if issues, ok := e.Details.([]apperr.Issue); ok {
			for i := range issues {
				issues[i].Path = []any{}
			}
		}
	}
	return err
}

var unsafeNameChars = regexp.MustCompile(`[^a-z0-9]+`)
var edgeDashes = regexp.MustCompile(`^-+|-+$`)

// SafeName mirrors safeName in the report export route.
func SafeName(value string) string {
	s := strings.ToLower(strings.TrimSpace(value))
	s = unsafeNameChars.ReplaceAllString(s, "-")
	s = edgeDashes.ReplaceAllString(s, "")
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	if s == "" {
		return "report"
	}
	return s
}

var reportMediaTypes = map[string]string{
	"pdf":  "application/pdf",
	"docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"html": "text/html; charset=utf-8",
}

func (h *handlers) loadPortalReport(w http.ResponseWriter, r *http.Request, a authz.Actor, versionID string) (ReportVersion, bool) {
	var report ReportVersion
	err := h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		report, err = h.svc.GetReportVersion(ctx, actorOf(a), versionID)
		return err
	})
	if isPortalNotFound(err) {
		writePortalNotFound(w, "Report was not found")
		return report, false
	}
	if err != nil {
		writeErr(w, r, err)
		return report, false
	}
	return report, true
}

func (h *handlers) render(r *http.Request, a authz.Actor, report ReportVersion, format string) ([]byte, error) {
	reports := h.d.Services.Reports()
	if reports == nil {
		// Defensive: reports installs the Reports port at startup.
		return nil, apperr.ServerFault("Report rendering is not available")
	}
	body, _, err := reports.RenderClientVersion(r.Context(), a.OrganisationID, report.Content, format)
	return body, err
}

// exportReport: GET /api/portal/reports/{versionId}/export?format=pdf|docx.
func (h *handlers) exportReport(w http.ResponseWriter, r *http.Request) {
	a, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if !a.IsClient() {
		writePortalNotFound(w, "Report was not found")
		return
	}
	versionID, err := pathUUID(r, "versionId")
	if err != nil {
		writeErr(w, r, err)
		return
	}
	format := r.URL.Query().Get("format")
	if format != "pdf" && format != "docx" {
		writeErr(w, r, formatError(r, []string{"pdf", "docx"}))
		return
	}
	report, ok := h.loadPortalReport(w, r, a, versionID)
	if !ok {
		return
	}
	body, err := h.render(r, a, report, format)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if err := h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		return h.svc.auditLogger().Record(ctx, audit.MetaFrom(r), audit.Event{
			OrganisationID: a.OrganisationID,
			ActorID:        a.UserID,
			Action:         "portal.report.downloaded",
			TargetType:     "report",
			TargetID:       report.ReportID,
			Metadata: map[string]any{
				"reportVersionId": report.VersionID,
				"version":         report.Version,
				"engagementId":    report.EngagementID,
				"format":          format,
			},
		})
	}); err != nil {
		writeErr(w, r, err)
		return
	}
	sum := sha256.Sum256(body)
	h.exportHeaders(w, reportMediaTypes[format], SafeName(report.Title)+"-v"+itoa(report.Version)+"."+format)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("X-Content-Sha256", hex.EncodeToString(sum[:]))
	_, _ = w.Write(body)
}

// previewReport: GET /api/portal/reports/{versionId}/preview (sandboxed HTML).
func (h *handlers) previewReport(w http.ResponseWriter, r *http.Request) {
	a, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if !a.IsClient() {
		writePortalNotFound(w, "Report was not found")
		return
	}
	versionID, err := pathUUID(r, "versionId")
	if err != nil {
		writeErr(w, r, err)
		return
	}
	report, ok := h.loadPortalReport(w, r, a, versionID)
	if !ok {
		return
	}
	body, err := h.render(r, a, report, "html")
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if err := h.d.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		return h.svc.auditLogger().Record(ctx, audit.MetaFrom(r), audit.Event{
			OrganisationID: a.OrganisationID,
			ActorID:        a.UserID,
			Action:         "portal.report.previewed",
			TargetType:     "report",
			TargetID:       report.ReportID,
			Metadata: map[string]any{
				"reportVersionId": report.VersionID,
				"version":         report.Version,
				"engagementId":    report.EngagementID,
				"format":          "html",
			},
		})
	}); err != nil {
		writeErr(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	// Content-Security-Policy is NOT set here: the route handler's own CSP
	// lost to next.config.ts headers() in TS, so the browser received
	// httpx.CSPReportPreview (with frame-ancestors 'none'), which the global
	// SecurityHeaders middleware already set for this path.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

func itoa(n int) string { return strconv.Itoa(n) }
