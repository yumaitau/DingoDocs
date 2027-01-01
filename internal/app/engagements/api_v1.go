package engagements

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Ports of src/app/api/v1/{clients,engagements,tasks}/** route handlers.

type dataResponse struct {
	Data      any `json:"data"`
	RequestID any `json:"requestId"`
}

type pagination struct {
	Page     int `json:"page"`
	PageSize int `json:"pageSize"`
	Total    int `json:"total"`
}

type pageResponse struct {
	Data       any        `json:"data"`
	Pagination pagination `json:"pagination"`
	RequestID  any        `json:"requestId"`
}

// query mirrors Object.fromEntries(new URL(request.url).searchParams):
// the last value of a repeated key wins.
func queryInput(u *url.URL) input {
	m := map[string]any{}
	for key, values := range u.Query() {
		if len(values) > 0 {
			m[key] = values[len(values)-1]
		}
	}
	return input{m: m}
}

const maxSafeInt = 9007199254740991 // Number.MAX_SAFE_INTEGER

// coerceInt mirrors z.coerce.number().int().min(min).max(max).default(def).
func (val *v) coerceInt(in input, key string, def, min, max int) int {
	raw, ok := in.get(key)
	if !ok {
		return def
	}
	path := []any{key}
	n := jsNumber(jsString(raw))
	switch {
	case math.IsNaN(n):
		val.add(path, "invalid_type", "Invalid input: expected number, received NaN")
		return def
	case math.IsInf(n, 0) || n != math.Trunc(n):
		val.add(path, "invalid_type", "Invalid input: expected int, received number")
		return def
	case n > maxSafeInt:
		val.add(path, "too_big", "Too big: expected int to be <=9007199254740991")
		return def
	case n < -maxSafeInt:
		val.add(path, "too_small", "Too small: expected int to be >=-9007199254740991")
		return def
	case n < float64(min):
		val.add(path, "too_small", "Too small: expected number to be >="+strconv.Itoa(min))
		return def
	case max > 0 && n > float64(max):
		val.add(path, "too_big", "Too big: expected number to be <="+strconv.Itoa(max))
		return def
	}
	return int(n)
}

// enumDefault mirrors z.enum(values).default(def).
func (val *v) enumDefault(in input, key string, values []string, def string) string {
	if _, ok := in.get(key); !ok {
		return def
	}
	if s := val.str(in, key, strSpec{enum: values}); s != nil {
		return *s
	}
	return def
}

func orderSQL(order string) string {
	if order == "asc" {
		return "asc"
	}
	return "desc"
}

func safeOffset(page, pageSize int) int64 {
	if page <= 1 || pageSize <= 0 {
		return 0
	}
	if int64(page-1) > math.MaxInt64/int64(pageSize) {
		return math.MaxInt64
	}
	return int64(page-1) * int64(pageSize)
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func escapeLike(s string) string { return likeEscaper.Replace(s) }

func (h *handlers) v1Error(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
}

func (h *handlers) v1Write(w http.ResponseWriter, status int, v any) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, status, v)
}

// ---- GET /api/v1/clients -------------------------------------------------

func (h *handlers) listClientsV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "clients:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	in := queryInput(r.URL)
	var val v
	page := val.coerceInt(in, "page", 1, 1, 0)
	pageSize := val.coerceInt(in, "pageSize", 25, 1, 100)
	q := val.str(in, "q", strSpec{trim: true, max: 100, optional: true})
	sort := val.enumDefault(in, "sort", []string{"name", "createdAt"}, "name")
	order := val.enumDefault(in, "order", []string{"asc", "desc"}, "asc")
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var args db.Args
	conds := []string{"c.organisation_id = " + args.Add(actor.OrganisationID), "c.deleted_at is null"}
	if q != nil && *q != "" {
		conds = append(conds, "c.name ilike "+args.Add("%"+escapeLike(*q)+"%")+` escape '\'`)
	}
	conds = append(conds, authz.ClientVisibility(actor, "c.id", &args))
	where := db.And(conds...)
	column := "c.name"
	if sort == "createdAt" {
		column = "c.created_at"
	}
	var data []Client
	var total int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		qr := h.d.DB.Q(ctx)
		offset := safeOffset(page, pageSize)
		rows, err := qr.Query(ctx, `select `+clientColumns+` from clients c where `+where+
			` order by `+column+` `+orderSQL(order)+`, c.id `+orderSQL(order)+` limit `+strconv.Itoa(pageSize)+` offset `+strconv.FormatInt(offset, 10), args.Values()...)
		if data, err = collect(rows, err, scanClient); err != nil {
			return err
		}
		return qr.QueryRow(ctx, `select count(*)::int from clients c where `+where, args.Values()...).Scan(&total)
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, pageResponse{Data: data, Pagination: pagination{page, pageSize, total}, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- /api/v1/engagements -------------------------------------------------

func (h *handlers) listEngagementsV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "engagements:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	in := queryInput(r.URL)
	var val v
	page := val.coerceInt(in, "page", 1, 1, 0)
	pageSize := val.coerceInt(in, "pageSize", 25, 1, 100)
	status := val.str(in, "status", strSpec{enum: EngagementStatuses, optional: true})
	sort := val.enumDefault(in, "sort", []string{"name", "createdAt"}, "createdAt")
	order := val.enumDefault(in, "order", []string{"asc", "desc"}, "desc")
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var args db.Args
	conds := []string{"e.organisation_id = " + args.Add(actor.OrganisationID), "e.deleted_at is null", "c.deleted_at is null"}
	if status != nil {
		conds = append(conds, "e.status = "+args.Add(*status)+"::engagement_status")
	}
	conds = append(conds, authz.EngagementVisibility(actor, "e.id", &args))
	where := db.And(conds...)
	column := "e.created_at"
	if sort == "name" {
		column = "e.name"
	}
	var data []Engagement
	var total int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		qr := h.d.DB.Q(ctx)
		offset := safeOffset(page, pageSize)
		rows, err := qr.Query(ctx, `select `+engagementColumns+` from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+
			` order by `+column+` `+orderSQL(order)+`, e.id `+orderSQL(order)+` limit `+strconv.Itoa(pageSize)+` offset `+strconv.FormatInt(offset, 10), args.Values()...)
		if data, err = collect(rows, err, scanEngagement); err != nil {
			return err
		}
		if err := h.s.applyCurrentHealth(ctx, actor.OrganisationID, data); err != nil {
			return err
		}
		return qr.QueryRow(ctx, `select count(*)::int from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where, args.Values()...).Scan(&total)
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, pageResponse{Data: data, Pagination: pagination{page, pageSize, total}, RequestID: httpx.RequestIDOrNil(r)})
}

type notFoundBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	RequestID any `json:"requestId"`
}

func (h *handlers) createEngagementV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIWrite(w, r, "engagements:write", authz.EngagementCreate, "")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	clientID := val.str(in, "clientId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 200})
	reference := val.str(in, "reference", strSpec{trim: true, min: 2, max: 80})
	typ := val.str(in, "type", strSpec{trim: true, min: 2, max: 120})
	start := val.str(in, "startDate", strSpec{date: true, optional: true})
	end := val.str(in, "endDate", strSpec{date: true, optional: true})
	if start != nil && end != nil && *end < *start {
		val.add([]any{"endDate"}, "custom", "End date must be on or after start date")
	}
	objectives := val.str(in, "objectives", strSpec{trim: true, max: 10_000, optional: true})
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var created *Engagement
	clientMissing := false
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var retentionRaw *string
			err := q.QueryRow(ctx, `select retention_policy::text from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`,
				*clientID, actor.OrganisationID).Scan(&retentionRaw)
			if db.IsNoRows(err) {
				clientMissing = true
				return nil
			}
			if err != nil {
				return err
			}
			retainUntil := retainUntilFromPolicyJSON(retentionRaw, time.Now())
			e, err := scanEngagement(q.QueryRow(ctx, `insert into engagements as e
(organisation_id, client_id, name, reference, type, start_date, end_date, objectives, retain_until)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9) returning `+engagementColumns,
				actor.OrganisationID, *clientID, *name, *reference, *typ, start, end, objectives, retainUntil))
			if db.IsUniqueViolation(err) {
				return errTransition("An engagement with this reference already exists")
			}
			if err != nil {
				return err
			}
			created = &e
			if actor.UserID != "" && actor.ServiceAccountID == "" {
				if _, err := q.Exec(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
values ($1, $2, $3, 'engagement_manager')`, actor.OrganisationID, e.ID, actor.UserID); err != nil {
					return err
				}
			}
			return h.s.record(ctx, auditEvent(actor, "engagement.created", "engagement", e.ID, map[string]any{"reference": *reference, "type": *typ}))
		})
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if clientMissing {
		var body notFoundBody
		body.Error.Code, body.Error.Message = "not_found", "Client was not found"
		body.RequestID = httpx.RequestIDOrNil(r)
		h.v1Write(w, 404, body)
		return
	}
	h.v1Write(w, 201, dataResponse{Data: created, RequestID: httpx.RequestIDOrNil(r)})
}

func (h *handlers) getEngagementV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "engagements:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var found *Engagement
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var args db.Args
		where := db.And("e.id = "+args.Add(id), "e.organisation_id = "+args.Add(actor.OrganisationID), "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &args))
		e, err := scanEngagement(h.d.DB.Q(ctx).QueryRow(ctx, `select `+engagementColumns+` from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` limit 1`, args.Values()...))
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		current := []Engagement{e}
		if err := h.s.applyCurrentHealth(ctx, actor.OrganisationID, current); err != nil {
			return err
		}
		found = &current[0]
		return nil
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if found == nil {
		httpx.NoStore(w)
		httpx.WriteNotFound(w, r, "Engagement was not found")
		return
	}
	h.v1Write(w, 200, dataResponse{Data: found, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- /api/v1/engagements/{id}/assets -------------------------------------

func (h *handlers) listAssetsV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "engagements:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	in := queryInput(r.URL)
	var val v
	page := val.coerceInt(in, "page", 1, 1, 0)
	pageSize := val.coerceInt(in, "pageSize", 500, 1, 500)
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	const from = ` from assets a
join engagements e on e.id = a.engagement_id and e.organisation_id = a.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where a.organisation_id = $1 and a.engagement_id = $2 and a.deleted_at is null and e.deleted_at is null and c.deleted_at is null`
	var data []Asset
	var total int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		q := h.d.DB.Q(ctx)
		rows, err := q.Query(ctx, `select `+prefixColumns("a", assetColumns)+from+` order by a.name asc, a.id asc limit $3 offset $4`,
			actor.OrganisationID, id, pageSize, safeOffset(page, pageSize))
		if data, err = collect(rows, err, scanAsset); err != nil {
			return err
		}
		return q.QueryRow(ctx, `select count(*)::int`+from, actor.OrganisationID, id).Scan(&total)
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, pageResponse{Data: data, Pagination: pagination{page, pageSize, total}, RequestID: httpx.RequestIDOrNil(r)})
}

func errNoOwner() error { return errPlain("API key does not have an attributable owner") }

func (h *handlers) createAssetV1(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.APIRead(w, r, "engagements:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "engagements:write", authz.EngagementEdit, id)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 1, max: 240})
	typ := val.str(in, "type", strSpec{trim: true, min: 1, max: 80})
	identifier := val.str(in, "identifier", strSpec{trim: true, min: 1, max: 500})
	env := val.str(in, "environment", strSpec{trim: true, min: 1, max: 80, optional: true})
	owner := val.str(in, "owner", strSpec{trim: true, min: 1, max: 240, optional: true})
	crit := val.str(in, "criticality", strSpec{trim: true, min: 1, max: 80, optional: true})
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var asset Asset
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		asset, err = h.s.CreateAsset(ctx, actorOf(actor), AssetInput{
			EngagementID: id, Name: *name, Type: *typ, Identifier: *identifier, Environment: env, Owner: owner, Criticality: crit,
		})
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 201, dataResponse{Data: asset, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- /api/v1/engagements/{id}/notes --------------------------------------

func (h *handlers) listNotesV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "engagements:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	in := queryInput(r.URL)
	var val v
	page := val.coerceInt(in, "page", 1, 1, 0)
	pageSize := val.coerceInt(in, "pageSize", 100, 1, 100)
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var data []Note
	var total int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		viewer := actor.UserID
		if actor.ServiceAccountID != "" {
			viewer = ""
		}
		var args db.Args
		where := db.And("n.organisation_id = "+args.Add(actor.OrganisationID), "n.engagement_id = "+args.Add(id),
			authz.VisibleToAuthor("n.visibility", "n.author_id", viewer, &args), "n.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null")
		from := ` from notes n
join engagements e on e.id = n.engagement_id and e.organisation_id = n.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ` + where
		q := h.d.DB.Q(ctx)
		rows, err := q.Query(ctx, `select `+prefixColumns("n", noteColumns)+from+` order by n.created_at desc, n.id desc limit `+
			strconv.Itoa(pageSize)+` offset `+strconv.FormatInt(safeOffset(page, pageSize), 10), args.Values()...)
		if data, err = collect(rows, err, scanNote); err != nil {
			return err
		}
		return q.QueryRow(ctx, `select count(*)::int`+from, args.Values()...).Scan(&total)
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, pageResponse{Data: data, Pagination: pagination{page, pageSize, total}, RequestID: httpx.RequestIDOrNil(r)})
}

func (h *handlers) createNoteV1(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.APIRead(w, r, "notes:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "notes:write", authz.FindingCreate, id)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	title := val.str(in, "title", strSpec{trim: true, min: 1, max: 240})
	body := val.str(in, "body", strSpec{trim: true, min: 1, max: 20_000})
	kind := val.enumDefault(in, "kind", []string{"note", "testing_journal"}, "testing_journal")
	visibility := val.enumDefault(in, "visibility", []string{"private", "team", "client"}, "team")
	assetIDs := val.uuidArrayOpt(in, "assetIds", 100)
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	if visibility == "client" && actor.ServiceAccountID != "" {
		h.v1Error(w, r, apperr.APIAuth("Service account API keys cannot make notes client visible; a human reviewer must release them", 403, "service_account_forbidden"))
		return
	}
	var note Note
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		note, err = h.s.CreateWorkspaceNote(ctx, actorOf(actor), NoteInput{
			EngagementID: id, Title: *title, Body: *body, Kind: kind, Visibility: visibility, AssetIDs: assetIDs,
		})
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 201, dataResponse{Data: note, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- POST /api/v1/engagements/{id}/runbook-steps/{stepId} ----------------

var runbookStepStatuses = []string{"not_started", "in_progress", "completed", "blocked", "not_applicable"}

func (h *handlers) updateRunbookStepV1(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.APIRead(w, r, "engagements:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	id, stepID := chi.URLParam(r, "id"), chi.URLParam(r, "stepId")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	if err := uuidParam(stepID); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "engagements:write", authz.ScopeManage, id)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	in, err := decodeInput(r, true)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	status := val.enumDefault(in, "status", runbookStepStatuses, "completed")
	notes := val.str(in, "notes", strSpec{trim: true, max: 10_000, optional: true})
	findingID := val.nullableUUIDOpt(in, "findingId")
	evidenceID := val.nullableUUIDOpt(in, "evidenceId")
	taskID := val.nullableUUIDOpt(in, "taskId")
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var step EngagementRunbookStep
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		step, err = h.s.UpdateEngagementRunbookStep(ctx, actorOf(actor), StepUpdate{
			EngagementID: id, StepID: stepID, Status: status, Notes: notes, FindingID: findingID, EvidenceID: evidenceID, TaskID: taskID,
			KeepFinding: !in.has("findingId"), KeepEvidence: !in.has("evidenceId"), KeepTask: !in.has("taskId"),
		})
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, dataResponse{Data: step, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- GET /api/v1/engagements/{id}/scope ----------------------------------

type scopeData struct {
	Version *ScopeVersion `json:"version"`
	Items   []ScopeItem   `json:"items"`
}

func (h *handlers) getScopeV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "engagements:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	out := scopeData{Items: []ScopeItem{}}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		q := h.d.DB.Q(ctx)
		version, err := scanScopeVersion(q.QueryRow(ctx, `select `+prefixColumns("sv", scopeVersionColumns)+` from scope_versions sv
join engagements e on e.id = sv.engagement_id and e.organisation_id = sv.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where sv.organisation_id = $1 and sv.engagement_id = $2 and e.deleted_at is null and c.deleted_at is null order by sv.version desc limit 1`, actor.OrganisationID, id))
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Version = &version
		rows, err := q.Query(ctx, `select `+scopeItemColumns+` from scope_items where organisation_id = $1
and engagement_id = $2 and scope_version_id = $3 order by name asc, id asc`, actor.OrganisationID, id, version.ID)
		out.Items, err = collect(rows, err, scanScopeItem)
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, dataResponse{Data: out, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- POST /api/v1/engagements/{id}/time ----------------------------------

var hoursPattern = mustRegexp(`^\d{1,2}(\.\d{1,2})?$`)

func (h *handlers) logTimeV1(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.APIRead(w, r, "engagements:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "engagements:write", authz.ScopeManage, id)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	category := val.str(in, "category", strSpec{trim: true, min: 2, max: 80})
	hours := val.str(in, "hours", strSpec{pattern: hoursPattern})
	description := val.str(in, "description", strSpec{trim: true, max: 10_000, optional: true})
	startedAt := val.str(in, "startedAt", strSpec{datetime: true})
	billable := val.boolOpt(in, "billable")
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	started, perr := time.Parse(time.RFC3339Nano, *startedAt)
	if perr != nil {
		h.v1Error(w, r, errPlain("startedAt is not a valid timestamp"))
		return
	}
	var entry TimeEntry
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		entry, err = h.s.LogWorkspaceTime(ctx, actorOf(actor), TimeInput{
			EngagementID: id, Category: *category, Hours: *hours, Description: description, StartedAt: started, Billable: billable,
		})
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 201, dataResponse{Data: entry, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- /api/v1/engagements/{id}/timeline -----------------------------------

func (h *handlers) listTimelineV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "engagements:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	in := queryInput(r.URL)
	var val v
	page := val.coerceInt(in, "page", 1, 1, 0)
	pageSize := val.coerceInt(in, "pageSize", 100, 1, 100)
	filters := map[string]*string{}
	for _, key := range []string{"operator", "sourceHost", "destinationHost", "tool"} {
		filters[key] = val.str(in, key, strSpec{trim: true, max: 240, optional: true})
	}
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var args db.Args
	conds := []string{"te.organisation_id = " + args.Add(actor.OrganisationID), "te.engagement_id = " + args.Add(id),
		"e.deleted_at is null", "c.deleted_at is null"}
	for _, f := range []struct{ key, column string }{
		// As on screen, an entry without an operator belongs to its author.
		{"operator", "coalesce(nullif(te.operator, ''), u.name)"}, {"sourceHost", "te.source_host"},
		{"destinationHost", "te.destination_host"}, {"tool", "te.tool"},
	} {
		if value := deref(filters[f.key]); value != "" {
			conds = append(conds, "lower("+f.column+") = lower("+args.Add(value)+"::text)")
		}
	}
	from := ` from timeline_events te
join engagements e on e.id = te.engagement_id and e.organisation_id = te.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
left join users u on u.id = te.consultant_id where ` + db.And(conds...)
	var data []TimelineEvent
	var total int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		q := h.d.DB.Q(ctx)
		rows, err := q.Query(ctx, `select `+prefixColumns("te", timelineColumns)+from+` order by te.occurred_at desc, te.id desc limit `+
			strconv.Itoa(pageSize)+` offset `+strconv.FormatInt(safeOffset(page, pageSize), 10), args.Values()...)
		if data, err = collect(rows, err, scanTimeline); err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `select count(*)::int`+from, args.Values()...).Scan(&total); err != nil {
			return err
		}
		rules, err := h.s.engagementRules(ctx, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		return h.s.completeTimeline(ctx, actorOf(actor), id, rules, data)
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, pageResponse{Data: data, Pagination: pagination{page, pageSize, total}, RequestID: httpx.RequestIDOrNil(r)})
}

func (h *handlers) createTimelineV1(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.APIRead(w, r, "notes:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "notes:write", authz.FindingCreate, id)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	phase := val.str(in, "phase", strSpec{trim: true, min: 1, max: 120})
	description := val.str(in, "description", strSpec{trim: true, min: 1, max: 20_000})
	occurredAt := val.str(in, "occurredAt", strSpec{datetime: true, optional: true})
	endedAt := val.str(in, "endedAt", strSpec{datetime: true, optional: true})
	operator := val.str(in, "operator", strSpec{trim: true, max: 120, optional: true})
	sourceHost := val.str(in, "sourceHost", strSpec{trim: true, max: 240, optional: true})
	destinationHost := val.str(in, "destinationHost", strSpec{trim: true, max: 240, optional: true})
	tool := val.str(in, "tool", strSpec{trim: true, max: 120, optional: true})
	commands := val.str(in, "commands", strSpec{trim: true, min: 1, max: 20_000, optional: true})
	commandOutput := val.str(in, "commandOutput", strSpec{trim: true, max: 20_000, optional: true})
	clientVisible := val.boolOpt(in, "clientVisible")
	evidenceIDs := val.uuidArrayOpt(in, "evidenceIds", maxTimelineEvidence)
	mappings := val.str(in, "attackMappings", strSpec{trim: true, max: 2_000, optional: true})
	detectionStatus := val.str(in, "detectionStatus", strSpec{enum: DetectionStatuses, literalEmpty: true, optional: true})
	detectionNotes := val.str(in, "detectionNotes", strSpec{trim: true, max: 20_000, optional: true})
	var ttd *int
	if rawTTD, present := in.get("timeToDetectSeconds"); present && rawTTD != nil && rawTTD != "" {
		switch n := rawTTD.(type) {
		case float64:
			if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 315_360_000 || n != math.Trunc(n) {
				val.add([]any{"timeToDetectSeconds"}, "invalid_value", "timeToDetectSeconds must be a non-negative integer")
			} else {
				v := int(n)
				ttd = &v
			}
		case string:
			trimmed := strings.TrimSpace(n)
			if trimmed != "" {
				v, err := strconv.Atoi(trimmed)
				if err != nil || v < 0 || v > 315_360_000 {
					val.add([]any{"timeToDetectSeconds"}, "invalid_value", "timeToDetectSeconds must be a non-negative integer")
				} else {
					ttd = &v
				}
			}
		default:
			val.add([]any{"timeToDetectSeconds"}, "invalid_type", "timeToDetectSeconds must be a non-negative integer")
		}
	}
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	visible := clientVisible != nil && *clientVisible
	if visible && actor.ServiceAccountID != "" {
		h.v1Error(w, r, apperr.APIAuth("Service account API keys cannot make timeline entries client visible; a human reviewer must release them", 403, "service_account_forbidden"))
		return
	}
	occurred := time.Now()
	if occurredAt != nil {
		t, perr := time.Parse(time.RFC3339Nano, *occurredAt)
		if perr != nil {
			h.v1Error(w, r, errPlain("Invalid time value"))
			return
		}
		occurred = t
	}
	var ended *time.Time
	if endedAt != nil {
		t, perr := time.Parse(time.RFC3339Nano, *endedAt)
		if perr != nil {
			h.v1Error(w, r, errPlain("Invalid endedAt time value"))
			return
		}
		ended = &t
	}
	var entry TimelineEvent
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		entry, err = h.s.CreateTimelineEntry(ctx, actorOf(actor), TimelineInput{
			EngagementID: id, Phase: *phase, Description: *description, Commands: commands, CommandOutput: commandOutput,
			ClientVisible: visible, AttackMappings: deref(mappings), OccurredAt: occurred, EndedAt: ended,
			Operator: operator, SourceHost: sourceHost, DestinationHost: destinationHost, Tool: tool,
			DetectionStatus: detectionStatus, DetectionNotes: detectionNotes, TimeToDetectSeconds: ttd, EvidenceIDs: &evidenceIDs,
		})
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 201, dataResponse{Data: entry, RequestID: httpx.RequestIDOrNil(r)})
}

// ---- /api/v1/tasks -------------------------------------------------------

var taskStatuses = []string{"backlog", "todo", "in_progress", "blocked", "done", "cancelled"}
var taskPriorities = []string{"low", "normal", "high", "urgent"}

// Field rules shared by task creation and updates.
var (
	taskTitleSpec       = strSpec{trim: true, min: 2, max: 200}
	taskDescriptionSpec = strSpec{trim: true, max: 10_000, optional: true}
	taskAssigneeSpec    = strSpec{uuid: true, optional: true}
	taskDueAtSpec       = strSpec{datetime: true, optional: true}
)

func (h *handlers) listTasksV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "tasks:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	in := queryInput(r.URL)
	var val v
	page := val.coerceInt(in, "page", 1, 1, 0)
	pageSize := val.coerceInt(in, "pageSize", 25, 1, 100)
	engagementID := val.str(in, "engagementId", strSpec{uuid: true, optional: true})
	status := val.str(in, "status", strSpec{enum: taskStatuses, optional: true})
	sort := val.enumDefault(in, "sort", []string{"createdAt", "dueAt", "priority"}, "createdAt")
	order := val.enumDefault(in, "order", []string{"asc", "desc"}, "desc")
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var args db.Args
	conds := []string{"t.organisation_id = " + args.Add(actor.OrganisationID)}
	if engagementID != nil {
		conds = append(conds, "t.engagement_id = "+args.Add(*engagementID))
	}
	if status != nil {
		conds = append(conds, "t.status = "+args.Add(*status)+"::task_status")
	}
	conds = append(conds, "(t.engagement_id is null or (e.id is not null and e.deleted_at is null and c.id is not null and c.deleted_at is null))", authz.EngagementVisibility(actor, "t.engagement_id", &args))
	where := db.And(conds...)
	column := map[string]string{"dueAt": "t.due_at", "priority": "t.priority", "createdAt": "t.created_at"}[sort]
	var data []Task
	var total int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		qr := h.d.DB.Q(ctx)
		offset := safeOffset(page, pageSize)
		rows, err := qr.Query(ctx, `select `+prefixColumns("t", taskColumns)+` from tasks t
left join engagements e on e.id = t.engagement_id and e.organisation_id = t.organisation_id
left join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` order by `+column+` `+orderSQL(order)+`, t.id `+orderSQL(order)+` limit `+strconv.Itoa(pageSize)+` offset `+strconv.FormatInt(offset, 10), args.Values()...)
		if data, err = collect(rows, err, scanTask); err != nil {
			return err
		}
		return qr.QueryRow(ctx, `select count(*)::int from tasks t
left join engagements e on e.id = t.engagement_id and e.organisation_id = t.organisation_id
left join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where, args.Values()...).Scan(&total)
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, pageResponse{Data: data, Pagination: pagination{page, pageSize, total}, RequestID: httpx.RequestIDOrNil(r)})
}

func (h *handlers) createTaskV1(w http.ResponseWriter, r *http.Request) {
	// Authenticate before reading the body; the permission check needs the
	// engagement named in it.
	if _, err := h.d.Auth.APIRead(w, r, "tasks:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	engagementID := val.str(in, "engagementId", strSpec{uuid: true})
	title := val.str(in, "title", taskTitleSpec)
	description := val.str(in, "description", taskDescriptionSpec)
	priority := val.enumDefault(in, "priority", taskPriorities, "normal")
	assigneeID := val.str(in, "assigneeId", taskAssigneeSpec)
	dueAt := val.str(in, "dueAt", taskDueAtSpec)
	assetIDs := val.uuidArrayOpt(in, "assetIds", 100)
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "tasks:write", authz.FindingCreate, *engagementID)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	due, err := parseTaskDueAt(dueAt)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var task Task
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		task, err = h.s.CreateWorkspaceTask(ctx, actorOf(actor), TaskInput{
			EngagementID: *engagementID, Title: *title, Description: description, Priority: priority,
			AssigneeID: deref(assigneeID), DueAt: due, AssetIDs: assetIDs,
		})
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 201, dataResponse{Data: task, RequestID: httpx.RequestIDOrNil(r)})
}

func parseTaskDueAt(dueAt *string) (*time.Time, error) {
	if dueAt == nil {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, *dueAt)
	if err != nil {
		return nil, errPlain("dueAt is not a valid timestamp")
	}
	return &t, nil
}

// updateTaskV1 is PATCH /api/v1/tasks/{id}. Absent fields are unchanged and an
// explicit null clears a nullable one. The permission check needs the task's
// engagement and assignee, so it runs in the service under the row locks.
func (h *handlers) updateTaskV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "tasks:write")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !isZodUUID(id) {
		h.v1Error(w, r, errTaskNotFound)
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	titleSpec := taskTitleSpec
	titleSpec.optional = true
	patch := TaskPatch{
		Status:      val.str(in, "status", strSpec{enum: taskStatuses, optional: true}),
		Priority:    val.str(in, "priority", strSpec{enum: taskPriorities, optional: true}),
		Title:       val.str(in, "title", titleSpec),
		Description: val.nullableStr(in, "description", taskDescriptionSpec),
		AssigneeID:  val.nullableStr(in, "assigneeId", taskAssigneeSpec),
	}
	dueAt := val.nullableStr(in, "dueAt", taskDueAtSpec)
	patch.DueAt.set = dueAt.set
	if len(val.issues) == 0 && len(patch.fields()) == 0 {
		val.add([]any{}, "custom", "Provide at least one field to update")
	}
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	if patch.DueAt.value, err = parseTaskDueAt(dueAt.value); err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	var task Task
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		task, err = h.s.UpdateWorkspaceTask(ctx, actor, id, patch)
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, dataResponse{Data: task, RequestID: httpx.RequestIDOrNil(r)})
}

// prefixColumns qualifies a comma-separated column list with alias.
func prefixColumns(alias, columns string) string {
	parts := strings.Split(columns, ",")
	for i, p := range parts {
		parts[i] = alias + "." + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}
