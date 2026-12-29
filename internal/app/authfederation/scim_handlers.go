package authfederation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
)

// Ports src/app/api/scim/v2/**.

// jsNumber mirrors Number(str) for query values ("" never reaches here).
func jsNumber(s string) float64 {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0
	}
	if v, err := strconv.ParseFloat(t, 64); err == nil {
		return v
	}
	if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
		if v, err := strconv.ParseInt(t[2:], 16, 64); err == nil {
			return float64(v)
		}
	}
	return math.NaN()
}

func (h *handler) scimContext(w http.ResponseWriter, r *http.Request) (ScimOrgContext, bool) {
	sc, err := h.scim.AuthenticateScimRequest(r.Context(), r)
	if err != nil {
		var ae *ScimAuthError
		if errors.As(err, &ae) {
			WriteScimError(w, 401, ae.Message, "")
		} else {
			logx.Error("scim.auth_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
			WriteScimError(w, 500, "SCIM authentication failed", "")
		}
		return sc, false
	}
	return sc, true
}

func (h *handler) runScim(ctx context.Context, sc ScimOrgContext, fn func(ctx context.Context) error) error {
	return h.auth.RunInOrganisation(ctx, authz.Actor{OrganisationID: sc.OrganisationID}, fn)
}

// scimFailure maps errors the way each TS route's catch did.
func scimFailure(w http.ResponseWriter, err error, fallbackStatus int, fallback string, bodyErrors bool) {
	var ae *ScimAuthError
	var re *ScimRequestError
	if errors.As(err, &ae) {
		WriteScimError(w, 401, ae.Message, "")
		return
	}
	if errors.As(err, &re) {
		WriteScimError(w, re.Status, re.Message, re.ScimType)
		return
	}
	if bodyErrors {
		if e, ok := apperr.As(err); ok && (e.Code == "payload_too_large" || e.Code == "invalid_json") {
			WriteScimError(w, e.Status, e.Message, "")
			return
		}
	}
	logx.Warn("scim.request_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
	WriteScimError(w, fallbackStatus, fallback, "")
}

func (h *handler) scimListUsers(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var query ScimListQuery
	query.Filter = q.Get("filter")
	if v := q.Get("startIndex"); v != "" {
		n := jsNumber(v)
		query.StartIndex = &n
	}
	if v := q.Get("count"); v != "" {
		n := jsNumber(v)
		query.Count = &n
	}
	var out ScimUserList
	err := h.runScim(r.Context(), sc, func(ctx context.Context) error {
		var err error
		out, err = h.scim.ListScimUsers(ctx, sc.OrganisationID, query)
		return err
	})
	if err != nil {
		scimFailure(w, err, 500, "SCIM list failed", false)
		return
	}
	writeScimJSON(w, 200, out)
}

func (h *handler) scimCreateUser(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	var payload any
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &payload); err != nil {
		scimFailure(w, err, 400, "SCIM create failed", true)
		return
	}
	obj, _ := payload.(map[string]any)
	userName, _ := obj["userName"].(string)
	if obj == nil || !truthy(obj["userName"]) {
		WriteScimError(w, 400, "userName is required", "")
		return
	}
	if userName == "" {
		// A non-string userName made TS throw on .trim(): generic 400.
		WriteScimError(w, 400, "SCIM create failed", "")
		return
	}
	in := CreateScimUserInput{UserName: userName}
	if name, ok := obj["name"].(map[string]any); ok {
		if f, ok := name["formatted"].(string); ok {
			in.Name = f
		}
	}
	if a, ok := obj["active"].(bool); ok {
		in.Active = &a
	}
	var out ScimUser
	err := h.runScim(r.Context(), sc, func(ctx context.Context) error {
		var err error
		out, err = h.scim.CreateScimUser(ctx, sc.OrganisationID, in)
		return err
	})
	if err != nil {
		scimFailure(w, err, 400, "SCIM create failed", true)
		return
	}
	writeScimJSON(w, 201, out)
}

func (h *handler) scimGetUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	if !db.IsUUID(id) {
		WriteScimError(w, 404, "User not found", "")
		return
	}
	var out *ScimUser
	err := h.runScim(r.Context(), sc, func(ctx context.Context) error {
		var err error
		out, err = h.scim.GetScimUser(ctx, sc.OrganisationID, id)
		return err
	})
	if err != nil {
		scimFailure(w, err, 500, "SCIM get failed", false)
		return
	}
	if out == nil {
		WriteScimError(w, 404, "User not found", "")
		return
	}
	writeScimJSON(w, 200, out)
}

func (h *handler) scimPatchUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	if !db.IsUUID(id) {
		WriteScimError(w, 404, "User not found", "")
		return
	}
	var payload struct {
		Operations []ScimOperation `json:"Operations"`
	}
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &payload); err != nil {
		if e, ok := apperr.As(err); ok {
			scimFailure(w, e, 400, "SCIM patch failed", true)
		} else {
			scimFailure(w, err, 400, "SCIM patch failed", true)
		}
		return
	}
	var out *ScimUser
	err := h.runScim(r.Context(), sc, func(ctx context.Context) error {
		var err error
		out, err = h.scim.PatchScimUser(ctx, sc.OrganisationID, id, payload.Operations)
		return err
	})
	if err != nil {
		scimFailure(w, err, 400, "SCIM patch failed", true)
		return
	}
	if out == nil {
		WriteScimError(w, 404, "User not found", "")
		return
	}
	writeScimJSON(w, 200, out)
}

func (h *handler) scimDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	if !db.IsUUID(id) {
		WriteScimError(w, 404, "User not found", "")
		return
	}
	var out *ScimUser
	err := h.runScim(r.Context(), sc, func(ctx context.Context) error {
		var err error
		out, err = h.scim.DisableScimUser(ctx, sc.OrganisationID, id)
		return err
	})
	if err != nil {
		scimFailure(w, err, 500, "SCIM delete failed", false)
		return
	}
	if out == nil {
		WriteScimError(w, 404, "User not found", "")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) scimListGroups(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	writeScimJSON(w, 200, ListScimGroups(sc.SecurityPolicy))
}

func (h *handler) scimGetGroup(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	for _, g := range ListScimGroups(sc.SecurityPolicy).Resources {
		if g.ID == id {
			writeScimJSON(w, 200, g)
			return
		}
	}
	WriteScimError(w, 404, "Group not found", "")
}

func (h *handler) scimPatchGroup(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.scimContext(w, r)
	if !ok {
		return
	}
	var raw json.RawMessage
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &raw); err != nil {
		scimFailure(w, err, 400, "SCIM group patch failed", true)
		return
	}
	var body PatchScimGroupBody
	if err := json.Unmarshal(raw, &body); err != nil {
		WriteScimError(w, 400, "SCIM group patch failed", "")
		return
	}
	groupID := chi.URLParam(r, "id")
	if groupID != "" {
		// RFC 7644 /Groups/{id}: resolve strictly from the URL group ID so a
		// body displayName cannot retarget the patch to a different group, and
		// return 404 when the group does not exist (matching GET /Groups/{id}).
		matched := ""
		for _, g := range ListScimGroups(sc.SecurityPolicy).Resources {
			if g.ID == groupID {
				matched = g.DisplayName
				break
			}
		}
		if matched == "" {
			WriteScimError(w, 404, "Group not found", "")
			return
		}
		// Clear body.DisplayName so PatchScimGroup decodes the validated URL
		// groupID directly without trimming leading/trailing spaces in keys.
		body.DisplayName = nil
	} else {
		if body.ID != nil {
			groupID = *body.ID
		} else if body.DisplayName != nil {
			groupID = *body.DisplayName
		}
		if groupID == "" {
			WriteScimError(w, 400, "Group id or displayName required", "")
			return
		}
	}
	var res PatchScimGroupResult
	err := h.runScim(r.Context(), sc, func(ctx context.Context) error {
		var err error
		res, err = h.scim.PatchScimGroup(ctx, sc, groupID, body)
		return err
	})
	if err != nil {
		scimFailure(w, err, 400, "SCIM group patch failed", true)
		return
	}
	if res.Ignored {
		writeScimJSON(w, 200, scimGroupPlain{Schemas: []string{scimGroupSchema}, ID: groupID64(res.DisplayName), DisplayName: res.DisplayName, Meta: ScimMeta{"Group"}})
		return
	}
	members := make([]ScimMemberRef, len(res.Members))
	for i, m := range res.Members {
		members[i] = ScimMemberRef{m}
	}
	writeScimJSON(w, 200, scimGroupWithMembers{Schemas: []string{scimGroupSchema}, ID: groupID64(res.DisplayName), DisplayName: res.DisplayName, Members: members, Meta: ScimMeta{"Group"}})
}

func groupID64(name string) string { return groupID(name) }
