package authfederation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Ports src/server/services/scim.ts.

const (
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
)

// ScimOrgContext mirrors ScimOrgContext.
type ScimOrgContext struct {
	OrganisationID string
	SecurityPolicy SecurityPolicy
}

// HashScimToken mirrors hashScimToken (sha256 hex).
func HashScimToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ScimAuthError mirrors ScimAuthError (401).
type ScimAuthError struct{ Message string }

func (e *ScimAuthError) Error() string { return e.Message }

// ScimRequestError mirrors ScimRequestError.
type ScimRequestError struct {
	Status   int
	Message  string
	ScimType string
}

func (e *ScimRequestError) Error() string { return e.Message }

// ScimService implements the SCIM functions. Queries go through Q(ctx):
// the HTTP handlers run them inside RunInOrganisation, as the TS routes did.
type ScimService struct {
	DB    *db.DB
	Audit *audit.Logger
	Now   func() time.Time
}

func (s *ScimService) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// CreateScimToken mirrors createScimToken: revoke active tokens, insert a
// new one, audit scim.token.created. Returns the plaintext once.
func (s *ScimService) CreateScimToken(ctx context.Context, organisationID, userID string) (id, token string, createdAt time.Time, err error) {
	if audit.IsImpersonating(ctx) {
		return "", "", time.Time{}, apperr.PermissionDenied("scim_token:create", audit.ImpersonationRefusalMessage("create SCIM tokens"))
	}
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return
	}
	token = "scim_" + base64.RawURLEncoding.EncodeToString(buf)
	err = s.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.DB.Q(ctx)
		if _, err := q.Exec(ctx, `update scim_tokens set revoked_at = $2 where organisation_id = $1 and revoked_at is null`, organisationID, s.now()); err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `insert into scim_tokens (organisation_id, token_hash) values ($1, $2) returning id, created_at`, organisationID, HashScimToken(token)).Scan(&id, &createdAt); err != nil {
			return err
		}
		return insertAudit(ctx, s.Audit, s.DB, auditRow{OrganisationID: organisationID, ActorID: userID, Action: "scim.token.created", TargetType: "scim_token", TargetID: id})
	})
	return
}

var bearerScim = regexp.MustCompile(`(?i)^Bearer\s+(.+)$`)

// AuthenticateScimRequest mirrors authenticateScimRequest. scim_tokens and
// organisations have no RLS (system path: the token is what selects the
// organisation).
func (s *ScimService) AuthenticateScimRequest(ctx context.Context, r *http.Request) (ScimOrgContext, error) {
	m := bearerScim.FindStringSubmatch(strings.TrimSpace(r.Header.Get("Authorization")))
	if m == nil || m[1] == "" {
		return ScimOrgContext{}, &ScimAuthError{"Bearer token required"}
	}
	tokenHash := HashScimToken(m[1])
	var orgID, stored string
	var policy []byte
	err := s.DB.System().QueryRow(ctx, `select t.organisation_id, t.token_hash, o.security_policy
from scim_tokens t join organisations o on o.id = t.organisation_id
where t.token_hash = $1 and t.revoked_at is null and o.deleted_at is null limit 1`, tokenHash).Scan(&orgID, &stored, &policy)
	if db.IsNoRows(err) {
		return ScimOrgContext{}, &ScimAuthError{"Invalid SCIM token"}
	}
	if err != nil {
		return ScimOrgContext{}, err
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(tokenHash)) != 1 {
		return ScimOrgContext{}, &ScimAuthError{"Invalid SCIM token"}
	}
	audit.SetPrincipal(ctx, audit.Principal{OrganisationID: orgID})
	return ScimOrgContext{OrganisationID: orgID, SecurityPolicy: parsePolicy(policy)}, nil
}

// ScimErrorBody mirrors scimError's JSON (key order: schemas, status,
// scimType?, detail).
type ScimErrorBody struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail"`
}

// WriteScimError mirrors scimError(status, detail, scimType).
func WriteScimError(w http.ResponseWriter, status int, detail, scimType string) {
	writeScimJSON(w, status, ScimErrorBody{Schemas: []string{scimErrorSchema}, Status: fmt.Sprint(status), ScimType: scimType, Detail: detail})
}

func writeScimJSON(w http.ResponseWriter, status int, v any) {
	b, err := jsonMarshal(v)
	if err != nil {
		status, b = 500, []byte(`{"schemas":["`+scimErrorSchema+`"],"status":"500","detail":"SCIM response failed"}`)
	}
	w.Header().Set("Content-Type", "application/scim+json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// ScimName is { formatted }.
type ScimName struct {
	Formatted string `json:"formatted"`
}

// ScimEmail is { value, primary }.
type ScimEmail struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary"`
}

// ScimMeta is { resourceType }.
type ScimMeta struct {
	ResourceType string `json:"resourceType"`
}

// ScimUser mirrors toScimUser's shape and key order.
type ScimUser struct {
	Schemas  []string    `json:"schemas"`
	ID       string      `json:"id"`
	UserName string      `json:"userName"`
	Name     ScimName    `json:"name"`
	Active   bool        `json:"active"`
	Emails   []ScimEmail `json:"emails"`
	Meta     ScimMeta    `json:"meta"`
}

// ToScimUser mirrors toScimUser.
func ToScimUser(id, email, name string, active bool) ScimUser {
	return ScimUser{
		Schemas: []string{scimUserSchema}, ID: id, UserName: email, Name: ScimName{name},
		Active: active, Emails: []ScimEmail{{Value: email, Primary: true}}, Meta: ScimMeta{"User"},
	}
}

// ScimUserList mirrors the list response.
type ScimUserList struct {
	Schemas      []string   `json:"schemas"`
	TotalResults int        `json:"totalResults"`
	StartIndex   int        `json:"startIndex"`
	ItemsPerPage int        `json:"itemsPerPage"`
	Resources    []ScimUser `json:"Resources"`
}

var scimFilterPattern = regexp.MustCompile(`(?i)^\s*(userName|emails\.value|emails)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)
var unescapePattern = regexp.MustCompile(`\\(.)`)

func parseScimUserFilter(filter string) (string, error) {
	m := scimFilterPattern.FindStringSubmatch(filter)
	if m == nil {
		return "", &ScimRequestError{400, `Only userName eq "value" filters are supported`, "invalidFilter"}
	}
	return strings.ToLower(unescapePattern.ReplaceAllString(m[2], "$1")), nil
}

// ScimListQuery mirrors listScimUsers' query. StartIndex/Count are the JS
// Number(...) of the raw query value; NaN is math.NaN(); nil = absent.
type ScimListQuery struct {
	Filter     string
	StartIndex *float64
	Count      *float64
}

const scimUserColumns = `u.id, u.email, u.name, (m.deleted_at is null and u.disabled_at is null)`

// clampScimPagination normalises SCIM startIndex (1-based) and count into
// safe int32 bounds so huge floats such as 1e20 never overflow int64 OFFSET.
func clampScimPagination(rawStart, rawCount *float64) (int, *int) {
	startIndex := 1
	if rawStart != nil {
		v := math.Floor(*rawStart)
		if !math.IsNaN(v) && v != 0 {
			switch {
			case math.IsInf(v, 1) || v >= math.MaxInt32:
				startIndex = math.MaxInt32
			case !math.IsInf(v, -1) && v > 1:
				startIndex = int(v)
			}
		}
	}
	var limit *int
	if rawCount != nil && !math.IsNaN(*rawCount) {
		v := math.Floor(*rawCount)
		c := 0
		switch {
		case math.IsInf(v, 1) || v >= math.MaxInt32:
			c = math.MaxInt32
		case !math.IsInf(v, -1) && v > 0:
			c = int(v)
		}
		limit = &c
	}
	return startIndex, limit
}

// ListScimUsers mirrors listScimUsers.
func (s *ScimService) ListScimUsers(ctx context.Context, organisationID string, query ScimListQuery) (ScimUserList, error) {
	var email string
	if query.Filter != "" {
		e, err := parseScimUserFilter(query.Filter)
		if err != nil {
			return ScimUserList{}, err
		}
		email = e
	}
	startIndex, limit := clampScimPagination(query.StartIndex, query.Count)
	var args db.Args
	where := "m.organisation_id = " + args.Add(organisationID)
	if email != "" {
		where += " and lower(u.email) = " + args.Add(email)
	}
	q := s.DB.Q(ctx)
	var total int
	if err := q.QueryRow(ctx, `select count(*)::int from organisation_members m join users u on u.id = m.user_id where `+where, args.Values()...).Scan(&total); err != nil {
		return ScimUserList{}, err
	}
	sql := `select ` + scimUserColumns + ` from organisation_members m join users u on u.id = m.user_id where ` + where +
		` order by u.email asc, u.id asc offset ` + args.Add(startIndex-1)
	if limit != nil {
		sql += ` limit ` + args.Add(*limit)
	}
	rows, err := q.Query(ctx, sql, args.Values()...)
	if err != nil {
		return ScimUserList{}, err
	}
	defer rows.Close()
	resources := []ScimUser{}
	for rows.Next() {
		var id, em, name string
		var active bool
		if err := rows.Scan(&id, &em, &name, &active); err != nil {
			return ScimUserList{}, err
		}
		resources = append(resources, ToScimUser(id, em, name, active))
	}
	if err := rows.Err(); err != nil {
		return ScimUserList{}, err
	}
	return ScimUserList{Schemas: []string{scimListSchema}, TotalResults: total, StartIndex: startIndex, ItemsPerPage: len(resources), Resources: resources}, nil
}

// GetScimUser mirrors getScimUser (nil when not a member).
func (s *ScimService) GetScimUser(ctx context.Context, organisationID, userID string) (*ScimUser, error) {
	var id, em, name string
	var active bool
	err := s.DB.Q(ctx).QueryRow(ctx, `select `+scimUserColumns+` from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and u.id = $2 limit 1`, organisationID, userID).Scan(&id, &em, &name, &active)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u := ToScimUser(id, em, name, active)
	return &u, nil
}

func (s *ScimService) auditScim(ctx context.Context, organisationID, action, userID string, metadata map[string]any) error {
	m := map[string]any{"source": "scim"}
	for k, v := range metadata {
		m[k] = v
	}
	return insertAudit(ctx, s.Audit, s.DB, auditRow{OrganisationID: organisationID, Action: action, TargetType: "user", TargetID: userID, Metadata: m})
}

func (s *ScimService) setScimMembershipActive(ctx context.Context, organisationID, userID string, active bool) error {
	return s.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.DB.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+organisationID); err != nil {
			return err
		}
		var id, role string
		var deletedAt *time.Time
		err := q.QueryRow(ctx, `select id, role, deleted_at from organisation_members where organisation_id = $1 and user_id = $2 limit 1 for update`, organisationID, userID).Scan(&id, &role, &deletedAt)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if active {
			if deletedAt != nil {
				if _, err := q.Exec(ctx, `update organisation_members set deleted_at = null where id = $1 and organisation_id = $2`, id, organisationID); err != nil {
					return err
				}
				if err := s.auditScim(ctx, organisationID, "scim.user.reactivated", userID, nil); err != nil {
					return err
				}
			}
			return s.clearLegacyScimDisable(ctx, organisationID, userID)
		}
		if deletedAt != nil {
			return nil
		}
		if role == string(authz.OrganisationOwner) {
			rows, err := q.Query(ctx, `select m.id from organisation_members m
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id <> $2 and m.role = 'organisation_owner' and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > $3))
order by m.id asc for update of m`, organisationID, userID, s.now())
			if err != nil {
				return err
			}
			otherActiveOwners := 0
			for rows.Next() {
				otherActiveOwners++
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if otherActiveOwners < 1 {
				return &ScimRequestError{Status: 409, Message: "Cannot deactivate the last organisation owner"}
			}
		}
		at := s.now()
		if _, err := q.Exec(ctx, `update organisation_members set deleted_at = $2, sessions_revoked_at = $2 where id = $1 and organisation_id = $3`, id, at, organisationID); err != nil {
			return err
		}
		engagements, err := q.Exec(ctx, `update engagement_members set deleted_at = $3 where organisation_id = $1 and user_id = $2 and deleted_at is null`, organisationID, userID, at)
		if err != nil {
			return err
		}
		if err := audit.RevokeMemberPortalAccess(ctx, loggerOrFallback(s.Audit, s.DB), organisationID, userID, ""); err != nil {
			return err
		}
		keys, err := q.Exec(ctx, `update api_keys set revoked_at = $3 where organisation_id = $1 and user_id = $2 and kind = 'personal' and revoked_at is null`, organisationID, userID, at)
		if err != nil {
			return err
		}
		// An invitation still waiting for their address would let them back in.
		invitations, err := q.Exec(ctx, `update organisation_invitations set revoked_at = $3 where organisation_id = $1 and accepted_at is null and revoked_at is null
  and email = (select lower(email) from users where id = $2)`, organisationID, userID, at)
		if err != nil {
			return err
		}
		return s.auditScim(ctx, organisationID, "scim.user.deactivated", userID, map[string]any{
			"engagementsEnded":     engagements.RowsAffected(),
			"apiAccessEnded":       keys.RowsAffected(),
			"invitationsWithdrawn": invitations.RowsAffected(),
		})
	})
}

func (s *ScimService) clearLegacyScimDisable(ctx context.Context, organisationID, userID string) error {
	q := s.DB.Q(ctx)
	var other string
	err := q.QueryRow(ctx, `select m.id from organisation_members m
join organisations o on o.id = m.organisation_id
where m.user_id = $1 and m.organisation_id <> $2 and m.deleted_at is null and o.deleted_at is null limit 1`, userID, organisationID).Scan(&other)
	if err != nil && !db.IsNoRows(err) {
		return err
	}
	if other != "" {
		return nil
	}
	tag, err := q.Exec(ctx, `update users set disabled_at = null, updated_at = $2 where id = $1 and disabled_at is not null`, userID, s.now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return s.auditScim(ctx, organisationID, "scim.user.legacy_disable_cleared", userID, nil)
	}
	return nil
}

// CreateScimUserInput mirrors createScimUser input.
type CreateScimUserInput struct {
	UserName string
	Name     string
	Active   *bool
}

// ErrScimUserNameNotEmail mirrors `throw new Error("userName must be an email")`.
var ErrScimUserNameNotEmail = errors.New("userName must be an email")

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// CreateScimUser mirrors createScimUser.
func (s *ScimService) CreateScimUser(ctx context.Context, organisationID string, in CreateScimUserInput) (ScimUser, error) {
	email := strings.ToLower(jsTrim(in.UserName))
	if !emailPattern.MatchString(email) || hasControlChars(email) {
		return ScimUser{}, ErrScimUserNameNotEmail
	}
	q := s.DB.Q(ctx)
	policy, err := loadSecurityPolicy(ctx, q, organisationID)
	if err != nil {
		return ScimUser{}, err
	}
	if !IsVerifiedScimDomain(policy, EmailDomain(email)) {
		return ScimUser{}, &ScimRequestError{403, "userName domain is not verified for this organisation", "invalidValue"}
	}
	displayName := jsTrim(in.Name)
	if displayName == "" {
		displayName = strings.SplitN(email, "@", 2)[0]
		if displayName == "" {
			displayName = email
		}
	}
	active := in.Active == nil || *in.Active
	var deletedAt *time.Time
	if !active {
		t := s.now()
		deletedAt = &t
	}
	var existingID string
	var emailVerified bool
	err = q.QueryRow(ctx, `select id, email_verified from users where email = $1 limit 1`, email).Scan(&existingID, &emailVerified)
	if err != nil && !db.IsNoRows(err) {
		return ScimUser{}, err
	}
	if existingID == "" {
		var userID string
		err := s.DB.Tx(ctx, func(ctx context.Context) error {
			tq := s.DB.Q(ctx)
			if err := tq.QueryRow(ctx, `insert into users (email, name, email_verified) values ($1, $2, true) returning id`, email, displayName).Scan(&userID); err != nil {
				return err
			}
			if _, err := tq.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at, deleted_at) values ($1, $2, 'read_only', $3, $4)`,
				organisationID, userID, s.now(), deletedAt); err != nil {
				return err
			}
			return s.auditScim(ctx, organisationID, "scim.user.created", userID, map[string]any{"active": active})
		})
		if err != nil {
			return ScimUser{}, err
		}
		u, err := s.GetScimUser(ctx, organisationID, userID)
		if err != nil {
			return ScimUser{}, err
		}
		if u == nil {
			return ScimUser{}, errors.New("Unable to load created SCIM user")
		}
		return *u, nil
	}
	var membershipID string
	err = q.QueryRow(ctx, `select id from organisation_members where organisation_id = $1 and user_id = $2 limit 1`, organisationID, existingID).Scan(&membershipID)
	if err != nil && !db.IsNoRows(err) {
		return ScimUser{}, err
	}
	if membershipID != "" {
		if err := s.setScimMembershipActive(ctx, organisationID, existingID, active); err != nil {
			return ScimUser{}, err
		}
	} else {
		if !emailVerified {
			return ScimUser{}, &ScimRequestError{409, "An unverified account already uses this email; it must be verified or removed before provisioning", "uniqueness"}
		}
		var insertedID string
		if err := s.DB.Tx(ctx, func(ctx context.Context) error {
			err := s.DB.Q(ctx).QueryRow(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at, deleted_at) values ($1, $2, 'read_only', $3, $4) on conflict do nothing returning id`,
				organisationID, existingID, s.now(), deletedAt).Scan(&insertedID)
			if db.IsNoRows(err) {
				return nil
			}
			if err != nil {
				return err
			}
			return s.auditScim(ctx, organisationID, "scim.user.created", existingID, map[string]any{"active": active, "existingUser": true})
		}); err != nil {
			return ScimUser{}, err
		}
		if insertedID == "" {
			if err := s.setScimMembershipActive(ctx, organisationID, existingID, active); err != nil {
				return ScimUser{}, err
			}
		}
	}
	u, err := s.GetScimUser(ctx, organisationID, existingID)
	if err != nil {
		return ScimUser{}, err
	}
	if u == nil {
		return ScimUser{}, errors.New("Unable to load created SCIM user")
	}
	return *u, nil
}

// ParseScimBoolean mirrors parseScimBoolean; nil = undefined.
func ParseScimBoolean(value any) *bool {
	t, f := true, false
	switch v := value.(type) {
	case bool:
		return &v
	case string:
		switch strings.ToLower(jsTrim(v)) {
		case "true":
			return &t
		case "false":
			return &f
		}
	}
	return nil
}

// ScimOperation is one PATCH operation.
type ScimOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path,omitempty"`
	Value any    `json:"value,omitempty"`
}

// UnmarshalJSON tolerates non-string op/path the way TS would crash on
// .toLowerCase(): a non-string op makes the op unusable.
func (o *ScimOperation) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if v, ok := raw["op"]; ok {
		if err := json.Unmarshal(v, &o.Op); err != nil {
			return err
		}
	}
	if v, ok := raw["path"]; ok {
		_ = json.Unmarshal(v, &o.Path)
	}
	if v, ok := raw["value"]; ok {
		_ = json.Unmarshal(v, &o.Value)
	}
	return nil
}

// PatchScimUser mirrors patchScimUser (only `active` is honoured).
func (s *ScimService) PatchScimUser(ctx context.Context, organisationID, userID string, ops []ScimOperation) (*ScimUser, error) {
	current, err := s.GetScimUser(ctx, organisationID, userID)
	if err != nil || current == nil {
		return nil, err
	}
	var active *bool
	for _, op := range ops {
		if strings.ToLower(op.Op) != "replace" {
			continue
		}
		path := strings.ToLower(op.Path)
		var next *bool
		if path == "active" {
			next = ParseScimBoolean(op.Value)
		} else if path == "" {
			if obj, ok := op.Value.(map[string]any); ok {
				if v, has := obj["active"]; has {
					next = ParseScimBoolean(v)
				}
			}
		}
		if next != nil {
			active = next
		}
	}
	if active != nil {
		if err := s.setScimMembershipActive(ctx, organisationID, userID, *active); err != nil {
			return nil, err
		}
	}
	return s.GetScimUser(ctx, organisationID, userID)
}

// DisableScimUser mirrors disableScimUser.
func (s *ScimService) DisableScimUser(ctx context.Context, organisationID, userID string) (*ScimUser, error) {
	current, err := s.GetScimUser(ctx, organisationID, userID)
	if err != nil || current == nil {
		return nil, err
	}
	if err := s.setScimMembershipActive(ctx, organisationID, userID, false); err != nil {
		return nil, err
	}
	return s.GetScimUser(ctx, organisationID, userID)
}

var scimProtectedRoles = map[string]bool{string(authz.PlatformAdministrator): true, string(authz.OrganisationOwner): true}

// IsIdpAssignableRole mirrors isIdpAssignableRole.
func IsIdpAssignableRole(role string) bool { return authz.IsRole(role) && !scimProtectedRoles[role] }

const scimGroupRolesError = "SCIM group roles must be a JSON object mapping group names to roles"

// ParseScimGroupRoles mirrors parseScimGroupRoles. The map keeps no order;
// callers that serialise it re-marshal (Postgres jsonb normalises anyway).
func ParseScimGroupRoles(raw string, actorRole authz.Role) (map[string]string, error) {
	var parsed any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, errors.New(scimGroupRolesError)
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return nil, errors.New(scimGroupRolesError)
	}
	out := map[string]string{}
	for k, v := range obj {
		str, ok := v.(string)
		if !ok {
			return nil, errors.New(scimGroupRolesError)
		}
		out[k] = str
	}
	// Report the first offending entry in document order, like Object.entries,
	// then fail closed across every remaining map entry.
	checked := make(map[string]bool, len(out))
	for _, k := range orderedKeys(raw) {
		role, ok := out[k]
		if !ok {
			continue
		}
		checked[k] = true
		if !IsIdpAssignableRole(role) || !authz.CanGrantRole(actorRole, authz.Role(role)) {
			return nil, fmt.Errorf("SCIM group %q cannot be mapped to role %q", k, role)
		}
	}
	for k, role := range out {
		if checked[k] {
			continue
		}
		if !IsIdpAssignableRole(role) || !authz.CanGrantRole(actorRole, authz.Role(role)) {
			return nil, fmt.Errorf("SCIM group %q cannot be mapped to role %q", k, role)
		}
	}
	return out, nil
}

// orderedKeys returns the top-level object keys of raw JSON in order.
func orderedKeys(raw string) []string {
	dec := json.NewDecoder(strings.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var keys []string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return keys
		}
		k, _ := t.(string)
		keys = append(keys, k)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return keys
		}
	}
	return keys
}

// ScimMemberRef is { value }.
type ScimMemberRef struct {
	Value string `json:"value"`
}

// scimGroupWithMembers is the patch result in TS key order.
type scimGroupWithMembers struct {
	Schemas     []string        `json:"schemas"`
	ID          string          `json:"id"`
	DisplayName string          `json:"displayName"`
	Members     []ScimMemberRef `json:"members"`
	Meta        ScimMeta        `json:"meta"`
}

type scimGroupPlain struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	DisplayName string   `json:"displayName"`
	Meta        ScimMeta `json:"meta"`
}

type scimGroupList struct {
	Schemas      []string         `json:"schemas"`
	TotalResults int              `json:"totalResults"`
	StartIndex   int              `json:"startIndex"`
	ItemsPerPage int              `json:"itemsPerPage"`
	Resources    []scimGroupPlain `json:"Resources"`
}

func groupID(displayName string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(displayName))
}

// jsonbKeyOrder sorts keys the way Postgres stores jsonb object keys
// (shorter first, then bytewise), which is the Object.keys order TS saw.
func jsonbKeyOrder(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) < len(keys[j])
		}
		return keys[i] < keys[j]
	})
	return keys
}

// ListScimGroups mirrors listScimGroups.
func ListScimGroups(policy SecurityPolicy) scimGroupList {
	resources := []scimGroupPlain{}
	for _, name := range jsonbKeyOrder(policy.ScimGroupRoles) {
		resources = append(resources, scimGroupPlain{Schemas: []string{scimGroupSchema}, ID: groupID(name), DisplayName: name, Meta: ScimMeta{"Group"}})
	}
	return scimGroupList{Schemas: []string{scimListSchema}, TotalResults: len(resources), StartIndex: 1, ItemsPerPage: len(resources), Resources: resources}
}

// decodeGroupDisplayName mirrors Buffer.from(x, "base64url").toString("utf8"),
// which never throws: invalid characters are skipped.
func decodeGroupDisplayName(idOrName string) string {
	var clean strings.Builder
	for _, c := range idOrName {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			clean.WriteRune(c)
		case c == '+':
			clean.WriteRune('-')
		case c == '/':
			clean.WriteRune('_')
		case c == '=':
			goto done
		}
	}
done:
	s := clean.String()
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	return strings.ToValidUTF8(string(b), "�")
}

// PatchScimGroupBody mirrors the PATCH payload.
type PatchScimGroupBody struct {
	ID          *string         `json:"id"`
	DisplayName *string         `json:"displayName"`
	Operations  []ScimOperation `json:"Operations"`
}

// PatchScimGroupResult is the patch outcome.
type PatchScimGroupResult struct {
	Ignored     bool
	DisplayName string
	Members     []string
}

// PatchScimGroup mirrors patchScimGroup.
func (s *ScimService) PatchScimGroup(ctx context.Context, sc ScimOrgContext, groupIDOrName string, body PatchScimGroupBody) (PatchScimGroupResult, error) {
	displayName := ""
	if body.DisplayName != nil {
		displayName = jsTrim(*body.DisplayName)
	}
	if displayName == "" {
		displayName = decodeGroupDisplayName(groupIDOrName)
	}
	roleName := sc.SecurityPolicy.ScimGroupRoles[displayName]
	if roleName == "" || !IsIdpAssignableRole(roleName) {
		return PatchScimGroupResult{Ignored: true, DisplayName: displayName}, nil
	}
	var memberIDs []string
	seen := map[string]bool{}
	add := func(v string) {
		if !seen[v] {
			seen[v] = true
			memberIDs = append(memberIDs, v)
		}
	}
	for _, op := range body.Operations {
		lop := strings.ToLower(op.Op)
		if lop != "add" && lop != "replace" {
			continue
		}
		if op.Path != "" && op.Path != "members" {
			continue
		}
		var entries []any
		switch v := op.Value.(type) {
		case []any:
			entries = v
		case nil:
		default:
			if truthy(v) {
				entries = []any{v}
			}
		}
		for _, e := range entries {
			switch v := e.(type) {
			case string:
				add(v)
			case map[string]any:
				if str, ok := v["value"].(string); ok {
					add(str)
				}
			}
		}
	}
	if len(memberIDs) > 0 {
		orderedIDs := append([]string(nil), memberIDs...)
		sort.Strings(orderedIDs)
		if err := s.DB.Tx(ctx, func(ctx context.Context) error {
			q := s.DB.Q(ctx)
			if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+sc.OrganisationID); err != nil {
				return err
			}
			for _, userID := range orderedIDs {
				var id, role string
				// Non-UUID values cannot match; TS would surface a cast error as a
				// 400 "SCIM group patch failed". Keep that failure mode.
				err := q.QueryRow(ctx, `select id, role from organisation_members where organisation_id = $1 and user_id = $2 and deleted_at is null limit 1 for update`, sc.OrganisationID, userID).Scan(&id, &role)
				if db.IsNoRows(err) {
					continue
				}
				if err != nil {
					return err
				}
				if role == roleName || scimProtectedRoles[role] {
					continue
				}
				revokedAt := time.Now()
				if _, err := q.Exec(ctx, `update organisation_members set role = $2, sessions_revoked_at = $3 where id = $1 and organisation_id = $4`, id, roleName, revokedAt, sc.OrganisationID); err != nil {
					return err
				}
				meta := map[string]any{"group": displayName, "from": role, "to": roleName}
				var hasOtherOrg bool
				if err := q.QueryRow(ctx, `select exists (
  select 1 from organisation_members om join organisations oo on oo.id = om.organisation_id
  where om.user_id = $1 and om.organisation_id <> $2 and om.deleted_at is null and oo.deleted_at is null
)`, userID, sc.OrganisationID).Scan(&hasOtherOrg); err != nil {
					return err
				}
				if !hasOtherOrg {
					res, err := q.Exec(ctx, `delete from sessions where user_id = $1 or lower(impersonated_by) = lower($1::text)`, userID)
					if err != nil {
						return err
					}
					meta["sessionsEnded"] = res.RowsAffected()
				} else {
					impRes, err := q.Exec(ctx, `delete from sessions where lower(impersonated_by) = lower($1::text)`, userID)
					if err != nil {
						return err
					}
					if n := impRes.RowsAffected(); n > 0 {
						meta["impersonationSessionsEnded"] = n
					}
				}
				if roleName == string(authz.ReadOnly) {
					eng, err := q.Exec(ctx, `update engagement_members set role = 'read_only' where organisation_id = $1 and user_id = $2 and deleted_at is null and role <> 'read_only'`, sc.OrganisationID, userID)
					if err != nil {
						return err
					}
					if n := eng.RowsAffected(); n > 0 {
						meta["engagementRolesDowngraded"] = n
					}
				} else if authz.IsClientRole(roleName) {
					eng, err := q.Exec(ctx, `update engagement_members set deleted_at = now() where organisation_id = $1 and user_id = $2 and deleted_at is null`, sc.OrganisationID, userID)
					if err != nil {
						return err
					}
					keys, err := q.Exec(ctx, `update api_keys set revoked_at = now() where organisation_id = $1 and user_id = $2 and kind = 'personal' and revoked_at is null`, sc.OrganisationID, userID)
					if err != nil {
						return err
					}
					if n := eng.RowsAffected(); n > 0 {
						meta["engagementsEnded"] = n
					}
					if n := keys.RowsAffected(); n > 0 {
						meta["apiAccessEnded"] = n
					}
				}
				if err := s.auditScim(ctx, sc.OrganisationID, "scim.group.role_changed", userID, meta); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return PatchScimGroupResult{}, err
		}
	}
	if memberIDs == nil {
		memberIDs = []string{}
	}
	return PatchScimGroupResult{DisplayName: displayName, Members: memberIDs}, nil
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0 && !math.IsNaN(x)
	case nil:
		return false
	}
	return true
}
