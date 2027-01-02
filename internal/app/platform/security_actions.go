package platform

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/outbound"
)

// Ports src/server/actions/security.ts. Plain form actions return
// {"ok":true}; useActionState actions return their state object as data
// with 200 (ARCHITECTURE.md §8).

var roleNames = func() []string {
	out := make([]string, len(authz.Roles))
	for i, r := range authz.Roles {
		out[i] = string(r)
	}
	return out
}()

func secActor(a authz.Actor) SecurityActor {
	return SecurityActor{OrganisationID: a.OrganisationID, UserID: a.UserID, ImpersonatedBy: a.ImpersonatedBy}
}

// requireUserManage mirrors requirePermission("user:manage").
func (h *handler) requirePerm(w http.ResponseWriter, r *http.Request, p authz.Permission) (authz.Actor, bool) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, p, "")
	if err != nil {
		httpx.WriteActionError(w, r, err, "The action could not be completed")
		return authz.Actor{}, false
	}
	return actor, true
}

// runAction runs fn in the actor's tenant scope and writes {"ok":true} or
// the action error. The TS actions used the owner db for these tables;
// those without RLS behave the same either way, RLS tables need the scope.
func (h *handler) runAction(w http.ResponseWriter, r *http.Request, actor authz.Actor, fallback string, fn func(ctx context.Context) error) {
	if err := h.d.Auth.RunInOrganisation(r.Context(), actor, fn); err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	writeOK(w, nil)
}

func (h *handler) revokeOwnSession(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	sessionID, err := uuidField(f, "sessionId")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	h.runAction(w, r, actor, "", func(ctx context.Context) error {
		return h.revokeOwnSessionVia(ctx, actor, sessionID)
	})
}

func (h *handler) revokeUserSessions(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	userID, err := uuidField(f, "userId")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	h.runAction(w, r, actor, "", func(ctx context.Context) error {
		return h.revokeUserSessionsVia(ctx, actor, userID)
	})
}

func (h *handler) createInvitation(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := enumField(f, "role", roleNames)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	if !authz.CanGrantRole(authz.Role(actor.Role), authz.Role(role)) {
		httpx.WriteActionError(w, r, apperr.Domain("Cannot invite a more privileged role"), "")
		return
	}
	address, err := emailField(f, "email")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	// Email delivery is network I/O: commit the invitation first (the TS
	// action had no surrounding transaction either).
	if err := h.createInvitationVia(db.WithoutScope(r.Context()), actor, address, role); err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	writeOK(w, nil)
}

func (h *handler) updateMemberRole(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	userID, err := uuidField(f, "userId")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	role, err := enumField(f, "role", roleNames)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	h.runAction(w, r, actor, "", func(ctx context.Context) error {
		return h.updateMemberRoleVia(ctx, actor, userID, role)
	})
}

func (h *handler) removeMember(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	userID, err := uuidField(f, "userId")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	h.runAction(w, r, actor, "", func(ctx context.Context) error {
		p := h.d.Services.AccountSecurity()
		if p == nil {
			return apperr.ServerFault("Account security is not available")
		}
		return p.RemoveOrganisationMember(ctx, actor, userID)
	})
}

func (h *handler) revokeInvitation(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	id, err := uuidField(f, "invitationId")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	h.runAction(w, r, actor, "", func(ctx context.Context) error {
		return h.revokeInvitationVia(ctx, actor, id)
	})
}

// acceptInvitation mirrors acceptInvitationAction(token): session only,
// then redirect("/dashboard"). auth-core's /invite/:token page posts to its
// own POST /api/app/authcore/invite/{token}/accept (same contract); this
// endpoint stays as the platform-owned equivalent and delegates to the same
// AccountSecurity implementation when auth-core is registered.
func (h *handler) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	s, err := h.d.Auth.RequireSession(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	token := chi.URLParam(r, "token")
	if utf16Len(token) < 20 {
		httpx.WriteActionError(w, r, tooSmall("token", 20), "")
		return
	}
	orgID, err := h.acceptInvitationVia(r.Context(), s.User.ID, s.User.Email, token)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	if orgID != "" {
		maxAge := 60 * 60 * 24 * 30
		w.Header().Add("Set-Cookie", session.Serialize(authz.ActiveOrganisationCookie, orgID, session.CookieOptions{
			MaxAge: &maxAge, Path: "/", HTTPOnly: true, Secure: h.d.Config.SecureCookies || h.d.Config.Production, SameSite: "lax"}))
	}
	writeRedirect(w, "/dashboard")
}

func (h *handler) placeLegalHold(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	evidenceID, err := uuidField(f, "evidenceId")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	reason, err := requireString(f, "reason")
	if err == nil {
		reason = trimJS(reason)
		err = lengthCheck("reason", reason, 4, 500)
	}
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	h.runAction(w, r, actor, "", func(ctx context.Context) error {
		_, err := h.PlaceLegalHold(ctx, secActor(actor), evidenceID, reason)
		return err
	})
}

func (h *handler) releaseLegalHold(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	holdID, err := uuidField(f, "holdId")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	h.runAction(w, r, actor, "", func(ctx context.Context) error {
		_, err := h.ReleaseLegalHold(ctx, secActor(actor), holdID)
		return err
	})
}

func (h *handler) purgeRetention(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	confirmation, err := requireString(f, "confirmation")
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	// Each claim/finish commits separately and storage deletion runs outside
	// any transaction, so this runs per statement in the tenant scope.
	// PurgeExpiredEvidence checks the "PURGE n" confirmation before it needs
	// storage, like TS (the expected-count check precedes storage()).
	_, err = h.PurgeExpiredEvidence(r.Context(), actor.OrganisationID, PurgeOptions{ActorID: actor.UserID, Confirmation: &confirmation, Provider: h.d.Storage})
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	writeOK(w, nil)
}

func (h *handler) updateDataRegion(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requirePerm(w, r, authz.UserManage)
	if !ok {
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	region, has := f.orEmpty("dataRegion")
	if !has {
		region = "ap-southeast-2"
	}
	region = trimJS(region)
	if err := lengthCheck("dataRegion", region, 2, 64); err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	expectedUpdatedAt, err := optionalExpectedUpdatedAt(f)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	ctx := r.Context()
	var previous *string
	// organisations has no RLS: owner transaction like db.transaction().
	err = h.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var updatedAt time.Time
		err := q.QueryRow(ctx, `select data_region, updated_at from organisations where id = $1 and deleted_at is null limit 1 for update`, actor.OrganisationID).Scan(&previous, &updatedAt)
		if db.IsNoRows(err) {
			return apperr.Domain("Organisation was not found")
		}
		if err != nil {
			return err
		}
		if expectedUpdatedAt != nil && db.JSTime(updatedAt) != db.JSTime(*expectedUpdatedAt) {
			return apperr.Conflict(staleSettingsError)
		}
		if _, err := q.Exec(ctx, `update organisations set data_region = $2, updated_at = greatest(now(), updated_at + interval '1 millisecond') where id = $1 and deleted_at is null`, actor.OrganisationID, region); err != nil {
			return err
		}
		return h.d.Audit.Record(ctx, audit_meta(r), auditEvent(actor, "organisation.data_region.updated", map[string]any{"from": previous, "to": region}, nil, nil).Event)
	})
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	writeOK(w, nil)
}

var mfaModes = []string{"optional", "admin_required", "all_users_required"}

// securityPolicy is organisations.security_policy, kept as an ordered raw
// object so keys we don't touch survive byte-for-byte.
type securityPolicy = orderedObject

const staleSettingsError = "Organisation settings changed in another window. Reload before saving."

func optionalExpectedUpdatedAt(f form) (*time.Time, error) {
	raw, ok := f.orEmpty("expectedUpdatedAt")
	if !ok {
		return nil, nil
	}
	raw = trimJS(raw)
	if raw == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return nil, fieldErr("expectedUpdatedAt", "Invalid timestamp")
	}
	return &t, nil
}

func (h *handler) lockPolicy(ctx context.Context, organisationID string, expectedUpdatedAt *time.Time) (securityPolicy, error) {
	var raw []byte
	var updatedAt time.Time
	err := h.d.DB.Q(ctx).QueryRow(ctx, `select security_policy, updated_at from organisations where id = $1 and deleted_at is null limit 1 for update`, organisationID).Scan(&raw, &updatedAt)
	if db.IsNoRows(err) {
		return nil, apperr.Domain("Organisation was not found")
	}
	if err != nil {
		return nil, err
	}
	if expectedUpdatedAt != nil && db.JSTime(updatedAt) != db.JSTime(*expectedUpdatedAt) {
		return nil, apperr.Conflict(staleSettingsError)
	}
	return parseOrdered(raw), nil
}

func (h *handler) savePolicy(ctx context.Context, organisationID string, p securityPolicy) error {
	_, err := h.d.DB.Q(ctx).Exec(ctx, `update organisations set security_policy = $2, updated_at = greatest(now(), updated_at + interval '1 millisecond') where id = $1 and deleted_at is null`, organisationID, p.JSON())
	return err
}

func isAuthOrMFAError(err error) bool {
	e, ok := apperr.As(err)
	return ok && (e.Status == http.StatusUnauthorized || e.Code == "mfa_required")
}

func (h *handler) writeStateActionError(w http.ResponseWriter, r *http.Request, actor authz.Actor, err error, fallback string) {
	authz.RecordInBandRefusal(h.auditLogger(), r, actor, err)
	writeOK(w, stateResult{Error: userFacing(err, fallback)})
}

func (h *handler) saveMFAPolicy(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.UserManage, "")
	if err != nil {
		if isAuthOrMFAError(err) {
			httpx.WriteError(w, r, err)
			return
		}
		h.writeStateActionError(w, r, actor, err, "Could not save MFA requirement")
		return
	}
	if err := authz.RefuseImpersonation(r.Context(), actor, "mfa_policy:manage", "change organisation MFA policy"); err != nil {
		h.writeStateActionError(w, r, actor, err, "Could not save MFA requirement")
		return
	}
	state := func() stateResult {
		f, err := readForm(r)
		if err != nil {
			return stateResult{Error: userFacing(err, "Could not save MFA requirement")}
		}
		mode, ok := f.get("mfaMode")
		if !ok || !contains(mfaModes, mode) {
			return stateResult{Error: "Choose a valid MFA requirement"}
		}
		raw, has := f.orEmpty("mfaGracePeriodDays")
		if !has {
			raw = "0"
		}
		days, msg := coerceGraceDays(raw)
		if msg != "" {
			return stateResult{Error: msg}
		}
		expectedUpdatedAt, err := optionalExpectedUpdatedAt(f)
		if err != nil {
			return stateResult{Error: userFacing(err, "Could not save MFA requirement")}
		}
		var previous securityPolicy
		err = h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
			current, err := h.lockPolicy(ctx, actor.OrganisationID, expectedUpdatedAt)
			if err != nil {
				return err
			}
			previous = current.Clone()
			current.Set("mfaMode", mode)
			current.Set("mfaGracePeriodDays", days)
			if err := h.savePolicy(ctx, actor.OrganisationID, current); err != nil {
				return err
			}
			return h.d.Audit.Record(ctx, audit_meta(r), auditEvent(actor, "organisation.mfa_policy.updated", nil,
				map[string]any{"mfaMode": previous.GetOrNil("mfaMode"), "mfaGracePeriodDays": previous.GetOrNil("mfaGracePeriodDays")},
				map[string]any{"mfaMode": mode, "mfaGracePeriodDays": days}).Event)
		})
		if err != nil {
			return stateResult{Error: userFacing(err, "Could not save MFA requirement")}
		}
		return stateResult{Message: "MFA requirement saved."}
	}()
	writeOK(w, state)
}

var (
	graceDecimalPattern = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)
	graceHexPattern     = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
)

// coerceGraceDays mirrors z.coerce.number().int().min(0).max(30) with the
// action's messages.
func coerceGraceDays(raw string) (int, string) {
	trimmed := strings.TrimSpace(raw)
	var v float64
	switch {
	case trimmed == "":
		v = 0
	case graceHexPattern.MatchString(trimmed):
		n, err := strconv.ParseUint(trimmed[2:], 16, 64)
		if err != nil {
			return 0, "Grace period must be between 0 and 30 days"
		}
		v = float64(n)
	case graceDecimalPattern.MatchString(trimmed):
		var err error
		v, err = strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, "Grace period must be a number of days"
		}
	default:
		return 0, "Grace period must be a number of days"
	}
	if v != math.Trunc(v) {
		return 0, "Grace period must be a whole number of days"
	}
	if v < 0 || v > 30 {
		return 0, "Grace period must be between 0 and 30 days"
	}
	return int(v), ""
}

// ---- Jira (src/server/services/jira.ts save/test) ----

// jiraOutboundConfig is the SSRF policy and HTTP client for Jira calls
// (assertPublicHttpUrl + outboundFetch). Tests swap DNS and the dialer; the
// URL and address checks always run.
type jiraOutboundConfig struct {
	options outbound.Options
	client  func(outbound.Options, time.Duration) *http.Client
}

var jiraOutbound = jiraOutboundConfig{client: outbound.Client}

func (h *handler) saveJiraConnection(w http.ResponseWriter, r *http.Request) {
	const fallback = "Could not save Jira connection"
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		if isAuthOrMFAError(err) {
			httpx.WriteError(w, r, err)
			return
		}
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	state := func() stateResult {
		f, err := readForm(r)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		baseURL, err := requireString(f, "baseUrl")
		if err == nil && !isURL(baseURL) {
			err = fieldErr("baseUrl", "Invalid URL")
		}
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		address, err := emailField(f, "email")
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		token, err := requireString(f, "apiToken")
		if err == nil {
			err = lengthCheck("apiToken", token, 8, 4096)
		}
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		if strings.ContainsAny(address, "\r\n\x00:") || strings.ContainsAny(token, "\r\n\x00") {
			return stateResult{Error: "Jira credentials must not contain control characters"}
		}
		var projectKey, issueType *string
		if v, ok := f.orEmpty("projectKey"); ok {
			v = trimJS(v)
			if err := lengthCheck("projectKey", v, 0, 32); err != nil {
				return stateResult{Error: userFacing(err, fallback)}
			}
			projectKey = &v
		}
		if v, ok := f.orEmpty("issueType"); ok {
			v = trimJS(v)
			if err := lengthCheck("issueType", v, 0, 64); err != nil {
				return stateResult{Error: userFacing(err, fallback)}
			}
			issueType = &v
		}
		enabled := f.checkbox("enabled")
		// saveJiraConnection: jiraConfigSchema re-validates (min(1) on keys).
		base := strings.TrimRight(baseURL, "/")
		if !isURL(base) {
			return stateResult{Error: "Invalid URL"}
		}
		if projectKey != nil && *projectKey == "" {
			return stateResult{Error: "Too small: expected string to have >=1 characters"}
		}
		if issueType != nil && *issueType == "" {
			return stateResult{Error: "Too small: expected string to have >=1 characters"}
		}
		if _, err := outbound.AssertPublicHTTPURL(r.Context(), base, jiraOutbound.options); err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		config := orderedObject{}
		config.Set("baseUrl", base)
		config.Set("email", address)
		config.Set("apiToken", token)
		if projectKey != nil {
			config.Set("projectKey", *projectKey)
		}
		if issueType != nil {
			config.Set("issueType", *issueType)
		}
		encrypted, err := h.encryptIntegrationSecret(string(config.JSON()))
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, "integration_connection:"+actor.OrganisationID+":jira"); err != nil {
				return err
			}
			var existing string
			err := q.QueryRow(ctx, `select id from integration_connections where organisation_id = $1 and provider = 'jira' limit 1 for update`, actor.OrganisationID).Scan(&existing)
			switch {
			case err == nil:
				_, err = q.Exec(ctx, `update integration_connections set configuration_encrypted = $2, enabled = $3 where id = $1 and organisation_id = $4`, existing, encrypted, enabled, actor.OrganisationID)
			case db.IsNoRows(err):
				_, err = q.Exec(ctx, `insert into integration_connections (organisation_id, provider, configuration_encrypted, enabled)
values ($1, 'jira', $2, $3)`, actor.OrganisationID, encrypted, enabled)
			}
			if err != nil {
				return err
			}
			return h.auditDirect(ctx, auditEvent(actor, "integration.jira.saved", map[string]any{"provider": "jira", "baseUrl": base}, nil, nil).withTarget("integration_connection", actor.OrganisationID).Event)
		})
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		return stateResult{Message: "Jira connection saved."}
	}()
	writeOK(w, state)
}

func jiraRequestError(err error, fallback string) string {
	var urlErr *outbound.URLError
	if errors.As(err, &urlErr) && urlErr.Message != "" {
		return urlErr.Message
	}
	return fmt.Sprintf("%s (%s)", fallback, outbound.ErrorCategory(err))
}

func (h *handler) testJiraConnection(w http.ResponseWriter, r *http.Request) {
	const fallback = "Jira connection test failed"
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		if isAuthOrMFAError(err) {
			httpx.WriteError(w, r, err)
			return
		}
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	state := func() stateResult {
		var encrypted string
		var enabled bool
		err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
			return h.d.DB.Q(ctx).QueryRow(ctx, `select configuration_encrypted, enabled from integration_connections
where organisation_id = $1 and provider = 'jira' limit 1`, actor.OrganisationID).Scan(&encrypted, &enabled)
		})
		if db.IsNoRows(err) || (err == nil && !enabled) {
			return stateResult{Error: "Jira integration is not configured"}
		}
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		plain, err := h.decryptIntegrationSecret(encrypted)
		if err != nil {
			return stateResult{Error: "Encrypted integration value is invalid"}
		}
		var config struct {
			BaseURL  string `json:"baseUrl"`
			Email    string `json:"email"`
			APIToken string `json:"apiToken"`
		}
		if err := json.Unmarshal([]byte(plain), &config); err != nil || !isURL(config.BaseURL) || !isEmail(config.Email) || len(config.APIToken) < 8 || strings.ContainsAny(config.Email, "\r\n\x00:") || strings.ContainsAny(config.APIToken, "\r\n\x00") {
			return stateResult{Error: fallback}
		}
		target := strings.TrimRight(config.BaseURL, "/") + "/rest/api/3/myself"
		validated, err := outbound.AssertPublicHTTPURL(r.Context(), target, jiraOutbound.options)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, validated.String(), nil)
		if err != nil {
			return stateResult{Error: fallback}
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(config.Email+":"+config.APIToken)))
		req.Header.Set("Accept", "application/json")
		client := jiraOutbound.client(jiraOutbound.options, 10*time.Second)
		defer client.CloseIdleConnections()
		resp, err := client.Do(req)
		if err != nil {
			return stateResult{Error: jiraRequestError(err, fallback)}
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return stateResult{Error: fmt.Sprintf("Jira connection test failed (HTTP %d)", resp.StatusCode)}
		}
		// response.json(): a non-JSON 2xx body is a SyntaxError whose message
		// userFacingError surfaces.
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		if err := jsonParseError(raw); err != nil {
			return stateResult{Error: err.Error()}
		}
		var body struct {
			DisplayName string `json:"displayName"`
		}
		_ = json.Unmarshal(raw, &body)
		msg := "Jira OK"
		if body.DisplayName != "" {
			msg += ": " + body.DisplayName
		}
		return stateResult{Message: msg}
	}()
	writeOK(w, state)
}

// ---- SCIM token + domains (scim.ts / domain-verification.ts) ----

// SCIM token and domain actions (createScimTokenAction,
// add/verify/removeScimDomainAction). The services are auth-federation's
// (scim.ts, domain-verification.ts), reached through app.ScimAdmin.

func (h *handler) scimAdmin() (app.ScimAdmin, error) {
	if p := h.d.Services.ScimAdmin(); p != nil {
		return p, nil
	}
	return nil, apperr.ServerFault("SCIM service is not available")
}

func (h *handler) createSCIMToken(w http.ResponseWriter, r *http.Request) {
	const fallback = "Could not create SCIM token"
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		if isAuthOrMFAError(err) {
			httpx.WriteError(w, r, err)
			return
		}
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	if err := authz.RefuseImpersonation(r.Context(), actor, "scim_token:create", "create SCIM tokens"); err != nil {
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	state := func() stateResult {
		p, err := h.scimAdmin()
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		plaintext, err := p.CreateScimToken(db.WithoutScope(r.Context()), actor.OrganisationID, actor.UserID)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		return stateResult{Secret: plaintext, Message: "Copy this SCIM bearer token now. It cannot be shown again."}
	}()
	writeOK(w, state)
}

const scimTxtPrefix = "_dingodocs-verification"
const scimTxtValuePrefix = "dingodocs-domain-verification="

func scimDomainInput(f form) (string, error) {
	v, err := requireString(f, "domain")
	if err != nil {
		return "", err
	}
	v = trimJS(v)
	if v == "" {
		return "", fieldErr("domain", "Enter a domain")
	}
	if err := lengthCheck("domain", v, 0, 253); err != nil {
		return "", err
	}
	return v, nil
}

func scimDomains(p securityPolicy) []orderedObject {
	var out []orderedObject
	raw, ok := p.GetRaw("scimDomains")
	if !ok {
		return nil
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil
	}
	for _, it := range items {
		out = append(out, parseOrdered(it))
	}
	return out
}

func (h *handler) scimDomainAction(w http.ResponseWriter, r *http.Request, fallback string, fn func(ctx context.Context, p app.ScimAdmin, actor authz.Actor, domain string) (string, error)) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		if isAuthOrMFAError(err) {
			httpx.WriteError(w, r, err)
			return
		}
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	if err := authz.RefuseImpersonation(r.Context(), actor, "scim_domain:manage", "change verified SCIM domains"); err != nil {
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	state := func() stateResult {
		f, err := readForm(r)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		domain, err := scimDomainInput(f)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		p, err := h.scimAdmin()
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		msg, err := fn(db.WithoutScope(r.Context()), p, actor, domain)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		return stateResult{Message: msg}
	}()
	writeOK(w, state)
}

func (h *handler) addSCIMDomain(w http.ResponseWriter, r *http.Request) {
	h.scimDomainAction(w, r, "Could not add SCIM domain", func(ctx context.Context, p app.ScimAdmin, actor authz.Actor, input string) (string, error) {
		domain, token, err := p.AddScimDomain(ctx, actor.OrganisationID, actor.UserID, input)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Create a TXT record %s.%s with value %s%s, then select Verify.", scimTxtPrefix, domain, scimTxtValuePrefix, token), nil
	})
}

func (h *handler) verifySCIMDomain(w http.ResponseWriter, r *http.Request) {
	h.scimDomainAction(w, r, "Could not verify SCIM domain", func(ctx context.Context, p app.ScimAdmin, actor authz.Actor, input string) (string, error) {
		domain, err := p.VerifyScimDomain(ctx, actor.OrganisationID, actor.UserID, input)
		if err != nil {
			return "", err
		}
		return domain + " is verified for SCIM provisioning.", nil
	})
}

func (h *handler) removeSCIMDomain(w http.ResponseWriter, r *http.Request) {
	h.scimDomainAction(w, r, "Could not remove SCIM domain", func(ctx context.Context, p app.ScimAdmin, actor authz.Actor, input string) (string, error) {
		if err := p.RemoveScimDomain(ctx, actor.OrganisationID, actor.UserID, input); err != nil {
			return "", err
		}
		return "SCIM domain removed.", nil
	})
}

// ---- SSO policy ----

var attributePattern = regexp.MustCompile(`^[^\s<>"']*$`)
var pemBlockPattern = regexp.MustCompile(`-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----`)
var certWhitespacePattern = regexp.MustCompile(`\s+`)

// idpCertificates mirrors idpCertificates (saml-config.ts).
func idpCertificates(value string) []string {
	if blocks := pemBlockPattern.FindAllString(value, -1); len(blocks) > 0 {
		for i := range blocks {
			blocks[i] = strings.TrimSpace(blocks[i])
		}
		return blocks
	}
	body := certWhitespacePattern.ReplaceAllString(value, "")
	var lines []string
	for len(body) > 64 {
		lines = append(lines, body[:64])
		body = body[64:]
	}
	if body != "" {
		lines = append(lines, body)
	}
	return []string{"-----BEGIN CERTIFICATE-----\n" + strings.Join(lines, "\n") + "\n-----END CERTIFICATE-----"}
}

func assertCertificate(p string) error {
	block, _ := pem.Decode([]byte(p))
	if block == nil {
		return apperr.Domain("The SAML IdP certificate isn't a valid PEM or base64 X.509 certificate")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		// Node's X509Certificate accepts negative serial numbers (some legacy
		// IdP certificates have them); Go 1.23+ refuses them. Accept a
		// certificate whose only defect is that, like TS did.
		if !strings.Contains(err.Error(), "negative serial number") || !parsesWithNegativeSerial(block.Bytes) {
			return apperr.Domain("The SAML IdP certificate isn't a valid PEM or base64 X.509 certificate")
		}
	}
	return nil
}

var scimProtectedRoles = []string{"platform_administrator", "organisation_owner"}

const scimGroupRolesError = "SCIM group roles must be a JSON object mapping group names to roles"

// parseScimGroupRoles mirrors parseScimGroupRoles (scim.ts).
func parseScimGroupRoles(raw string, actorRole authz.Role) (orderedObject, error) {
	var probe any
	if json.Unmarshal([]byte(raw), &probe) != nil {
		return nil, apperr.Domain(scimGroupRolesError)
	}
	if _, ok := probe.(map[string]any); !ok {
		return nil, apperr.Domain(scimGroupRolesError)
	}
	obj := parseOrdered([]byte(raw))
	for _, kv := range obj {
		var role string
		if json.Unmarshal(kv.Value, &role) != nil {
			return nil, apperr.Domain(scimGroupRolesError)
		}
	}
	for _, kv := range obj {
		var role string
		_ = json.Unmarshal(kv.Value, &role)
		if !authz.IsRole(role) || contains(scimProtectedRoles, role) || !authz.CanGrantRole(actorRole, authz.Role(role)) {
			return nil, apperr.Domain(fmt.Sprintf(`SCIM group "%s" cannot be mapped to role "%s"`, kv.Key, role))
		}
	}
	return obj, nil
}

// ssoAuditSummary mirrors ssoAuditSummary (never the raw secret/certificate).
func ssoAuditSummary(p securityPolicy) orderedObject {
	sso := orderedObject{}
	if raw, ok := p.GetRaw("sso"); ok {
		sso = parseOrdered(raw)
	}
	nullable := func(key string) any {
		if raw, ok := sso.GetRaw(key); ok {
			return json.RawMessage(raw)
		}
		return nil
	}
	var entryPointHost any
	if ep := sso.GetString("entryPoint"); ep != "" {
		if u, ok := parseWHATWGURL(ep); ok {
			entryPointHost = u.Host
		} else {
			entryPointHost = "(invalid URL)"
		}
	}
	var certSHA any
	if cert := sso.GetString("certificate"); cert != "" {
		sum := sha256.Sum256([]byte(strings.TrimSpace(cert)))
		certSHA = hex.EncodeToString(sum[:])
	}
	isTrue := func(key string) bool {
		raw, ok := sso.GetRaw(key)
		return ok && string(raw) == "true"
	}
	out := orderedObject{}
	out.Set("protocol", nullable("protocol"))
	out.Set("issuer", nullable("issuer"))
	out.Set("clientId", nullable("clientId"))
	out.Set("entryPointHost", entryPointHost)
	out.Set("certificateSha256", certSHA)
	out.Set("confidentialClient", sso.GetString("clientSecretEncrypted") != "")
	out.Set("groupRoles", nullable("groupRoles"))
	out.Set("emailAttribute", nullable("emailAttribute"))
	out.Set("groupsAttribute", nullable("groupsAttribute"))
	out.Set("jitProvisioning", isTrue("jitProvisioning"))
	out.Set("allowIdpInitiated", isTrue("allowIdpInitiated"))
	out.Set("idpEnforcesMfa", isTrue("idpEnforcesMfa"))
	out.Set(authz.OIDCMFAConfirmedKey, isTrue(authz.OIDCMFAConfirmedKey))
	var scim any
	if raw, ok := p.GetRaw("scimGroupRoles"); ok {
		scim = json.RawMessage(raw)
	}
	out.Set("scimGroupRoles", scim)
	return out
}

// oidcMFAMessage says what "the identity provider enforces MFA" means for the
// provider just saved ("" when the option is off).
func oidcMFAMessage(p securityPolicy, enforced bool) string {
	if !enforced {
		return ""
	}
	var policy map[string]any
	_ = json.Unmarshal(p.JSON(), &policy)
	sso, _ := policy["sso"].(map[string]any)
	issuer, _ := sso["issuer"].(string)
	kind, directory := authz.ClassifyOIDCIssuer(issuer)
	switch {
	case kind == authz.OIDCIssuerGoogle && len(authz.VerifiedDomains(policy)) == 0:
		return " Google sign-ins do not count as multi-factor authentication yet: verify your Google Workspace domain under SCIM domains first."
	case kind == authz.OIDCIssuerGoogle:
		return " Google sign-ins with an account in one of your verified domains now count as multi-factor authentication."
	case kind == authz.OIDCIssuerMicrosoft && directory == "":
		return " Microsoft sign-ins do not count as multi-factor authentication: the issuer must contain your own directory (tenant) ID."
	case kind == authz.OIDCIssuerShared:
		return " Sign-ins through this provider do not count as multi-factor authentication, because anybody can have an account there."
	}
	return " Sign-ins through this provider now count as multi-factor authentication."
}

func (h *handler) saveSSOPolicy(w http.ResponseWriter, r *http.Request) {
	const fallback = "Could not save SSO policy"
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		if isAuthOrMFAError(err) {
			httpx.WriteError(w, r, err)
			return
		}
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	if err := authz.RefuseImpersonation(r.Context(), actor, "sso:configure", "change SSO settings"); err != nil {
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	state := func() stateResult {
		fail := func(err error) stateResult { return stateResult{Error: userFacing(err, fallback)} }
		f, err := readForm(r)
		if err != nil {
			return fail(err)
		}
		protocol, err := enumField(f, "protocol", []string{"oidc", "saml"})
		if err != nil {
			return fail(err)
		}
		issuer, err := requireString(f, "issuer")
		if err == nil {
			issuer = trimJS(issuer)
			err = lengthCheck("issuer", issuer, 2, 500)
		}
		if err != nil {
			return fail(err)
		}
		clientID, err := requireString(f, "clientId")
		if err == nil {
			clientID = trimJS(clientID)
			err = lengthCheck("clientId", clientID, 1, 200)
		}
		if err != nil {
			return fail(err)
		}
		clientSecret, _ := f.orEmpty("clientSecret")
		entryPointRaw, entryPointPresent := f.get("entryPoint")
		if strings.ContainsAny(issuer, "\r\n\x00") || strings.ContainsAny(clientID, "\r\n\x00") || strings.ContainsAny(clientSecret, "\r\n\x00") || strings.ContainsAny(entryPointRaw, "\r\n\x00") {
			return stateResult{Error: "SSO identifiers and secrets must not contain control characters"}
		}
		entryPoint := trimJS(entryPointRaw)
		certificate, _ := f.orEmpty("certificate")
		scimGroupRolesRaw, scimPresent := f.get("scimGroupRoles")
		hasScim := scimPresent && trimJS(scimGroupRolesRaw) != ""
		groupRolesRaw, groupsPresent := f.get("groupRoles")
		hasGroups := groupsPresent && trimJS(groupRolesRaw) != ""
		attribute := func(key, label string) (string, error) {
			v, ok := f.orEmpty(key)
			if !ok {
				return "", nil
			}
			v = trimJS(v)
			if utf16Len(v) > 256 {
				return "", fieldErr(key, label+" must be at most 256 characters")
			}
			if !attributePattern.MatchString(v) {
				return "", fieldErr(key, label+" can't contain spaces or quotes")
			}
			return v, nil
		}
		emailAttribute, err := attribute("emailAttribute", "Email attribute")
		if err != nil {
			return fail(err)
		}
		groupsAttribute, err := attribute("groupsAttribute", "Groups attribute")
		if err != nil {
			return fail(err)
		}
		jit, idpInit, idpMFA := f.checkbox("jitProvisioning"), f.checkbox("allowIdpInitiated"), f.checkbox("idpEnforcesMfa")
		if protocol == "saml" && entryPoint != "" {
			// new URL(entryPoint).protocol === "https:" (WHATWG parsing).
			if u, ok := parseWHATWGURL(entryPoint); !ok || u.Protocol != "https:" {
				return stateResult{Error: "SAML entry point must be an https:// URL"}
			}
		}
		if certificate != "" {
			for _, c := range idpCertificates(certificate) {
				if err := assertCertificate(c); err != nil {
					return fail(err)
				}
			}
		}
		var parsedScim, parsedGroups orderedObject
		if hasScim {
			if parsedScim, err = parseScimGroupRoles(scimGroupRolesRaw, authz.Role(actor.Role)); err != nil {
				return fail(err)
			}
		}
		if hasGroups {
			if parsedGroups, err = parseScimGroupRoles(groupRolesRaw, authz.Role(actor.Role)); err != nil {
				return fail(err)
			}
		}
		var encryptedSecret string
		if clientSecret != "" {
			if encryptedSecret, err = h.encryptIntegrationSecret(clientSecret); err != nil {
				return fail(err)
			}
		}
		expectedUpdatedAt, err := optionalExpectedUpdatedAt(f)
		if err != nil {
			return fail(err)
		}
		var before, after securityPolicy
		err = h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
			current, err := h.lockPolicy(ctx, actor.OrganisationID, expectedUpdatedAt)
			if err != nil {
				return err
			}
			before = current.Clone()
			currentSSO := orderedObject{}
			if raw, ok := current.GetRaw("sso"); ok {
				currentSSO = parseOrdered(raw)
			}
			next := current.Clone()
			// { ...current, scimGroupRoles, sso }: an undefined scimGroupRoles
			// is dropped by JSON serialisation but keeps its key position.
			if parsedScim != nil {
				next.Set("scimGroupRoles", parsedScim)
			} else if scimPresent {
				next.Delete("scimGroupRoles")
			} else if _, ok := current.GetRaw("scimGroupRoles"); !ok {
				next.Delete("scimGroupRoles")
			}
			sso := orderedObject{}
			sso.Set("protocol", protocol)
			sso.Set("issuer", issuer)
			sso.Set("clientId", clientID)
			if encryptedSecret != "" {
				sso.Set("clientSecretEncrypted", encryptedSecret)
			} else if raw, ok := currentSSO.GetRaw("clientSecretEncrypted"); ok {
				sso.SetRaw("clientSecretEncrypted", raw)
			}
			if entryPoint != "" {
				sso.Set("entryPoint", entryPoint)
			} else if !entryPointPresent {
				if v := currentSSO.GetString("entryPoint"); v != "" {
					sso.Set("entryPoint", v)
				}
			}
			if certificate != "" {
				sso.Set("certificate", certificate)
			} else if v := currentSSO.GetString("certificate"); v != "" {
				sso.Set("certificate", v)
			}
			if parsedGroups != nil {
				sso.Set("groupRoles", parsedGroups)
			} else if !groupsPresent {
				if raw, ok := currentSSO.GetRaw("groupRoles"); ok {
					sso.SetRaw("groupRoles", raw)
				}
			}
			if emailAttribute != "" {
				sso.Set("emailAttribute", emailAttribute)
			}
			if groupsAttribute != "" {
				sso.Set("groupsAttribute", groupsAttribute)
			}
			sso.Set("jitProvisioning", jit)
			sso.Set("allowIdpInitiated", idpInit)
			sso.Set("idpEnforcesMfa", idpMFA)
			if protocol == "oidc" && idpMFA {
				// The option did nothing for OIDC in earlier versions. Saving it
				// now is what switches it on (see authz.OIDCMFAConfirmedKey).
				sso.Set(authz.OIDCMFAConfirmedKey, true)
			}
			next.Set("sso", sso)
			if protocol == "saml" {
				effectiveEntryPoint := sso.GetString("entryPoint")
				if effectiveEntryPoint == "" || sso.GetString("certificate") == "" {
					return apperr.Domain("SAML needs the IdP entry point (SSO URL) and signing certificate")
				}
				if u, ok := parseWHATWGURL(effectiveEntryPoint); !ok || u.Protocol != "https:" {
					return apperr.Domain("SAML entry point must be an https:// URL")
				}
			}
			after = next
			if err := h.savePolicy(ctx, actor.OrganisationID, next); err != nil {
				return err
			}
			prevSummary, nextSummary := ssoAuditSummary(before), ssoAuditSummary(after)
			changed := []string{}
			for _, kv := range nextSummary {
				prevRaw, _ := prevSummary.GetRaw(kv.Key)
				if string(prevRaw) != string(kv.Value) {
					changed = append(changed, kv.Key)
				}
			}
			return h.d.Audit.Record(ctx, audit_meta(r), auditEvent(actor, "organisation.sso_policy.updated",
				map[string]any{"changed": changed, "oidcClientRotated": clientSecret != ""},
				prevSummary.Map(), nextSummary.Map()).Event)
		})
		if err != nil {
			return fail(err)
		}
		if protocol == "oidc" {
			return stateResult{Message: "Per-org OIDC config stored. Deployment-wide env providers still apply; this config is for ACS/login redirect wiring." + oidcMFAMessage(after, idpMFA)}
		}
		return stateResult{Message: "SAML settings saved. Copy the entity ID and ACS URL below into your identity provider."}
	}()
	writeOK(w, state)
}

func (h *handler) isPlatformAdminActor(ctx context.Context, actor authz.Actor) bool {
	if authz.Role(actor.Role) == authz.PlatformAdministrator {
		return true
	}
	for _, id := range strings.Split(h.d.Config.Get("BETTER_AUTH_ADMIN_USER_IDS"), ",") {
		if trimmed := strings.TrimSpace(id); trimmed != "" && strings.EqualFold(trimmed, actor.UserID) {
			return true
		}
	}
	var role *string
	if err := h.d.DB.System().QueryRow(ctx, `select role from users where id = $1 limit 1`, actor.UserID).Scan(&role); err == nil && role != nil {
		for _, part := range strings.Split(*role, ",") {
			if strings.TrimSpace(part) == "admin" {
				return true
			}
		}
	}
	return false
}

func (h *handler) canManageInstallationSessionLimits(ctx context.Context, actor authz.Actor) bool {
	if h.isPlatformAdminActor(ctx, actor) {
		return true
	}
	r := authz.Role(actor.Role)
	if r != authz.OrganisationOwner && r != authz.OrganisationAdministrator {
		return false
	}
	var orgCount int
	if err := h.d.DB.System().QueryRow(ctx, `select count(*) from organisations where deleted_at is null`).Scan(&orgCount); err != nil {
		return false
	}
	return orgCount <= 1
}

// adoptDefaultSessionLimits switches an existing installation from the
// preserved 8-hour idle limit to the 15-minute idle / 12-hour absolute
// defaults in installation_settings, clamping active non-impersonated sessions
// and recording the audit event atomically in one transaction.
func (h *handler) adoptDefaultSessionLimits(w http.ResponseWriter, r *http.Request) {
	const fallback = "Could not update session limits"
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.UserManage, "")
	if err != nil {
		if isAuthOrMFAError(err) {
			httpx.WriteError(w, r, err)
			return
		}
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	if err := authz.RefuseImpersonation(r.Context(), actor, "session_policy:manage", "change installation session limits"); err != nil {
		h.writeStateActionError(w, r, actor, err, fallback)
		return
	}
	state := func() stateResult {
		if h.d.Sessions.HasEnvOverride() {
			return stateResult{Error: "Session limits are currently set via SESSION_IDLE_MINUTES or SESSION_ABSOLUTE_HOURS in the environment. Update or remove those variables to change them."}
		}
		if !h.canManageInstallationSessionLimits(r.Context(), actor) {
			authz.RecordInBandRefusal(h.auditLogger(), r, actor, apperr.PermissionDenied("session_policy:manage", "only a platform administrator can change installation session limits"))
			return stateResult{Error: "Only a platform administrator can change installation-wide session limits on a multi-organisation server."}
		}
		idleSec := int(session.DefaultIdleTimeout / time.Second)
		absSec := int(session.DefaultAbsoluteTTL / time.Second)
		var alreadyAdopted bool
		var currentIdle, currentAbs int
		var currentSource string
		err := h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var lockedIdle, lockedAbs int
			var lockedSource string
			err := q.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source
from installation_settings
where id = true
for update`).Scan(&lockedIdle, &lockedAbs, &lockedSource)
			if db.IsNoRows(err) {
				fallbackBefore := h.d.Sessions.Limits()
				lockedIdle = fallbackBefore.IdleSeconds
				lockedAbs = fallbackBefore.AbsoluteSeconds
				lockedSource = fallbackBefore.Source
				if lockedSource != session.SourceLegacy {
					alreadyAdopted = true
					currentIdle, currentAbs, currentSource = lockedIdle, lockedAbs, lockedSource
					return nil
				}
				if _, err := q.Exec(ctx, `insert into installation_settings (id, session_idle_seconds, session_absolute_seconds, session_limits_source, updated_at)
values (true, $1, $2, $3, now())
on conflict (id) do update
set session_idle_seconds = excluded.session_idle_seconds,
    session_absolute_seconds = excluded.session_absolute_seconds,
    session_limits_source = excluded.session_limits_source,
    updated_at = now()`, idleSec, absSec, session.SourceConfigured); err != nil {
					return err
				}
			} else if err != nil {
				return err
			} else {
				if lockedSource != session.SourceLegacy {
					alreadyAdopted = true
					currentIdle, currentAbs, currentSource = lockedIdle, lockedAbs, lockedSource
					return nil
				}
				if _, err := q.Exec(ctx, `update installation_settings
set session_idle_seconds = $1,
    session_absolute_seconds = $2,
    session_limits_source = $3,
    updated_at = now()
where id = true`, idleSec, absSec, session.SourceConfigured); err != nil {
					return err
				}
			}
			// Both expiry times of the sessions that exist follow at once.
			if _, err := session.ShortenSessions(ctx, q, time.Now(), session.DefaultIdleTimeout, session.DefaultAbsoluteTTL, ""); err != nil {
				return err
			}
			return h.d.Audit.Record(ctx, audit_meta(r), auditEvent(actor, "installation.session_limits.updated",
				nil,
				map[string]any{
					"idleSeconds":     lockedIdle,
					"absoluteSeconds": lockedAbs,
					"source":          lockedSource,
				},
				map[string]any{
					"idleSeconds":     idleSec,
					"absoluteSeconds": absSec,
					"source":          session.SourceConfigured,
				}).withTarget("installation_settings", "default").Event)
		})
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		if alreadyAdopted {
			if currentIdle >= 60 && currentAbs >= 900 && currentSource != "" {
				h.d.Sessions.SetLimits(time.Duration(currentIdle)*time.Second, time.Duration(currentAbs)*time.Second, currentSource, false)
			}
			return stateResult{Message: "Session limits are already updated."}
		}
		h.d.Sessions.SetLimits(session.DefaultIdleTimeout, session.DefaultAbsoluteTTL, session.SourceConfigured, false)
		return stateResult{Message: "Session limits updated to 15 minutes idle and 12 hours maximum."}
	}()
	writeOK(w, state)
}
