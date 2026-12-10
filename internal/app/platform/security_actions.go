package platform

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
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
	return SecurityActor{OrganisationID: a.OrganisationID, UserID: a.UserID}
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
	if err := h.acceptInvitationVia(r.Context(), s.User.ID, s.User.Email, token); err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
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
	ctx := r.Context()
	var previous *string
	// organisations has no RLS: owner transaction like db.transaction().
	err = h.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		err := q.QueryRow(ctx, `select data_region from organisations where id = $1 limit 1 for update`, actor.OrganisationID).Scan(&previous)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		_, err = q.Exec(ctx, `update organisations set data_region = $2, updated_at = now() where id = $1`, actor.OrganisationID, region)
		return err
	})
	if err == nil {
		err = h.d.Audit.Record(ctx, audit_meta(r), auditEvent(actor, "organisation.data_region.updated", map[string]any{"from": previous, "to": region}, nil, nil).Event)
	}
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

func (h *handler) lockPolicy(ctx context.Context, organisationID string) (securityPolicy, error) {
	var raw []byte
	err := h.d.DB.Q(ctx).QueryRow(ctx, `select security_policy from organisations where id = $1 limit 1 for update`, organisationID).Scan(&raw)
	if err != nil && !db.IsNoRows(err) {
		return nil, err
	}
	return parseOrdered(raw), nil
}

func (h *handler) savePolicy(ctx context.Context, organisationID string, p securityPolicy) error {
	_, err := h.d.DB.Q(ctx).Exec(ctx, `update organisations set security_policy = $2, updated_at = now() where id = $1`, organisationID, p.JSON())
	return err
}

func (h *handler) saveMFAPolicy(w http.ResponseWriter, r *http.Request) {
	state := func() stateResult {
		actor, _, err := h.d.Auth.RequirePermission(w, r, authz.UserManage, "")
		if err != nil {
			return stateResult{Error: userFacing(err, "Could not save MFA requirement")}
		}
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
		var previous securityPolicy
		err = h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
			current, err := h.lockPolicy(ctx, actor.OrganisationID)
			if err != nil {
				return err
			}
			previous = current.Clone()
			current.Set("mfaMode", mode)
			current.Set("mfaGracePeriodDays", days)
			return h.savePolicy(ctx, actor.OrganisationID, current)
		})
		if err == nil {
			err = h.d.Audit.Record(r.Context(), audit_meta(r), auditEvent(actor, "organisation.mfa_policy.updated", nil,
				map[string]any{"mfaMode": previous.GetOrNil("mfaMode"), "mfaGracePeriodDays": previous.GetOrNil("mfaGracePeriodDays")},
				map[string]any{"mfaMode": mode, "mfaGracePeriodDays": days}).Event)
		}
		if err != nil {
			return stateResult{Error: userFacing(err, "Could not save MFA requirement")}
		}
		return stateResult{Message: "MFA requirement saved."}
	}()
	writeOK(w, state)
}

// coerceGraceDays mirrors z.coerce.number().int().min(0).max(30) with the
// action's messages.
func coerceGraceDays(raw string) (int, string) {
	trimmed := strings.TrimSpace(raw)
	var v float64
	if trimmed == "" {
		v = 0
	} else if _, err := fmt.Sscanf(trimmed, "%g", &v); err != nil || fmt.Sprint(v) == "NaN" || !regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$|^0[xX][0-9a-fA-F]+$`).MatchString(trimmed) {
		return 0, "Grace period must be a number of days"
	}
	if v != float64(int64(v)) {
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
	state := func() stateResult {
		const fallback = "Could not save Jira connection"
		actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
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
			err = lengthCheck("apiToken", token, 8, 0)
		}
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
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
			var existing string
			err := q.QueryRow(ctx, `select id from integration_connections where organisation_id = $1 and provider = 'jira' limit 1`, actor.OrganisationID).Scan(&existing)
			switch {
			case err == nil:
				_, err = q.Exec(ctx, `update integration_connections set configuration_encrypted = $2, enabled = $3 where id = $1`, existing, encrypted, enabled)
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

func (h *handler) testJiraConnection(w http.ResponseWriter, r *http.Request) {
	state := func() stateResult {
		const fallback = "Jira connection test failed"
		actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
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
		if err := json.Unmarshal([]byte(plain), &config); err != nil || !isURL(config.BaseURL) || !isEmail(config.Email) || len(config.APIToken) < 8 {
			return stateResult{Error: fallback}
		}
		target := config.BaseURL + "/rest/api/3/myself"
		if _, err := outbound.AssertPublicHTTPURL(r.Context(), target, jiraOutbound.options); err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
		if err != nil {
			return stateResult{Error: fallback}
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(config.Email+":"+config.APIToken)))
		req.Header.Set("Accept", "application/json")
		resp, err := jiraOutbound.client(jiraOutbound.options, 10*time.Second).Do(req)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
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

func (h *handler) createSCIMToken(w http.ResponseWriter, r *http.Request) {
	state := func() stateResult {
		const fallback = "Could not create SCIM token"
		actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return stateResult{Error: fallback}
		}
		plaintext := "scim_" + base64.RawURLEncoding.EncodeToString(raw)
		sum := sha256.Sum256([]byte(plaintext))
		// scim_tokens / audit_events: no RLS (owner path like the TS).
		err = h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			if _, err := q.Exec(ctx, `update scim_tokens set revoked_at = now() where organisation_id = $1 and revoked_at is null`, actor.OrganisationID); err != nil {
				return err
			}
			var id string
			if err := q.QueryRow(ctx, `insert into scim_tokens (organisation_id, token_hash) values ($1, $2) returning id`, actor.OrganisationID, hex.EncodeToString(sum[:])).Scan(&id); err != nil {
				return err
			}
			return h.auditDirect(ctx, auditEvent(actor, "scim.token.created", nil, nil, nil).withTarget("scim_token", id).Event)
		})
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		return stateResult{Secret: plaintext, Message: "Copy this SCIM bearer token now. It cannot be shown again."}
	}()
	writeOK(w, state)
}

const scimTxtPrefix = "_dingodocs-verification"
const scimTxtValuePrefix = "dingodocs-domain-verification="

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	tldPattern   = regexp.MustCompile(`^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	sharedEmail  = []string{"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "bigpond.com"}
	publicSLD    = []string{"com", "net", "org", "edu", "gov", "co", "ac", "id", "asn"}
)

// normaliseScimDomain mirrors normaliseScimDomain.
func normaliseScimDomain(input string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(trimJS(input)), ".")
	labels := strings.Split(domain, ".")
	valid := len(domain) <= 253 && len(labels) >= 2
	for _, l := range labels {
		if !labelPattern.MatchString(l) || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			valid = false
		}
	}
	if !valid || !tldPattern.MatchString(labels[len(labels)-1]) {
		return "", apperr.Domain("Enter a valid domain name, such as example.com")
	}
	if len(labels) == 2 && contains(publicSLD, labels[0]) {
		return "", apperr.Domain(domain + " is a public suffix and can't be claimed")
	}
	for _, p := range sharedEmail {
		if domain == p || strings.HasSuffix(domain, "."+p) {
			return "", apperr.Domain(domain + " is a shared email provider and can't be claimed")
		}
	}
	return domain, nil
}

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

func (h *handler) scimDomainAction(w http.ResponseWriter, r *http.Request, fallback string, fn func(ctx context.Context, actor authz.Actor, domain string) (string, error)) {
	state := func() stateResult {
		actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		f, err := readForm(r)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		domain, err := scimDomainInput(f)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		msg, err := fn(r.Context(), actor, domain)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		return stateResult{Message: msg}
	}()
	writeOK(w, state)
}

func (h *handler) addSCIMDomain(w http.ResponseWriter, r *http.Request) {
	h.scimDomainAction(w, r, "Could not add SCIM domain", func(ctx context.Context, actor authz.Actor, input string) (string, error) {
		domain, err := normaliseScimDomain(input)
		if err != nil {
			return "", err
		}
		var token string
		err = h.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
			policy, err := h.lockPolicyActive(ctx, actor.OrganisationID)
			if err != nil {
				return err
			}
			domains := scimDomains(policy)
			for _, d := range domains {
				if d.GetString("domain") == domain {
					return apperr.Domain(domain + " has already been added")
				}
			}
			if len(domains) >= 20 {
				return apperr.Domain("An organisation can have at most 20 SCIM domains")
			}
			raw := make([]byte, 16)
			if _, err := rand.Read(raw); err != nil {
				return err
			}
			token = hex.EncodeToString(raw)
			entry := orderedObject{}
			entry.Set("domain", domain)
			entry.Set("token", token)
			domains = append(domains, entry)
			policy.Set("scimDomains", domains)
			if err := h.savePolicy(ctx, actor.OrganisationID, policy); err != nil {
				return err
			}
			return h.auditDirect(ctx, auditEvent(actor, "scim.domain.added", map[string]any{"domain": domain}, nil, nil).withTarget("scim_domain", domain).Event)
		})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Create a TXT record %s.%s with value %s%s, then select Verify.", scimTxtPrefix, domain, scimTxtValuePrefix, token), nil
	})
}

// lockPolicyActive mirrors lockPolicy in domain-verification.ts (active org only).
func (h *handler) lockPolicyActive(ctx context.Context, organisationID string) (securityPolicy, error) {
	var raw []byte
	err := h.d.DB.Q(ctx).QueryRow(ctx, `select security_policy from organisations where id = $1 and deleted_at is null limit 1 for update`, organisationID).Scan(&raw)
	if db.IsNoRows(err) {
		return nil, apperr.Domain("Organisation not found")
	}
	if err != nil {
		return nil, err
	}
	return parseOrdered(raw), nil
}

// txtLookup is overridable in tests.
var txtLookup = func(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (h *handler) verifySCIMDomain(w http.ResponseWriter, r *http.Request) {
	h.scimDomainAction(w, r, "Could not verify SCIM domain", func(ctx context.Context, actor authz.Actor, input string) (string, error) {
		domain, err := normaliseScimDomain(input)
		if err != nil {
			return "", err
		}
		var policyRaw []byte
		err = h.d.DB.System().QueryRow(ctx, `select security_policy from organisations where id = $1 and deleted_at is null limit 1`, actor.OrganisationID).Scan(&policyRaw)
		if db.IsNoRows(err) {
			return "", apperr.Domain("Organisation not found")
		}
		if err != nil {
			return "", err
		}
		var pending orderedObject
		for _, d := range scimDomains(parseOrdered(policyRaw)) {
			if d.GetString("domain") == domain {
				pending = d
			}
		}
		if pending == nil {
			return "", apperr.Domain(domain + " has not been added")
		}
		if _, ok := pending.GetRaw("verifiedAt"); ok {
			return domain + " is verified for SCIM provisioning.", nil
		}
		token := pending.GetString("token")
		name := scimTxtPrefix + "." + domain
		expected := scimTxtValuePrefix + token
		records, lookupErr := txtLookup(ctx, name)
		found := false
		if lookupErr == nil {
			for _, rec := range records {
				if strings.TrimSpace(rec) == expected {
					found = true
				}
			}
		}
		if !found {
			return "", apperr.Domain(fmt.Sprintf("TXT record %s with value %s was not found", name, expected))
		}
		err = h.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
			policy, err := h.lockPolicyActive(ctx, actor.OrganisationID)
			if err != nil {
				return err
			}
			domains := scimDomains(policy)
			index := -1
			for i, d := range domains {
				if d.GetString("domain") == domain && d.GetString("token") == token {
					index = i
				}
			}
			if index < 0 {
				return apperr.Domain(domain + " changed during verification")
			}
			q := h.d.DB.Q(ctx)
			if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "scim-domain:"+domain); err != nil {
				return err
			}
			var claimed bool
			if err := q.QueryRow(ctx, `select exists(select 1 from organisations where id <> $1 and deleted_at is null
and jsonb_path_exists(security_policy, '$.scimDomains[*] ? (@.domain == $d && exists(@.verifiedAt))', jsonb_build_object('d', $2::text)))`,
				actor.OrganisationID, domain).Scan(&claimed); err != nil {
				return err
			}
			if claimed {
				return apperr.Domain(domain + " is already verified by another organisation")
			}
			domains[index].Set("verifiedAt", db.JSTime(time.Now()))
			policy.Set("scimDomains", domains)
			if err := h.savePolicy(ctx, actor.OrganisationID, policy); err != nil {
				return err
			}
			return h.auditDirect(ctx, auditEvent(actor, "scim.domain.verified", map[string]any{"domain": domain}, nil, nil).withTarget("scim_domain", domain).Event)
		})
		if err != nil {
			return "", err
		}
		return domain + " is verified for SCIM provisioning.", nil
	})
}

func (h *handler) removeSCIMDomain(w http.ResponseWriter, r *http.Request) {
	h.scimDomainAction(w, r, "Could not remove SCIM domain", func(ctx context.Context, actor authz.Actor, input string) (string, error) {
		domain := strings.TrimSuffix(strings.ToLower(trimJS(input)), ".")
		err := h.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
			policy, err := h.lockPolicyActive(ctx, actor.OrganisationID)
			if err != nil {
				return err
			}
			domains := scimDomains(policy)
			index := -1
			for i, d := range domains {
				if d.GetString("domain") == domain {
					index = i
					break
				}
			}
			if index < 0 {
				return apperr.Domain(domain + " has not been added")
			}
			_, wasVerified := domains[index].GetRaw("verifiedAt")
			domains = append(domains[:index:index], domains[index+1:]...)
			policy.Set("scimDomains", domains)
			if err := h.savePolicy(ctx, actor.OrganisationID, policy); err != nil {
				return err
			}
			return h.auditDirect(ctx, auditEvent(actor, "scim.domain.removed", map[string]any{"domain": domain, "wasVerified": wasVerified}, nil, nil).withTarget("scim_domain", domain).Event)
		})
		if err != nil {
			return "", err
		}
		return "SCIM domain removed.", nil
	})
}

// ---- SSO policy ----

var attributePattern = regexp.MustCompile(`^[^\s<>"']*$`)
var pemBlockPattern = regexp.MustCompile(`-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----`)

// idpCertificates mirrors idpCertificates (saml-config.ts).
func idpCertificates(value string) []string {
	if blocks := pemBlockPattern.FindAllString(value, -1); len(blocks) > 0 {
		for i := range blocks {
			blocks[i] = strings.TrimSpace(blocks[i])
		}
		return blocks
	}
	body := regexp.MustCompile(`\s+`).ReplaceAllString(value, "")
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
	var scim any
	if raw, ok := p.GetRaw("scimGroupRoles"); ok {
		scim = json.RawMessage(raw)
	}
	out.Set("scimGroupRoles", scim)
	return out
}

func (h *handler) saveSSOPolicy(w http.ResponseWriter, r *http.Request) {
	state := func() stateResult {
		const fallback = "Could not save SSO policy"
		fail := func(err error) stateResult { return stateResult{Error: userFacing(err, fallback)} }
		actor, _, err := h.d.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
		if err != nil {
			return fail(err)
		}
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
		entryPoint, _ := f.orEmpty("entryPoint")
		certificate, _ := f.orEmpty("certificate")
		scimGroupRolesRaw, hasScim := f.orEmpty("scimGroupRoles")
		groupRolesRaw, hasGroups := f.orEmpty("groupRoles")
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
		var before, after securityPolicy
		err = h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
			current, err := h.lockPolicy(ctx, actor.OrganisationID)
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
			} else if v := currentSSO.GetString("entryPoint"); v != "" {
				sso.Set("entryPoint", v)
			}
			if certificate != "" {
				sso.Set("certificate", certificate)
			} else if v := currentSSO.GetString("certificate"); v != "" {
				sso.Set("certificate", v)
			}
			if parsedGroups != nil {
				sso.Set("groupRoles", parsedGroups)
			} else if raw, ok := currentSSO.GetRaw("groupRoles"); ok {
				sso.SetRaw("groupRoles", raw)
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
			next.Set("sso", sso)
			if protocol == "saml" && (sso.GetString("entryPoint") == "" || sso.GetString("certificate") == "") {
				return apperr.Domain("SAML needs the IdP entry point (SSO URL) and signing certificate")
			}
			after = next
			return h.savePolicy(ctx, actor.OrganisationID, next)
		})
		if err != nil {
			return fail(err)
		}
		prevSummary, nextSummary := ssoAuditSummary(before), ssoAuditSummary(after)
		changed := []string{}
		for _, kv := range nextSummary {
			prevRaw, _ := prevSummary.GetRaw(kv.Key)
			if string(prevRaw) != string(kv.Value) {
				changed = append(changed, kv.Key)
			}
		}
		err = h.d.Audit.Record(r.Context(), audit_meta(r), auditEvent(actor, "organisation.sso_policy.updated",
			map[string]any{"changed": changed, "oidcClientRotated": clientSecret != ""},
			prevSummary.Map(), nextSummary.Map()).Event)
		if err != nil {
			return fail(err)
		}
		if protocol == "oidc" {
			return stateResult{Message: "Per-org OIDC config stored. Deployment-wide env providers still apply; this config is for ACS/login redirect wiring."}
		}
		return stateResult{Message: "SAML settings saved. Copy the entity ID and ACS URL below into your identity provider."}
	}()
	writeOK(w, state)
}
