package authcore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// appAPI serves the SPA JSON endpoints (/api/app/session and
// /api/app/authcore/*) that replace auth-core's server components and
// server actions.
type appAPI struct {
	d        *app.Deps
	engine   *Engine
	security *AccountSecurity
}

func newUUID() string {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.NewString()
	}
	return id.String()
}

// ---- GET /api/app/session (AppSession contract, web/src/lib/session.tsx) ----

type appSessionUser struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Email            string  `json:"email"`
	EmailVerified    bool    `json:"emailVerified"`
	Image            *string `json:"image"`
	TimeZone         string  `json:"timeZone"`
	TwoFactorEnabled bool    `json:"twoFactorEnabled"`
	Role             *string `json:"role"`
}

type appSession struct {
	User    appSessionUser `json:"user"`
	Session struct {
		ID             string  `json:"id"`
		ExpiresAt      db.Time `json:"expiresAt"`
		CreatedAt      db.Time `json:"createdAt"`
		ImpersonatedBy *string `json:"impersonatedBy,omitempty"`
		// Durations, because the browser's clock can differ from this one.
		ExpiresInSeconds         int `json:"expiresInSeconds"`
		AbsoluteExpiresInSeconds int `json:"absoluteExpiresInSeconds"`
	} `json:"session"`
	Organisation *authz.Organisation `json:"organisation"`
	IsClient     bool                `json:"isClient"`
	MFA          struct {
		InScope   bool `json:"inScope"`
		Satisfied bool `json:"satisfied"`
		Blocked   bool `json:"blocked"`
		// Message says what a blocked person has to do next (omitted when
		// there is nothing beyond setting up MFA).
		Message string `json:"message,omitempty"`
	} `json:"mfa"`
	SessionLimits session.SessionLimits `json:"sessionLimits"`
	Revoked       bool                  `json:"revoked,omitempty"`
}

func hintedOrganisation(r *http.Request) string {
	if c, err := r.Cookie(authz.ActiveOrganisationCookie); err == nil {
		return c.Value
	}
	return ""
}

func (a *appAPI) session(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	s, err := a.d.Auth.Session(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if s == nil {
		httpx.WriteError(w, r, apperr.Unauthenticated())
		return
	}
	out := appSession{User: appSessionUser{ID: s.User.ID, Name: s.User.Name, Email: s.User.Email, EmailVerified: s.User.EmailVerified,
		Image: s.User.Image, TimeZone: s.User.TimeZone, TwoFactorEnabled: s.User.TwoFactorEnabled, Role: s.User.Role},
		SessionLimits: a.limitsOf(s)}
	out.Session.ID, out.Session.ExpiresAt, out.Session.CreatedAt = s.Session.ID, db.Time{Time: s.Session.ExpiresAt}, db.Time{Time: s.Session.CreatedAt}
	out.Session.ImpersonatedBy = s.Session.ImpersonatedBy
	now := time.Now()
	out.Session.ExpiresInSeconds = int(s.Session.ExpiresAt.Sub(now) / time.Second)
	out.Session.AbsoluteExpiresInSeconds = int(s.Session.AbsoluteExpiresAt.Sub(now) / time.Second)
	org, err := authz.ResolveActiveOrganisation(r.Context(), a.d.DB, s.User.ID, s.Session.CreatedAt, hintedOrganisation(r))
	if err != nil {
		if e, ok := apperr.As(err); ok && e.Name == "OrganisationSessionRevokedError" {
			out.Revoked = true
			httpx.WriteJSON(w, http.StatusOK, out)
			return
		}
		httpx.WriteError(w, r, err)
		return
	}
	if org != nil {
		out.Organisation = org
		out.IsClient = authz.IsClientRole(org.Role)
		decision, err := authz.LoadMFAEnforcementForSession(r.Context(), a.d.DB, s.User.ID, org.OrganisationID, org.Role, s.Session.Provenance())
		if err != nil {
			httpx.WriteError(w, r, err)
			return
		}
		out.MFA.InScope, out.MFA.Satisfied, out.MFA.Blocked = decision.InScope, decision.Satisfied, decision.Blocked
		out.MFA.Message = decision.Message
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// ---- /account/security page data ----

type accountSecurityData struct {
	TwoFactorEnabled bool                  `json:"twoFactorEnabled"`
	TimeZone         string                `json:"timeZone"`
	Devices          []Device              `json:"devices"`
	Passkeys         []PasskeySummary      `json:"passkeys"`
	CurrentSessionID string                `json:"currentSessionId"`
	SessionLimits    session.SessionLimits `json:"sessionLimits"`
}

// accountSecurity mirrors AccountSecurityPage (requireOrganisationContext;
// the page stays reachable for MFA-blocked users).
func (a *appAPI) accountSecurity(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	actor, err := a.securityActor(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	s, err := a.d.Auth.Session(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	devices, err := a.security.ListUserDevices(r.Context(), actor.UserID)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	passkeys, err := a.security.ListUserPasskeys(r.Context(), actor.UserID)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var twoFactor bool
	if err := a.d.DB.System().QueryRow(r.Context(), `select two_factor_enabled from users where id = $1`, actor.UserID).Scan(&twoFactor); err != nil && !db.IsNoRows(err) {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, accountSecurityData{TwoFactorEnabled: twoFactor, TimeZone: actor.TimeZone, Devices: devices, Passkeys: passkeys, CurrentSessionID: actor.SessionID, SessionLimits: a.limitsOf(s)})
}

// limitsOf are the limits of this session: its own idle limit is shorter after
// the limits were raised, and longer with "Remember me" switched off where
// earlier limits apply.
func (a *appAPI) limitsOf(s *session.Result) session.SessionLimits {
	limits := a.d.Sessions.Limits()
	if s != nil && s.Session.EffectiveIdle > 0 {
		limits.IdleSeconds = int(s.Session.EffectiveIdle / time.Second)
	}
	return limits
}

// securityActor is requireOrganisationContext with the account-security
// exemption from the MFA guard (GET /account/security and its actions are
// allowed for blocked users; mfaAccessDecision allows the page GET).
func (a *appAPI) securityActor(w http.ResponseWriter, r *http.Request) (authz.Actor, error) {
	s, err := a.d.Auth.RequireSession(w, r)
	if err != nil {
		return authz.Actor{}, err
	}
	org, err := authz.ResolveActiveOrganisation(r.Context(), a.d.DB, s.User.ID, s.Session.CreatedAt, hintedOrganisation(r))
	if err != nil {
		return authz.Actor{}, err
	}
	if org == nil {
		return authz.Actor{}, apperr.PermissionDenied(string(authz.DataExport), "no active organisation membership")
	}
	decision, err := authz.LoadMFAEnforcementForSession(r.Context(), a.d.DB, s.User.ID, org.OrganisationID, org.Role, s.Session.Provenance())
	if err != nil {
		return authz.Actor{}, err
	}
	// The data GET is the page itself; the revoke action is a server action
	// on that page, which mfaAccessDecision denies for blocked users.
	method := r.Method
	path := authz.MFAEnrolmentPath
	if decision.Blocked && authz.MFAAccessDecision(true, path, method) != authz.MFAAllow {
		return authz.Actor{}, apperr.MFARequired(decision.Message)
	}
	return authz.Actor{OrganisationID: org.OrganisationID, UserID: s.User.ID, Role: org.Role, OrganisationSlug: org.Slug,
		OrganisationName: org.Name, TimeZone: org.TimeZone, SessionID: s.Session.ID, SessionCreatedAt: s.Session.CreatedAt.UnixMilli()}, nil
}

type actionOK struct {
	OK       bool   `json:"ok"`
	Redirect string `json:"redirect,omitempty"`
}

func formString(body map[string]any, key string) string {
	switch v := body[key].(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			if s, ok := v[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

// revokeOwnSession mirrors revokeOwnSessionAction.
func (a *appAPI) revokeOwnSession(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	actor, err := a.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not revoke the session")
		return
	}
	var body map[string]any
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	id := formString(body, "sessionId")
	if !db.IsUUID(id) {
		httpx.WriteActionError(w, r, apperr.ValidationField("sessionId", "Invalid UUID"), "")
		return
	}
	if err := a.security.RevokeOwnSession(r.Context(), actor, id); err != nil {
		httpx.WriteActionError(w, r, err, "Could not revoke the session")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, actionOK{OK: true})
}

// ---- onboarding ----

// onboarding mirrors OnboardingPage's redirects: 401 when signed out,
// {redirect:"/dashboard"} when an organisation exists.
func (a *appAPI) onboarding(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	s, err := a.d.Auth.RequireSession(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	org, err := authz.ResolveActiveOrganisation(r.Context(), a.d.DB, s.User.ID, s.Session.CreatedAt, hintedOrganisation(r))
	if err != nil {
		if e, ok := apperr.As(err); ok && e.Name == "OrganisationSessionRevokedError" {
			httpx.WriteJSON(w, http.StatusOK, struct {
				Redirect string `json:"redirect"`
			}{"/sign-in?error=session_revoked"})
			return
		}
		httpx.WriteError(w, r, err)
		return
	}
	resp := struct {
		Redirect              *string `json:"redirect"`
		CanCreateOrganisation bool    `json:"canCreateOrganisation"`
	}{
		CanCreateOrganisation: a.canCreateOrganisation(s.User),
	}
	if org != nil {
		d := "/dashboard"
		resp.Redirect = &d
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (a *appAPI) canCreateOrganisation(u session.User) bool {
	if a.engine == nil || a.engine.signUpMode == SignUpOpen {
		return true
	}
	return a.engine.isPlatformAdmin(u.ID, u.Role)
}

var slugStrip = regexp.MustCompile(`[^a-z0-9]+`)

// OrganisationSlug mirrors the slug derivation in createOrganisation.
func OrganisationSlug(name, organisationID string) string {
	base := norm.NFKD.String(strings.ToLower(name))
	base = slugStrip.ReplaceAllString(base, "-")
	base = strings.TrimSuffix(strings.TrimPrefix(base, "-"), "-")
	if r := []rune(base); len(r) > 48 {
		base = string(r[:48])
	}
	if base == "" {
		base = "organisation"
	}
	sum := sha256.Sum256([]byte(organisationID))
	return base + "-" + hex.EncodeToString(sum[:])[:6]
}

func jsLen(s string) int { return runeLen16(s) }

// createOrganisation mirrors createOrganisation(formData).
func (a *appAPI) createOrganisation(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	s, err := a.d.Auth.RequireSession(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	if !a.canCreateOrganisation(s.User) {
		httpx.WriteActionError(w, r, apperr.PermissionDenied("organisation:create", "Only a platform administrator can create a new organisation on this server. Open your invitation link or ask your administrator to add you."), "")
		return
	}
	var body map[string]any
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	raw, ok := body["name"].(string)
	if !ok {
		httpx.WriteActionError(w, r, apperr.ValidationField("name", "Invalid input: expected string"), "")
		return
	}
	name := strings.TrimFunc(raw, unicode.IsSpace)
	if jsLen(name) < 2 {
		httpx.WriteActionError(w, r, apperr.Validation(apperr.Issue{Code: "too_small", Path: []any{"name"}, Message: "Too small: expected string to have >=2 characters"}), "")
		return
	}
	if jsLen(name) > 100 {
		httpx.WriteActionError(w, r, apperr.Validation(apperr.Issue{Code: "too_big", Path: []any{"name"}, Message: "Too big: expected string to have <=100 characters"}), "")
		return
	}
	orgID := newUUID()
	slug := OrganisationSlug(name, orgID)
	// organisations/organisation_members/audit_events: no RLS (owner tx).
	err = a.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
		q := a.d.DB.Q(ctx)
		if _, err := q.Exec(ctx, `insert into organisations (id, name, slug) values ($1, $2, $3)`, orgID, name, slug); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'organisation_owner', now())`, orgID, s.User.ID); err != nil {
			return err
		}
		return a.d.Audit.Record(ctx, audit.MetaFrom(r), audit.Event{OrganisationID: orgID, ActorID: s.User.ID,
			Action: "organisation.created", TargetType: "organisation", TargetID: orgID, Metadata: map[string]any{"name": name}})
	})
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not create the organisation")
		return
	}
	maxAge := 60 * 60 * 24 * 30
	w.Header().Add("Set-Cookie", session.Serialize(authz.ActiveOrganisationCookie, orgID, session.CookieOptions{
		MaxAge: &maxAge, Path: "/", HTTPOnly: true, Secure: a.d.Config.SecureCookies || a.d.Config.Production, SameSite: "lax"}))
	httpx.WriteJSON(w, http.StatusOK, actionOK{OK: true, Redirect: "/dashboard"})
}

// ---- invitations ----

// invitation is the InvitationPage data: what the signed-in user can do with
// this link.
func (a *appAPI) invitation(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	s, err := a.d.Auth.RequireSession(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	view, err := a.security.LookupInvitation(r.Context(), s.User.ID, s.User.Email, chi.URLParam(r, "token"))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, view)
}

// acceptInvitation mirrors acceptInvitationAction(token).
func (a *appAPI) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	s, err := a.d.Auth.RequireSession(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, "")
		return
	}
	token := chi.URLParam(r, "token")
	if jsLen(token) < 20 {
		httpx.WriteActionError(w, r, apperr.Validation(apperr.Issue{Code: "too_small", Path: []any{}, Message: "Too small: expected string to have >=20 characters"}), "")
		return
	}
	orgID, err := a.security.AcceptSecureInvitation(r.Context(), s.User.ID, s.User.Email, token)
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not accept the invitation")
		return
	}
	if orgID != "" {
		if err := a.rotateSessionIfRejoinedRevoked(w, r, s.Session, orgID); err != nil {
			httpx.WriteActionError(w, r, err, "Could not accept the invitation")
			return
		}
		maxAge := 60 * 60 * 24 * 30
		w.Header().Add("Set-Cookie", session.Serialize(authz.ActiveOrganisationCookie, orgID, session.CookieOptions{
			MaxAge: &maxAge, Path: "/", HTTPOnly: true, Secure: a.d.Config.SecureCookies || a.d.Config.Production, SameSite: "lax"}))
	}
	httpx.WriteJSON(w, http.StatusOK, actionOK{OK: true, Redirect: "/dashboard"})
}

// rotateSessionIfRejoinedRevoked rotates only the caller's active session when
// they accept a re-invitation into an organisation that previously revoked
// their sessions on removal, while preserving sessions_revoked_at on the
// membership row so any other pre-removal sessions stay revoked. If the
// session is also revoked in another active organisation, rotation is skipped
// so that revocation is not bypassed.
func (a *appAPI) rotateSessionIfRejoinedRevoked(w http.ResponseWriter, r *http.Request, active session.Session, joinedOrgID string) error {
	if a.engine == nil {
		return nil
	}
	rows, err := a.d.DB.System().Query(r.Context(), `select organisation_id::text, sessions_revoked_at
from organisation_members
where user_id = $1 and deleted_at is null and sessions_revoked_at is not null`, active.UserID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var joinedRevokedAt *time.Time
	for rows.Next() {
		var oid string
		var revokedAt time.Time
		if err := rows.Scan(&oid, &revokedAt); err != nil {
			return err
		}
		if !authz.SessionRevokedForMembership(active.CreatedAt, &revokedAt) {
			continue
		}
		if oid == joinedOrgID {
			t := revokedAt
			joinedRevokedAt = &t
			continue
		}
		// Revoked in another active organisation: do not rotate past it.
		return nil
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if joinedRevokedAt == nil {
		return nil
	}
	createdAt := a.engine.now()
	if !createdAt.After(*joinedRevokedAt) {
		createdAt = joinedRevokedAt.Add(time.Millisecond)
	}
	var dontRemember bool
	if raw, ok := session.ParseCookieHeader(session.CookieHeader(r))[a.engine.names.DontRemember]; ok && raw != "" {
		_, _, dontRemember = session.VerifySignedValueAny(raw, a.engine.secrets())
	}
	isImpersonated := active.ImpersonatedBy != nil && *active.ImpersonatedBy != ""
	ns, err := a.engine.replaceSession(r.Context(), r, active, "", replaceSessionOpts(active, dontRemember, &createdAt))
	if err != nil {
		return err
	}
	var maxAge *int
	if !dontRemember && !isImpersonated {
		v := int(a.d.Sessions.Idle() / time.Second)
		if rem := int(ns.ExpiresAt.Sub(createdAt) / time.Second); rem > 0 && rem < v {
			v = rem
		}
		maxAge = &v
	}
	session.SetSessionCookie(w, a.engine.names, a.engine.production, a.engine.secret, ns.Token, maxAge)
	return nil
}

// ---- public auth page configuration ----

// authConfig returns what the sign-in/sign-up server components read from
// the environment: SIGN_UP_MODE and publicAuthProviders().
func (a *appAPI) authConfig(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	providers := a.engine.providers.public
	httpx.WriteJSON(w, http.StatusOK, struct {
		SignUpMode SignUpMode       `json:"signUpMode"`
		Providers  []publicProvider `json:"providers"`
	}{a.engine.signUpMode, providers})
}
