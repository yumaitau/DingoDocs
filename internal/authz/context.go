package authz

import (
	"context"
	"net/http"
	"sync"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
)

// ActiveOrganisationCookie mirrors activeOrganisationCookie.
const ActiveOrganisationCookie = "dingodocs_active_organisation"

// Organisation is one membership candidate (resolveActiveOrganisation).
type Organisation struct {
	OrganisationID string `json:"organisationId"`
	Slug           string `json:"slug"`
	Name           string `json:"name"`
	Role           string `json:"role"`
	TimeZone       string `json:"timeZone"`
}

// SessionRevokedForMembership mirrors sessionRevokedForMembership.
func SessionRevokedForMembership(sessionCreatedAt time.Time, sessionsRevokedAt *time.Time) bool {
	if sessionsRevokedAt == nil {
		return false
	}
	if sessionCreatedAt.IsZero() {
		return true
	}
	return !sessionsRevokedAt.Before(sessionCreatedAt)
}

// ResolveActiveOrganisation mirrors resolveActiveOrganisation(). hintedID is
// the dingodocs_active_organisation cookie value. Returns (nil, nil) when the
// user has no membership, apperr.SessionRevoked() when revoked.
// organisation_members/organisations/users: no RLS (system path).
func ResolveActiveOrganisation(ctx context.Context, d *db.DB, userID string, sessionCreatedAt time.Time, hintedID string) (*Organisation, error) {
	if !db.IsUUID(userID) {
		return nil, nil
	}
	rows, err := d.System().Query(ctx, `select o.id, o.slug, o.name, m.role, u.time_zone, m.sessions_revoked_at
from organisation_members m
join organisations o on o.id = m.organisation_id
join users u on u.id = m.user_id
where m.user_id = $1 and m.deleted_at is null and o.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by o.name asc, o.id asc`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type membership struct {
		Organisation
		revokedAt *time.Time
	}
	var all []membership
	for rows.Next() {
		var m membership
		if err := rows.Scan(&m.OrganisationID, &m.Slug, &m.Name, &m.Role, &m.TimeZone, &m.revokedAt); err != nil {
			return nil, err
		}
		all = append(all, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hintedID != "" {
		for _, m := range all {
			if m.OrganisationID == hintedID {
				if SessionRevokedForMembership(sessionCreatedAt, m.revokedAt) {
					return nil, apperr.SessionRevoked()
				}
				o := m.Organisation
				return &o, nil
			}
		}
	}
	for _, m := range all {
		if !SessionRevokedForMembership(sessionCreatedAt, m.revokedAt) {
			o := m.Organisation
			return &o, nil
		}
	}
	if len(all) > 0 {
		return nil, apperr.SessionRevoked()
	}
	return nil, nil
}

// Resolver turns a request into principals. One instance is built by the
// server and handed to every domain through app.Deps.
type Resolver struct {
	DB       *db.DB
	Sessions *session.Store
	Checker  *Checker
}

type sessionKey struct{}

// Session returns the (cached per request) session, or nil. It may write
// refresh cookies to w (pass nil to suppress). Transient lookup errors are
// not cached so retries within the same request are not poisoned.
func (res *Resolver) Session(w http.ResponseWriter, r *http.Request) (*session.Result, error) {
	cached, _ := r.Context().Value(sessionKey{}).(*sessionCache)
	if cached != nil {
		cached.mu.Lock()
		if cached.done {
			result := cached.result
			cached.mu.Unlock()
			return result, nil
		}
		cached.mu.Unlock()
	}
	result, err := res.Sessions.Get(r.Context(), w, r, session.Options{DisableRefresh: session.IsBackgroundRequest(r)})
	if err != nil {
		return nil, err
	}
	if result != nil {
		audit.SetPrincipal(r.Context(), audit.Principal{ActorID: result.User.ID})
		if result.Session.ImpersonatedBy != nil && *result.Session.ImpersonatedBy != "" {
			audit.SetImpersonation(r.Context(), audit.Impersonation{
				ImpersonatedBy:     *result.Session.ImpersonatedBy,
				ImpersonatedUserID: result.User.ID,
			})
		}
	}
	if cached != nil {
		cached.mu.Lock()
		if !cached.done {
			cached.done = true
			cached.result = result
		}
		cached.mu.Unlock()
	}
	return result, nil
}

type sessionCache struct {
	mu     sync.Mutex
	done   bool
	result *session.Result
}

// CacheMiddleware enables per-request session memoisation (React cache())
// and ensures an audit impersonation holder is attached to the request context.
func CacheMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := audit.EnsureContext(r.Context())
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, sessionKey{}, &sessionCache{})))
	})
}

// RequireSession mirrors requireSession(): 401 when absent.
func (res *Resolver) RequireSession(w http.ResponseWriter, r *http.Request) (*session.Result, error) {
	s, err := res.Session(w, r)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, apperr.Unauthenticated()
	}
	return s, nil
}

func hintedOrganisation(r *http.Request) string {
	if c, err := r.Cookie(ActiveOrganisationCookie); err == nil {
		return c.Value
	}
	return ""
}

// OrganisationContext mirrors requireOrganisationContext() for JSON
// endpoints: session required (401), revoked membership (401), no
// membership => PermissionDenied("data:export", "no active organisation
// membership"), MFA guard => MFARequired (403) for blocked users except
// GET /account/security style paths (the SPA asks /api/app/session first).
func (res *Resolver) OrganisationContext(w http.ResponseWriter, r *http.Request) (Actor, error) {
	s, err := res.RequireSession(w, r)
	if err != nil {
		return Actor{}, err
	}
	org, err := ResolveActiveOrganisation(r.Context(), res.DB, s.User.ID, s.Session.CreatedAt, hintedOrganisation(r))
	if err != nil {
		return Actor{}, err
	}
	if org == nil {
		return Actor{}, apperr.PermissionDenied(string(DataExport), "no active organisation membership")
	}
	audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: org.OrganisationID, ActorID: s.User.ID})
	decision, err := LoadMFAEnforcementForSession(r.Context(), res.DB, s.User.ID, org.OrganisationID, org.Role, s.Session.Provenance())
	if err != nil {
		return Actor{}, err
	}
	if decision.Blocked {
		reqPath := ""
		rawPath := ""
		if r.URL != nil {
			reqPath = r.URL.Path
			rawPath = r.URL.RawPath
		}
		if MFAAccessDecision(true, reqPath, r.Method) != MFAAllow || (rawPath != "" && MFAAccessDecision(true, rawPath, r.Method) != MFAAllow) {
			return Actor{}, apperr.MFARequired(decision.Message)
		}
	}
	impersonatedBy := ""
	if s.Session.ImpersonatedBy != nil {
		impersonatedBy = *s.Session.ImpersonatedBy
	}
	return Actor{
		OrganisationID: org.OrganisationID, UserID: s.User.ID, Role: org.Role,
		OrganisationSlug: org.Slug, OrganisationName: org.Name, TimeZone: org.TimeZone,
		SessionID: s.Session.ID, SessionCreatedAt: s.Session.CreatedAt.UnixMilli(),
		ImpersonatedBy: impersonatedBy,
	}, nil
}

// InternalContext mirrors requireInternalOrganisationContext(): client roles
// are refused (they must use the portal).
func (res *Resolver) InternalContext(w http.ResponseWriter, r *http.Request) (Actor, error) {
	a, err := res.OrganisationContext(w, r)
	if err != nil {
		return Actor{}, err
	}
	if a.IsClient() {
		return Actor{}, apperr.PermissionDenied(string(DataExport), "client accounts must use the restricted client portal")
	}
	return a, nil
}

// RequirePermission mirrors requirePermission(permission, {engagementId}).
// The returned roles are the operation roles.
func (res *Resolver) RequirePermission(w http.ResponseWriter, r *http.Request, p Permission, engagementID string) (Actor, []Role, error) {
	a, err := res.OrganisationContext(w, r)
	if err != nil {
		return Actor{}, nil, err
	}
	roles, err := res.Checker.RequireActorPermission(r.Context(), a.UserID, a.OrganisationID, p, engagementID)
	if err != nil {
		return Actor{}, nil, err
	}
	return a, roles, nil
}

// APIRead mirrors apiReadContext(request, scope): bearer key with scope, or
// an internal (non-client) browser session.
func (res *Resolver) APIRead(w http.ResponseWriter, r *http.Request, scope string) (Actor, error) {
	a, err := AuthenticateAPIKey(r.Context(), res.DB, r, scope)
	if err != nil {
		return Actor{}, err
	}
	if a != nil {
		return *a, nil
	}
	return res.InternalContext(w, r)
}

// APIWrite mirrors apiWriteContext(request, scope, permission, {engagementId}).
func (res *Resolver) APIWrite(w http.ResponseWriter, r *http.Request, scope string, p Permission, engagementID string) (Actor, error) {
	a, err := AuthenticateAPIKey(r.Context(), res.DB, r, scope)
	if err != nil {
		return Actor{}, err
	}
	if a != nil {
		if err := res.Checker.AuthorisePrincipal(r.Context(), *a, p, engagementID); err != nil {
			return Actor{}, err
		}
		return *a, nil
	}
	actor, err := res.InternalContext(w, r)
	if err != nil {
		return Actor{}, err
	}
	if _, err := res.Checker.RequireActorPermission(r.Context(), actor.UserID, actor.OrganisationID, p, engagementID); err != nil {
		return Actor{}, err
	}
	return actor, nil
}

// RequireBearer mirrors requireApiBearer().
func (res *Resolver) RequireBearer(r *http.Request) (Actor, error) {
	a, err := AuthenticateAPIKey(r.Context(), res.DB, r, "")
	if err != nil {
		return Actor{}, err
	}
	if a == nil {
		return Actor{}, apperr.APIAuth("Bearer API key is required", 401, "")
	}
	return *a, nil
}

// RunInOrganisation mirrors runInOrganisation(): fn runs in a tenant
// transaction for a.OrganisationID (RLS enforced). Call after authorisation
// and after reading the body; keep network I/O outside.
func (res *Resolver) RunInOrganisation(ctx context.Context, a Actor, fn func(ctx context.Context) error) error {
	return res.DB.WithTenant(ctx, a.OrganisationID, fn)
}
