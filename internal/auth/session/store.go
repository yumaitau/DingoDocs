package session

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
)

// Settings mirror the session block of src/lib/auth/auth.ts.
const (
	ExpiresIn = 8 * time.Hour // session.expiresIn = 60*60*8
	UpdateAge = time.Hour     // session.updateAge = 60*60
)

// User is the users row fields Better Auth exposes (core + admin + twoFactor
// plugins + additionalFields.timeZone) plus DingoDocs columns used by guards.
type User struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Email            string     `json:"email"`
	EmailVerified    bool       `json:"emailVerified"`
	Image            *string    `json:"image"`
	TimeZone         string     `json:"timeZone"`
	TwoFactorEnabled bool       `json:"twoFactorEnabled"`
	Role             *string    `json:"role"`
	Banned           bool       `json:"banned"`
	BanReason        *string    `json:"banReason"`
	BanExpires       *time.Time `json:"banExpires"`
	CreatedAt        time.Time  `json:"createdAt"`
	UpdatedAt        time.Time  `json:"updatedAt"`
	// Not part of Better Auth's user output; read for guards only.
	DisabledAt    *time.Time `json:"-"`
	MFAEnforcedAt *time.Time `json:"-"`
}

// Session is the sessions row.
type Session struct {
	ID                   string    `json:"id"`
	UserID               string    `json:"userId"`
	Token                string    `json:"token"`
	ExpiresAt            time.Time `json:"expiresAt"`
	IPAddress            *string   `json:"ipAddress"`
	UserAgent            *string   `json:"userAgent"`
	ImpersonatedBy       *string   `json:"impersonatedBy"`
	ActiveOrganisationID *string   `json:"activeOrganisationId"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
	AbsoluteExpiresAt    time.Time `json:"-"`
	TrustedDeviceID      *string   `json:"-"`
}

// Result is what getSession returns.
type Result struct {
	Session Session `json:"session"`
	User    User    `json:"user"`
}

// Store looks sessions up in Postgres. Sessions/users have no RLS: all
// queries use the owner pool (system path), like Better Auth's adapter.
type Store struct {
	DB         *db.DB
	Secret     string
	Names      CookieNames
	Production bool
	Now        func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

const selectSessionUser = `
select s.id, s.user_id, s.token, s.expires_at, s.ip_address, s.user_agent,
       s.impersonated_by, s.active_organisation_id, s.created_at, s.updated_at,
       s.absolute_expires_at, s.trusted_device_id,
       u.id, u.name, u.email, u.email_verified, u.image, u.time_zone,
       u.two_factor_enabled, u.role, u.banned, u.ban_reason, u.ban_expires,
       u.created_at, u.updated_at, u.disabled_at, u.mfa_enforced_at
from sessions s join users u on u.id = s.user_id
where s.token = $1
limit 1`

// FindByToken returns the session+user for a raw token (no expiry checks).
func (s *Store) FindByToken(ctx context.Context, token string) (*Result, error) {
	var r Result
	err := s.DB.System().QueryRow(ctx, selectSessionUser, token).Scan(
		&r.Session.ID, &r.Session.UserID, &r.Session.Token, &r.Session.ExpiresAt,
		&r.Session.IPAddress, &r.Session.UserAgent, &r.Session.ImpersonatedBy,
		&r.Session.ActiveOrganisationID, &r.Session.CreatedAt, &r.Session.UpdatedAt,
		&r.Session.AbsoluteExpiresAt, &r.Session.TrustedDeviceID,
		&r.User.ID, &r.User.Name, &r.User.Email, &r.User.EmailVerified, &r.User.Image,
		&r.User.TimeZone, &r.User.TwoFactorEnabled, &r.User.Role, &r.User.Banned,
		&r.User.BanReason, &r.User.BanExpires, &r.User.CreatedAt, &r.User.UpdatedAt,
		&r.User.DisabledAt, &r.User.MFAEnforcedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// Options for Get.
type Options struct {
	// DisableRefresh mirrors query.disableRefresh (no sliding refresh).
	DisableRefresh bool
}

// Get mirrors getSession() in src/lib/auth/session.ts:
// Better Auth get-session (signed cookie -> sessions row, expiry, sliding
// refresh) followed by DingoDocs' absolute expiry and inactive-user checks.
// w may be nil (no cookie writes). Returns nil when there is no valid session.
func (s *Store) Get(ctx context.Context, w http.ResponseWriter, r *http.Request, opts Options) (*Result, error) {
	cookies := ParseCookieHeader(CookieHeader(r))
	if w != nil && cookies[s.Names.SessionData] != "" {
		// cookieCache disabled: Better Auth clears a stray session_data cookie.
		ExpireCookie(w, s.Names.SessionData, s.cookieOptions())
	}
	token, ok := ReadSignedToken(r, s.Names, s.Secret)
	if !ok {
		return nil, nil
	}
	result, err := s.FindByToken(ctx, token)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if result == nil || result.Session.ExpiresAt.Before(now) {
		if w != nil {
			s.DeleteCookies(w)
		}
		if result != nil {
			if err := s.Delete(ctx, result.Session.Token); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	// DingoDocs: absoluteExpiresAt caps total session life (deleted when past),
	// and inactive users must never have their session or cookie refreshed.
	if !result.Session.AbsoluteExpiresAt.After(now) {
		if w != nil {
			s.DeleteCookies(w)
		}
		if _, err := s.DB.System().Exec(ctx, `delete from sessions where id = $1`, result.Session.ID); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if UserInactive(result.User, now) {
		return nil, nil
	}
	isImpersonated := result.Session.ImpersonatedBy != nil && *result.Session.ImpersonatedBy != ""
	if isImpersonated {
		impID := *result.Session.ImpersonatedBy
		if !db.IsUUID(impID) {
			if w != nil {
				s.DeleteCookies(w)
			}
			_ = s.Delete(ctx, result.Session.Token)
			return nil, nil
		}
		var imp User
		err := s.DB.System().QueryRow(ctx, `select disabled_at, banned, ban_expires from users where id = $1 limit 1`, impID).Scan(&imp.DisabledAt, &imp.Banned, &imp.BanExpires)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && UserInactive(imp, now)) {
			if w != nil {
				s.DeleteCookies(w)
			}
			_ = s.Delete(ctx, result.Session.Token)
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	dontRemember := false
	if raw := cookies[s.Names.DontRemember]; raw != "" {
		_, dontRemember = VerifySignedValue(raw, s.Secret)
	}
	// Never extend impersonation sessions on sliding refresh even when the
	// dont_remember cookie is omitted.
	if !dontRemember && !isImpersonated && !opts.DisableRefresh &&
		!result.Session.ExpiresAt.Add(-ExpiresIn).Add(UpdateAge).After(now) {
		newExpiry := now.Add(ExpiresIn)
		if result.Session.AbsoluteExpiresAt.Before(newExpiry) {
			newExpiry = result.Session.AbsoluteExpiresAt
		}
		tag, err := s.DB.System().Exec(ctx, `update sessions set expires_at = $2, updated_at = $3 where token = $1`, token, newExpiry, now)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			if w != nil {
				s.DeleteCookies(w)
			}
			return nil, nil
		}
		result.Session.ExpiresAt, result.Session.UpdatedAt = newExpiry, now
		if w != nil {
			maxAge := max(1, int(newExpiry.Sub(now)/time.Second))
			SetSessionCookie(w, s.Names, s.Production, s.Secret, token, &maxAge)
		}
	}
	return result, nil
}

// UserInactive mirrors isUserInactive(): disabled, or banned without an
// expiry / with a future expiry.
func UserInactive(u User, now time.Time) bool {
	if u.DisabledAt != nil {
		return true
	}
	if !u.Banned {
		return false
	}
	return u.BanExpires == nil || u.BanExpires.After(now)
}

// Delete removes a session by token. Better Auth's session.delete.after hook
// (authentication.session.ended audit) is the auth-core domain's job; call
// sites that sign out must also write that audit event.
func (s *Store) Delete(ctx context.Context, token string) error {
	_, err := s.DB.System().Exec(ctx, `delete from sessions where token = $1`, token)
	return err
}

// Create inserts a session row exactly like internalAdapter.createSession
// (token = generateId(32), expires in 8h or 24h when dontRemember; id and
// absolute_expires_at come from column defaults). Hooks (second-factor
// guard, session.created audit) belong to auth-core and must run around it.
func (s *Store) Create(ctx context.Context, userID, ipAddress, userAgent string, dontRemember bool) (*Session, error) {
	now := s.now()
	expires := now.Add(ExpiresIn)
	if dontRemember {
		expires = now.Add(24 * time.Hour)
	}
	sess := Session{UserID: userID, Token: GenerateID(32), ExpiresAt: expires, CreatedAt: now, UpdatedAt: now}
	sess.IPAddress, sess.UserAgent = &ipAddress, &userAgent
	err := s.DB.System().QueryRow(ctx, `insert into sessions (user_id, token, expires_at, ip_address, user_agent, created_at, updated_at)
values ($1, $2, $3, $4, $5, $6, $7) returning id, absolute_expires_at`,
		userID, sess.Token, sess.ExpiresAt, ipAddress, userAgent, now, now).Scan(&sess.ID, &sess.AbsoluteExpiresAt)
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *Store) cookieOptions() CookieOptions {
	return SessionCookieOptions(s.Names, s.Production, nil)
}

// DeleteCookies mirrors deleteSessionCookie (session_token, session_data,
// dont_remember expired).
func (s *Store) DeleteCookies(w http.ResponseWriter) {
	o := s.cookieOptions()
	ExpireCookie(w, s.Names.SessionToken, o)
	ExpireCookie(w, s.Names.SessionData, o)
	ExpireCookie(w, s.Names.DontRemember, o)
}
