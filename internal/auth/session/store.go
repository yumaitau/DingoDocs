package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
	"dingodocs/internal/logx"
)

// Settings mirror the session block of src/lib/auth/auth.ts and the
// installation-wide session timeout defaults.
const (
	ExpiresIn               = 8 * time.Hour    // legacy default idle timeout
	UpdateAge               = time.Hour        // maximum sliding refresh interval
	DefaultIdleTimeout      = 15 * time.Minute // default idle timeout for new installations
	DefaultAbsoluteTTL      = 12 * time.Hour   // default absolute session cap
	MinUpdateAge            = 30 * time.Second // floor for proportional sliding refresh
	DefaultLimitsRefreshTTL = 30 * time.Second // multi-replica installation_settings refresh interval
	BackgroundHeader        = "X-DingoDocs-Background"
	SourceNewDefault        = "new_install_default"
	SourceLegacy            = "legacy_preserved"
	SourceConfigured        = "configured"
)

// Values of sessions.auth_method that other packages decide on.
const (
	// MethodPasskey is a passkey sign-in (or registration) in which the
	// authenticator verified the user (PIN, fingerprint or face).
	MethodPasskey = "passkey"
	// MethodPasskeyUnverified is a passkey sign-in without that check. It
	// signs the person in and never counts as multi-factor authentication.
	MethodPasskeyUnverified = "passkey_unverified"
	// MethodPasswordSecondFactor is a sign-in confirmed with an authenticator
	// or backup code.
	MethodPasswordSecondFactor = "password_2fa"
)

// SessionLimits describes the active installation session timeout policy.
type SessionLimits struct {
	IdleSeconds     int    `json:"idleSeconds"`
	AbsoluteSeconds int    `json:"absoluteSeconds"`
	Source          string `json:"source"`
}

// AuthProvenance records how a session was authenticated (used by live MFA
// policy evaluation so only an IdP-authenticated session can satisfy an
// organisation's trusted-IdP MFA rule).
type AuthProvenance struct {
	Method     string
	ProviderID string
	Issuer     string
	ClientID   string
	// Tenant is the verified tenant claim of a shared identity provider:
	// Google's hd (Workspace domain) or Microsoft's tid (directory).
	Tenant string
}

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
	AuthMethod           *string   `json:"-"`
	AuthProviderID       *string   `json:"-"`
	AuthIssuer           *string   `json:"-"`
	AuthClientID         *string   `json:"-"`
	AuthTenant           *string   `json:"-"`
	// IdleLimitSeconds is the longest inactivity this session may ever have
	// (nil for a row written by an earlier version, see SpanOf).
	IdleLimitSeconds *int `json:"-"`
	// EffectiveIdle is the inactivity limit Get applied to this session.
	EffectiveIdle time.Duration `json:"-"`
}

// Provenance returns the session's authentication provenance with nil pointers
// normalised to empty strings. Impersonated sessions always report Method
// "impersonation" with cleared IdP provenance at read time.
func (s Session) Provenance() AuthProvenance {
	if s.ImpersonatedBy != nil && strings.TrimSpace(*s.ImpersonatedBy) != "" {
		return AuthProvenance{Method: "impersonation"}
	}
	p := AuthProvenance{}
	if s.AuthMethod != nil {
		p.Method = *s.AuthMethod
	}
	if s.AuthProviderID != nil {
		p.ProviderID = *s.AuthProviderID
	}
	if s.AuthIssuer != nil {
		p.Issuer = *s.AuthIssuer
	}
	if s.AuthClientID != nil {
		p.ClientID = *s.AuthClientID
	}
	if s.AuthTenant != nil {
		p.Tenant = *s.AuthTenant
	}
	return p
}

// Result is what getSession returns.
type Result struct {
	Session Session `json:"session"`
	User    User    `json:"user"`
}

// Store looks sessions up in Postgres. Sessions/users have no RLS: all
// queries use the owner pool (system path), like Better Auth's adapter.
type Store struct {
	DB               *db.DB
	Secret           string
	PreviousSecret   string
	Names            CookieNames
	Production       bool
	Now              func() time.Time
	LimitsRefreshTTL time.Duration // >0 refreshes installation_settings periodically when !EnvOverride

	mu              sync.RWMutex
	IdleTimeout     time.Duration // 0 defaults to ExpiresIn (8h) for fixture compatibility
	AbsoluteTimeout time.Duration // 0 defaults to DefaultAbsoluteTTL (12h)
	PolicySource    string        // "" defaults to SourceLegacy
	EnvOverride     bool          // true when SESSION_IDLE_MINUTES or SESSION_ABSOLUTE_HOURS is set
	limitsLoadedAt  time.Time
	limitsGen       uint64
	shortenPending  bool // shortening failed: try again at the next refresh
}

// IsBackgroundRequest reports whether r carries the SPA background-poll header
// that suppresses sliding idle-timeout refresh.
func IsBackgroundRequest(r *http.Request) bool {
	return r != nil && strings.TrimSpace(r.Header.Get(BackgroundHeader)) == "1"
}

func (s *Store) secrets() []string {
	var out []string
	if s.Secret != "" {
		out = append(out, s.Secret)
	}
	if s.PreviousSecret != "" && s.PreviousSecret != s.Secret {
		out = append(out, s.PreviousSecret)
	}
	return out
}

func (s *Store) maybeRefreshLimits(ctx context.Context) {
	if s.DB == nil {
		return
	}
	now := s.now()
	s.mu.RLock()
	ttl := s.LimitsRefreshTTL
	envOverride := s.EnvOverride
	loadedAt := s.limitsLoadedAt
	gen := s.limitsGen
	s.mu.RUnlock()
	if ttl <= 0 || envOverride {
		return
	}
	if !loadedAt.IsZero() && now.Sub(loadedAt) < ttl {
		return
	}
	qctx := ctx
	if qctx == nil {
		qctx = context.Background()
	}
	qctx, cancel := context.WithTimeout(qctx, 2*time.Second)
	defer cancel()
	var idleSec, absSec int
	var dbSource string
	err := s.DB.System().QueryRow(qctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true limit 1`).Scan(&idleSec, &absSec, &dbSource)
	s.mu.Lock()
	if s.limitsGen != gen {
		s.mu.Unlock()
		return
	}
	s.limitsLoadedAt = now
	if err != nil || s.EnvOverride || idleSec < 60 || absSec < 900 || dbSource == "" {
		s.mu.Unlock()
		return
	}
	idle := time.Duration(idleSec) * time.Second
	abs := time.Duration(absSec) * time.Second
	if idle > abs {
		idle = abs
	}
	lowered := idle < orDuration(s.IdleTimeout, ExpiresIn) || abs < orDuration(s.AbsoluteTimeout, DefaultAbsoluteTTL)
	s.IdleTimeout = idle
	s.AbsoluteTimeout = abs
	s.PolicySource = dbSource
	shorten := lowered || s.shortenPending
	s.mu.Unlock()
	// Sessions this server created or extended with its earlier, longer limits
	// must follow the new ones too.
	if shorten {
		if _, err := s.ShortenExistingSessions(ctx); err != nil {
			logx.Warn("session.limits.shorten_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		}
	}
}

func orDuration(d, fallback time.Duration) time.Duration {
	if d <= 0 {
		return fallback
	}
	return d
}

// Idle returns the active idle session timeout (defaulting to legacy 8h when
// zero-valued so direct struct literals in unit tests keep their expectations).
func (s *Store) Idle() time.Duration {
	s.maybeRefreshLimits(context.Background())
	s.mu.RLock()
	d := s.IdleTimeout
	s.mu.RUnlock()
	if d <= 0 {
		return ExpiresIn
	}
	return d
}

// Absolute returns the active absolute session lifetime (defaulting to 12h).
func (s *Store) Absolute() time.Duration {
	s.maybeRefreshLimits(context.Background())
	s.mu.RLock()
	d := s.AbsoluteTimeout
	s.mu.RUnlock()
	if d <= 0 {
		return DefaultAbsoluteTTL
	}
	return d
}

// keepsEarlierLimits reports whether this is an installation that kept the
// limits of earlier versions (neither adopted the defaults nor set its own).
func (s *Store) keepsEarlierLimits() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.EnvOverride && (s.PolicySource == "" || s.PolicySource == SourceLegacy)
}

// SpanFor returns the inactivity limit of a new session. On an installation
// that kept its earlier limits, a session signed in with "Remember me"
// switched off lasts until the absolute limit, as it always did.
func (s *Store) SpanFor(dontRemember bool) time.Duration {
	idle := s.Idle()
	if dontRemember && s.keepsEarlierLimits() {
		return s.Absolute()
	}
	return idle
}

// SpanOf returns the inactivity limit of an existing session: today's limit or
// the one the session already has, whichever is shorter. Raising the limits
// therefore never lengthens a session that exists.
func (s *Store) SpanOf(sess Session, dontRemember bool) time.Duration {
	own := ExpiresIn
	if dontRemember {
		own = DefaultAbsoluteTTL
	}
	if sess.IdleLimitSeconds != nil && *sess.IdleLimitSeconds > 0 {
		own = time.Duration(*sess.IdleLimitSeconds) * time.Second
	}
	return min(own, s.SpanFor(dontRemember))
}

// shortenSlack tolerates small clock differences between servers.
const shortenSlack = time.Minute

// ShortenSessions lowers both expiry times of existing sessions to the given
// limits, and ends sessions that have been inactive for longer than that. It
// never lengthens anything and leaves impersonation sessions (fixed one-hour
// limit) alone. sessionID restricts it to one session ("" = all).
//
// updated_at is when a session was last extended, which happens at most one
// refresh interval after the last activity. A session whose expires_at has
// reached its absolute limit, or was created with "Remember me" switched off,
// says nothing about its last activity; it gets the full new idle limit once.
func ShortenSessions(ctx context.Context, q db.Querier, now time.Time, idle, abs time.Duration, sessionID string) (int64, error) {
	var only any
	if sessionID != "" {
		only = sessionID
	}
	tag, err := q.Exec(ctx, `update sessions s
set absolute_expires_at = least(s.absolute_expires_at, s.created_at + make_interval(secs => $3)),
    expires_at = least(
      s.expires_at,
      s.absolute_expires_at,
      s.created_at + make_interval(secs => $3),
      $1::timestamptz + make_interval(secs => $2),
      case when s.expires_at > $1::timestamptz + make_interval(secs => $2) and s.expires_at < s.absolute_expires_at
        then s.updated_at + make_interval(secs => $2)
             + make_interval(secs => least($5::float8, greatest($6::float8, coalesce(s.idle_limit_seconds, $7::int) / 5.0)))
      end),
    idle_limit_seconds = case when s.idle_limit_seconds is null and $2::float8 >= $7::int then null
      else least(s.idle_limit_seconds, $2::float8::int) end
where coalesce(s.impersonated_by, '') = ''
  and ($4::uuid is null or s.id = $4::uuid)
  and (least(s.expires_at, s.absolute_expires_at) > $1::timestamptz + make_interval(secs => $2)
    or s.expires_at > s.absolute_expires_at
    or s.absolute_expires_at > s.created_at + make_interval(secs => $3) + make_interval(secs => $8)
    or coalesce(s.idle_limit_seconds, $7::int) > $2::float8)`,
		now, idle.Seconds(), abs.Seconds(), only,
		UpdateAge.Seconds(), MinUpdateAge.Seconds(), int(ExpiresIn/time.Second), shortenSlack.Seconds())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ShortenExistingSessions applies this server's current limits to the sessions
// that exist. It runs at start-up and whenever new limits are taken over.
func (s *Store) ShortenExistingSessions(ctx context.Context) (int64, error) {
	if s.DB == nil {
		return 0, nil
	}
	s.mu.RLock()
	idle := orDuration(s.IdleTimeout, ExpiresIn)
	abs := orDuration(s.AbsoluteTimeout, DefaultAbsoluteTTL)
	s.mu.RUnlock()
	if s.keepsEarlierLimits() {
		// "Remember me" switched off lasts until the absolute limit here, and a
		// row doesn't say which kind it is. Get still applies the idle limit.
		idle = abs
	}
	// A request that is cancelled must not leave the sessions half handled.
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	n, err := ShortenSessions(qctx, s.DB.System(), s.now(), idle, abs, "")
	s.mu.Lock()
	s.shortenPending = err != nil
	s.mu.Unlock()
	return n, err
}

// SlideThreshold returns the proportional sliding refresh interval:
// min(UpdateAge, idle/5) with a 30-second floor, capped at idle.
func (s *Store) SlideThreshold() time.Duration {
	return slideThreshold(s.Idle())
}

func slideThreshold(idle time.Duration) time.Duration {
	u := idle / 5
	if u > UpdateAge {
		u = UpdateAge
	}
	if u < MinUpdateAge {
		u = MinUpdateAge
	}
	if u > idle {
		u = idle
	}
	return u
}

// Limits returns the active session timeout policy for API/UI disclosure.
func (s *Store) Limits() SessionLimits {
	s.maybeRefreshLimits(context.Background())
	s.mu.RLock()
	idle := s.IdleTimeout
	abs := s.AbsoluteTimeout
	src := s.PolicySource
	s.mu.RUnlock()
	if idle <= 0 {
		idle = ExpiresIn
	}
	if abs <= 0 {
		abs = DefaultAbsoluteTTL
	}
	if src == "" {
		src = SourceLegacy
	}
	return SessionLimits{
		IdleSeconds:     int(idle / time.Second),
		AbsoluteSeconds: int(abs / time.Second),
		Source:          src,
	}
}

// HasEnvOverride reports whether environment variables override installation_settings.
func (s *Store) HasEnvOverride() bool {
	s.mu.RLock()
	v := s.EnvOverride
	s.mu.RUnlock()
	return v
}

// SetLimits updates the active in-memory session limits (e.g. after loading
// installation_settings or adopting the 15-minute idle default).
func (s *Store) SetLimits(idle, abs time.Duration, source string, envOverride bool) {
	now := s.now()
	s.mu.Lock()
	s.IdleTimeout = idle
	s.AbsoluteTimeout = abs
	s.PolicySource = source
	s.EnvOverride = envOverride
	s.limitsLoadedAt = now
	s.limitsGen++
	s.mu.Unlock()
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
       s.auth_method, s.auth_provider_id, s.auth_issuer, s.auth_client_id,
       s.auth_tenant, s.idle_limit_seconds,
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
		&r.Session.AuthMethod, &r.Session.AuthProviderID, &r.Session.AuthIssuer, &r.Session.AuthClientID,
		&r.Session.AuthTenant, &r.Session.IdleLimitSeconds,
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
	secrets := s.secrets()
	token, matchedIdx, ok := ReadSignedTokenAny(r, s.Names, secrets)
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
	isImpersonated := result.Session.ImpersonatedBy != nil && strings.TrimSpace(*result.Session.ImpersonatedBy) != ""
	if isImpersonated {
		impID := strings.TrimSpace(*result.Session.ImpersonatedBy)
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
	resignDontRemember := false
	if raw := cookies[s.Names.DontRemember]; raw != "" {
		var drIdx int
		_, drIdx, dontRemember = VerifySignedValueAny(raw, secrets)
		resignDontRemember = dontRemember && drIdx > 0
	}
	resignSession := matchedIdx > 0
	disableRefresh := opts.DisableRefresh || IsBackgroundRequest(r)
	s.maybeRefreshLimits(ctx)
	refreshed := false
	if !isImpersonated {
		// Impersonation sessions have a fixed limit and are never touched.
		idle := s.SpanOf(result.Session, dontRemember)
		abs := s.Absolute()
		result.Session.EffectiveIdle = idle
		// A session from before the limits were lowered, or from a server that
		// still holds the longer ones: shorten it first, and end it when it has
		// been inactive for longer than the limit allows.
		tooLong := result.Session.ExpiresAt.After(now.Add(idle)) ||
			result.Session.ExpiresAt.After(result.Session.AbsoluteExpiresAt) ||
			result.Session.AbsoluteExpiresAt.After(result.Session.CreatedAt.Add(abs+shortenSlack))
		if tooLong {
			if _, err := ShortenSessions(ctx, s.DB.System(), now, idle, abs, result.Session.ID); err != nil {
				return nil, err
			}
			err := s.DB.System().QueryRow(ctx, `select expires_at, absolute_expires_at, idle_limit_seconds from sessions where id = $1`, result.Session.ID).
				Scan(&result.Session.ExpiresAt, &result.Session.AbsoluteExpiresAt, &result.Session.IdleLimitSeconds)
			gone := errors.Is(err, pgx.ErrNoRows)
			if err != nil && !gone {
				return nil, err
			}
			if gone || !result.Session.ExpiresAt.After(now) || !result.Session.AbsoluteExpiresAt.After(now) {
				if w != nil {
					s.DeleteCookies(w)
				}
				if err := s.Delete(ctx, token); err != nil {
					return nil, err
				}
				return nil, nil
			}
		}
		// "Remember me" switched off on an installation that kept its earlier
		// limits: the session already lasts until its absolute limit.
		fixed := dontRemember && s.keepsEarlierLimits() && idle >= ExpiresIn
		slide := !disableRefresh && !fixed &&
			(tooLong || !result.Session.ExpiresAt.Add(-idle).Add(slideThreshold(idle)).After(now))
		if slide {
			newExpiry := now.Add(idle)
			if result.Session.AbsoluteExpiresAt.Before(newExpiry) {
				newExpiry = result.Session.AbsoluteExpiresAt
			}
			// The row has the last word: another server may have shortened the
			// session since it was read.
			err := s.DB.System().QueryRow(ctx, `update sessions
set expires_at = least($2::timestamptz, absolute_expires_at, $3::timestamptz + make_interval(secs => idle_limit_seconds)), updated_at = $3
where token = $1 and expires_at > $3
returning expires_at`, token, newExpiry, now).Scan(&newExpiry)
			if errors.Is(err, pgx.ErrNoRows) {
				if w != nil {
					s.DeleteCookies(w)
				}
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			result.Session.ExpiresAt = newExpiry
			result.Session.UpdatedAt = now
		}
		if (slide || tooLong) && w != nil && (!dontRemember || !disableRefresh || resignSession) {
			var maxAge *int
			if !dontRemember {
				v := max(1, int(result.Session.ExpiresAt.Sub(now)/time.Second))
				maxAge = &v
			}
			SetSessionCookie(w, s.Names, s.Production, s.Secret, token, maxAge)
			refreshed = true
		}
	}
	// Transparently upgrade cookies verified via BETTER_AUTH_PREVIOUS_SECRET to
	// the primary secret so active browsers survive removing the old secret.
	if w != nil {
		if resignSession && !refreshed {
			var maxAge *int
			if !dontRemember && !isImpersonated {
				v := max(1, int(result.Session.ExpiresAt.Sub(now)/time.Second))
				maxAge = &v
			}
			SetSessionCookie(w, s.Names, s.Production, s.Secret, token, maxAge)
		}
		if resignDontRemember {
			w.Header().Add("Set-Cookie", Serialize(s.Names.DontRemember, SignCookieValue("true", s.Secret), s.cookieOptions()))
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

// Create inserts a session row capped by both idle and absolute limits.
// dontRemember governs cookie Max-Age on the caller side, and the idle limit
// only on installations that kept their earlier limits (see SpanFor). Hooks
// (second-factor guard, session.created audit) belong to auth-core and must
// run around it.
func (s *Store) Create(ctx context.Context, userID, ipAddress, userAgent string, dontRemember bool) (*Session, error) {
	s.maybeRefreshLimits(ctx)
	now := s.now()
	absExpires := now.Add(s.Absolute())
	span := s.SpanFor(dontRemember)
	expires := now.Add(span)
	if expires.After(absExpires) {
		expires = absExpires
	}
	sess := Session{UserID: userID, Token: GenerateID(32), ExpiresAt: expires, AbsoluteExpiresAt: absExpires, CreatedAt: now, UpdatedAt: now}
	sess.IPAddress, sess.UserAgent = &ipAddress, &userAgent
	err := s.DB.System().QueryRow(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, ip_address, user_agent, idle_limit_seconds, created_at, updated_at)
values ($1, $2, $3, $4, $5, $6, $8, $7, $7) returning id, absolute_expires_at`,
		userID, sess.Token, sess.ExpiresAt, sess.AbsoluteExpiresAt, ipAddress, userAgent, now, int(span/time.Second)).Scan(&sess.ID, &sess.AbsoluteExpiresAt)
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
