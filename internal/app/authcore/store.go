package authcore

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// All tables touched here (users, accounts, sessions, verification_tokens,
// two_factor, passkeys, login_attempts, audit_events, organisation_*) have no
// RLS: Better Auth's adapter used the owner connection (system path).

// userRow is a users row (Better Auth user + DingoDocs guard columns).
type userRow struct {
	ID               string
	Name             string
	Email            string
	EmailVerified    bool
	Image            *string
	TimeZone         string
	TwoFactorEnabled bool
	Role             *string
	Banned           bool
	BanReason        *string
	BanExpires       *time.Time
	DisabledAt       *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// userOut is parseUserOutput: core fields, then plugin fields (twoFactor,
// admin) and additionalFields.timeZone. Timestamps use JS toJSON format.
type userOut struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Email            string   `json:"email"`
	EmailVerified    bool     `json:"emailVerified"`
	Image            *string  `json:"image"`
	CreatedAt        db.Time  `json:"createdAt"`
	UpdatedAt        db.Time  `json:"updatedAt"`
	TwoFactorEnabled bool     `json:"twoFactorEnabled"`
	Role             *string  `json:"role"`
	Banned           bool     `json:"banned"`
	BanReason        *string  `json:"banReason"`
	BanExpires       *db.Time `json:"banExpires"`
	TimeZone         string   `json:"timeZone"`
}

func (u userRow) out() userOut {
	o := userOut{ID: u.ID, Name: u.Name, Email: u.Email, EmailVerified: u.EmailVerified, Image: u.Image,
		CreatedAt: db.Time{Time: u.CreatedAt}, UpdatedAt: db.Time{Time: u.UpdatedAt},
		TwoFactorEnabled: u.TwoFactorEnabled, Role: u.Role, Banned: u.Banned, BanReason: u.BanReason, TimeZone: u.TimeZone}
	if u.BanExpires != nil {
		o.BanExpires = &db.Time{Time: *u.BanExpires}
	}
	return o
}

func userFromSession(u session.User) userRow {
	return userRow{ID: u.ID, Name: u.Name, Email: u.Email, EmailVerified: u.EmailVerified, Image: u.Image,
		TimeZone: u.TimeZone, TwoFactorEnabled: u.TwoFactorEnabled, Role: u.Role, Banned: u.Banned,
		BanReason: u.BanReason, BanExpires: u.BanExpires, DisabledAt: u.DisabledAt, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
}

// sessionRow is a sessions row as Better Auth sees it.
type sessionRow struct {
	ID                string
	UserID            string
	Token             string
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
	IPAddress         *string
	UserAgent         *string
	ImpersonatedBy    *string
	AuthMethod        *string
	AuthProviderID    *string
	AuthIssuer        *string
	AuthClientID      *string
	AuthTenant        *string
	IdleLimitSeconds  *int
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// sessionOut is parseSessionOutput (core order + admin impersonatedBy).
type sessionOut struct {
	ID             string  `json:"id"`
	ExpiresAt      db.Time `json:"expiresAt"`
	Token          string  `json:"token"`
	CreatedAt      db.Time `json:"createdAt"`
	UpdatedAt      db.Time `json:"updatedAt"`
	IPAddress      *string `json:"ipAddress"`
	UserAgent      *string `json:"userAgent"`
	UserID         string  `json:"userId"`
	ImpersonatedBy *string `json:"impersonatedBy"`
}

func (s sessionRow) out() sessionOut {
	return sessionOut{ID: s.ID, ExpiresAt: db.Time{Time: s.ExpiresAt}, Token: s.Token,
		CreatedAt: db.Time{Time: s.CreatedAt}, UpdatedAt: db.Time{Time: s.UpdatedAt},
		IPAddress: s.IPAddress, UserAgent: s.UserAgent, UserID: s.UserID, ImpersonatedBy: s.ImpersonatedBy}
}

func sessionFromResult(s session.Session) sessionRow {
	return sessionRow{
		ID: s.ID, UserID: s.UserID, Token: s.Token, ExpiresAt: s.ExpiresAt,
		AbsoluteExpiresAt: s.AbsoluteExpiresAt, IPAddress: s.IPAddress,
		UserAgent: s.UserAgent, ImpersonatedBy: s.ImpersonatedBy,
		AuthMethod: s.AuthMethod, AuthProviderID: s.AuthProviderID,
		AuthIssuer: s.AuthIssuer, AuthClientID: s.AuthClientID,
		AuthTenant: s.AuthTenant, IdleLimitSeconds: s.IdleLimitSeconds,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

const userColumns = `id, name, email, email_verified, image, time_zone, two_factor_enabled, role, banned, ban_reason, ban_expires, disabled_at, created_at, updated_at`

func scanUser(row pgx.Row) (*userRow, error) {
	var u userRow
	err := row.Scan(&u.ID, &u.Name, &u.Email, &u.EmailVerified, &u.Image, &u.TimeZone, &u.TwoFactorEnabled,
		&u.Role, &u.Banned, &u.BanReason, &u.BanExpires, &u.DisabledAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (e *Engine) q(ctx context.Context) db.Querier { return e.d.DB.Q(ctx) }

func (e *Engine) findUserByEmail(ctx context.Context, email string) (*userRow, error) {
	return scanUser(e.q(ctx).QueryRow(ctx, `select `+userColumns+` from users where email = $1 limit 1`, strings.ToLower(email)))
}

func (e *Engine) findUserByID(ctx context.Context, id string) (*userRow, error) {
	if !db.IsUUID(id) {
		return nil, nil
	}
	return scanUser(e.q(ctx).QueryRow(ctx, `select `+userColumns+` from users where id = $1 limit 1`, id))
}

// credentialPassword returns (accountID, passwordHash) of the credential
// account (providerId "credential", accountId = userId in findCredentialAccount).
func (e *Engine) credentialAccount(ctx context.Context, userID string) (string, *string, error) {
	var id string
	var pw *string
	err := e.q(ctx).QueryRow(ctx, `select id, password from accounts where user_id = $1 and provider_id = 'credential' limit 1`, userID).Scan(&id, &pw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, nil
	}
	return id, pw, err
}

// createUser runs databaseHooks.user.create.before (sign-up policy, role
// "user") then inserts. pathCtx nil = trusted server code.
func (e *Engine) createUser(ctx context.Context, c *rc, email, name string, emailVerified bool, image *string) (*userRow, error) {
	var uc *UserCreateContext
	if c != nil {
		uc = &UserCreateContext{Path: c.path, InvitationToken: c.r.Header.Get(InvitationTokenHeader)}
	}
	if err := CheckSignUp(e.signUpMode, email, uc, e.hasPendingInvitation(ctx)); err != nil {
		return nil, err
	}
	now := e.now()
	return scanUser(e.q(ctx).QueryRow(ctx, `insert into users (name, email, email_verified, image, role, created_at, updated_at)
values ($1, $2, $3, $4, 'user', $5, $5) returning `+userColumns, name, strings.ToLower(email), emailVerified, image, now))
}

func (e *Engine) hasPendingInvitation(ctx context.Context) func(email, token string) (bool, error) {
	return func(email, token string) (bool, error) {
		var ok bool
		err := e.d.DB.System().QueryRow(ctx, `select exists (select 1 from organisation_invitations i
join organisations o on o.id = i.organisation_id
where i.email = $1 and i.token_hash = $2 and i.accepted_at is null and i.revoked_at is null and i.expires_at > now() and o.deleted_at is null)`, email, sha256Hex(token)).Scan(&ok)
		return ok, err
	}
}

func (e *Engine) linkCredential(ctx context.Context, userID, hash string) error {
	now := e.now()
	_, err := e.q(ctx).Exec(ctx, `insert into accounts (user_id, account_id, provider_id, password, created_at, updated_at)
values ($1::uuid, $1::text, 'credential', $2, $3, $3)`, userID, hash, now)
	return err
}

func (e *Engine) updatePassword(ctx context.Context, userID, hash string) error {
	_, err := e.q(ctx).Exec(ctx, `update accounts set password = $2, updated_at = $3 where user_id = $1 and provider_id = 'credential'`, userID, hash, e.now())
	return err
}

// ---- sessions with database hooks ----

type createSessionOpts struct {
	dontRemember      bool
	override          *sessionRow // copies ip/ua/impersonatedBy/provenance (createSession override)
	impersonatedBy    *string
	createdAt         *time.Time
	expiresAt         *time.Time
	absoluteExpiresAt *time.Time
	authMethod        string
	authProviderID    string
	authIssuer        string
	authClientID      string
	authTenant        string
}

func nullableText(v string) *string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	return &v
}

func isImpersonatedSession(s *session.Result) bool {
	return s != nil && s.Session.ImpersonatedBy != nil && *s.Session.ImpersonatedBy != ""
}

func errImpersonationNotAllowed(action string) *baError {
	return apiErr(403, "IMPERSONATION_NOT_ALLOWED", audit.ImpersonationRefusalMessage(action))
}

// replaceSessionOpts builds createSessionOpts for replacing an active session
// so impersonated_by and both expiry limits are always preserved and never extended.
func replaceSessionOpts(active session.Session, dontRemember bool, createdAt *time.Time) createSessionOpts {
	override := sessionFromResult(active)
	opts := createSessionOpts{
		dontRemember: dontRemember,
		override:     &override,
		createdAt:    createdAt,
	}
	if !active.AbsoluteExpiresAt.IsZero() {
		abs := active.AbsoluteExpiresAt
		opts.absoluteExpiresAt = &abs
	}
	if active.ImpersonatedBy != nil && *active.ImpersonatedBy != "" {
		opts.dontRemember = true
		exp := active.ExpiresAt
		opts.expiresAt = &exp
		if opts.absoluteExpiresAt == nil || opts.absoluteExpiresAt.After(exp) {
			opts.absoluteExpiresAt = &exp
		}
	}
	return opts
}

// createSession mirrors internalAdapter.createSession for an endpoint
// context (see createSessionFor).
func (e *Engine) createSession(c *rc, userID string, o createSessionOpts) (*sessionRow, error) {
	return e.createSessionFor(c.ctx, c.r, userID, c.path, nil, o)
}

// checkUserActive refuses disabled and actively banned users, clearing expired
// bans so callers see consistent status checks before mutating account state.
func (e *Engine) checkUserActive(ctx context.Context, u *userRow) error {
	if u == nil {
		return nil
	}
	if u.DisabledAt != nil {
		return apiErr(403, "USER_DISABLED", "This account has been disabled.")
	}
	if u.Banned {
		if u.BanExpires != nil && u.BanExpires.Before(e.now()) {
			if _, err := e.q(ctx).Exec(ctx, `update users set banned = false, ban_reason = null, ban_expires = null, updated_at = $2 where id = $1`, u.ID, e.now()); err != nil {
				return err
			}
		} else {
			return apiErr(403, "BANNED_USER", BannedUserMessage)
		}
	}
	return nil
}

// createSessionFor mirrors internalAdapter.createSession with the
// session.create hooks in Better Auth order (runPluginInit registers plugin
// databaseHooks before the user's): admin plugin ban check, then the
// auth.ts second-factor guard, insert, then the
// authentication.session.created audit. path "" = trusted server code.
func (e *Engine) createSessionFor(ctx context.Context, r *http.Request, userID, path string, trustsIdPMFA func() (bool, error), o createSessionOpts) (*sessionRow, error) {
	// before (plugin:admin): ban check.
	u, err := e.findUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := e.checkUserActive(ctx, u); err != nil {
		return nil, err
	}
	// before (user): second-factor guard (auth.ts databaseHooks).
	var guardCtx *SessionCreateContext
	if path != "" {
		guardCtx = &SessionCreateContext{Path: path, TrustsIdPMFA: trustsIdPMFA}
	}
	decision, err := DecideSecondFactorSession(guardCtx, func() (bool, error) {
		var enabled bool
		err := e.q(ctx).QueryRow(ctx, `select two_factor_enabled from users where id = $1`, userID).Scan(&enabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return enabled, err
	})
	if err != nil {
		return nil, err
	}
	if decision == SecondFactorBlock {
		return nil, redirectErr(SecondFactorRequiredURL(e.origin))
	}
	now := e.now()
	if o.createdAt != nil {
		now = *o.createdAt
	}
	ip, ua := "", ""
	if r != nil {
		ip = rateLimitIPOrEmpty(r, e)
		ua = httpx.UserAgent(r)
	}
	ipPtr, uaPtr := &ip, &ua
	s := sessionRow{
		UserID: userID, Token: session.GenerateID(32), CreatedAt: now, UpdatedAt: now,
	}
	if o.override != nil {
		ipPtr, uaPtr, s.ImpersonatedBy = o.override.IPAddress, o.override.UserAgent, o.override.ImpersonatedBy
		s.AuthMethod, s.AuthProviderID = o.override.AuthMethod, o.override.AuthProviderID
		s.AuthIssuer, s.AuthClientID = o.override.AuthIssuer, o.override.AuthClientID
		s.AuthTenant = o.override.AuthTenant
		if !o.override.AbsoluteExpiresAt.IsZero() && (o.absoluteExpiresAt == nil || o.absoluteExpiresAt.After(o.override.AbsoluteExpiresAt)) {
			abs := o.override.AbsoluteExpiresAt
			o.absoluteExpiresAt = &abs
		}
		if o.override.ImpersonatedBy != nil && *o.override.ImpersonatedBy != "" {
			if !o.override.ExpiresAt.IsZero() && (o.expiresAt == nil || o.expiresAt.After(o.override.ExpiresAt)) {
				exp := o.override.ExpiresAt
				o.expiresAt = &exp
			}
		}
	}
	if o.authMethod != "" {
		s.AuthMethod = nullableText(o.authMethod)
		// Changing authMethod on a replaced session clears inherited IdP
		// provenance unless explicitly supplied on this call.
		s.AuthProviderID = nil
		s.AuthIssuer = nil
		s.AuthClientID = nil
		s.AuthTenant = nil
	}
	if o.authProviderID != "" {
		s.AuthProviderID = nullableText(o.authProviderID)
	}
	if o.authIssuer != "" {
		s.AuthIssuer = nullableText(o.authIssuer)
	}
	if o.authClientID != "" {
		s.AuthClientID = nullableText(o.authClientID)
	}
	if o.authTenant != "" {
		s.AuthTenant = nullableText(o.authTenant)
	}
	if o.impersonatedBy != nil {
		s.ImpersonatedBy = o.impersonatedBy
	}
	// A replacement never outlives the limits of the session it replaces.
	idle := e.d.Sessions.SpanFor(o.dontRemember)
	if o.override != nil {
		idle = e.d.Sessions.SpanOf(session.Session{IdleLimitSeconds: o.override.IdleLimitSeconds}, o.dontRemember)
	}
	idleSeconds := int(idle / time.Second)
	s.IdleLimitSeconds = &idleSeconds
	abs := e.d.Sessions.Absolute()
	absExpires := now.Add(abs)
	if o.absoluteExpiresAt != nil && o.absoluteExpiresAt.Before(absExpires) {
		absExpires = *o.absoluteExpiresAt
	}
	expires := now.Add(idle)
	if o.expiresAt != nil {
		expires = *o.expiresAt
	}
	if expires.After(absExpires) {
		expires = absExpires
	}
	s.ExpiresAt = expires
	s.AbsoluteExpiresAt = absExpires
	if s.ImpersonatedBy != nil && *s.ImpersonatedBy != "" {
		// Impersonation sessions never inherit IdP MFA provenance and always
		// stay capped at a fixed 1-hour limit without extension across replacements.
		impersonation := "impersonation"
		s.AuthMethod = &impersonation
		s.AuthProviderID = nil
		s.AuthIssuer = nil
		s.AuthClientID = nil
		s.AuthTenant = nil
		s.IdleLimitSeconds = nil

		maxExp := now.Add(time.Hour)
		if s.ExpiresAt.After(maxExp) {
			s.ExpiresAt = maxExp
		}
		if o.absoluteExpiresAt != nil && s.ExpiresAt.After(*o.absoluteExpiresAt) {
			s.ExpiresAt = *o.absoluteExpiresAt
		}
		if s.AbsoluteExpiresAt.After(s.ExpiresAt) {
			s.AbsoluteExpiresAt = s.ExpiresAt
		}
	}
	s.IPAddress, s.UserAgent = ipPtr, uaPtr
	err = e.q(ctx).QueryRow(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, ip_address, user_agent, impersonated_by, auth_method, auth_provider_id, auth_issuer, auth_client_id, auth_tenant, idle_limit_seconds, created_at, updated_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $13, $14, $12, $12) returning id`,
		userID, s.Token, s.ExpiresAt, s.AbsoluteExpiresAt, s.IPAddress, s.UserAgent, s.ImpersonatedBy,
		s.AuthMethod, s.AuthProviderID, s.AuthIssuer, s.AuthClientID, now, s.AuthTenant, s.IdleLimitSeconds).Scan(&s.ID)
	if err != nil {
		return nil, err
	}
	e.auditSession(ctx, r, "authentication.session.created", s)
	return &s, nil
}

func rateLimitIPOrEmpty(r *http.Request, e *Engine) string {
	ip := rateLimitIP(r.Header.Get("X-Forwarded-For"), !e.localIPFallback)
	if ip == "no-trusted-ip" {
		return ""
	}
	return ip
}

func (e *Engine) auditSession(ctx context.Context, r *http.Request, action string, s sessionRow) {
	meta := audit.RequestMeta{}
	if r != nil {
		meta.RequestID = httpx.IncomingRequestID(r)
	}
	if s.IPAddress != nil {
		meta.IPAddress = *s.IPAddress
	}
	if s.UserAgent != nil {
		meta.UserAgent = *s.UserAgent
	}
	actorID := s.UserID
	var metadata map[string]any
	if s.ImpersonatedBy != nil && *s.ImpersonatedBy != "" {
		actorID = *s.ImpersonatedBy
		metadata = map[string]any{
			"impersonated":       true,
			"impersonatedBy":     *s.ImpersonatedBy,
			"impersonatedUserId": s.UserID,
		}
	}
	_ = e.d.Audit.RecordAuthentication(ctx, meta, s.UserID, audit.Event{
		ActorID: actorID, Action: action, TargetType: "session", TargetID: s.ID, Metadata: metadata,
	})
}

const sessionColumns = `id, user_id, token, expires_at, absolute_expires_at, ip_address, user_agent, impersonated_by, auth_method, auth_provider_id, auth_issuer, auth_client_id, auth_tenant, idle_limit_seconds, created_at, updated_at`

func scanSessions(rows pgx.Rows) ([]sessionRow, error) {
	defer rows.Close()
	var out []sessionRow
	for rows.Next() {
		var s sessionRow
		if err := rows.Scan(&s.ID, &s.UserID, &s.Token, &s.ExpiresAt, &s.AbsoluteExpiresAt, &s.IPAddress, &s.UserAgent, &s.ImpersonatedBy, &s.AuthMethod, &s.AuthProviderID, &s.AuthIssuer, &s.AuthClientID, &s.AuthTenant, &s.IdleLimitSeconds, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// deleteSessionsWhere deletes sessions and fires the session.delete.after
// hook (authentication.session.ended) for each deleted row.
func (e *Engine) deleteSessionsWhere(ctx context.Context, r *http.Request, where string, args ...any) error {
	rows, err := e.q(ctx).Query(ctx, `delete from sessions where `+where+` returning `+sessionColumns, args...)
	if err != nil {
		return err
	}
	deleted, err := scanSessions(rows)
	if err != nil {
		return err
	}
	for _, s := range deleted {
		e.auditSession(ctx, r, "authentication.session.ended", s)
	}
	return nil
}

func (e *Engine) deleteSession(ctx context.Context, r *http.Request, token string) error {
	return e.deleteSessionsWhere(ctx, r, `token = $1`, token)
}

func (e *Engine) deleteUserSessions(ctx context.Context, r *http.Request, userID string) error {
	return e.d.DB.Tx(ctx, func(ctx context.Context) error {
		if err := e.lockUser(ctx, userID); err != nil {
			return err
		}
		return e.deleteSessionsWhere(ctx, r, `user_id = $1 or lower(impersonated_by) = lower($1::text)`, userID)
	})
}

// lockUser holds the person's row until the transaction ends. Ending all
// sessions of a person and replacing one of them both take it first, so a
// session that is being replaced can't slip past.
func (e *Engine) lockUser(ctx context.Context, userID string) error {
	_, err := e.q(ctx).Exec(ctx, `select 1 from users where id = $1 for update`, userID)
	return err
}

// lockSession locks the person and then the session that makes the request,
// until the transaction ends. The session may have ended since the request
// began, for example by a reset of the second factors: then it's a 401 and
// nothing may be changed or created in its name.
func (e *Engine) lockSession(ctx context.Context, userID, token string) error {
	if err := e.lockUser(ctx, userID); err != nil {
		return err
	}
	var one int
	err := e.q(ctx).QueryRow(ctx, `select 1 from sessions where token = $1 and user_id = $2 for update`, token, userID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return errUnauthorized()
	}
	return err
}

// replaceSession creates the successor of a session and ends the session, in
// one step and only while it still exists.
func (e *Engine) replaceSession(ctx context.Context, r *http.Request, active session.Session, path string, opts createSessionOpts) (*sessionRow, error) {
	var ns *sessionRow
	err := e.d.DB.Tx(ctx, func(ctx context.Context) error {
		err := e.lockSession(ctx, active.UserID, active.Token)
		if err != nil {
			return err
		}
		if ns, err = e.createSessionFor(ctx, r, active.UserID, path, nil, opts); err != nil {
			return err
		}
		return e.deleteSession(ctx, r, active.Token)
	})
	return ns, err
}

// deleteUserSessionsTx deletes a user's sessions (including any impersonation
// sessions started by that user) on the caller's transaction without issuing
// side-effect audit queries on DB.System() while the transaction holds a pool
// connection. Callers must emit session-ended audits after the transaction commits.
func (e *Engine) deleteUserSessionsTx(ctx context.Context, userID string) ([]sessionRow, error) {
	if err := e.lockUser(ctx, userID); err != nil {
		return nil, err
	}
	rows, err := e.q(ctx).Query(ctx, `delete from sessions where user_id = $1 or lower(impersonated_by) = lower($1::text) returning `+sessionColumns, userID)
	if err != nil {
		return nil, err
	}
	return scanSessions(rows)
}

func (e *Engine) findSessionByToken(ctx context.Context, token string) (*sessionRow, error) {
	rows, err := e.q(ctx).Query(ctx, `select `+sessionColumns+` from sessions where token = $1 limit 1`, token)
	if err != nil {
		return nil, err
	}
	list, err := scanSessions(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

func (e *Engine) listActiveSessions(ctx context.Context, userID string) ([]sessionRow, error) {
	now := e.now()
	rows, err := e.q(ctx).Query(ctx, `select `+sessionColumns+` from sessions where user_id = $1 and expires_at > $2 and absolute_expires_at > $2 order by created_at desc, id desc`, userID, now)
	if err != nil {
		return nil, err
	}
	return scanSessions(rows)
}

// ---- verification values (storeIdentifier "hashed") ----

type verification struct {
	ID        string
	Value     string
	ExpiresAt time.Time
}

func (e *Engine) createVerification(ctx context.Context, identifier, value string, expiresAt time.Time) error {
	now := e.now()
	_, err := e.q(ctx).Exec(ctx, `insert into verification_tokens (identifier, value, expires_at, created_at, updated_at) values ($1, $2, $3, $4, $4)`,
		hashIdentifier(identifier), value, expiresAt, now)
	return err
}

// findVerification mirrors findVerificationValue (hashed first, then plain;
// latest row). It does not filter expiry (callers check).
func (e *Engine) findVerification(ctx context.Context, identifier string) (*verification, error) {
	for _, id := range []string{hashIdentifier(identifier), identifier} {
		var v verification
		err := e.q(ctx).QueryRow(ctx, `select id, value, expires_at from verification_tokens where identifier = $1 order by created_at desc, id desc limit 1`, id).Scan(&v.ID, &v.Value, &v.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &v, nil
	}
	return nil, nil
}

// consumeVerification mirrors consumeVerificationValue: atomically delete
// the latest row (and older duplicates); nil when missing or expired.
func (e *Engine) consumeVerification(ctx context.Context, identifier string) (*verification, error) {
	for _, id := range []string{hashIdentifier(identifier), identifier} {
		var v verification
		var createdAt time.Time
		err := e.q(ctx).QueryRow(ctx, `delete from verification_tokens where id = (
  select id from verification_tokens where identifier = $1 order by created_at desc, id desc limit 1 for update skip locked)
returning id, value, expires_at, created_at`, id).Scan(&v.ID, &v.Value, &v.ExpiresAt, &createdAt)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := e.q(ctx).Exec(ctx, `delete from verification_tokens where identifier = $1 and created_at <= $2`, id, createdAt); err != nil {
			return nil, err
		}
		if v.ExpiresAt.Before(e.now()) {
			return nil, nil
		}
		return &v, nil
	}
	return nil, nil
}

func (e *Engine) deleteVerification(ctx context.Context, identifier string) error {
	_, err := e.q(ctx).Exec(ctx, `delete from verification_tokens where identifier = any($1)`, []string{hashIdentifier(identifier), identifier})
	return err
}

// auditAuthentication mirrors route.ts auditAuthentication.
func (e *Engine) auditAuthentication(ctx context.Context, r *http.Request, action, identifier, userID string, status int) {
	if userID == "" && identifier != "" {
		_ = e.d.DB.System().QueryRow(ctx, `select id from users where email = $1 limit 1`, identifier).Scan(&userID)
	}
	ev := audit.Event{Action: action, TargetType: "authentication", Metadata: map[string]any{"status": status}}
	if identifier != "" {
		ev.TargetID = sha256Hex(identifier)[:24]
	}
	if status >= 400 {
		audit.MarkRefusalAudited(ctx)
	}
	meta := audit.RequestMeta{IPAddress: httpx.ClientIP(r), UserAgent: httpx.UserAgent(r), RequestID: httpx.IncomingRequestID(r)}
	_ = e.d.Audit.RecordAuthentication(ctx, meta, userID, ev)
}
