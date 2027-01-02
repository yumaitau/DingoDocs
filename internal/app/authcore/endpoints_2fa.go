package authcore

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/auth/session"
)

// twoFactorRow is a two_factor row.
type twoFactorRow struct {
	ID                      string
	UserID                  string
	Secret                  string
	BackupCodes             string
	Verified                bool
	FailedVerificationCount int
	LockedUntil             *time.Time
}

func (e *Engine) findTwoFactor(ctx context.Context, userID string) (*twoFactorRow, error) {
	var t twoFactorRow
	err := e.q(ctx).QueryRow(ctx, `select id, user_id, secret, backup_codes, verified, failed_verification_count, locked_until
from two_factor where user_id = $1 limit 1`, userID).Scan(&t.ID, &t.UserID, &t.Secret, &t.BackupCodes, &t.Verified, &t.FailedVerificationCount, &t.LockedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// generateBackupCodes mirrors generateBackupCodesFn (10 codes, 10 chars
// a-z0-9A-Z, "xxxxx-xxxxx") encrypted as JSON.
func (e *Engine) generateBackupCodes() ([]string, string, error) {
	codes := make([]string, 10)
	for i := range codes {
		code := randomFrom(10, alphaLower+alphaDigits+alphaUpper)
		codes[i] = code[:5] + "-" + code[5:]
	}
	raw, _ := json.Marshal(codes)
	enc, err := symmetricEncrypt(e.secret, string(raw))
	return codes, enc, err
}

func (c *rc) twoFactorCookieName() string   { return c.e.cookieName("two_factor") }
func (c *rc) trustDeviceCookieName() string { return c.e.cookieName("trust_device") }

// twoFactorSignInHook mirrors the twoFactor plugin's after hook on
// /sign-in/email. Returns (response, handled, err).
func (e *Engine) twoFactorSignInHook(c *rc, user *userRow, s *sessionRow) (any, bool, error) {
	trustMax := trustDeviceMaxAgeSeconds
	trustOpts := e.authCookieOptions(&trustMax)
	trustCookie, hasTrust := c.signedCookie(c.trustDeviceCookieName())
	requires := true
	if hasTrust {
		parts := strings.SplitN(trustCookie, "!", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			sigOK := false
			for _, sec := range e.secrets() {
				if hmac.Equal([]byte(parts[0]), []byte(hmacBase64URL(sec, user.ID+"!"+parts[1]))) {
					sigOK = true
					break
				}
			}
			if sigOK {
				v, err := e.consumeVerification(c.ctx, parts[1])
				if err != nil {
					return nil, false, err
				}
				requires = v == nil || v.Value != user.ID || !v.ExpiresAt.After(e.now())
			}
		}
	}
	if !requires && hasTrust {
		newID := "trust-device-" + randomFrom(32, alphaDefault)
		token := hmacBase64URL(e.secret, user.ID+"!"+newID)
		if err := e.createVerification(c.ctx, newID, user.ID, e.now().Add(time.Duration(trustMax)*time.Second)); err != nil {
			return nil, false, err
		}
		c.setSignedCookie(c.trustDeviceCookieName(), token+"!"+newID, trustOpts)
		return nil, false, nil
	}
	if hasTrust {
		c.expireCookie(c.trustDeviceCookieName(), trustOpts)
	}
	maxAge := twoFactorCookieMaxAge
	identifier := "2fa-" + randomFrom(20, alphaDefault)
	expiresAt := e.now().Add(time.Duration(maxAge) * time.Second)
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if err := e.deleteSession(ctx, c.r, s.Token); err != nil {
			return err
		}
		if err := e.createVerification(ctx, identifier, user.ID, expiresAt); err != nil {
			return err
		}
		return e.createVerification(ctx, "2fa-attempts-"+identifier, "0", expiresAt)
	}); err != nil {
		return nil, false, err
	}
	c.headers.Del("Location")
	c.deleteSessionCookie(true)
	c.setSignedCookie(c.twoFactorCookieName(), identifier, e.authCookieOptions(&maxAge))
	methods := []string{}
	if tf, err := e.findTwoFactor(c.ctx, user.ID); err != nil {
		return nil, false, err
	} else if tf != nil && tf.Verified {
		methods = append(methods, "totp")
	}
	return struct {
		TwoFactorRedirect bool     `json:"twoFactorRedirect"`
		TwoFactorMethods  []string `json:"twoFactorMethods"`
	}{true, methods}, true, nil
}

// twoFactorContext mirrors verifyTwoFactor(ctx).
type twoFactorContext struct {
	user     userRow
	session  *session.Result // nil during sign-in
	signedID string          // 2fa-... identifier (sign-in)
	expires  time.Time
}

func (e *Engine) verifyTwoFactorContext(c *rc) (*twoFactorContext, error) {
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if s != nil {
		return &twoFactorContext{user: userFromSession(s.User), session: s}, nil
	}
	id, ok := c.signedCookie(c.twoFactorCookieName())
	if !ok {
		return nil, err2FAInvalidCookie()
	}
	v, err := e.findVerification(c.ctx, id)
	if err != nil {
		return nil, err
	}
	if v == nil || !v.ExpiresAt.After(e.now()) {
		return nil, err2FAInvalidCookie()
	}
	u, err := e.findUserByID(c.ctx, v.Value)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, err2FAInvalidCookie()
	}
	if u.DisabledAt != nil {
		c.expireCookie(c.twoFactorCookieName(), e.authCookieOptions(nil))
		return nil, apiErr(403, "USER_DISABLED", "This account has been disabled.")
	}
	if u.Banned && (u.BanExpires == nil || !u.BanExpires.Before(e.now())) {
		c.expireCookie(c.twoFactorCookieName(), e.authCookieOptions(nil))
		return nil, apiErr(403, "BANNED_USER", BannedUserMessage)
	}
	return &twoFactorContext{user: *u, signedID: id, expires: v.ExpiresAt}, nil
}

// beginAttempt mirrors beginAttempt(5) for sign-in challenges, serialising
// concurrent requests on the verification row so parallel brute-force
// requests cannot race past the 5-attempt cap.
func (e *Engine) beginAttempt(c *rc, t *twoFactorContext) (recordFailure func(), err error) {
	identifier := "2fa-attempts-" + t.signedID
	var missing, exceeded bool
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		var id, val string
		var expiresAt time.Time
		found := false
		for _, cand := range []string{hashIdentifier(identifier), identifier} {
			qErr := e.q(ctx).QueryRow(ctx, `select id, value, expires_at from verification_tokens where identifier = $1 order by created_at desc, id desc limit 1 for update`, cand).Scan(&id, &val, &expiresAt)
			if errors.Is(qErr, pgx.ErrNoRows) {
				continue
			}
			if qErr != nil {
				return qErr
			}
			found = true
			break
		}
		if !found || expiresAt.Before(e.now()) {
			missing = true
			return nil
		}
		attempts, perr := strconv.Atoi(val)
		if perr != nil || attempts < 0 {
			attempts = 5
		}
		if attempts >= 5 {
			exceeded = true
			if err := e.deleteVerification(ctx, identifier); err != nil {
				return err
			}
			_, err := e.consumeVerification(ctx, t.signedID)
			return err
		}
		_, err := e.q(ctx).Exec(ctx, `update verification_tokens set value = $2, updated_at = $3 where id = $1`, id, strconv.Itoa(attempts+1), e.now())
		return err
	})
	if err != nil {
		return nil, err
	}
	if missing {
		return nil, err2FAInvalidCookie()
	}
	if exceeded {
		c.expireCookie(c.twoFactorCookieName(), e.authCookieOptions(nil))
		return nil, err2FATooManyAttempts()
	}
	return func() {}, nil
}

func (e *Engine) assertNotLocked(c *rc, tf *twoFactorRow) error {
	if tf.LockedUntil == nil {
		return nil
	}
	if tf.LockedUntil.After(e.now()) {
		return err2FALocked()
	}
	_, err := e.q(c.ctx).Exec(c.ctx, `update two_factor set failed_verification_count = 0, locked_until = null where id = $1 and user_id = $2 and locked_until <= $3`, tf.ID, tf.UserID, e.now())
	return err
}

func (e *Engine) recordFailure(c *rc, tf *twoFactorRow) {
	_, _ = e.q(c.ctx).Exec(c.ctx, `update two_factor
set failed_verification_count = failed_verification_count + 1,
    locked_until = case when failed_verification_count + 1 >= 10 then $3 else locked_until end
where id = $1 and user_id = $2`, tf.ID, tf.UserID, e.now().Add(15*time.Minute))
}

func (e *Engine) resetFailures(c *rc, tf *twoFactorRow) error {
	_, err := e.q(c.ctx).Exec(c.ctx, `update two_factor set failed_verification_count = 0, locked_until = null where id = $1 and user_id = $2`, tf.ID, tf.UserID)
	return err
}

// finishTwoFactor mirrors valid(ctx).
func (e *Engine) finishTwoFactor(c *rc, t *twoFactorContext, trustDevice bool) (any, error) {
	if t.session != nil {
		return tokenUserResponse{Token: &t.session.Session.Token, User: t.user.out()}, nil
	}
	var consumed *verification
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		v, err := e.consumeVerification(ctx, t.signedID)
		if err != nil {
			return err
		}
		consumed = v
		return e.deleteVerification(ctx, "2fa-attempts-"+t.signedID)
	}); err != nil {
		return nil, err
	}
	if consumed == nil || consumed.Value != t.user.ID {
		c.expireCookie(c.twoFactorCookieName(), e.authCookieOptions(nil))
		return nil, err2FAInvalidCookie()
	}
	_, dontRemember := c.signedCookie(e.names.DontRemember)
	s, err := e.createSession(c, t.user.ID, createSessionOpts{dontRemember: dontRemember, authMethod: "password_2fa"})
	if err != nil {
		return nil, err
	}
	c.setSessionCookie(s.Token, nil)
	c.expireCookie(c.twoFactorCookieName(), e.authCookieOptions(nil))
	if trustDevice {
		maxAge := trustDeviceMaxAgeSeconds
		id := "trust-device-" + randomFrom(32, alphaDefault)
		token := hmacBase64URL(e.secret, t.user.ID+"!"+id)
		if err := e.createVerification(c.ctx, id, t.user.ID, e.now().Add(time.Duration(maxAge)*time.Second)); err != nil {
			return nil, err
		}
		c.setSignedCookie(c.trustDeviceCookieName(), token+"!"+id, e.authCookieOptions(&maxAge))
		c.expireCookie(e.names.DontRemember, e.authCookieOptions(nil))
	}
	return tokenUserResponse{Token: &s.Token, User: t.user.out()}, nil
}

// rotateSession mirrors createSession(user, false, activeSession) +
// setSessionCookie + deleteSession(active) used by enable/disable/verify,
// carrying impersonated_by and both expiry limits forward. method ("" = keep)
// is how the session is now known to be signed in.
func (e *Engine) rotateSession(c *rc, active session.Session, method string) (string, error) {
	opts := replaceSessionOpts(active, false, nil)
	opts.authMethod = method
	ns, err := e.replaceSession(c.ctx, c.r, active, c.path, opts)
	if err != nil {
		return "", err
	}
	if active.ImpersonatedBy != nil && *active.ImpersonatedBy != "" {
		dr := true
		c.setSessionCookie(ns.Token, &dr)
	} else {
		c.setSessionCookieFor(ns.Token, ns.ExpiresAt, nil)
	}
	return ns.Token, nil
}

func (e *Engine) twoFactorEnable(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("change two-factor authentication")
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	password, _, err := c.str("password", true)
	if err != nil {
		return nil, err
	}
	method, hasMethod, err := c.str("method", false)
	if err != nil {
		return nil, err
	}
	if !hasMethod {
		method = "totp"
	}
	if method != "totp" && method != "otp" {
		return nil, validationError("method", `Invalid option: expected one of "otp"|"totp"`)
	}
	issuer, _, err := c.str("issuer", false)
	if err != nil {
		return nil, err
	}
	ok, err := c.validatePassword(s.User.ID, password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errInvalidPassword()
	}
	if method == "otp" {
		return nil, err2FAOTPAvailable()
	}
	if err := e.requireFactorChange(c, s, true); err != nil {
		return nil, err
	}
	codes, encCodes, err := e.generateBackupCodes()
	if err != nil {
		return nil, err
	}
	secret := randomFrom(32, alphaDefault)
	encSecret, err := symmetricEncrypt(e.secret, secret)
	if err != nil {
		return nil, err
	}
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if err := e.lockSession(ctx, s.User.ID, s.Session.Token); err != nil {
			return err
		}
		// Again under the row lock: a factor may have been added meanwhile.
		if err := e.mayChangeFactors(ctx, s, true); err != nil {
			return err
		}
		existing, err := e.findTwoFactor(ctx, s.User.ID)
		if err != nil {
			return err
		}
		if existing != nil && existing.Verified {
			return err2FATOTPAlreadyEnabled()
		}
		if existing != nil {
			_, err = e.q(ctx).Exec(ctx, `update two_factor set secret = $2, backup_codes = $3, verified = false, failed_verification_count = 0, locked_until = null where id = $1 and user_id = $4`, existing.ID, encSecret, encCodes, s.User.ID)
		} else {
			_, err = e.q(ctx).Exec(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, false)`, s.User.ID, encSecret, encCodes)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if issuer == "" {
		issuer = "DingoDocs"
	}
	return struct {
		Method      string   `json:"method"`
		TotpURI     string   `json:"totpURI"`
		BackupCodes []string `json:"backupCodes"`
	}{"totp", totpURI([]byte(secret), issuer, s.User.Email), codes}, nil
}

func (e *Engine) twoFactorDisable(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("change two-factor authentication")
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	password, _, err := c.str("password", true)
	if err != nil {
		return nil, err
	}
	ok, err := c.validatePassword(s.User.ID, password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errInvalidPassword()
	}
	if err := e.requireFactorChange(c, s, true); err != nil {
		return nil, err
	}
	var otherDeleted []sessionRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if err := e.lockSession(ctx, s.User.ID, s.Session.Token); err != nil {
			return err
		}
		if _, err := e.q(ctx).Exec(ctx, `update users set two_factor_enabled = false, updated_at = $2 where id = $1`, s.User.ID, e.now()); err != nil {
			return err
		}
		if _, err := e.q(ctx).Exec(ctx, `delete from two_factor where user_id = $1`, s.User.ID); err != nil {
			return err
		}
		rows, err := e.q(ctx).Query(ctx, `delete from sessions where (user_id = $1 or lower(impersonated_by) = lower($1::text)) and token <> $2 returning `+sessionColumns, s.User.ID, s.Session.Token)
		if err != nil {
			return err
		}
		otherDeleted, err = scanSessions(rows)
		return err
	}); err != nil {
		return nil, err
	}
	for _, ds := range otherDeleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", ds)
	}
	if _, err := e.rotateSession(c, s.Session, ""); err != nil {
		return nil, err
	}
	if v, ok := c.signedCookie(c.trustDeviceCookieName()); ok {
		if parts := strings.SplitN(v, "!", 2); len(parts) == 2 && parts[1] != "" {
			_ = e.deleteVerification(c.ctx, parts[1])
		}
		max := trustDeviceMaxAgeSeconds
		c.expireCookie(c.trustDeviceCookieName(), e.authCookieOptions(&max))
	}
	return statusResponse{true}, nil
}

func (e *Engine) twoFactorGetTOTPURI(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("view authenticator secrets")
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	password, _, err := c.str("password", true)
	if err != nil {
		return nil, err
	}
	tf, err := e.findTwoFactor(c.ctx, s.User.ID)
	if err != nil {
		return nil, err
	}
	if tf == nil {
		return nil, err2FATOTPNotEnabled()
	}
	secret, rawPlain, secretIdx, err := decryptTOTPSecretAny(e.secrets(), tf.Secret)
	if err != nil {
		return nil, err
	}
	if password == "" {
		return nil, errInvalidPassword()
	}
	ok, err := c.validatePassword(s.User.ID, password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errInvalidPassword()
	}
	// The setup key is the second factor itself.
	if err := e.requireFactorChange(c, s, true); err != nil {
		return nil, err
	}
	if secretIdx > 0 {
		if reenc, err := symmetricEncrypt(e.secret, rawPlain); err == nil {
			_, _ = e.q(c.ctx).Exec(c.ctx, `update two_factor set secret = $3 where id = $1 and secret = $2 and user_id = $4`, tf.ID, tf.Secret, reenc, s.User.ID)
		}
	}
	return struct {
		TotpURI string `json:"totpURI"`
	}{totpURI(secret, "DingoDocs", s.User.Email)}, nil
}

func (e *Engine) twoFactorVerifyTOTP(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	code, _, err := c.str("code", true)
	if err != nil {
		return nil, err
	}
	trustDevice, _, err := c.boolean("trustDevice")
	if err != nil {
		return nil, err
	}
	t, err := e.verifyTwoFactorContext(c)
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(t.session) {
		return nil, errImpersonationNotAllowed("change two-factor authentication")
	}
	signIn := t.session == nil
	tf, err := e.findTwoFactor(c.ctx, t.user.ID)
	if err != nil {
		return nil, err
	}
	if tf == nil || (signIn && !tf.Verified) {
		return nil, err2FATOTPNotEnabled()
	}
	// With a session the code confirms an authenticator that is already in use:
	// the session then counts as signed in with a second factor, so guessing
	// has to be limited as at sign-in.
	stepUp := !signIn && tf.Verified
	if !signIn && !tf.Verified {
		if err := e.requireFactorChange(c, t.session, true); err != nil {
			return nil, err
		}
	}
	key, rawPlain, secretIdx, err := decryptTOTPSecretAny(e.secrets(), tf.Secret)
	if err != nil {
		return nil, err
	}
	var fail func()
	if signIn || stepUp {
		if err := e.assertNotLocked(c, tf); err != nil {
			return nil, err
		}
	}
	if signIn {
		if fail, err = e.beginAttempt(c, t); err != nil {
			return nil, err
		}
	}
	if !verifyTOTP(key, code, e.now()) {
		if signIn {
			fail()
		}
		if signIn || stepUp {
			e.recordFailure(c, tf)
		}
		return nil, err2FAInvalidCode()
	}
	if signIn || stepUp {
		if err := e.resetFailures(c, tf); err != nil {
			return nil, err
		}
	}
	// Transparently upgrade two_factor rows encrypted under BETTER_AUTH_PREVIOUS_SECRET.
	storedSecret := tf.Secret
	if secretIdx > 0 {
		if reenc, err := symmetricEncrypt(e.secret, rawPlain); err == nil {
			if tag, err := e.q(c.ctx).Exec(c.ctx, `update two_factor set secret = $3 where id = $1 and secret = $2 and user_id = $4`, tf.ID, tf.Secret, reenc, t.user.ID); err == nil && tag.RowsAffected() == 1 {
				storedSecret = reenc
			}
		}
	}
	if tf.BackupCodes != "" {
		if bcPlain, bcIdx, err := symmetricDecryptAny(e.secrets(), tf.BackupCodes); err == nil && bcIdx > 0 {
			if reenc, err := symmetricEncrypt(e.secret, bcPlain); err == nil {
				_, _ = e.q(c.ctx).Exec(c.ctx, `update two_factor set backup_codes = $3 where id = $1 and backup_codes = $2 and user_id = $4`, tf.ID, tf.BackupCodes, reenc, t.user.ID)
			}
		}
	}
	if !tf.Verified {
		enableUser := !t.user.TwoFactorEnabled
		var otherDeleted []sessionRow
		if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
			if t.session != nil {
				if err := e.lockSession(ctx, t.user.ID, t.session.Session.Token); err != nil {
					return err
				}
				if err := e.mayChangeFactors(ctx, t.session, true); err != nil {
					return err
				}
			}
			if enableUser {
				if _, err := e.q(ctx).Exec(ctx, `update users set two_factor_enabled = true, updated_at = $2 where id = $1`, t.user.ID, e.now()); err != nil {
					return err
				}
			}
			// Exactly the authenticator that the code belongs to. If it has been
			// removed or set up anew, nothing is switched on.
			tag, err := e.q(ctx).Exec(ctx, `update two_factor set verified = true where id = $1 and user_id = $2 and secret = $3`, tf.ID, t.user.ID, storedSecret)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return err2FATOTPNotEnabled()
			}
			if enableUser && t.session != nil {
				rows, err := e.q(ctx).Query(ctx, `delete from sessions where (user_id = $1 or lower(impersonated_by) = lower($1::text)) and token <> $2 returning `+sessionColumns, t.user.ID, t.session.Session.Token)
				if err != nil {
					return err
				}
				otherDeleted, err = scanSessions(rows)
				return err
			}
			return nil
		}); err != nil {
			return nil, err
		}
		for _, ds := range otherDeleted {
			e.auditSession(c.ctx, c.r, "authentication.session.ended", ds)
		}
		if enableUser {
			t.user.TwoFactorEnabled = true
			newToken, err := e.rotateSession(c, t.session.Session, session.MethodPasswordSecondFactor)
			if err != nil {
				return nil, err
			}
			t.session.Session.Token = newToken
		}
	}
	if stepUp {
		if err := e.confirmSecondFactor(c, t); err != nil {
			return nil, err
		}
	}
	return e.finishTwoFactor(c, t, trustDevice)
}

func (e *Engine) twoFactorVerifyBackupCode(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	code, _, err := c.str("code", true)
	if err != nil {
		return nil, err
	}
	disableSession, _, err := c.boolean("disableSession")
	if err != nil {
		return nil, err
	}
	trustDevice, _, err := c.boolean("trustDevice")
	if err != nil {
		return nil, err
	}
	t, err := e.verifyTwoFactorContext(c)
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(t.session) {
		return nil, errImpersonationNotAllowed("verify backup codes")
	}
	signIn := t.session == nil
	tf, err := e.findTwoFactor(c.ctx, t.user.ID)
	if err != nil {
		return nil, err
	}
	if tf == nil || (signIn && !tf.Verified) {
		return nil, err2FABackupNotEnabled()
	}
	stepUp := !signIn && tf.Verified
	var fail func()
	if signIn || stepUp {
		if err := e.assertNotLocked(c, tf); err != nil {
			return nil, err
		}
	}
	if signIn {
		if fail, err = e.beginAttempt(c, t); err != nil {
			return nil, err
		}
	}
	plain, _, err := symmetricDecryptAny(e.secrets(), tf.BackupCodes)
	var codes []string
	if err == nil {
		_ = json.Unmarshal([]byte(plain), &codes)
	}
	found := false
	remaining := []string{}
	trimmedCode := strings.TrimSpace(code)
	compactCode := strings.ReplaceAll(strings.ReplaceAll(trimmedCode, "-", ""), " ", "")
	for _, cd := range codes {
		exact := subtle.ConstantTimeCompare([]byte(cd), []byte(code)) == 1
		compact := compactCode != "" && subtle.ConstantTimeCompare([]byte(strings.ReplaceAll(cd, "-", "")), []byte(compactCode)) == 1
		if !found && (exact || compact) {
			found = true
			continue
		}
		remaining = append(remaining, cd)
	}
	if !found {
		if signIn {
			fail()
		}
		if signIn || stepUp {
			e.recordFailure(c, tf)
		}
		return nil, err2FAInvalidBackup()
	}
	raw, _ := json.Marshal(remaining)
	enc, err := symmetricEncrypt(e.secret, string(raw))
	if err != nil {
		return nil, err
	}
	var conflict bool
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		tag, err := e.q(ctx).Exec(ctx, `update two_factor set backup_codes = $3 where id = $1 and backup_codes = $2 and user_id = $4`, tf.ID, tf.BackupCodes, enc, t.user.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			conflict = true
			return nil
		}
		if signIn || stepUp {
			_, err = e.q(ctx).Exec(ctx, `update two_factor set failed_verification_count = 0, locked_until = null where id = $1 and user_id = $2`, tf.ID, tf.UserID)
			return err
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if conflict {
		return nil, messageOnly(409, "Failed to verify backup code. Please try again.")
	}
	// Also upgrade two_factor.secret on successful backup-code sign-in if it was
	// encrypted under BETTER_AUTH_PREVIOUS_SECRET.
	if _, rawPlain, secretIdx, err := decryptTOTPSecretAny(e.secrets(), tf.Secret); err == nil && secretIdx > 0 {
		if reenc, err := symmetricEncrypt(e.secret, rawPlain); err == nil {
			_, _ = e.q(c.ctx).Exec(c.ctx, `update two_factor set secret = $3 where id = $1 and secret = $2 and user_id = $4`, tf.ID, tf.Secret, reenc, t.user.ID)
		}
	}
	if stepUp {
		if err := e.confirmSecondFactor(c, t); err != nil {
			return nil, err
		}
	}
	if !disableSession {
		return e.finishTwoFactor(c, t, trustDevice)
	}
	if t.session == nil {
		var consumed *verification
		if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
			v, err := e.consumeVerification(ctx, t.signedID)
			if err != nil {
				return err
			}
			consumed = v
			return e.deleteVerification(ctx, "2fa-attempts-"+t.signedID)
		}); err != nil {
			return nil, err
		}
		c.expireCookie(c.twoFactorCookieName(), e.authCookieOptions(nil))
		if consumed == nil || consumed.Value != t.user.ID {
			return nil, err2FAInvalidCookie()
		}
	}
	var token *string
	if t.session != nil {
		token = &t.session.Session.Token
	}
	return tokenUserResponse{Token: token, User: t.user.out()}, nil
}

func (e *Engine) twoFactorGenerateBackupCodes(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("generate backup codes")
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	password, _, err := c.str("password", true)
	if err != nil {
		return nil, err
	}
	if !s.User.TwoFactorEnabled {
		return nil, err2FANotEnabled()
	}
	if password == "" {
		return nil, errInvalidPassword()
	}
	ok, err := c.validatePassword(s.User.ID, password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errInvalidPassword()
	}
	if err := e.requireFactorChange(c, s, true); err != nil {
		return nil, err
	}
	tf, err := e.findTwoFactor(c.ctx, s.User.ID)
	if err != nil {
		return nil, err
	}
	if tf == nil {
		return nil, err2FANotEnabled()
	}
	codes, enc, err := e.generateBackupCodes()
	if err != nil {
		return nil, err
	}
	if _, err := e.q(c.ctx).Exec(c.ctx, `update two_factor set backup_codes = $2 where id = $1 and user_id = $3`, tf.ID, enc, s.User.ID); err != nil {
		return nil, err
	}
	return struct {
		Status      bool     `json:"status"`
		BackupCodes []string `json:"backupCodes"`
	}{true, codes}, nil
}

// OTP (email/SMS codes) is not configured in auth.ts (no otpOptions.sendOTP).
func (e *Engine) twoFactorSendOTP(c *rc) (any, error) { return nil, err2FAOTPNotConfig() }

func (e *Engine) twoFactorVerifyOTP(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	if _, _, err := c.str("code", true); err != nil {
		return nil, err
	}
	t, err := e.verifyTwoFactorContext(c)
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(t.session) {
		return nil, errImpersonationNotAllowed("change two-factor authentication")
	}
	key := t.user.ID + "!"
	if t.session != nil {
		key += t.session.Session.ID
	} else {
		key = t.signedID
	}
	if v, err := e.consumeVerification(c.ctx, "2fa-otp-"+key); err != nil {
		return nil, err
	} else if v == nil {
		return nil, apiErr(400, "OTP_HAS_EXPIRED", "OTP has expired")
	}
	return nil, err2FAInvalidCode()
}
