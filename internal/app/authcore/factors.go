package authcore

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
)

// Who may add, replace or remove a second factor (passkey, authenticator app,
// backup codes).
//
//   - An account that has a second factor changes its factors only from a
//     session that was itself signed in with one. A password, magic link or
//     untrusted provider session is not enough.
//   - An account without a second factor enrols its first one from any session,
//     also while an organisation's MFA requirement blocks everything else.
//   - A passkey that has only ever been used without user verification is not
//     a second factor yet (passkeys.user_verified = false), so its owner can
//     still set up an authenticator app. NULL (enrolled before this was
//     recorded) counts as one until the next sign-in with it tells.
//
// The way back for somebody who lost every factor is adminResetSecondFactors.

const (
	secondFactorSessionCode = "SECOND_FACTOR_SESSION_REQUIRED"
	secondFactorSessionMsg  = "To change your sign-in methods, sign out and sign in again with your passkey or a code from your authenticator app. If you no longer have either, ask a platform administrator to reset your sign-in methods."
	passkeyUnverifiedMsg    = "You signed in with a passkey that did not check a PIN, fingerprint or face. Set a PIN or biometrics for it and sign in with it again, or sign in with your password, before changing your sign-in methods."
)

var errSecondFactorSession = func() *baError { return apiErr(403, secondFactorSessionCode, secondFactorSessionMsg) }

// secondFactors returns which second factors the account has.
func (e *Engine) secondFactors(ctx context.Context, userID string) (authenticator, passkey bool, err error) {
	err = e.q(ctx).QueryRow(ctx, `select
  u.two_factor_enabled and exists (select 1 from two_factor t where t.user_id = u.id and t.verified),
  exists (select 1 from passkeys p where p.user_id = u.id and p.user_verified is not false)
from users u where u.id = $1`, userID).Scan(&authenticator, &passkey)
	if errors.Is(err, pgx.ErrNoRows) {
		err = errUnauthorized()
	}
	return authenticator, passkey, err
}

// mayChangeFactors decides on the caller's transaction. passwordConfirmed
// means this request also proved the account password.
func (e *Engine) mayChangeFactors(ctx context.Context, s *session.Result, passwordConfirmed bool) error {
	authenticator, passkey, err := e.secondFactors(ctx, s.User.ID)
	if err != nil {
		return err
	}
	prov := s.Session.Provenance()
	if !authenticator && !passkey {
		// A found security key alone must not be able to add a real factor.
		if prov.Method == session.MethodPasskeyUnverified && !passwordConfirmed {
			return apiErr(403, secondFactorSessionCode, passkeyUnverifiedMsg)
		}
		return nil
	}
	ok, err := authz.SessionUsedSecondFactor(ctx, e.d.DB, s.User.ID, prov)
	if err != nil {
		return err
	}
	if !ok {
		return errSecondFactorSession()
	}
	return nil
}

// requireFactorChange is mayChangeFactors for an endpoint. On refusal it also
// forgets "trust this device" in this browser: otherwise signing in again
// would skip the code, and the person could never get past the refusal.
func (e *Engine) requireFactorChange(c *rc, s *session.Result, passwordConfirmed bool) error {
	err := e.mayChangeFactors(c.ctx, s, passwordConfirmed)
	var be *baError
	if errors.As(err, &be) && be.Code == secondFactorSessionCode {
		e.forgetTrustedDevice(c)
	}
	return err
}

func (e *Engine) forgetTrustedDevice(c *rc) {
	v, ok := c.signedCookie(c.trustDeviceCookieName())
	if !ok {
		return
	}
	if parts := strings.SplitN(v, "!", 2); len(parts) == 2 && parts[1] != "" {
		_ = e.deleteVerification(c.ctx, parts[1])
	}
	maxAge := trustDeviceMaxAgeSeconds
	c.expireCookie(c.trustDeviceCookieName(), e.authCookieOptions(&maxAge))
}

// confirmSecondFactor upgrades the current session after a correct code.
func (e *Engine) confirmSecondFactor(c *rc, t *twoFactorContext) error {
	if !t.user.TwoFactorEnabled {
		return nil
	}
	used, err := authz.SessionUsedSecondFactor(c.ctx, e.d.DB, t.user.ID, t.session.Session.Provenance())
	if err != nil || used {
		return err
	}
	token, err := e.rotateSession(c, t.session.Session, session.MethodPasswordSecondFactor)
	if err != nil {
		return err
	}
	t.session.Session.Token = token
	return nil
}

// adminResetSecondFactors removes every second factor of an account whose
// owner lost it: passkeys, authenticator, backup codes and trusted devices. The
// person then signs in with the password and enrols again.
func (e *Engine) adminResetSecondFactors(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "update", "YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS", "You are not allowed to update users")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	target, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	if target.ID == actor.ID {
		return nil, apiErr(400, "YOU_CANNOT_RESET_YOUR_OWN_SECOND_FACTORS", "You cannot reset your own sign-in methods. Change them in Account security, or ask another platform administrator.")
	}
	if err := e.requireFactorChange(c, c.session, false); err != nil {
		return nil, err
	}
	var u *userRow
	var deleted []sessionRow
	var passkeys, authenticators int64
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		q := e.q(ctx)
		updated, err := scanUser(q.QueryRow(ctx, `update users set two_factor_enabled = false, updated_at = $2 where id = $1 returning `+userColumns, target.ID, e.now()))
		if err != nil {
			return err
		}
		if updated == nil {
			return apiErr(404, "USER_NOT_FOUND", "User not found")
		}
		u = updated
		tag, err := q.Exec(ctx, `delete from two_factor where user_id = $1`, target.ID)
		if err != nil {
			return err
		}
		authenticators = tag.RowsAffected()
		if tag, err = q.Exec(ctx, `delete from passkeys where user_id = $1`, target.ID); err != nil {
			return err
		}
		passkeys = tag.RowsAffected()
		// Trusted devices and unfinished code prompts hold the bare user ID.
		// So do password reset links, which can be asked for again.
		if _, err := q.Exec(ctx, `delete from verification_tokens where value = $1`, target.ID); err != nil {
			return err
		}
		if deleted, err = e.deleteUserSessionsTx(ctx, target.ID); err != nil {
			return err
		}
		return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.user.second_factors_reset", "user", target.ID, target.ID, nil, map[string]any{
			"passkeysRemoved":      passkeys,
			"authenticatorRemoved": authenticators > 0,
			"sessionsEnded":        len(deleted),
		})
	}); err != nil {
		return nil, err
	}
	for _, s := range deleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.user.second_factors_reset", fmt.Sprintf("reset the sign-in methods (passkeys and authenticator) of %s", target.Email))
	return userEnvelope{u.out()}, nil
}
