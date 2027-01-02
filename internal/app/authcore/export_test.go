package authcore

import (
	"context"
	"encoding/base32"
	"strings"
	"time"

	"dingodocs/internal/app"
)

// SetPasswordCheckForTests replaces the HIBP lookup (no network in tests).
func SetPasswordCheckForTests(_ app.Router, d *app.Deps, fn func(context.Context, string) (bool, error)) {
	if e := engineFor(d); e != nil {
		e.isPasswordCompromised = fn
	}
}

// TOTPCodeForTests generates the current code for a base32 setup key.
func TOTPCodeForTests(secret string, now time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		return ""
	}
	return totpAt(key, now, 30, 6)
}

// EmailVerificationTokenForTests mirrors createEmailVerificationToken(secret, email).
func EmailVerificationTokenForTests(secret, email string) string {
	t, _ := createEmailVerificationToken(secret, email, "", time.Hour, time.Now())
	return t
}

// WaitAdminNotificationsForTests waits until all asynchronous platform-admin
// notification goroutines launched by the engine for d have finished.
func WaitAdminNotificationsForTests(d *app.Deps) {
	if e := engineFor(d); e != nil {
		e.waitAdminNotifications()
	}
}

// SetAdminNotifyOptionsForTests overrides the concurrency limit and timeouts
// used by asynchronous platform-administrator notifications.
func SetAdminNotifyOptionsForTests(d *app.Deps, maxInflight int, overallTimeout, emailTimeout time.Duration) {
	if e := engineFor(d); e != nil {
		e.notifyMu.Lock()
		defer e.notifyMu.Unlock()
		if maxInflight > 0 {
			e.notifySem = make(chan struct{}, maxInflight)
		}
		if overallTimeout > 0 {
			e.notifyTimeout = overallTimeout
		}
		if emailTimeout > 0 {
			e.notifyEmailTimeout = emailTimeout
		}
	}
}

// ExpiredEmailVerificationTokenForTests creates an already-expired verify-email JWT.
func ExpiredEmailVerificationTokenForTests(secret, email string) string {
	t, _ := createEmailVerificationToken(secret, email, "", -time.Minute, time.Now())
	return t
}

// SymmetricEncryptForTests exposes symmetricEncrypt for integration tests.
func SymmetricEncryptForTests(secret, plaintext string) string {
	out, err := symmetricEncrypt(secret, plaintext)
	if err != nil {
		panic(err)
	}
	return out
}

// SymmetricDecryptForTests exposes symmetricDecrypt for integration tests.
func SymmetricDecryptForTests(secret, ciphertext string) (string, error) {
	return symmetricDecrypt(secret, ciphertext)
}
