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
