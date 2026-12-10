package authcore

import (
	"encoding/json"
	"net/http"
)

// baError mirrors a better-call APIError: status + {"message","code"} body
// (key order message, code like APIError.from). A nil body serialises as an
// empty response with only the status (APIError.fromStatus with no body).
type baError struct {
	Status  int
	Code    string
	Message string
	// Header is extra response headers (Location for redirects).
	Header map[string]string
	// noBody: APIError with undefined body.
	noBody bool
}

func (e *baError) Error() string { return e.Code + ": " + e.Message }

func apiErr(status int, code, message string) *baError {
	return &baError{Status: status, Code: code, Message: message}
}

// statusOnly mirrors APIError.fromStatus(status) without a body.
func statusOnly(status int) *baError { return &baError{Status: status, noBody: true} }

// messageOnly mirrors APIError.fromStatus(status, {message}).
func messageOnly(status int, message string) *baError {
	return &baError{Status: status, Message: message}
}

// redirectErr mirrors ctx.redirect(url): 302 with Location and no body.
func redirectErr(location string) *baError {
	return &baError{Status: http.StatusFound, noBody: true, Header: map[string]string{"Location": location}}
}

func (e *baError) write(w http.ResponseWriter) {
	for k, v := range e.Header {
		w.Header().Set(k, v)
	}
	if e.noBody {
		w.WriteHeader(e.Status)
		return
	}
	var body []byte
	switch {
	case e.Code == "":
		body, _ = json.Marshal(struct {
			Message string `json:"message"`
		}{e.Message})
	default:
		body, _ = json.Marshal(struct {
			Message string `json:"message"`
			Code    string `json:"code"`
		}{e.Message, e.Code})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_, _ = w.Write(body)
}

// Base error codes (BASE_ERROR_CODES) used here.
var (
	errInvalidEmail           = func() *baError { return apiErr(400, "INVALID_EMAIL", "Invalid email") }
	errInvalidEmailOrPassword = func() *baError { return apiErr(401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password") }
	errInvalidPassword        = func() *baError { return apiErr(400, "INVALID_PASSWORD", "Invalid password") }
	errPasswordTooShort       = func() *baError { return apiErr(400, "PASSWORD_TOO_SHORT", "Password too short") }
	errPasswordTooLong        = func() *baError { return apiErr(400, "PASSWORD_TOO_LONG", "Password too long") }
	errEmailNotVerified       = func() *baError { return apiErr(403, "EMAIL_NOT_VERIFIED", "Email not verified") }
	errInvalidToken           = func() *baError { return apiErr(400, "INVALID_TOKEN", "Invalid token") }
	errUserNotFound           = func() *baError { return apiErr(400, "USER_NOT_FOUND", "User not found") }
	errUnauthorized           = func() *baError { return apiErr(401, "UNAUTHORIZED", "Unauthorized") }
	errCredentialNotFound     = func() *baError {
		return apiErr(400, "CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
	}
	errSessionNotFresh = func() *baError { return apiErr(403, "SESSION_NOT_FRESH", "Session is not fresh") }
	errUserExists      = func() *baError {
		return apiErr(422, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email.")
	}
	errInvalidOrigin     = func() *baError { return apiErr(403, "INVALID_ORIGIN", "Invalid origin") }
	errMissingOrigin     = func() *baError { return apiErr(403, "MISSING_OR_NULL_ORIGIN", "Missing or null Origin") }
	errInvalidCallback   = func() *baError { return apiErr(403, "INVALID_CALLBACK_URL", "Invalid callbackURL") }
	errInvalidRedirect   = func() *baError { return apiErr(403, "INVALID_REDIRECT_URL", "Invalid redirectURL") }
	errInvalidErrCB      = func() *baError { return apiErr(403, "INVALID_ERROR_CALLBACK_URL", "Invalid errorCallbackURL") }
	errInvalidNewUserCB  = func() *baError { return apiErr(403, "INVALID_NEW_USER_CALLBACK_URL", "Invalid newUserCallbackURL") }
	errCrossSiteNav      = func() *baError {
		return apiErr(403, "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED", "Cross-site navigation login blocked. This request appears to be a CSRF attack.")
	}
	errFailedGetSession = func() *baError { return apiErr(401, "FAILED_TO_GET_SESSION", "Failed to get session") }
	errEmailMismatch    = func() *baError { return apiErr(400, "EMAIL_MISMATCH", "Email mismatch") }
	errAlreadyVerified  = func() *baError { return apiErr(400, "EMAIL_ALREADY_VERIFIED", "Email is already verified") }
	errBodyNotObject    = func() *baError { return apiErr(400, "BODY_MUST_BE_AN_OBJECT", "Body must be an object") }
)

// Two-factor error codes (TWO_FACTOR_ERROR_CODES).
var (
	err2FATOTPNotEnabled     = func() *baError { return apiErr(400, "TOTP_NOT_ENABLED", "TOTP not enabled") }
	err2FATOTPAlreadyEnabled = func() *baError { return apiErr(400, "TOTP_ALREADY_ENABLED", "TOTP is already enabled") }
	err2FANotEnabled         = func() *baError { return apiErr(400, "TWO_FACTOR_NOT_ENABLED", "Two factor isn't enabled") }
	err2FABackupNotEnabled   = func() *baError { return apiErr(400, "BACKUP_CODES_NOT_ENABLED", "Backup codes aren't enabled") }
	err2FAInvalidBackup      = func() *baError { return apiErr(401, "INVALID_BACKUP_CODE", "Invalid backup code") }
	err2FAInvalidCode        = func() *baError { return apiErr(401, "INVALID_CODE", "Invalid code") }
	err2FATooManyAttempts    = func() *baError {
		return apiErr(400, "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE", "Too many attempts. Please request a new code.")
	}
	err2FALocked = func() *baError {
		return apiErr(429, "ACCOUNT_TEMPORARILY_LOCKED", "Too many failed verification attempts. Your account is temporarily locked. Please try again later.")
	}
	err2FAInvalidCookie = func() *baError { return apiErr(401, "INVALID_TWO_FACTOR_COOKIE", "Invalid two factor cookie") }
	err2FAOTPNotConfig  = func() *baError { return apiErr(400, "OTP_NOT_CONFIGURED", "otp isn't configured") }
	err2FAOTPAvailable  = func() *baError { return apiErr(400, "OTP_NOT_CONFIGURED", "OTP is not available") }
)

// Passkey error codes.
var (
	errPasskeyChallenge    = func() *baError { return apiErr(400, "CHALLENGE_NOT_FOUND", "Challenge not found") }
	errPasskeyNotAllowed   = func() *baError {
		return apiErr(401, "YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY", "You are not allowed to register this passkey")
	}
	errPasskeyRegFailed  = func() *baError { return apiErr(400, "FAILED_TO_VERIFY_REGISTRATION", "Failed to verify registration") }
	errPasskeyNotFound   = func() *baError { return apiErr(401, "PASSKEY_NOT_FOUND", "Passkey not found") }
	errPasskeyAuthFailed = func() *baError { return apiErr(400, "AUTHENTICATION_FAILED", "Authentication failed") }
	errPasskeySession    = func() *baError {
		return apiErr(401, "SESSION_REQUIRED", "Passkey registration requires an authenticated session")
	}
)

// DingoDocs guard codes.
const (
	SessionRevokedCode       = "SESSION_REVOKED"
	SessionRevokedMessage    = "This session was revoked by an organisation. Sign in again to continue."
	SignUpDisabledCode       = "SIGN_UP_DISABLED"
	SignUpDisabledMessage    = "Self-service sign-up is disabled. Ask an administrator for an invitation."
	SecondFactorRequiredErr  = "two_factor_required"
	SecondFactorRequiredMsg  = "This account uses an authenticator app. Sign in with your password and code."
	HIBPMessage              = "This password appears in a known breach. Choose another."
	BannedUserMessage        = "You have been banned from this application. Please contact support if you believe this is an error."
	InvitationTokenHeader    = "x-dingodocs-invitation"
	TwoFactorPagePath        = "/sign-in/two-factor"
	trustDeviceMaxAgeSeconds = 2592000
	twoFactorCookieMaxAge    = 600
)
