package authcore

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ---- src/lib/auth/revoked-session-guard.ts ----

var revokedExactPaths = map[string]bool{
	"/ok": true, "/error": true, "/get-session": true, "/list-sessions": true,
	"/sign-out": true, "/revoke-session": true, "/revoke-sessions": true,
	"/revoke-other-sessions": true, "/magic-link/verify": true, "/verify-email": true,
	"/send-verification-email": true, "/request-password-reset": true,
	"/passkey/generate-authenticate-options": true, "/passkey/verify-authentication": true,
	"/oauth-proxy-callback": true,
}

var revokedPrefixes = []string{"/sign-in/", "/sign-up/", "/callback/", "/reset-password", "/sso/"}

// IsAllowedForRevokedSession mirrors isAllowedForRevokedSession (route
// templates, e.g. "/reset-password/:token").
func IsAllowedForRevokedSession(path string) bool {
	if path == "" {
		return false
	}
	if revokedExactPaths[path] {
		return true
	}
	for _, p := range revokedPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// ---- src/lib/auth/second-factor-session-guard.ts ----

// SAMLACSPath mirrors SAML_ACS_PATH.
const SAMLACSPath = "/sso/saml/:orgSlug/acs"

// SecondFactorSessionPaths mirrors SECOND_FACTOR_SESSION_PATHS.
var SecondFactorSessionPaths = map[string]bool{
	"/sign-in/email": true, "/two-factor/verify-totp": true,
	"/two-factor/verify-backup-code": true, "/two-factor/verify-otp": true,
	"/passkey/verify-authentication": true, "/two-factor/enable": true,
	"/two-factor/disable": true, "/passkey/verify-registration": true,
	"/change-password": true, "/admin/impersonate-user": true,
}

// IDPMFASessionPaths mirrors IDP_MFA_SESSION_PATHS.
var IDPMFASessionPaths = map[string]bool{SAMLACSPath: true}

// SecondFactorRequiredURL mirrors secondFactorRequiredUrl(baseURL).
func SecondFactorRequiredURL(baseURL string) string {
	if baseURL == "" {
		return "/sign-in?error=" + SecondFactorRequiredErr
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return "/sign-in?error=" + SecondFactorRequiredErr
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host + "/sign-in?error=" + SecondFactorRequiredErr
}

// SecondFactorDecision is the outcome of the session-create guard.
type SecondFactorDecision int

const (
	SecondFactorAllow SecondFactorDecision = iota
	SecondFactorBlock
)

// SessionCreateContext is the endpoint context the guard sees. A nil
// context is trusted server code.
type SessionCreateContext struct {
	Path string
	// TrustsIdPMFA decides the SAML ACS case (nil = blocked).
	TrustsIdPMFA func() (bool, error)
}

// DecideSecondFactorSession mirrors createSecondFactorSessionGuard's body.
func DecideSecondFactorSession(ctx *SessionCreateContext, twoFactorEnabled func() (bool, error)) (SecondFactorDecision, error) {
	if ctx == nil {
		return SecondFactorAllow, nil
	}
	if ctx.Path != "" && SecondFactorSessionPaths[ctx.Path] {
		return SecondFactorAllow, nil
	}
	enabled, err := twoFactorEnabled()
	if err != nil {
		return SecondFactorBlock, err
	}
	if !enabled {
		return SecondFactorAllow, nil
	}
	if ctx.Path != "" && IDPMFASessionPaths[ctx.Path] && ctx.TrustsIdPMFA != nil {
		ok, err := ctx.TrustsIdPMFA()
		if err != nil {
			return SecondFactorBlock, err
		}
		if ok {
			return SecondFactorAllow, nil
		}
	}
	return SecondFactorBlock, nil
}

// ---- src/lib/auth/sign-up-policy.ts + invitation-token.ts ----

// SignUpMode mirrors SignUpMode.
type SignUpMode string

const (
	SignUpOpen   SignUpMode = "open"
	SignUpInvite SignUpMode = "invite"
	SignUpClosed SignUpMode = "closed"
)

// SignUpExemptPaths mirrors SIGN_UP_EXEMPT_PATHS.
var SignUpExemptPaths = map[string]bool{SAMLACSPath: true, "/admin/create-user": true}

// ParseSignUpMode mirrors signUpMode(env).
func ParseSignUpMode(raw string) (SignUpMode, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		v = "open"
	}
	switch SignUpMode(v) {
	case SignUpOpen, SignUpInvite, SignUpClosed:
		return SignUpMode(v), nil
	}
	return "", errors.New("SIGN_UP_MODE must be open, invite or closed")
}

// UserCreateContext is the endpoint context for the sign-up guard (nil =
// server-side creation).
type UserCreateContext struct {
	Path            string
	InvitationToken string // x-dingodocs-invitation header (trimmed)
}

// CheckSignUp mirrors createSignUpGuard: nil error = allowed; otherwise a
// 403 SIGN_UP_DISABLED.
func CheckSignUp(mode SignUpMode, email string, ctx *UserCreateContext, hasPendingInvitation func(email, token string) (bool, error)) error {
	if mode == SignUpOpen || ctx == nil {
		return nil
	}
	if ctx.Path != "" && SignUpExemptPaths[ctx.Path] {
		return nil
	}
	if mode == SignUpInvite {
		token := strings.TrimSpace(ctx.InvitationToken)
		if token != "" {
			ok, err := hasPendingInvitation(strings.ToLower(strings.TrimSpace(email)), token)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
		}
	}
	return apiErr(403, SignUpDisabledCode, SignUpDisabledMessage)
}

var invitationPathPattern = regexp.MustCompile(`^/invite/([A-Za-z0-9_-]{16,128})(?:[/?#]|$)`)

// InvitationTokenFromPath mirrors invitationTokenFromPath.
func InvitationTokenFromPath(path string) string {
	m := invitationPathPattern.FindStringSubmatch(path)
	if m == nil {
		return ""
	}
	return m[1]
}

// ---- src/lib/auth/sign-in-identifier.ts ----

// IsEmailSignInPath mirrors isEmailSignInPath.
func IsEmailSignInPath(pathname string) bool {
	return strings.HasSuffix(strings.TrimRight(pathname, "/"), "/sign-in/email")
}

var jsonContentType = regexp.MustCompile(`^application/([a-z0-9.+-]*\+)?json`)

// IdentifierResult is emailIdentifier's tri-state result.
type IdentifierResult struct {
	NotSignIn bool   // undefined: other endpoint
	Invalid   bool   // null: identifier unreadable
	Value     string // the lower-cased identifier
}

// EmailIdentifier mirrors emailIdentifier(request). body is the raw request
// body (the request body itself is left untouched by the caller).
func EmailIdentifier(pathname, contentType string, body []byte) IdentifierResult {
	if !IsEmailSignInPath(pathname) {
		return IdentifierResult{NotSignIn: true}
	}
	ct := strings.ToLower(contentType)
	var email any
	switch {
	case jsonContentType.MatchString(ct):
		var parsed any
		if err := json.Unmarshal(body, &parsed); err != nil {
			return IdentifierResult{Invalid: true}
		}
		if obj, ok := parsed.(map[string]any); ok {
			email = obj["email"]
		}
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return IdentifierResult{Invalid: true}
		}
		if values.Has("email") {
			email = values.Get("email")
		}
	case strings.Contains(ct, "multipart/form-data"):
		_, params, err := mime.ParseMediaType(contentType)
		if err != nil || params["boundary"] == "" {
			return IdentifierResult{Invalid: true}
		}
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return IdentifierResult{Invalid: true}
			}
			if part.FormName() == "email" && part.FileName() == "" {
				v, _ := io.ReadAll(io.LimitReader(part, 4096))
				email = string(v)
				break
			}
		}
	default:
		return IdentifierResult{Invalid: true}
	}
	s, ok := email.(string)
	if !ok {
		return IdentifierResult{Invalid: true}
	}
	id := strings.ToLower(strings.TrimSpace(s))
	if r := []rune(id); len(r) > 320 {
		id = string(r[:320])
	}
	if id == "" {
		return IdentifierResult{Invalid: true}
	}
	return IdentifierResult{Value: id}
}

// ---- src/lib/auth/rate-limit-headers.ts ----

var digitsOnly = regexp.MustCompile(`^\d+$`)

// WithStandardRetryAfter mirrors withStandardRetryAfter on a header set.
func WithStandardRetryAfter(status int, h http.Header) {
	if status != http.StatusTooManyRequests || h.Get("Retry-After") != "" {
		return
	}
	raw := strings.TrimSpace(h.Get("X-Retry-After"))
	if raw == "" || !digitsOnly.MatchString(raw) {
		return
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return
	}
	if n < 1 {
		n = 1
	}
	h.Set("Retry-After", strconv.Itoa(n))
}

// ---- src/lib/auth/two-factor.ts (server-side copies used by tests) ----

var base32Secret = regexp.MustCompile(`(?i)^[A-Z2-7]+=*$`)

// TOTPSecretFromURI mirrors totpSecretFromUri.
func TOTPSecretFromURI(uri string) string {
	if uri == "" {
		return ""
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "otpauth" {
		return ""
	}
	secret := strings.Join(strings.Fields(u.Query().Get("secret")), "")
	if secret == "" || !base32Secret.MatchString(secret) {
		return ""
	}
	return strings.ToUpper(secret)
}

var otpStripPattern = regexp.MustCompile(`[\s-]+`)

// NormaliseOTPCode mirrors normaliseOtpCode.
func NormaliseOTPCode(v string) string {
	return otpStripPattern.ReplaceAllString(v, "")
}
