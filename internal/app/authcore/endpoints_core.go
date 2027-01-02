package authcore

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/logx"
)

const (
	minPasswordLength = 14
	maxPasswordLength = 256
)

var emailLocal = regexp.MustCompile(`^[A-Za-z0-9_'+\-.]*[A-Za-z0-9_+-]$`)
var emailDomain = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$`)

// isEmail mirrors zod z.email() (default pattern).
func isEmail(s string) bool {
	at := strings.LastIndex(s, "@")
	if at <= 0 {
		return false
	}
	local, domain := s[:at], s[at+1:]
	if strings.HasPrefix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	return emailLocal.MatchString(local) && emailDomain.MatchString(domain)
}

func runeLen(s string) int { return len([]rune(s)) }

// hashPassword mirrors ctx.context.password.hash with the haveIBeenPwned
// plugin wrapping it for the listed endpoint paths.
func (c *rc) hashPassword(password string) (string, error) {
	switch c.path {
	case "/sign-up/email", "/change-password", "/reset-password", "/admin/create-user", "/admin/set-user-password":
		compromised, err := c.e.isPasswordCompromised(c.ctx, password)
		if err != nil {
			return "", err
		}
		if compromised {
			return "", apiErr(400, "PASSWORD_COMPROMISED", HIBPMessage)
		}
	}
	return session.HashPassword(password)
}

// hibpClient builds the HTTP client for the Pwned Passwords API. The TS app
// ran on Node, which also trusts NODE_EXTRA_CA_CERTS (corporate TLS
// proxies); append that bundle to the system roots so deployments that
// relied on it keep working. Verification is never disabled.
func hibpClient(extraCAFile string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if extraCAFile != "" {
		if pem, err := os.ReadFile(extraCAFile); err == nil {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// pwnedPasswordsWith returns the isPasswordCompromised implementation.
func pwnedPasswordsWith(client *http.Client) func(ctx context.Context, password string) (bool, error) {
	return func(ctx context.Context, password string) (bool, error) {
		return pwnedPasswords(ctx, client, password)
	}
}

// pwnedPasswords mirrors isPasswordCompromised (k-anonymity range API).
func pwnedPasswords(ctx context.Context, client *http.Client, password string) (bool, error) {
	sum := sha1.Sum([]byte(password))
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := hash[:5], hash[5:]
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.pwnedpasswords.com/range/"+prefix, nil)
	if err != nil {
		return false, messageOnly(500, "Failed to check password. Please try again later.")
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "BetterAuth Password Checker")
	resp, err := client.Do(req)
	if err != nil {
		logx.Warn("auth.hibp.unavailable", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		return false, messageOnly(500, "Failed to check password. Please try again later.")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, messageOnly(500, fmt.Sprintf("Failed to check password. Status: %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return false, messageOnly(500, "Failed to check password. Please try again later.")
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		if len(line) <= len(suffix) || !strings.EqualFold(line[:len(suffix)+1], suffix+":") {
			continue
		}
		n, err := strconv.Atoi(line[len(suffix)+1:])
		if err != nil || n < 0 {
			return false, messageOnly(500, "Failed to check password. Please try again later.")
		}
		return n > 0, nil
	}
	return false, nil
}

func checkPasswordLength(p string, short bool) error {
	if short && runeLen16(p) < minPasswordLength {
		return errPasswordTooShort()
	}
	if runeLen16(p) > maxPasswordLength {
		return errPasswordTooLong()
	}
	return nil
}

// runeLen16 mirrors JS string.length (UTF-16 code units).
func runeLen16(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// validatePassword mirrors validatePassword(ctx, {password, userId}).
func (c *rc) validatePassword(userID, password string) (bool, error) {
	if err := checkPasswordLength(password, false); err != nil {
		return false, err
	}
	_, hash, err := c.e.credentialAccount(c.ctx, userID)
	if err != nil || hash == nil {
		return false, err
	}
	ok, err := session.VerifyPassword(*hash, password)
	if errors.Is(err, session.ErrInvalidHash) {
		return false, nil
	}
	return ok, err
}

// sendAuthEmail mirrors runInBackgroundOrAwait(sendVerificationEmail /
// sendResetPassword): awaited, failures logged and swallowed.
func (c *rc) sendAuthEmail(to, link string, purpose email.Purpose) {
	if err := c.e.d.Email.SendAuthentication(c.ctx, to, link, purpose); err != nil {
		logx.Error("auth.email.failed", map[string]any{"purpose": string(purpose), "errorType": fmt.Sprintf("%T", err)})
	}
}

func (e *Engine) verifyEmailURL(token, callbackURL string) string {
	cb := encodeURIComponent("/")
	if callbackURL != "" {
		cb = encodeURIComponent(callbackURL)
	}
	return e.authBaseURL + "/verify-email?token=" + token + "&callbackURL=" + cb
}

// ---------------- sign-in / sign-up / sign-out ----------------

type signInResponse struct {
	Redirect bool    `json:"redirect"`
	Token    string  `json:"token"`
	URL      *string `json:"url,omitempty"`
	User     userOut `json:"user"`
}

func (e *Engine) signInEmail(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	emailAddr, _, err := c.str("email", true)
	if err != nil {
		return nil, err
	}
	password, _, err := c.str("password", true)
	if err != nil {
		return nil, err
	}
	callbackURL, hasCB, err := c.str("callbackURL", false)
	if err != nil {
		return nil, err
	}
	rememberMe, hasRemember, err := c.boolean("rememberMe")
	if err != nil {
		return nil, err
	}
	if err := e.formCsrf(c); err != nil {
		return nil, err
	}
	if !isEmail(emailAddr) {
		return nil, errInvalidEmail()
	}
	if err := checkPasswordLength(password, false); err != nil {
		return nil, err
	}
	user, err := e.findUserByEmail(c.ctx, emailAddr)
	if err != nil {
		return nil, err
	}
	var hash *string
	if user != nil {
		if _, hash, err = e.credentialAccount(c.ctx, user.ID); err != nil {
			return nil, err
		}
	}
	if user == nil || hash == nil {
		_, _ = session.HashPassword(password) // timing parity
		return nil, errInvalidEmailOrPassword()
	}
	ok, err := session.VerifyPassword(*hash, password)
	if err != nil && !errors.Is(err, session.ErrInvalidHash) {
		return nil, err
	}
	if !ok {
		return nil, errInvalidEmailOrPassword()
	}
	if e.requireEmailVerification && !user.EmailVerified {
		token, err := createEmailVerificationToken(e.secret, user.Email, user.ID, time.Hour, e.now())
		if err == nil {
			c.sendAuthEmail(user.Email, e.verifyEmailURL(token, callbackURL), email.PurposeVerifyEmail)
		}
		return nil, errEmailNotVerified()
	}
	dontRemember := hasRemember && !rememberMe
	s, err := e.createSession(c, user.ID, createSessionOpts{dontRemember: dontRemember, authMethod: "password"})
	if err != nil {
		return nil, err
	}
	c.setSessionCookie(s.Token, &dontRemember)
	resp := signInResponse{Redirect: hasCB && callbackURL != "", Token: s.Token, User: user.out()}
	if hasCB {
		resp.URL = &callbackURL
		if callbackURL != "" {
			c.headers.Set("Location", callbackURL)
		}
	}
	// twoFactor plugin after-hook.
	if user.TwoFactorEnabled {
		if challenge, handled, err := e.twoFactorSignInHook(c, user, s); err != nil || handled {
			return challenge, err
		}
	}
	return resp, nil
}

type tokenUserResponse struct {
	Token *string `json:"token"`
	User  userOut `json:"user"`
}

func (e *Engine) signUpEmail(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	name, _, err := c.str("name", true)
	if err != nil {
		return nil, err
	}
	emailAddr, _, err := c.str("email", true)
	if err != nil {
		return nil, err
	}
	if !isEmail(emailAddr) {
		return nil, validationError("email", "Invalid email address")
	}
	password, _, err := c.str("password", true)
	if err != nil {
		return nil, err
	}
	if password == "" {
		return nil, validationError("password", "Too small: expected string to have >=1 characters")
	}
	image, hasImage, err := c.str("image", false)
	if err != nil {
		return nil, err
	}
	callbackURL, _, err := c.str("callbackURL", false)
	if err != nil {
		return nil, err
	}
	rememberMe, hasRemember, err := c.boolean("rememberMe")
	if err != nil {
		return nil, err
	}
	if err := e.formCsrf(c); err != nil {
		return nil, err
	}
	if err := checkPasswordLength(password, true); err != nil {
		return nil, err
	}
	for _, key := range []string{"role", "banReason", "banExpires"} {
		if v, ok := c.body[key]; ok && truthy(v) {
			return nil, apiErr(400, "FIELD_NOT_ALLOWED", key+" is not allowed to be set")
		}
	}
	generic := e.requireEmailVerification
	var imagePtr *string
	if hasImage {
		imagePtr = &image
	}
	normalized := strings.ToLower(emailAddr)
	synthetic := func() (any, error) {
		now := e.now()
		u := userRow{ID: newUUID(), Name: name, Email: normalized, Image: imagePtr, TimeZone: "Australia/Sydney", CreatedAt: now, UpdatedAt: now}
		return tokenUserResponse{Token: nil, User: u.out()}, nil
	}
	existing, err := e.findUserByEmail(c.ctx, normalized)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if generic {
			// ctx.context.password.hash(password) is wrapped by haveIBeenPwned,
			// so a breached password (or an HIBP outage) fails the same way
			// for an existing email as for a new one: no enumeration.
			if _, err := c.hashPassword(password); err != nil {
				return nil, err
			}
			return synthetic()
		}
		return nil, errUserExists()
	}
	hash, err := c.hashPassword(password)
	if err != nil {
		return nil, err
	}
	var created *userRow
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		u, err := e.createUser(ctx, c, normalized, name, false, imagePtr)
		if err != nil {
			return err
		}
		created = u
		return e.linkCredential(ctx, u.ID, hash)
	})
	if err != nil {
		var be *baError
		if errors.As(err, &be) {
			if be.Status == 403 && generic {
				return synthetic()
			}
			return nil, be
		}
		if db.IsUniqueViolation(err) {
			return nil, apiErr(422, "FAILED_TO_CREATE_USER", "Failed to create user")
		}
		return nil, err
	}
	// emailVerification.sendOnSignUp
	if token, err := createEmailVerificationToken(e.secret, created.Email, created.ID, time.Hour, e.now()); err == nil {
		c.sendAuthEmail(created.Email, e.verifyEmailURL(token, callbackURL), email.PurposeVerifyEmail)
	}
	if generic {
		return tokenUserResponse{Token: nil, User: created.out()}, nil
	}
	dontRemember := hasRemember && !rememberMe
	s, err := e.createSession(c, created.ID, createSessionOpts{dontRemember: dontRemember, authMethod: "password"})
	if err != nil {
		return nil, err
	}
	c.setSessionCookie(s.Token, &dontRemember)
	return tokenUserResponse{Token: &s.Token, User: created.out()}, nil
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	}
	return true
}

type signOutResponse struct {
	Success  bool    `json:"success"`
	URL      *string `json:"url,omitempty"`
	Redirect *bool   `json:"redirect,omitempty"`
}

// signOut mirrors sign-out.mjs: delete the session, clear cookies, then
// RP-initiated logout for genericOAuth (Entra/OIDC) accounts.
func (e *Engine) signOut(c *rc) (any, error) {
	if c.bodyAny != nil && c.body == nil {
		return nil, apiErr(400, "VALIDATION_ERROR", "[body] Invalid input: expected object, received "+describe(c.bodyAny))
	}
	callbackURL, _, err := c.str("callbackURL", false)
	if err != nil {
		return nil, err
	}
	disableRedirect, _, err := c.boolean("disableRedirect")
	if err != nil {
		return nil, err
	}
	state, _, err := c.str("state", false)
	if err != nil {
		return nil, err
	}
	// A page that catches up on an earlier sign-out names the session it means.
	// A later sign-in in the same browser stays.
	only, _, err := c.str("sessionId", false)
	if err != nil {
		return nil, err
	}
	var current *sessionRow
	token, ok := c.signedCookie(e.names.SessionToken)
	if ok {
		if current, err = e.findSessionByToken(c.ctx, token); err != nil {
			logx.Error("auth.sign_out.read_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
			if only != "" {
				return nil, err
			}
			current = nil
		}
		if only != "" && current != nil && current.ID != only {
			return signOutResponse{Success: true}, nil
		}
		if err := e.deleteSession(c.ctx, c.r, token); err != nil {
			logx.Error("auth.sign_out.delete_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		}
	}
	c.deleteSessionCookie(false)
	if current != nil {
		if u := e.providerLogoutURL(c.ctx, current.UserID, callbackURL, state); u != "" {
			redirect := !disableRedirect
			if redirect {
				c.headers.Set("Location", u)
			}
			return signOutResponse{Success: true, URL: &u, Redirect: &redirect}, nil
		}
	}
	return signOutResponse{Success: true}, nil
}

// ---------------- sessions ----------------

type sessionResponse struct {
	Session sessionOut `json:"session"`
	User    userOut    `json:"user"`
}

func (e *Engine) getSession(c *rc) (any, error) {
	c.headers.Set("Cache-Control", "no-store")
	c.headers.Set("Pragma", "no-cache")
	if c.r.Method == http.MethodPost {
		return nil, apiErr(405, "METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED", "POST method requires deferSessionRefresh to be enabled in session config")
	}
	opts := session.Options{DisableRefresh: c.query.Get("disableRefresh") == "true" || session.IsBackgroundRequest(c.r)}
	res, err := e.d.Sessions.Get(c.ctx, c.sink(), c.r, opts)
	if err != nil {
		return nil, apiErr(500, "FAILED_TO_GET_SESSION", "Failed to get session")
	}
	if res == nil {
		return nil, nil
	}
	return sessionResponse{Session: sessionFromResult(res.Session).out(), User: userFromSession(res.User).out()}, nil
}

func (e *Engine) listSessions(c *rc) (any, error) {
	s, err := c.requireFreshSession()
	if err != nil {
		return nil, err
	}
	list, err := e.listActiveSessions(c.ctx, s.User.ID)
	if err != nil {
		return nil, apiErr(500, "INTERNAL_SERVER_ERROR", "")
	}
	out := []sessionOut{}
	for _, row := range list {
		if row.ImpersonatedBy != nil && *row.ImpersonatedBy != "" {
			continue // admin plugin after-hook
		}
		out = append(out, row.out())
	}
	return out, nil
}

type statusResponse struct {
	Status bool `json:"status"`
}

func (e *Engine) revokeSession(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	token, _, err := c.str("token", true)
	if err != nil {
		return nil, err
	}
	if found, err := e.findSessionByToken(c.ctx, token); err != nil {
		return nil, err
	} else if found != nil && found.UserID == s.User.ID {
		if err := e.deleteSession(c.ctx, c.r, token); err != nil {
			return nil, apiErr(500, "INTERNAL_SERVER_ERROR", "Internal Server Error")
		}
	}
	if token == s.Session.Token {
		c.deleteSessionCookie(false)
	}
	return statusResponse{true}, nil
}

func (e *Engine) revokeSessions(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if err := e.deleteUserSessions(c.ctx, c.r, s.User.ID); err != nil {
		return nil, apiErr(500, "INTERNAL_SERVER_ERROR", "Internal Server Error")
	}
	c.deleteSessionCookie(false)
	return statusResponse{true}, nil
}

func (e *Engine) revokeOtherSessions(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if err := e.deleteSessionsWhere(c.ctx, c.r, `(user_id = $1 or lower(impersonated_by) = lower($1::text)) and token <> $2 and expires_at > $3`, s.User.ID, s.Session.Token, e.now()); err != nil {
		return nil, err
	}
	return statusResponse{true}, nil
}

func (e *Engine) updateSession(c *rc) (any, error) {
	if _, err := c.requireSession(); err != nil {
		return nil, err
	}
	if c.body == nil && c.bodyAny != nil {
		return nil, errBodyNotObject()
	}
	return nil, messageOnly(400, "No fields to update")
}

// ---------------- user ----------------

func (e *Engine) updateUser(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if c.body == nil {
		return nil, errBodyNotObject()
	}
	if v, ok := c.body["email"]; ok && truthy(v) {
		return nil, apiErr(400, "EMAIL_CAN_NOT_BE_UPDATED", "Email can not be updated")
	}
	for _, key := range []string{"timeZone", "twoFactorEnabled", "role", "banned", "banReason", "banExpires"} {
		if v, ok := c.body[key]; ok && truthy(v) {
			return nil, apiErr(400, "FIELD_NOT_ALLOWED", key+" is not allowed to be set")
		}
	}
	nameV, hasName := c.body["name"]
	imageV, hasImage := c.body["image"]
	if !hasName && !hasImage {
		return nil, messageOnly(400, "No fields to update")
	}
	sets, args := []string{}, []any{s.User.ID}
	if hasName {
		n, ok := nameV.(string)
		if !ok {
			return nil, validationError("name", "Invalid input: expected string, received "+describe(nameV))
		}
		args = append(args, n)
		sets = append(sets, "name = $"+strconv.Itoa(len(args)))
	}
	if hasImage {
		var img *string
		if imageV != nil {
			v, ok := imageV.(string)
			if !ok {
				return nil, validationError("image", "Invalid input: expected string, received "+describe(imageV))
			}
			img = &v
		}
		args = append(args, img)
		sets = append(sets, "image = $"+strconv.Itoa(len(args)))
	}
	args = append(args, e.now())
	sets = append(sets, "updated_at = $"+strconv.Itoa(len(args)))
	if _, err := e.q(c.ctx).Exec(c.ctx, `update users set `+strings.Join(sets, ", ")+` where id = $1`, args...); err != nil {
		return nil, err
	}
	c.setSessionCookie(s.Session.Token, nil)
	return statusResponse{true}, nil
}

func (e *Engine) changePassword(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("change passwords")
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	newPassword, _, err := c.str("newPassword", true)
	if err != nil {
		return nil, err
	}
	currentPassword, _, err := c.str("currentPassword", true)
	if err != nil {
		return nil, err
	}
	revokeOthers, _, err := c.boolean("revokeOtherSessions")
	if err != nil {
		return nil, err
	}
	if err := checkPasswordLength(newPassword, true); err != nil {
		return nil, err
	}
	if err := checkPasswordLength(currentPassword, false); err != nil {
		return nil, err
	}
	accountID, hash, err := e.credentialAccount(c.ctx, s.User.ID)
	if err != nil {
		return nil, err
	}
	if accountID == "" || hash == nil {
		return nil, errCredentialNotFound()
	}
	newHash, err := c.hashPassword(newPassword)
	if err != nil {
		return nil, err
	}
	ok, err := session.VerifyPassword(*hash, currentPassword)
	if err != nil && !errors.Is(err, session.ErrInvalidHash) {
		return nil, err
	}
	if !ok {
		return nil, errInvalidPassword()
	}
	var created *sessionRow
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if err := e.lockSession(ctx, s.User.ID, s.Session.Token); err != nil {
			return err
		}
		if revokeOthers {
			if err := e.deleteUserSessions(ctx, c.r, s.User.ID); err != nil {
				return err
			}
		}
		if _, err := e.q(ctx).Exec(ctx, `update accounts set password = $2, updated_at = $3 where id = $1`, accountID, newHash, e.now()); err != nil {
			return err
		}
		if !revokeOthers {
			return nil
		}
		cc := *c
		cc.ctx = ctx
		_, dontRemember := c.signedCookie(e.names.DontRemember)
		sess, err := e.createSession(&cc, s.User.ID, replaceSessionOpts(s.Session, dontRemember, nil))
		created = sess
		return err
	})
	if err != nil {
		return nil, err
	}
	resp := tokenUserResponse{User: userFromSession(s.User).out()}
	if created != nil {
		c.setSessionCookie(created.Token, nil)
		resp.Token = &created.Token
	}
	return resp, nil
}

func (e *Engine) verifyPassword(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("verify account passwords")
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
	return statusResponse{true}, nil
}

func (e *Engine) changeEmail(c *rc) (any, error) {
	if _, err := c.requireSession(); err != nil {
		return nil, err
	}
	return nil, apiErr(400, "CHANGE_EMAIL_DISABLED", "Change email is disabled")
}

func (e *Engine) deleteUser(c *rc) (any, error) {
	if _, err := c.requireSession(); err != nil {
		return nil, err
	}
	return nil, statusOnly(404)
}

func (e *Engine) deleteUserCallback(c *rc) (any, error) {
	return nil, apiErr(404, "NOT_FOUND", "Not found")
}

// ---------------- password reset ----------------

func (e *Engine) requestPasswordReset(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	emailAddr, _, err := c.str("email", true)
	if err != nil {
		return nil, err
	}
	if !isEmail(emailAddr) {
		return nil, validationError("email", "Invalid email address")
	}
	redirectTo, _, err := c.str("redirectTo", false)
	if err != nil {
		return nil, err
	}
	if err := e.originCheckValue(redirectTo); err != nil {
		return nil, err
	}
	resp := struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
	}{true, "If this email exists in our system, check your email for the reset link"}
	user, err := e.findUserByEmail(c.ctx, emailAddr)
	if err != nil {
		return nil, err
	}
	if user == nil {
		_, _ = e.findVerification(c.ctx, "dummy-verification-token")
		return resp, nil
	}
	token := randomFrom(24, alphaLower+alphaUpper+alphaDigits)
	if err := e.createVerification(c.ctx, "reset-password:"+token, user.ID, e.now().Add(30*time.Minute)); err != nil {
		return nil, err
	}
	link := e.authBaseURL + "/reset-password/" + token + "?callbackURL=" + encodeURIComponent(redirectTo)
	c.sendAuthEmail(user.Email, link, email.PurposeResetPassword)
	return resp, nil
}

func resolveAgainst(base, ref string) *url.URL {
	b, err := url.Parse(base)
	if err != nil {
		return nil
	}
	r, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	return b.ResolveReference(r)
}

func (e *Engine) requestPasswordResetCallback(c *rc) (any, error) {
	token := c.params["token"]
	callbackURL := c.query.Get("callbackURL")
	if err := e.originCheckValue(callbackURL); err != nil {
		return nil, err
	}
	redirectError := func() error {
		var u *url.URL
		if callbackURL != "" {
			u = resolveAgainst(e.authBaseURL, callbackURL)
		}
		if u == nil {
			u, _ = url.Parse(e.authBaseURL + "/error")
		}
		q := u.Query()
		q.Set("error", "INVALID_TOKEN")
		u.RawQuery = q.Encode()
		return redirectErr(u.String())
	}
	if token == "" || callbackURL == "" {
		return nil, redirectError()
	}
	v, err := e.findVerification(c.ctx, "reset-password:"+token)
	if err != nil {
		return nil, err
	}
	if v == nil || v.ExpiresAt.Before(e.now()) {
		return nil, redirectError()
	}
	u := resolveAgainst(e.authBaseURL, callbackURL)
	if u == nil {
		return nil, errInvalidCallback()
	}
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return nil, redirectErr(u.String())
}

func (e *Engine) resetPassword(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	newPassword, _, err := c.str("newPassword", true)
	if err != nil {
		return nil, err
	}
	token, _, err := c.str("token", false)
	if err != nil {
		return nil, err
	}
	if token == "" {
		token = c.query.Get("token")
	}
	if token == "" {
		return nil, errInvalidToken()
	}
	if err := checkPasswordLength(newPassword, true); err != nil {
		return nil, err
	}
	id := "reset-password:" + token
	v, err := e.findVerification(c.ctx, id)
	if err != nil {
		return nil, err
	}
	if v == nil || v.ExpiresAt.Before(e.now()) {
		return nil, errInvalidToken()
	}
	user, err := e.findUserByID(c.ctx, v.Value)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errUserNotFound()
	}
	if err := e.checkUserActive(c.ctx, user); err != nil {
		return nil, err
	}
	hash, err := c.hashPassword(newPassword)
	if err != nil {
		return nil, err
	}
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		consumed, err := e.consumeVerification(ctx, id)
		if err != nil {
			return err
		}
		if consumed == nil {
			return errInvalidToken()
		}
		if err := e.deleteUserSessions(ctx, c.r, user.ID); err != nil {
			return err
		}
		accountID, _, err := e.credentialAccount(ctx, user.ID)
		if err != nil {
			return err
		}
		if accountID == "" {
			return e.linkCredential(ctx, user.ID, hash)
		}
		return e.updatePassword(ctx, user.ID, hash)
	})
	if err != nil {
		return nil, err
	}
	return statusResponse{true}, nil
}

// ---------------- email verification ----------------

func (e *Engine) sendVerificationEmail(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	emailAddr, _, err := c.str("email", true)
	if err != nil {
		return nil, err
	}
	if !isEmail(emailAddr) {
		return nil, validationError("email", "Invalid email address")
	}
	callbackURL, _, err := c.str("callbackURL", false)
	if err != nil {
		return nil, err
	}
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if s == nil {
		start := e.now()
		user, err := e.findUserByEmail(c.ctx, emailAddr)
		if err != nil {
			return nil, err
		}
		if user != nil && !user.EmailVerified {
			if token, err := createEmailVerificationToken(e.secret, user.Email, user.ID, time.Hour, e.now()); err == nil {
				c.sendAuthEmail(user.Email, e.verifyEmailURL(token, callbackURL), email.PurposeVerifyEmail)
			}
		}
		if remaining := 500*time.Millisecond - e.now().Sub(start); remaining > 0 {
			timer := time.NewTimer(remaining)
			select {
			case <-c.ctx.Done():
				timer.Stop()
				return nil, c.ctx.Err()
			case <-timer.C:
			}
		}
		return statusResponse{true}, nil
	}
	if !strings.EqualFold(s.User.Email, emailAddr) {
		return nil, errEmailMismatch()
	}
	if s.User.EmailVerified {
		return nil, errAlreadyVerified()
	}
	if token, err := createEmailVerificationToken(e.secret, s.User.Email, s.User.ID, time.Hour, e.now()); err == nil {
		c.sendAuthEmail(s.User.Email, e.verifyEmailURL(token, callbackURL), email.PurposeVerifyEmail)
	}
	return statusResponse{true}, nil
}

func appendQuery(target string, params url.Values) string {
	sep := "?"
	frag := ""
	if i := strings.Index(target, "#"); i >= 0 {
		target, frag = target[:i], target[i:]
	}
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + params.Encode() + frag
}

func (e *Engine) verifyEmail(c *rc) (any, error) {
	token := c.query.Get("token")
	callbackURL := c.query.Get("callbackURL")
	if !c.query.Has("token") {
		return nil, apiErr(400, "VALIDATION_ERROR", "[query.token] Invalid input: expected string, received undefined")
	}
	if err := e.originCheckValue(callbackURL); err != nil {
		return nil, err
	}
	onError := func(code, message string) error {
		if callbackURL != "" {
			return redirectErr(appendQuery(callbackURL, url.Values{"error": {code}}))
		}
		return apiErr(401, code, message)
	}
	var claims verifyEmailClaims
	if err := verifyJWTAny(e.secrets(), token, e.now(), &claims); err != nil {
		if errors.Is(err, errJWTExpired) {
			return nil, onError("TOKEN_EXPIRED", "Token expired")
		}
		return nil, onError("INVALID_TOKEN", "Invalid token")
	}
	if claims.UpdateTo != "" {
		// changeEmail is disabled in auth.ts, so no change-email tokens exist.
		return nil, onError("INVALID_TOKEN", "Invalid token")
	}
	user, err := e.findUserByEmail(c.ctx, claims.Email)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, onError("USER_NOT_FOUND", "User not found")
	}
	if claims.UserID != "" && claims.UserID != user.ID {
		return nil, onError("INVALID_TOKEN", "Invalid token")
	}
	if err := e.checkUserActive(c.ctx, user); err != nil {
		return nil, err
	}
	done := func() (any, error) {
		if callbackURL != "" {
			return nil, redirectErr(callbackURL)
		}
		return struct {
			Status bool `json:"status"`
			User   any  `json:"user"`
		}{true, nil}, nil
	}
	if user.EmailVerified {
		return done()
	}
	if _, err := e.q(c.ctx).Exec(c.ctx, `update users set email_verified = true, updated_at = $2 where id = $1`, user.ID, e.now()); err != nil {
		return nil, err
	}
	current, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if current == nil || current.User.ID != user.ID {
		s, err := e.createSession(c, user.ID, createSessionOpts{authMethod: "email_verification"})
		if err != nil {
			return nil, err
		}
		c.setSessionCookie(s.Token, nil)
	} else {
		c.setSessionCookie(current.Session.Token, nil)
	}
	return done()
}

// ---------------- magic link ----------------

type magicLinkRecord struct {
	Type  string  `json:"type"`
	Email string  `json:"email"`
	Name  *string `json:"name,omitempty"`
}

func (e *Engine) signInMagicLink(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	emailAddr, _, err := c.str("email", true)
	if err != nil {
		return nil, err
	}
	if !isEmail(emailAddr) {
		return nil, validationError("email", "Invalid email address")
	}
	name, hasName, err := c.str("name", false)
	if err != nil {
		return nil, err
	}
	cb, _, _ := c.str("callbackURL", false)
	newUserCB, _, _ := c.str("newUserCallbackURL", false)
	errorCB, _, _ := c.str("errorCallbackURL", false)
	if err := e.formCsrf(c); err != nil {
		return nil, err
	}
	token := randomFrom(32, alphaLower+alphaUpper)
	rec := magicLinkRecord{Type: "magic-link", Email: emailAddr}
	if hasName {
		rec.Name = &name
	}
	value, _ := json.Marshal(rec)
	if err := e.createVerification(c.ctx, "magic-link:"+token, string(value), e.now().Add(30*time.Minute)); err != nil {
		return nil, err
	}
	if cb == "" {
		cb = "/"
	}
	// URLSearchParams order: token, callbackURL, newUserCallbackURL, errorCallbackURL.
	ordered := "token=" + formEncode(token) + "&callbackURL=" + formEncode(cb)
	if newUserCB != "" {
		ordered += "&newUserCallbackURL=" + formEncode(newUserCB)
	}
	if errorCB != "" {
		ordered += "&errorCallbackURL=" + formEncode(errorCB)
	}
	// sendMagicLink is awaited without runInBackgroundOrAwait, so a delivery
	// failure fails the request (500) instead of reporting success.
	if err := e.d.Email.SendAuthentication(c.ctx, emailAddr, e.origin+"/api/auth/magic-link/verify?"+ordered, email.PurposeSignIn); err != nil {
		logx.Error("auth.email.failed", map[string]any{"purpose": string(email.PurposeSignIn), "errorType": fmt.Sprintf("%T", err)})
		return nil, err
	}
	return statusResponse{true}, nil
}

func (e *Engine) magicLinkVerify(c *rc) (any, error) {
	token := c.query.Get("token")
	if !c.query.Has("token") {
		return nil, apiErr(400, "VALIDATION_ERROR", "[query.token] Invalid input: expected string, received undefined")
	}
	orDefault := func(v string) string {
		if v == "" {
			return "/"
		}
		return v
	}
	for _, v := range []string{c.query.Get("callbackURL"), c.query.Get("newUserCallbackURL"), c.query.Get("errorCallbackURL")} {
		if err := e.originCheckValue(orDefault(v)); err != nil {
			return nil, err
		}
	}
	callbackURL := resolveAgainst(e.authBaseURL, orDefault(c.query.Get("callbackURL")))
	if callbackURL == nil {
		return nil, errInvalidCallback()
	}
	callback := callbackURL.String()
	errorBase := c.query.Get("errorCallbackURL")
	if errorBase == "" {
		errorBase = callback
	}
	errorURL := resolveAgainst(e.authBaseURL, errorBase)
	if errorURL == nil {
		return nil, errInvalidErrCB()
	}
	redirectWithError := func(code, description string) error {
		q := errorURL.Query()
		q.Set("error", code)
		if description != "" {
			q.Set("error_description", description)
		}
		errorURL.RawQuery = q.Encode()
		return redirectErr(errorURL.String())
	}
	newUserBase := c.query.Get("newUserCallbackURL")
	if newUserBase == "" {
		newUserBase = callback
	}
	newUserURL := resolveAgainst(e.authBaseURL, newUserBase)
	if newUserURL == nil {
		return nil, errInvalidNewUserCB()
	}
	newUserCallback := newUserURL.String()
	identifier := "magic-link:" + token
	pending, err := e.findVerification(c.ctx, identifier)
	if err != nil {
		return nil, err
	}
	var rec magicLinkRecord
	if pending == nil || json.Unmarshal([]byte(pending.Value), &rec) != nil || rec.Type != "magic-link" || !isEmail(rec.Email) {
		return nil, redirectWithError("INVALID_TOKEN", "")
	}
	consumed, err := e.consumeVerification(c.ctx, identifier)
	if err != nil {
		return nil, err
	}
	if consumed == nil || json.Unmarshal([]byte(consumed.Value), &rec) != nil || rec.Type != "magic-link" {
		return nil, redirectWithError("INVALID_TOKEN", "")
	}
	user, err := e.findUserByEmail(c.ctx, rec.Email)
	if err != nil {
		return nil, err
	}
	isNew := false
	if user == nil {
		name := ""
		if rec.Name != nil {
			name = *rec.Name
		}
		u, err := e.createUser(c.ctx, c, rec.Email, name, true, nil)
		if err != nil {
			var be *baError
			if errors.As(err, &be) && be.Code != "" {
				return nil, redirectWithError(be.Code, be.Message)
			}
			return nil, err
		}
		user, isNew = u, true
	}
	if err := e.checkUserActive(c.ctx, user); err != nil {
		return nil, err
	}
	if !user.EmailVerified {
		// revokeUnprovenAccountAccess: drop unproven credentials/sessions atomically.
		if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
			if _, err := e.q(ctx).Exec(ctx, `delete from accounts where user_id = $1`, user.ID); err != nil {
				return err
			}
			if err := e.deleteUserSessions(ctx, c.r, user.ID); err != nil {
				return err
			}
			_, err := e.q(ctx).Exec(ctx, `update users set email_verified = true, updated_at = $2 where id = $1`, user.ID, e.now())
			return err
		}); err != nil {
			return nil, err
		}
		user.EmailVerified = true
	}
	s, err := e.createSession(c, user.ID, createSessionOpts{authMethod: "magic_link"})
	if err != nil {
		var be *baError
		if errors.As(err, &be) {
			return nil, be
		}
		return nil, redirectWithError("failed_to_create_session", "")
	}
	c.setSessionCookie(s.Token, nil)
	if !c.query.Has("callbackURL") || c.query.Get("callbackURL") == "" {
		return struct {
			Token   string     `json:"token"`
			User    userOut    `json:"user"`
			Session sessionOut `json:"session"`
		}{s.Token, user.out(), s.out()}, nil
	}
	if isNew {
		return nil, redirectErr(newUserCallback)
	}
	return nil, redirectErr(callback)
}

// ---------------- ok / error ----------------

func (e *Engine) ok(c *rc) (any, error) {
	return struct {
		OK bool `json:"ok"`
	}{true}, nil
}

var safeErrorCode = regexp.MustCompile(`^['A-Za-z0-9_-]+$`)

var sanitizeAmp = regexp.MustCompile(`&(amp;|lt;|gt;|quot;|#39;|#x[0-9a-fA-F]+;|#[0-9]+;)?`)

// sanitizeHTML mirrors error.mjs sanitize(): escape < > " ' and then every
// "&" that does not already start a known entity.
func sanitizeHTML(s string) string {
	s = strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
	return sanitizeAmp.ReplaceAllStringFunc(s, func(m string) string {
		if m == "&" {
			return "&amp;"
		}
		return m
	})
}

// renderErrorPage mirrors html(options, safeCode, safeDescription) with
// default options (better-auth's development error page).
func renderErrorPage(code, description string) string {
	desc := "We encountered an unexpected error. Please try again or return to the home page. If you're a developer, you can find <a href='https://better-auth.com/docs/reference/errors/" +
		encodeURIComponent(code) + "' target='_blank' rel=\"noopener noreferrer\" style='color: var(--foreground); text-decoration: underline;'>more information about the error</a>."
	if description != "" {
		desc = sanitizeHTML(description)
	}
	return strings.NewReplacer(
		"{{CODE}}", sanitizeHTML(code),
		"{{DESCRIPTION}}", desc,
		"{{ASKAI}}", encodeURIComponent(code)+"?askai="+encodeURIComponent("What does the error code "+code+" mean?"),
	).Replace(betterAuthErrorPage)
}

func (e *Engine) errorPage(c *rc) (any, error) {
	code := c.query.Get("error")
	if code == "" || !safeErrorCode.MatchString(code) {
		code = "UNKNOWN"
	}
	description := c.query.Get("error_description")
	// URLSearchParams serialisation (insertion order, form encoding).
	params := "error=" + formEncode(code)
	if description != "" {
		params += "&error_description=" + formEncode(description)
	}
	if e.production {
		return rawResponse{status: 302, header: http.Header{"Location": {"/?" + params}}}, nil
	}
	body := renderErrorPage(code, description)
	return rawResponse{status: 200, header: http.Header{"Content-Type": {"text/html"}}, body: []byte(body)}, nil
}
