package authcore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/email"
	"dingodocs/internal/logx"
)

// authSessions implements app.AuthSessions: the auth.ts database hooks and
// router guards, exposed to auth-federation so OAuth callbacks, the SAML
// ACS and /sso/* run the same ban check, second-factor guard, audit,
// SIGN_UP_MODE policy, shared rate limiter and revoked-session guard as
// the endpoints served by this engine.
type authSessions struct{ e *Engine }

var _ app.AuthSessions = authSessions{}

// hookError converts an engine *baError into the port's error type.
func hookError(err error) error {
	var be *baError
	if !errors.As(err, &be) {
		return err
	}
	out := &app.AuthHookError{Status: be.Status, Code: be.Code, Message: be.Message}
	if loc, ok := be.Header["Location"]; ok {
		out.Location = loc
	}
	return out
}

func (a authSessions) CreateSession(ctx context.Context, r *http.Request, in app.AuthSessionCreate) (*session.Session, error) {
	var trusts func() (bool, error)
	if in.TrustsIdPMFA != nil {
		trusts = func() (bool, error) { return in.TrustsIdPMFA(ctx) }
	}
	s, err := a.e.createSessionFor(ctx, r, in.UserID, in.Path, trusts, createSessionOpts{
		dontRemember:   in.DontRemember,
		authMethod:     in.AuthMethod,
		authProviderID: in.AuthProviderID,
		authIssuer:     in.AuthIssuer,
		authClientID:   in.AuthClientID,
		authTenant:     in.AuthTenant,
	})
	if err != nil {
		return nil, hookError(err)
	}
	return &session.Session{
		ID: s.ID, UserID: s.UserID, Token: s.Token, ExpiresAt: s.ExpiresAt,
		AbsoluteExpiresAt: s.AbsoluteExpiresAt, IPAddress: s.IPAddress,
		UserAgent: s.UserAgent, ImpersonatedBy: s.ImpersonatedBy,
		AuthMethod: s.AuthMethod, AuthProviderID: s.AuthProviderID,
		AuthIssuer: s.AuthIssuer, AuthClientID: s.AuthClientID,
		AuthTenant: s.AuthTenant, IdleLimitSeconds: s.IdleLimitSeconds,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}, nil
}

func (a authSessions) DeleteSessionByToken(ctx context.Context, r *http.Request, token string) error {
	return a.e.deleteSession(ctx, r, token)
}

func (a authSessions) CheckSignUp(ctx context.Context, r *http.Request, path, email string) error {
	var uc *UserCreateContext
	if r != nil {
		uc = &UserCreateContext{Path: path, InvitationToken: r.Header.Get(InvitationTokenHeader)}
	}
	return hookError(CheckSignUp(a.e.signUpMode, email, uc, a.e.hasPendingInvitation(ctx)))
}

func (a authSessions) RateLimit(r *http.Request, path string) (bool, int) {
	return a.e.rateLimit(r, path)
}

func (a authSessions) RevokedSessionGuard(ctx context.Context, r *http.Request, path string) error {
	c := &rc{e: a.e, r: r, ctx: ctx, path: path}
	return hookError(a.e.revokedSessionGuard(c))
}

func (a authSessions) IsTrustedOrigin(url string, allowRelativePaths bool) bool {
	return a.e.isTrustedOrigin(url, allowRelativePaths)
}

func (a authSessions) SendVerificationEmail(ctx context.Context, r *http.Request, userID, to, callbackURL string) {
	token, err := createEmailVerificationToken(a.e.secret, to, userID, time.Hour, a.e.now())
	if err != nil {
		logx.Error("auth.email.failed", map[string]any{"purpose": string(email.PurposeVerifyEmail), "errorType": fmt.Sprintf("%T", err)})
		return
	}
	c := &rc{e: a.e, r: r, ctx: ctx}
	c.sendAuthEmail(to, a.e.verifyEmailURL(token, callbackURL), email.PurposeVerifyEmail)
}

// rateLimit consumes the shared limiter for a path relative to /api/auth
// (better-auth onRequest: key "<ip>|<path without trailing slash>").
func (e *Engine) rateLimit(r *http.Request, path string) (bool, int) {
	rlPath := strings.TrimRight(path, "/")
	if rlPath == "" {
		rlPath = "/"
	}
	key := rateLimitIP(r.Header.Get("X-Forwarded-For"), !e.localIPFallback) + "|" + rlPath
	return e.limiter.consume(key, ruleFor(rlPath))
}
