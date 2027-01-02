package authfederation

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
)

// Ports src/lib/auth/saml-plugin.ts (endpoints under /api/auth/sso/*) and
// src/app/api/auth/saml/acs/route.ts (retired shared ACS).

const (
	maxSAMLResponseLength = 512 * 1024
	discoveryTicketTTL    = 5 * time.Minute
	slugPad               = 100
	activeOrgCookieMaxAge = 60 * 60 * 24 * 30
)

// failureURL mirrors failure(ctx, error).
func (h *handler) failureURL(code string) string {
	sp := &searchParams{}
	sp.Set("error", code)
	if code != SSOFailedError {
		sp.Set("method", SSOErrorMethod)
	}
	return h.appOrigin + "/sign-in?" + sp.Encode()
}

func (h *handler) fail(w http.ResponseWriter, code string) {
	redirect(w, h.failureURL(code))
}

func (h *handler) acsCookiePath(slug string) string {
	u, err := url.Parse(SAMLServiceProviderURLs(h.authBaseURL, slug).ACSURL)
	if err != nil {
		return "/"
	}
	return u.EscapedPath()
}

// startLogin mirrors startLogin(ctx, slug, callbackURL).
func (h *handler) startLogin(w http.ResponseWriter, r *http.Request, slug, callbackURL string) {
	ctx := r.Context()
	if slug == "" || !OrganisationSlugPattern.MatchString(slug) {
		h.fail(w, SSOFailedError)
		return
	}
	org, err := h.saml.FindSAMLOrganisationBySlug(ctx, slug)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	var sso *SSOPolicy
	if org != nil {
		sso = SAMLPolicy(org.SecurityPolicy)
	}
	if org == nil || sso == nil {
		h.fail(w, SSOFailedError)
		return
	}
	requestID := NewSAMLRequestID()
	urls := SAMLServiceProviderURLs(h.authBaseURL, org.Slug)
	relay := SignRelayState(h.secret, org.ID, safeInternalPath(callbackURL), h.now())
	target, err := AuthorizeURL(ctx, newRequestCache(h.db, org.ID, h.now), strings.TrimSpace(sso.EntryPoint), urls, requestID, relay, h.now())
	if err != nil {
		h.fail(w, SSOFailedError)
		return
	}
	maxAge := int(SAMLRequestTTL / time.Second)
	h.jar.setSigned(w, SAMLRequestCookie, requestID, session.CookieOptions{
		MaxAge: &maxAge, Path: h.acsCookiePath(org.Slug), HTTPOnly: true, Secure: true, SameSite: "none",
	})
	redirect(w, target)
}

func (h *handler) samlLogin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	callback := q.Get("callbackURL")
	if len([]rune(callback)) > 2048 {
		writeBAError(w, validationError("[query.callbackURL] Too big: expected string to have <=2048 characters"))
		return
	}
	h.startLogin(w, r, chi.URLParam(r, "orgSlug"), callback)
}

func (h *handler) samlMetadata(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "orgSlug")
	if !OrganisationSlugPattern.MatchString(slug) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain;charset=UTF-8")
		w.WriteHeader(404)
		_, _ = w.Write([]byte("Not found"))
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(ServiceProviderMetadata(h.authBaseURL, slug)))
}

// samlAcs mirrors the samlAcs endpoint.
func (h *handler) samlAcs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := chi.URLParam(r, "orgSlug")
	mt := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if r.ContentLength != 0 && r.Body != http.NoBody && mt != "application/x-www-form-urlencoded" && mt != "multipart/form-data" {
		if mt == "" {
			writeBAError(w, &baError{Status: 415, Code: "UNSUPPORTED_MEDIA_TYPE", Message: "Content-Type is required. Allowed types: application/x-www-form-urlencoded, multipart/form-data"})
		} else {
			writeBAError(w, &baError{Status: 415, Code: "UNSUPPORTED_MEDIA_TYPE", Message: `Content-Type "` + r.Header.Get("Content-Type") + `" is not allowed. Allowed types: application/x-www-form-urlencoded, multipart/form-data`})
		}
		return
	}
	body, err := decodeBody(r, 4<<20)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	relayState, _ := str(body, "RelayState")
	if len([]rune(relayState)) > 4096 {
		writeBAError(w, validationError("[body.RelayState] Too big: expected string to have <=4096 characters"))
		return
	}
	if !OrganisationSlugPattern.MatchString(slug) {
		h.fail(w, SSOFailedError)
		return
	}
	org, err := h.saml.FindSAMLOrganisationBySlug(ctx, slug)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	var sso *SSOPolicy
	if org != nil {
		sso = SAMLPolicy(org.SecurityPolicy)
	}
	if org == nil || sso == nil {
		h.fail(w, SSOFailedError)
		return
	}
	meta := SAMLRequestMeta{IPAddress: clientIP(r, h.nodeEnv), UserAgent: httpx.UserAgent(r), RequestID: httpx.IncomingRequestID(r)}
	rejectWith := func(reason, userID, code string) {
		if err := h.saml.AuditSAML(ctx, org.ID, "sso.saml.rejected", userID, meta, map[string]any{"reason": reason}); err != nil {
			h.internalError(w, r, err)
			return
		}
		h.fail(w, code)
	}
	samlResponse, _ := str(body, "SAMLResponse")
	if samlResponse == "" || len([]rune(samlResponse)) > maxSAMLResponseLength {
		rejectWith("missing_response", "", SSOFailedError)
		return
	}
	cache := newRequestCache(h.db, org.ID, h.now)
	profile, err := ValidatePostResponse(ctx, &SAMLClientOptions{
		IdpCerts: IdpCertificates(sso.Certificate), Audience: SAMLServiceProviderURLs(h.authBaseURL, org.Slug).EntityID,
		CallbackURL: SAMLServiceProviderURLs(h.authBaseURL, org.Slug).ACSURL, AllowIdpInitiated: sso.AllowIdpInitiated,
		Cache: cache, Now: h.now,
	}, samlResponse)
	if err != nil {
		msg := err.Error()
		if r := []rune(msg); len(r) > 200 {
			msg = string(r[:200])
		}
		rejectWith("invalid_response: "+msg, "", SSOFailedError)
		return
	}
	if profile.Issuer != strings.TrimSpace(sso.Issuer) {
		rejectWith("issuer_mismatch", "", SSOFailedError)
		return
	}
	inResponseTo := profile.InResponseTo
	if inResponseTo != "" {
		bound, ok := h.jar.getSigned(r, SAMLRequestCookie)
		if !ok || subtle.ConstantTimeCompare([]byte(bound), []byte(inResponseTo)) != 1 {
			rejectWith("request_not_bound_to_browser", "", SSOFailedError)
			return
		}
	}
	zero := 0
	w.Header().Add("Set-Cookie", session.Serialize(SAMLRequestCookie, "", session.CookieOptions{
		MaxAge: &zero, Path: h.acsCookiePath(org.Slug), HTTPOnly: true, Secure: true, SameSite: "none",
	}))
	check := CheckSignedAssertion(profile.AssertionXML, SAMLServiceProviderURLs(h.authBaseURL, org.Slug).ACSURL, inResponseTo, h.now())
	if !check.OK {
		rejectWith(check.Reason, "", SSOFailedError)
		return
	}
	reserved, err := ReserveSAMLAssertionID(ctx, h.db, org.ID, check.ID, check.ReplayUntil, h.now())
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	if !reserved {
		rejectWith("replayed_assertion", "", SSOFailedError)
		return
	}
	resolution, err := h.saml.ResolveSAMLSignIn(ctx, org, sso, IdentityFromProfile(profile, sso), &samlAdapter{h: h, r: r}, meta)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	if !resolution.OK {
		code := SSOFailedError
		if resolution.Reason == "two_factor_required" {
			code = SecondFactorRequiredError
		}
		rejectWith(resolution.Reason, resolution.UserID, code)
		return
	}
	sess, err := h.createSession(ctx, r, resolution.UserID, SAMLACSPath, func(context.Context) (bool, error) { return sso.IdpEnforcesMFA, nil }, session.AuthProvenance{
		Method:     "saml",
		ProviderID: "saml:" + org.ID,
		Issuer:     strings.TrimSpace(sso.Issuer),
	})
	if err != nil {
		var guard *errSecondFactorRedirect
		if errors.As(err, &guard) {
			if err := h.saml.AuditSAML(ctx, org.ID, "sso.saml.rejected", resolution.UserID, meta, map[string]any{"reason": "session_guard"}); err != nil {
				h.internalError(w, r, err)
				return
			}
			redirect(w, guard.Location)
			return
		}
		logx.Warn("sso.saml.session_refused", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		rejectWith("session_refused", resolution.UserID, SSOFailedError)
		return
	}
	if err := h.saml.AuditSAML(ctx, org.ID, "sso.saml.signed_in", resolution.UserID, meta, map[string]any{"sessionId": sess.ID, "provisioned": resolution.Provisioned}); err != nil {
		h.internalError(w, r, err)
		return
	}
	h.jar.setSessionCookie(w, r, sess.Token)
	maxAge := activeOrgCookieMaxAge
	w.Header().Add("Set-Cookie", session.Serialize(authz.ActiveOrganisationCookie, session.EncodeURIComponent(org.ID), session.CookieOptions{
		MaxAge: &maxAge, Path: "/", HTTPOnly: true, Secure: h.jar.names.Secure || h.production, SameSite: "lax",
	}))
	destination := VerifyRelayStateAny(h.allSecrets(), org.ID, relayState, h.now())
	redirect(w, h.appOrigin+destination)
}

// samlAdapter is the Better Auth adapter the plugin passed to
// resolveSamlSignIn (createUser with the sso-saml source; linkAccount).
type samlAdapter struct {
	h *handler
	r *http.Request
}

func (a *samlAdapter) CreateUser(ctx context.Context, email, name string) (string, error) {
	return a.h.createUser(ctx, a.r, SAMLACSPath, email, name, true, "")
}

func (a *samlAdapter) LinkAccount(ctx context.Context, userID, providerID, accountID string) error {
	_, err := a.h.db.System().Exec(ctx, `insert into accounts (user_id, provider_id, account_id) values ($1, $2, $3)`, userID, providerID, accountID)
	return err
}

type discoverTicket struct {
	S string `json:"s"`
	C string `json:"c"`
	E int64  `json:"e"`
}

func (h *handler) ssoDiscover(w http.ResponseWriter, r *http.Request) {
	body, err := decodeBody(r, 1<<20)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	email, ok := str(body, "email")
	if !ok {
		writeBAError(w, validationError("[body.email] Invalid input: expected string, received undefined"))
		return
	}
	if len([]rune(email)) > 320 {
		writeBAError(w, validationError("[body.email] Too big: expected string to have <=320 characters"))
		return
	}
	callbackURL, _ := str(body, "callbackURL")
	if len([]rune(callbackURL)) > 2048 {
		writeBAError(w, validationError("[body.callbackURL] Too big: expected string to have <=2048 characters"))
		return
	}
	if e := h.origins.checkPost(r, false, callbackURL, "", ""); e != nil {
		writeBAError(w, e)
		return
	}
	slug := ""
	if domain := EmailDomain(strings.ToLower(strings.TrimSpace(email))); domain != "" {
		if slug, err = h.saml.FindSAMLOrganisationByDomain(r.Context(), domain); err != nil {
			h.internalError(w, r, err)
			return
		}
	}
	data, _ := jsonMarshal(discoverTicket{S: padEnd(slug, slugPad), C: safeInternalPath(callbackURL), E: h.now().Add(discoveryTicketTTL).UnixMilli()})
	ticket, err := SymmetricEncrypt(h.secret, string(data))
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	u, _ := url.Parse(h.authBaseURL + SSOContinuePath)
	sp := parseSearchParams(u.RawQuery)
	sp.Set("ticket", ticket)
	writeBAJSON(w, 200, map[string]string{"url": withSearchParams(u, sp)})
}

func padEnd(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

func (h *handler) ssoContinue(w http.ResponseWriter, r *http.Request) {
	ticket := r.URL.Query().Get("ticket")
	if len([]rune(ticket)) > 4096 {
		writeBAError(w, validationError("[query.ticket] Too big: expected string to have <=4096 characters"))
		return
	}
	slug, callback := "", ""
	if plain, _, err := SymmetricDecryptAny(h.allSecrets(), ticket); err == nil {
		var parsed struct {
			S *string  `json:"s"`
			C *string  `json:"c"`
			E *float64 `json:"e"`
		}
		if json.Unmarshal([]byte(plain), &parsed) == nil && parsed.E != nil && *parsed.E > float64(h.now().UnixMilli()) {
			if parsed.S != nil {
				slug = strings.TrimSpace(*parsed.S)
			}
			if parsed.C != nil {
				callback = *parsed.C
			}
		}
	}
	h.startLogin(w, r, slug, callback)
}

const retiredACSMessage = "This SAML endpoint has moved. Each organisation now has its own ACS URL: " +
	"/api/auth/sso/saml/<organisation-slug>/acs. Copy it, the entity ID and the " +
	"metadata URL from Settings > Per-organisation SSO into your identity provider."

// retiredACS mirrors src/app/api/auth/saml/acs/route.ts (GET and POST).
func retiredACS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusGone)
	_, _ = w.Write([]byte(retiredACSMessage))
}
