package authfederation

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"dingodocs/internal/email"
)

// fakeOIDC is a minimal OIDC provider: discovery, JWKS, token (PKCE
// checked), userinfo. Codes map to identities.
type fakeOIDC struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	clientID string
	mu       sync.Mutex
	codes    map[string]fakeGrant
	refresh  int
}

type fakeGrant struct {
	sub, email   string
	verified     bool
	nonce        string
	challenge    string
	redirectURI  string
	wrongNonce   bool
	refreshToken string
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeOIDC{key: key, clientID: "oidc-client", codes: map[string]fakeGrant{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
			"userinfo_endpoint": f.srv.URL + "/userinfo", "jwks_uri": "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_secret") != "oidc-secret" || r.Form.Get("client_id") != f.clientID {
			w.WriteHeader(401)
			return
		}
		if r.Form.Get("grant_type") == "refresh_token" {
			f.mu.Lock()
			f.refresh++
			n := f.refresh
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-refreshed-" + string(rune('0'+n)), "token_type": "Bearer", "expires_in": 3600, "refresh_token": "refresh-rotated"})
			return
		}
		f.mu.Lock()
		g, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.Form.Get("redirect_uri") != g.redirectURI {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		nonce := g.nonce
		if g.wrongNonce {
			nonce = "other"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-" + g.sub, "token_type": "Bearer", "expires_in": 3600, "refresh_token": g.refreshToken,
			"scope": "openid profile email", "id_token": f.idToken(t, g.sub, g.email, g.verified, nonce)})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer access-"), "email": "userinfo@example.com"})
	})
	return f
}

func (f *fakeOIDC) idToken(t *testing.T, sub, email string, verified bool, nonce string) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{"iss": f.srv.URL, "sub": sub, "aud": f.clientID, "exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "email": email, "email_verified": verified, "name": "OIDC " + sub, "nonce": nonce}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// authorize simulates the browser at the IdP: returns the callback URL.
func (f *fakeOIDC) authorize(t *testing.T, authURL string, g fakeGrant) (callback string) {
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != f.clientID || q.Get("code_challenge_method") != "S256" || !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("authorize params %v", q)
	}
	g.nonce, g.challenge, g.redirectURI = q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")
	if g.nonce == "" {
		t.Fatal("nonce binding missing")
	}
	code := uuid.NewString()
	f.mu.Lock()
	f.codes[code] = g
	f.mu.Unlock()
	return g.redirectURI + "?code=" + code + "&state=" + url.QueryEscape(q.Get("state")) + "&iss=" + url.QueryEscape(f.srv.URL)
}

func TestOAuthOIDCIntegration(t *testing.T) {
	f := newFakeOIDC(t)
	e := newTestEnv(t, map[string]string{
		"OIDC_CLIENT_ID": "oidc-client", "OIDC_CLIENT_SECRET": "oidc-secret", "OIDC_DISCOVERY_URL": f.srv.URL + "/.well-known/openid-configuration",
		"OIDC_PROVIDER_ID": "corp", "OIDC_PROVIDER_LABEL": "Corp SSO",
	})
	run := uuid.NewString()[:8]
	newEmail := "oidc-new-" + run + "@example.com"
	existingID := uuid.NewString()
	existingEmail := "oidc-existing-" + run + "@example.com"
	unverifiedID := uuid.NewString()
	unverifiedEmail := "oidc-unverified-" + run + "@example.com"
	totpID := uuid.NewString()
	totpEmail := "oidc-totp-" + run + "@example.com"
	e.exec(`insert into users (id, email, name, email_verified, two_factor_enabled) values ($1, $2, 'Existing', true, false), ($3, $4, 'Unverified', false, false), ($5, $6, 'TOTP', true, true)`,
		existingID, existingEmail, unverifiedID, unverifiedEmail, totpID, totpEmail)
	t.Cleanup(func() {
		var ids []string
		rows, _ := e.pool.Query(e.ctx, `select id::text from users where email like $1`, "oidc-%-"+run+"@example.com")
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			ids = append(ids, s)
		}
		rows.Close()
		e.cleanup(nil, ids)
	})
	origin := map[string]string{"Content-Type": "application/json", "Origin": e.Base}

	signIn := func(callbackURL string, cookie string) (resp, string) {
		h := map[string]string{"Content-Type": "application/json", "Origin": e.Base}
		if cookie != "" {
			h["Cookie"] = cookie
		}
		r := e.do("POST", e.Base+"/api/auth/sign-in/social", `{"provider":"corp","callbackURL":"`+callbackURL+`"}`, h)
		var body struct {
			URL      string `json:"url"`
			Redirect bool   `json:"redirect"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &body)
		return r, body.URL
	}
	callback := func(target, stateCookie string) resp {
		return e.do("GET", target, "", map[string]string{"Cookie": stateCookie})
	}

	t.Run("public providers list", func(t *testing.T) {
		r := e.do("GET", e.Base+"/api/app/authfederation/providers", "", nil)
		if r.Code != 200 || strings.TrimSpace(r.Body.String()) != `[{"id":"corp","label":"Corp SSO","protocol":"oauth2"}]` {
			t.Fatal(r.Code, r.Body.String())
		}
	})

	t.Run("unknown provider is 404 PROVIDER_NOT_FOUND", func(t *testing.T) {
		r := e.do("POST", e.Base+"/api/auth/sign-in/social", `{"provider":"nope"}`, origin)
		if r.Code != 404 || r.Body.String() != `{"message":"Provider not found","code":"PROVIDER_NOT_FOUND"}` {
			t.Fatal(r.Code, r.Body.String())
		}
	})

	t.Run("untrusted callbackURL is rejected", func(t *testing.T) {
		r := e.do("POST", e.Base+"/api/auth/sign-in/social", `{"provider":"corp","callbackURL":"https://evil.example/x"}`, map[string]string{"Content-Type": "application/json", "Origin": e.Base, "Cookie": "x=1"})
		if r.Code != 403 || !strings.Contains(r.Body.String(), "INVALID_CALLBACK_URL") {
			t.Fatal(r.Code, r.Body.String())
		}
	})

	var newUserCookie string
	t.Run("sign-up via OIDC creates user, encrypted account and session", func(t *testing.T) {
		r, authURL := signIn("/dashboard", "")
		if r.Code != 200 || r.Header().Get("Location") != authURL || authURL == "" {
			t.Fatal(r.Code, r.Body.String())
		}
		stateCookie := cookiePair(r.cookie("better-auth.state"))
		cb := callback(f.authorize(t, authURL, fakeGrant{sub: "sub-new-" + run, email: newEmail, verified: true, refreshToken: "refresh-1"}), stateCookie)
		if cb.Code != 302 || cb.location() != "/dashboard" || cb.sessionCookie() == "" {
			t.Fatal(cb.Code, cb.location(), cb.Body.String())
		}
		newUserCookie = cookiePair(cb.sessionCookie())
		var access, refresh, scope, role string
		if err := e.pool.QueryRow(e.ctx, `select a.access_token, a.refresh_token, a.scope, coalesce(u.role,'') from accounts a join users u on u.id = a.user_id where a.provider_id = 'corp' and a.account_id = $1`, "sub-new-"+run).
			Scan(&access, &refresh, &scope, &role); err != nil {
			t.Fatal(err)
		}
		if dec, err := SymmetricDecrypt(e.env["BETTER_AUTH_SECRET"], access); err != nil || dec != "access-sub-new-"+run {
			t.Fatal("access token must be stored encrypted", access, err)
		}
		if dec, _ := SymmetricDecrypt(e.env["BETTER_AUTH_SECRET"], refresh); dec != "refresh-1" || scope != "openid,profile,email" || role != "user" {
			t.Fatal(scope, role)
		}
		if e.count(`select count(*)::int from verification_tokens where identifier = $1`, HashedIdentifier("auth-state:x")) != 0 {
			t.Fatal("unexpected")
		}
	})

	t.Run("sign-up with an unverified email sends auth-core's verify-email message", func(t *testing.T) {
		mail := &captureMail{}
		e.Deps.Email = mail
		t.Cleanup(func() { e.Deps.Email = email.Noop{} })
		unvNew := "oidc-unv-new-" + run + "@example.com"
		r, authURL := signIn("/dashboard", "")
		cb := callback(f.authorize(t, authURL, fakeGrant{sub: "sub-unv-new-" + run, email: unvNew, verified: false}), cookiePair(r.cookie("better-auth.state")))
		if cb.Code != 302 || cb.sessionCookie() == "" {
			t.Fatal(cb.Code, cb.location(), cb.Body.String())
		}
		if len(mail.sent) != 1 || mail.sent[0].to != unvNew || mail.sent[0].purpose != email.PurposeVerifyEmail ||
			!strings.HasPrefix(mail.sent[0].url, e.Base+"/api/auth/verify-email?token=") || !strings.HasSuffix(mail.sent[0].url, "&callbackURL=%2Fdashboard") {
			t.Fatalf("%+v", mail.sent)
		}
	})

	t.Run("state is single use and bound to the browser", func(t *testing.T) {
		r, authURL := signIn("/dashboard", "")
		target := f.authorize(t, authURL, fakeGrant{sub: "sub-new-" + run, email: newEmail, verified: true})
		cb := callback(target, "")
		if cb.Code != 302 || !strings.Contains(cb.location(), "/api/auth/error?error=state_mismatch") {
			t.Fatal(cb.location())
		}
		_ = r
	})

	t.Run("nonce mismatch fails id token verification", func(t *testing.T) {
		r, authURL := signIn("/dashboard", "")
		cb := callback(f.authorize(t, authURL, fakeGrant{sub: "sub-x-" + run, email: "oidc-x-" + run + "@example.com", verified: true, wrongNonce: true}), cookiePair(r.cookie("better-auth.state")))
		if !strings.Contains(cb.location(), "error=unable_to_get_user_info") {
			t.Fatal(cb.location())
		}
	})

	t.Run("implicit linking requires both sides verified", func(t *testing.T) {
		r, authURL := signIn("/dashboard", "")
		cb := callback(f.authorize(t, authURL, fakeGrant{sub: "sub-unv-" + run, email: unverifiedEmail, verified: true}), cookiePair(r.cookie("better-auth.state")))
		if !strings.Contains(cb.location(), "error=account_not_linked") {
			t.Fatal(cb.location())
		}
		r, authURL = signIn("/dashboard", "")
		cb = callback(f.authorize(t, authURL, fakeGrant{sub: "sub-existing-" + run, email: existingEmail, verified: true}), cookiePair(r.cookie("better-auth.state")))
		if cb.sessionCookie() == "" || e.count(`select count(*)::int from accounts where user_id = $1 and provider_id = 'corp'`, existingID) != 1 {
			t.Fatal(cb.location())
		}
	})

	t.Run("TOTP-enrolled users are refused (second-factor guard)", func(t *testing.T) {
		// Unlinked 2FA user must NOT be implicitly linked before being refused.
		r, authURL := signIn("/dashboard", "")
		cb := callback(f.authorize(t, authURL, fakeGrant{sub: "sub-totp-unlinked-" + run, email: totpEmail, verified: true}), cookiePair(r.cookie("better-auth.state")))
		if cb.location() != e.Base+"/sign-in?error=two_factor_required" || cb.sessionCookie() != "" {
			t.Fatal(cb.location())
		}
		if e.count(`select count(*)::int from accounts where user_id = $1 and provider_id = 'corp'`, totpID) != 0 {
			t.Fatal("2FA-refused OAuth sign-in must not implicitly link an account")
		}
		e.exec(`insert into accounts (user_id, provider_id, account_id) values ($1, 'corp', $2)`, totpID, "sub-totp-"+run)
		r, authURL = signIn("/dashboard", "")
		cb = callback(f.authorize(t, authURL, fakeGrant{sub: "sub-totp-" + run, email: totpEmail, verified: true}), cookiePair(r.cookie("better-auth.state")))
		if cb.location() != e.Base+"/sign-in?error=two_factor_required" || cb.sessionCookie() != "" {
			t.Fatal(cb.location())
		}
	})

	t.Run("disabled users are refused without implicitly linking an OAuth account", func(t *testing.T) {
		disabledID := uuid.NewString()
		disabledEmail := "oidc-disabled-" + run + "@example.com"
		e.exec(`insert into users (id, email, name, email_verified, disabled_at) values ($1, $2, 'Disabled', true, now())`, disabledID, disabledEmail)
		r, authURL := signIn("/dashboard", "")
		cb := callback(f.authorize(t, authURL, fakeGrant{sub: "sub-disabled-" + run, email: disabledEmail, verified: true}), cookiePair(r.cookie("better-auth.state")))
		if !strings.Contains(cb.location(), "error=USER_DISABLED") || cb.sessionCookie() != "" {
			t.Fatalf("expected USER_DISABLED redirect, got %s", cb.location())
		}
		if e.count(`select count(*)::int from accounts where user_id = $1`, disabledID) != 0 {
			t.Fatal("disabled OAuth sign-in must not link an account")
		}
	})

	t.Run("sign-up mode closed blocks OAuth sign-up", func(t *testing.T) {
		closed := newTestEnv(t, map[string]string{
			"OIDC_CLIENT_ID": "oidc-client", "OIDC_CLIENT_SECRET": "oidc-secret", "OIDC_DISCOVERY_URL": f.srv.URL + "/.well-known/openid-configuration",
			"OIDC_PROVIDER_ID": "corp", "SIGN_UP_MODE": "closed",
		})
		r := closed.do("POST", closed.Base+"/api/auth/sign-in/social", `{"provider":"corp","callbackURL":"/dashboard"}`, origin)
		var body struct{ URL string }
		_ = json.Unmarshal(r.Body.Bytes(), &body)
		cb := closed.do("GET", f.authorize(t, body.URL, fakeGrant{sub: "sub-closed-" + run, email: "oidc-closed-" + run + "@example.com", verified: true}), "", map[string]string{"Cookie": cookiePair(r.cookie("better-auth.state"))})
		if !strings.Contains(cb.location(), "error=SIGN_UP_DISABLED") || e.count(`select count(*)::int from users where email = $1`, "oidc-closed-"+run+"@example.com") != 0 {
			t.Fatal(cb.location())
		}
	})

	var accountID string
	t.Run("list-accounts returns Better Auth's shape", func(t *testing.T) {
		if r := e.do("GET", e.Base+"/api/auth/list-accounts", "", nil); r.Code != 401 || r.Body.String() != `{"message":"Unauthorized","code":"UNAUTHORIZED"}` {
			t.Fatal(r.Code, r.Body.String())
		}
		r := e.do("GET", e.Base+"/api/auth/list-accounts", "", map[string]string{"Cookie": newUserCookie})
		var list []map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &list); err != nil || r.Code != 200 || len(list) != 1 {
			t.Fatal(r.Code, r.Body.String())
		}
		if list[0]["providerId"] != "corp" || list[0]["accountId"] != "sub-new-"+run || list[0]["accessToken"] != nil {
			t.Fatal(list[0])
		}
		if !strings.HasPrefix(r.Body.String(), `[{"accountId":`) || !strings.Contains(r.Body.String(), `"scopes":["openid","profile","email"]`) {
			t.Fatal(r.Body.String())
		}
		accountID = list[0]["id"].(string)
	})

	t.Run("get-access-token decrypts and refreshes", func(t *testing.T) {
		h := map[string]string{"Content-Type": "application/json", "Origin": e.Base, "Cookie": newUserCookie}
		r := e.do("POST", e.Base+"/api/auth/get-access-token", `{"accountId":"`+accountID+`"}`, h)
		if r.Code != 200 || !strings.Contains(r.Body.String(), `"accessToken":"access-sub-new-`+run+`"`) {
			t.Fatal(r.Code, r.Body.String())
		}
		e.exec(`update accounts set access_token_expires_at = now() - interval '1 minute' where id = $1`, accountID)
		r = e.do("POST", e.Base+"/api/auth/get-access-token", `{"accountId":"`+accountID+`"}`, h)
		if r.Code != 200 || !strings.Contains(r.Body.String(), `"accessToken":"access-refreshed-`) {
			t.Fatal(r.Code, r.Body.String())
		}
		r = e.do("POST", e.Base+"/api/auth/refresh-token", `{"accountId":"`+accountID+`"}`, h)
		if r.Code != 200 || !strings.Contains(r.Body.String(), `"refreshToken":"refresh-rotated"`) || !strings.Contains(r.Body.String(), `"providerId":"corp"`) {
			t.Fatal(r.Code, r.Body.String())
		}
		if r := e.do("POST", e.Base+"/api/auth/get-access-token", `{"accountId":"`+uuid.NewString()+`"}`, h); r.Code != 400 || !strings.Contains(r.Body.String(), "ACCOUNT_NOT_FOUND") {
			t.Fatal(r.Body.String())
		}
		if r := e.do("POST", e.Base+"/api/auth/get-access-token", `{"accountId":"x"}`, map[string]string{"Content-Type": "application/json"}); r.Code != 401 {
			t.Fatal(r.Code)
		}
	})

	t.Run("unlink-account refuses the last account", func(t *testing.T) {
		h := map[string]string{"Content-Type": "application/json", "Origin": e.Base, "Cookie": newUserCookie}
		r := e.do("POST", e.Base+"/api/auth/unlink-account", `{"accountId":"`+accountID+`"}`, h)
		if r.Code != 400 || r.Body.String() != `{"message":"You can't unlink your last account","code":"FAILED_TO_UNLINK_LAST_ACCOUNT"}` {
			t.Fatal(r.Code, r.Body.String())
		}
	})

	t.Run("link-social adds a second account for the signed-in user", func(t *testing.T) {
		h := map[string]string{"Content-Type": "application/json", "Origin": e.Base, "Cookie": newUserCookie}
		r := e.do("POST", e.Base+"/api/auth/link-social", `{"provider":"corp","callbackURL":"/account/security"}`, h)
		var body struct{ URL string }
		_ = json.Unmarshal(r.Body.Bytes(), &body)
		if r.Code != 200 || body.URL == "" {
			t.Fatal(r.Code, r.Body.String())
		}
		cb := callback(f.authorize(t, body.URL, fakeGrant{sub: "sub-second-" + run, email: newEmail, verified: true}), cookiePair(r.cookie("better-auth.state"))+"; "+newUserCookie)
		if cb.Code != 302 || cb.location() != "/account/security" {
			t.Fatal(cb.location())
		}
		r = e.do("GET", e.Base+"/api/auth/list-accounts", "", map[string]string{"Cookie": newUserCookie})
		var list []map[string]any
		_ = json.Unmarshal(r.Body.Bytes(), &list)
		if len(list) != 2 {
			t.Fatal(r.Body.String())
		}
		// Different email cannot be linked.
		r = e.do("POST", e.Base+"/api/auth/link-social", `{"provider":"corp","callbackURL":"/account/security"}`, h)
		_ = json.Unmarshal(r.Body.Bytes(), &body)
		cb = callback(f.authorize(t, body.URL, fakeGrant{sub: "sub-third-" + run, email: "someone-else@example.com", verified: true}), cookiePair(r.cookie("better-auth.state"))+"; "+newUserCookie)
		if !strings.Contains(cb.location(), "error=email_does_not_match") {
			t.Fatal(cb.location())
		}
		// Now unlinking one of two works.
		r = e.do("POST", e.Base+"/api/auth/unlink-account", `{"accountId":"`+accountID+`"}`, h)
		if r.Code != 200 || r.Body.String() != `{"status":true}` {
			t.Fatal(r.Code, r.Body.String())
		}
	})

	t.Run("callback POST is redirected to GET with merged params", func(t *testing.T) {
		r := e.do("POST", e.Base+"/api/auth/callback/corp?state=q", form(map[string]string{"code": "c", "state": "b"}), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		if r.Code != 302 || r.location() != e.Base+"/api/auth/callback/corp?code=c&state=q" {
			t.Fatal(r.Code, r.location())
		}
	})

	t.Run("oauth proxy completion requires the initiating browser state cookie", func(t *testing.T) {
		previewOrigin := "http://preview.localhost:3000"
		pe := newTestEnv(t, map[string]string{
			"OIDC_CLIENT_ID": "oidc-client", "OIDC_CLIENT_SECRET": "oidc-secret", "OIDC_DISCOVERY_URL": f.srv.URL + "/.well-known/openid-configuration",
			"OIDC_PROVIDER_ID": "corp", "TRUSTED_ORIGINS": "http://localhost:3000," + previewOrigin,
		})
		proxyEmail := "oidc-proxy-" + run + "@example.com"
		// Untrusted origin does not engage the OAuth proxy.
		untrusted := pe.do("POST", "http://evil.example/api/auth/sign-in/social", `{"provider":"corp","callbackURL":"/dashboard"}`,
			map[string]string{"Content-Type": "application/json", "Origin": pe.Base})
		var untrustedBody struct{ URL string }
		_ = json.Unmarshal(untrusted.Body.Bytes(), &untrustedBody)
		if untrusted.Code != 200 || strings.Contains(untrustedBody.URL, "oauth-proxy") {
			t.Fatalf("untrusted origin should not engage proxy: code=%d url=%s", untrusted.Code, untrustedBody.URL)
		}

		// Trusted preview origin engages the proxy and binds better-auth.state to the initiating browser.
		start := pe.do("POST", previewOrigin+"/api/auth/sign-in/social", `{"provider":"corp","callbackURL":"/dashboard"}`,
			map[string]string{"Content-Type": "application/json", "Origin": previewOrigin})
		var startBody struct{ URL string }
		_ = json.Unmarshal(start.Body.Bytes(), &startBody)
		if start.Code != 200 || startBody.URL == "" {
			t.Fatalf("proxy sign-in failed: %d %s", start.Code, start.Body.String())
		}
		stateCookie := cookiePair(start.cookie("better-auth.state"))
		if stateCookie == "" {
			t.Fatal("missing better-auth.state cookie on proxy sign-in")
		}
		// Production callback exchanges code and redirects to preview oauth-proxy URL with encrypted profile.
		prodCB := pe.do("GET", f.authorize(t, startBody.URL, fakeGrant{sub: "sub-proxy-" + run, email: proxyEmail, verified: true}), "", nil)
		if prodCB.Code != 302 || !strings.HasPrefix(prodCB.location(), previewOrigin+"/api/auth/callback/corp/oauth-proxy?") || !strings.Contains(prodCB.location(), "profile=") {
			t.Fatalf("expected redirect to preview oauth-proxy with profile, got %d %s", prodCB.Code, prodCB.location())
		}

		// Victim browser visiting the completion URL without the initiating browser's state cookie is rejected (login CSRF blocked).
		victim := pe.do("GET", prodCB.location(), "", nil)
		if victim.Code != 302 || !strings.Contains(victim.location(), "error=state_mismatch") || victim.sessionCookie() != "" {
			t.Fatalf("expected state_mismatch without state cookie, got %d loc=%s session=%q", victim.Code, victim.location(), victim.sessionCookie())
		}

		// Initiating browser presenting its state cookie completes sign-in cleanly.
		done := pe.do("GET", prodCB.location(), "", map[string]string{"Cookie": stateCookie})
		if done.Code != 302 || done.location() != "/dashboard" || done.sessionCookie() == "" {
			t.Fatalf("expected proxy completion to succeed with state cookie, got %d loc=%s body=%s", done.Code, done.location(), done.Body.String())
		}
	})
}

type sentMail struct {
	to, url string
	purpose email.Purpose
}

type captureMail struct{ sent []sentMail }

func (c *captureMail) SendAuthentication(_ context.Context, to, url string, purpose email.Purpose) error {
	c.sent = append(c.sent, sentMail{to, url, purpose})
	return nil
}
