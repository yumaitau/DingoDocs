package authcore_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/app/authcore"
	"dingodocs/internal/app/authfederation"
	"dingodocs/internal/app/platform"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/server"
)

func newMultiDomainHarness(t *testing.T, env map[string]string) (*harness, func(http.Handler)) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	written := &writtenRows{}
	poolCfg.ConnConfig.Tracer = written
	pool, err := pgxpool.NewWithConfig(context.Background(), poolCfg)
	if err != nil {
		t.Fatal(err)
	}
	mail := &captureEmail{sent: map[string]string{}}
	buildHandler := func(overrideEnv map[string]string) (*app.Deps, http.Handler) {
		vars := map[string]string{
			"BETTER_AUTH_URL":            base,
			"TRUSTED_ORIGINS":            base,
			"BETTER_AUTH_SECRET":         "batch-c-secret-a-0123456789abcdef",
			"REQUIRE_EMAIL_VERIFICATION": "false",
			"NODE_ENV":                   "test",
		}
		for k, v := range env {
			vars[k] = v
		}
		for k, v := range overrideEnv {
			if v == "" {
				delete(vars, k)
			} else {
				vars[k] = v
			}
		}
		cfg, err := config.FromEnv(func(k string) string { return vars[k] })
		if err != nil {
			t.Fatal(err)
		}
		deps := server.NewDeps(context.Background(), cfg, db.New(pool))
		deps.Email = mail
		h, err := server.New(deps, []server.Domain{
			{Name: "authfederation", Register: authfederation.Register},
			{Name: "authcore", Register: func(r app.Router, d *app.Deps) error {
				if err := authcore.Register(r, d); err != nil {
					return err
				}
				authcore.SetPasswordCheckForTests(r, d, func(context.Context, string) (bool, error) { return false, nil })
				return nil
			}},
			{Name: "platform", Register: platform.Register},
		})
		if err != nil {
			t.Fatal(err)
		}
		return deps, h
	}
	deps, h := buildHandler(nil)
	var curHandler http.Handler = h
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		curHandler.ServeHTTP(w, r)
	})
	srv.Start()
	hs := &harness{t: t, srv: srv, deps: deps, pool: pool, mail: mail, base: base, started: time.Now().Add(-time.Second), written: written}
	t.Cleanup(func() {
		srv.Close()
		authcore.WaitAdminNotificationsForTests(hs.deps)
		hs.cleanup()
		pool.Close()
	})
	return hs, func(next http.Handler) { curHandler = next }
}

func TestBatchC_Point8_SessionLimitsExposureDontRememberBackgroundAndAdopt(t *testing.T) {
	h, _ := newMultiDomainHarness(t, map[string]string{
		"SESSION_IDLE_MINUTES":   "15",
		"SESSION_ABSOLUTE_HOURS": "12",
	})
	ctx := context.Background()

	ownerEmail := unique("c8owner")
	ownerID := h.createUser(ownerEmail, pw, true, false)
	orgID := h.createOrg("Batch C Org 8")
	h.addMember(orgID, ownerID, "organisation_owner")

	// Sign in with rememberMe=false -> server expires_at must be ~15m (NOT 24h!) and cookie omits Max-Age.
	c := h.client()
	r := c.do("POST", "/api/auth/sign-in/email", map[string]any{
		"email": ownerEmail, "password": pw, "rememberMe": false,
	}, ip(81))
	if r.status != 200 {
		t.Fatalf("sign-in: %d %s", r.status, r.raw)
	}
	var expiresAt, absExpiresAt time.Time
	var authMethod *string
	if err := h.pool.QueryRow(ctx, `select expires_at, absolute_expires_at, auth_method from sessions where user_id = $1 order by created_at desc limit 1`, ownerID).Scan(&expiresAt, &absExpiresAt, &authMethod); err != nil {
		t.Fatal(err)
	}
	if rem := time.Until(expiresAt); rem > 16*time.Minute || rem < 14*time.Minute {
		t.Fatalf("dontRemember expires_at remaining = %v, want ~15m (not 24h)", rem)
	}
	if rem := time.Until(absExpiresAt); rem > 12*time.Hour+time.Minute || rem < 11*time.Hour+55*time.Minute {
		t.Fatalf("absolute_expires_at remaining = %v, want ~12h", rem)
	}
	if authMethod == nil || *authMethod != "password" {
		t.Fatalf("auth_method = %v, want password", authMethod)
	}
	for _, sc := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, "better-auth.session_token=") && strings.Contains(sc, "Max-Age=") {
			t.Fatalf("rememberMe=false session cookie must omit Max-Age: %q", sc)
		}
	}

	// GET /api/app/session and GET /api/app/authcore/account-security expose sessionLimits.
	sr := c.do("GET", "/api/app/session", nil, ip(82))
	if sr.status != 200 {
		t.Fatalf("/api/app/session: %d %s", sr.status, sr.raw)
	}
	limits, _ := sr.body["sessionLimits"].(map[string]any)
	if limits == nil || int(limits["idleSeconds"].(float64)) != 900 || int(limits["absoluteSeconds"].(float64)) != 43200 || limits["source"] != "configured" {
		t.Fatalf("sessionLimits = %+v, want 900/43200/configured", limits)
	}
	// The remaining time comes as durations, whatever the browser's clock says.
	sess, _ := sr.body["session"].(map[string]any)
	if in, _ := sess["expiresInSeconds"].(float64); in < 14*60 || in > 15*60 {
		t.Fatalf("expiresInSeconds = %v, want ~900", sess["expiresInSeconds"])
	}
	if in, _ := sess["absoluteExpiresInSeconds"].(float64); in < 43200-5*60 || in > 43200 {
		t.Fatalf("absoluteExpiresInSeconds = %v, want ~43200", sess["absoluteExpiresInSeconds"])
	}
	asr := c.do("GET", "/api/app/authcore/account-security", nil, ip(83))
	if asr.status != 200 {
		t.Fatalf("account-security: %d %s", asr.status, asr.raw)
	}
	asLimits, _ := asr.body["sessionLimits"].(map[string]any)
	if asLimits == nil || int(asLimits["idleSeconds"].(float64)) != 900 {
		t.Fatalf("account-security sessionLimits = %+v", asLimits)
	}

	// Background poll header suppresses sliding refresh even past scaled updateAge (3m).
	if _, err := h.pool.Exec(ctx, `update sessions set expires_at = now() + interval '10 minutes' where user_id = $1`, ownerID); err != nil {
		t.Fatal(err)
	}
	var beforePoll time.Time
	_ = h.pool.QueryRow(ctx, `select expires_at from sessions where user_id = $1`, ownerID).Scan(&beforePoll)
	bgHeaders := ip(84)
	bgHeaders["X-DingoDocs-Background"] = "1"
	if bgResp := c.do("GET", "/api/app/session", nil, bgHeaders); bgResp.status != 200 {
		t.Fatalf("background poll status = %d", bgResp.status)
	}
	var afterPoll time.Time
	_ = h.pool.QueryRow(ctx, `select expires_at from sessions where user_id = $1`, ownerID).Scan(&afterPoll)
	if !afterPoll.Equal(beforePoll) {
		t.Fatalf("background poll extended expires_at from %v to %v", beforePoll, afterPoll)
	}

	// Normal human request DOES slide dontRemember session to ~15m from now.
	if r := c.do("GET", "/api/app/session", nil, ip(85)); r.status != 200 {
		t.Fatalf("human session get: %d", r.status)
	}
	var afterHuman time.Time
	_ = h.pool.QueryRow(ctx, `select expires_at from sessions where user_id = $1`, ownerID).Scan(&afterHuman)
	if time.Until(afterHuman) < 14*time.Minute {
		t.Fatalf("human request did not slide expires_at: %v", afterHuman)
	}

	// GET /api/app/platform/settings exposes sessionPolicy (with envOverride=true here).
	setResp := c.do("GET", "/api/app/platform/settings", nil, ip(86))
	if setResp.status != 200 {
		t.Fatalf("settings: %d %s", setResp.status, setResp.raw)
	}
	sp, _ := setResp.body["sessionPolicy"].(map[string]any)
	if sp == nil || sp["envOverride"] != true || sp["canAdoptDefaults"] != false {
		t.Fatalf("sessionPolicy with envOverride = %+v", sp)
	}

	// Test adopting defaults when DB has legacy_preserved and no env override.
	var prevIdle, prevAbs int
	var prevSource string
	_ = h.pool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&prevIdle, &prevAbs, &prevSource)
	t.Cleanup(func() {
		if prevIdle > 0 && prevAbs > 0 && prevSource != "" {
			_, _ = h.pool.Exec(context.Background(), `update installation_settings set session_idle_seconds = $1, session_absolute_seconds = $2, session_limits_source = $3 where id = true`, prevIdle, prevAbs, prevSource)
		}
	})
	_, _ = h.pool.Exec(ctx, `update installation_settings set session_idle_seconds = 28800, session_absolute_seconds = 43200, session_limits_source = 'legacy_preserved' where id = true`)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, ownerID)
	h.deps.Sessions.SetLimits(8*time.Hour, 12*time.Hour, session.SourceLegacy, false)

	setLegacy := c.do("GET", "/api/app/platform/settings", nil, ip(87))
	spLegacy, _ := setLegacy.body["sessionPolicy"].(map[string]any)
	if spLegacy == nil || spLegacy["source"] != "legacy_preserved" || spLegacy["canAdoptDefaults"] != true {
		t.Fatalf("expected legacy_preserved with canAdoptDefaults=true, got %+v", spLegacy)
	}
	adopt := c.do("POST", "/api/app/platform/adopt-default-session-limits", map[string]any{}, ip(88))
	if adopt.status != 200 {
		t.Fatalf("adopt-default-session-limits: %d %s", adopt.status, adopt.raw)
	}
	var newIdle, newAbs int
	var newSource string
	if err := h.pool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&newIdle, &newAbs, &newSource); err != nil {
		t.Fatal(err)
	}
	if newIdle != 900 || newAbs != 43200 || newSource != "configured" {
		t.Fatalf("adopted installation_settings = (%d, %d, %q), want (900, 43200, configured)", newIdle, newAbs, newSource)
	}
	var auditCount int
	_ = h.pool.QueryRow(ctx, `select count(*) from audit_events where action = 'installation.session_limits.updated' and actor_id = $1`, ownerID).Scan(&auditCount)
	if auditCount < 1 {
		t.Fatal("expected installation.session_limits.updated audit event")
	}
}

func TestBatchC_Point9_MFAPasskeyAndTrustedIdPPolicies(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	ctx := context.Background()

	orgA := h.createOrg("MFA Org A")
	orgB := h.createOrg("MFA Org B")
	userEmail := unique("c9user")
	userID := h.createUser(userEmail, pw, true, false)
	adminEmail := unique("c9admin")
	adminID := h.createUser(adminEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)
	h.addMember(orgA, userID, "consultant")
	h.addMember(orgB, userID, "consultant")
	h.addMember(orgA, adminID, "organisation_owner")

	setPolicy := func(orgID string, policy map[string]any) {
		raw, _ := json.Marshal(policy)
		if _, err := h.pool.Exec(ctx, `update organisations set security_policy = $2 where id = $1`, orgID, raw); err != nil {
			t.Fatal(err)
		}
	}
	setPolicy(orgA, map[string]any{
		"mfaMode":            "all_users_required",
		"mfaGracePeriodDays": 0,
		"sso": map[string]any{
			"protocol":       "saml",
			"issuer":         "https://idp-a.example/saml",
			"idpEnforcesMfa": true,
		},
	})
	setPolicy(orgB, map[string]any{
		"mfaMode":            "all_users_required",
		"mfaGracePeriodDays": 0,
		"sso": map[string]any{
			"protocol":       "saml",
			"issuer":         "https://idp-b.example/saml",
			"idpEnforcesMfa": true,
		},
	})

	// Link a SAML account for Org A on the user, then sign in with PASSWORD.
	// Linked accounts alone must NEVER bypass MFA required!
	if _, err := h.pool.Exec(ctx, `insert into accounts (user_id, provider_id, account_id) values ($1, $2, 'saml-sub-1')`, userID, "saml:"+orgA); err != nil {
		t.Fatal(err)
	}
	pwClient := h.signIn(userEmail, pw, ip(90))
	setOrgCookie := func(c *client, orgID string) {
		u, _ := url.Parse(h.base)
		c.http.Jar.SetCookies(u, []*http.Cookie{{Name: authz.ActiveOrganisationCookie, Value: orgID, Path: "/"}})
	}
	setOrgCookie(pwClient, orgA)

	// 1. Password sign-in despite linked SAML account -> BLOCKED (mfa.blocked=true, team endpoint 403 mfa_required).
	sr := pwClient.do("GET", "/api/app/session", nil, ip(91))
	mfaMap := sr.body["mfa"].(map[string]any)
	if mfaMap["blocked"] != true || mfaMap["satisfied"] != false {
		t.Fatalf("password login with linked SAML account must be MFA blocked, got %+v", mfaMap)
	}
	if tr := pwClient.do("GET", "/api/app/platform/team", nil, ip(92)); tr.status != 403 {
		t.Fatalf("expected 403 mfa_required for password session, got %d %s", tr.status, tr.raw)
	}

	// 2. SAML session for Org A satisfies Org A when idpEnforcesMfa=true.
	samlSess, err := h.deps.Services.AuthSessions().CreateSession(ctx, httptest.NewRequest("POST", "/api/auth/sso/saml/org-a/acs", nil), app.AuthSessionCreate{
		UserID:         userID,
		Path:           "/sso/saml/:orgSlug/acs",
		TrustsIdPMFA:   func(context.Context) (bool, error) { return true, nil },
		AuthMethod:     "saml",
		AuthProviderID: "saml:" + orgA,
		AuthIssuer:     "https://idp-a.example/saml",
	})
	if err != nil {
		t.Fatalf("create SAML session: %v", err)
	}
	samlClient := h.client()
	u, _ := url.Parse(h.base)
	samlClient.http.Jar.SetCookies(u, []*http.Cookie{
		{Name: h.deps.Sessions.Names.SessionToken, Value: session.SignCookieValue(samlSess.Token, h.deps.Config.AuthSecret), Path: "/"},
		{Name: authz.ActiveOrganisationCookie, Value: orgA, Path: "/"},
	})
	sr = samlClient.do("GET", "/api/app/session", nil, ip(93))
	mfaMap = sr.body["mfa"].(map[string]any)
	if mfaMap["satisfied"] != true || mfaMap["blocked"] != false {
		t.Fatalf("trusted SAML session must satisfy Org A MFA, got %+v", mfaMap)
	}
	if tr := samlClient.do("GET", "/api/app/platform/team", nil, ip(94)); tr.status != 200 {
		t.Fatalf("expected 200 for trusted SAML session on Org A, got %d %s", tr.status, tr.raw)
	}

	// 3. Cross-tenant isolation: SAME SAML session switched to Org B -> REFUSED (Org A IdP does not satisfy Org B).
	setOrgCookie(samlClient, orgB)
	if tr := samlClient.do("GET", "/api/app/platform/team", nil, ip(95)); tr.status != 403 {
		t.Fatalf("Org A SAML session must NOT satisfy Org B MFA, got %d %s", tr.status, tr.raw)
	}

	// 4. Live evaluation: turning off idpEnforcesMfa on Org A immediately refuses the SAME SAML session!
	setOrgCookie(samlClient, orgA)
	setPolicy(orgA, map[string]any{
		"mfaMode":            "all_users_required",
		"mfaGracePeriodDays": 0,
		"sso": map[string]any{
			"protocol":       "saml",
			"issuer":         "https://idp-a.example/saml",
			"idpEnforcesMfa": false,
		},
	})
	if tr := samlClient.do("GET", "/api/app/platform/team", nil, ip(96)); tr.status != 403 {
		t.Fatalf("turning off idpEnforcesMfa must refuse existing SAML session immediately, got %d %s", tr.status, tr.raw)
	}

	// 5. OIDC session with matching normalised issuer + clientId satisfies Org A when configured.
	setPolicy(orgA, map[string]any{
		"mfaMode":            "all_users_required",
		"mfaGracePeriodDays": 0,
		"sso": map[string]any{
			"protocol":       "oidc",
			"issuer":         "https://Login.Example.com/tenant/v2.0/",
			"clientId":       "oidc-client-1",
			"idpEnforcesMfa": true,
			// Saved since the option takes effect for OIDC.
			authz.OIDCMFAConfirmedKey: true,
		},
	})
	oidcSess, err := h.deps.Services.AuthSessions().CreateSession(ctx, httptest.NewRequest("GET", "/api/auth/callback/oidc", nil), app.AuthSessionCreate{
		UserID:         userID,
		Path:           "/callback/:id",
		AuthMethod:     "oidc",
		AuthProviderID: "oidc",
		AuthIssuer:     "https://login.example.com/tenant/v2.0",
		AuthClientID:   "oidc-client-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	oidcClient := h.client()
	oidcClient.http.Jar.SetCookies(u, []*http.Cookie{
		{Name: h.deps.Sessions.Names.SessionToken, Value: session.SignCookieValue(oidcSess.Token, h.deps.Config.AuthSecret), Path: "/"},
		{Name: authz.ActiveOrganisationCookie, Value: orgA, Path: "/"},
	})
	if tr := oidcClient.do("GET", "/api/app/platform/team", nil, ip(97)); tr.status != 200 {
		t.Fatalf("expected 200 for trusted OIDC session, got %d %s", tr.status, tr.raw)
	}

	// 6. Impersonation NEVER inherits IdP trust.
	adminClient := h.signIn(adminEmail, pw, ip(98))
	// Give admin a passkey so admin themselves is not MFA-blocked.
	if _, err := h.pool.Exec(ctx, `insert into passkeys (user_id, name, public_key, credential_id, counter) values ($1, 'Admin Key', 'pk', $2, 0)`, adminID, "cred-admin-"+unique("pk")); err != nil {
		t.Fatal(err)
	}
	impResp := adminClient.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": userID}, ip(99))
	if impResp.status != 200 {
		t.Fatalf("impersonate: %d %s", impResp.status, impResp.raw)
	}
	var impMethod *string
	_ = h.pool.QueryRow(ctx, `select auth_method from sessions where user_id = $1 and impersonated_by = $2 order by created_at desc limit 1`, userID, adminID).Scan(&impMethod)
	if impMethod == nil || *impMethod != "impersonation" {
		t.Fatalf("impersonation auth_method = %v, want impersonation", impMethod)
	}
	setOrgCookie(adminClient, orgA)
	if tr := adminClient.do("GET", "/api/app/platform/team", nil, ip(100)); tr.status != 403 {
		t.Fatalf("impersonating user without passkey/TOTP must NOT inherit IdP MFA trust, got %d %s", tr.status, tr.raw)
	}

	// 7. A registered passkey alone does NOT allow a password session to bypass MFA enforcement;
	// live passkey session provenance is required.
	if _, err := h.pool.Exec(ctx, `insert into passkeys (user_id, name, public_key, credential_id, counter) values ($1, 'Work YubiKey', 'pk-bytes', $2, 0)`, userID, "cred-user-"+unique("pk")); err != nil {
		t.Fatal(err)
	}
	setOrgCookie(pwClient, orgA)
	sr = pwClient.do("GET", "/api/app/session", nil, ip(101))
	mfaMap = sr.body["mfa"].(map[string]any)
	if mfaMap["satisfied"] != false || mfaMap["blocked"] != true {
		t.Fatalf("password session with registered passkey must STILL be MFA blocked, got %+v", mfaMap)
	}
	if tr := pwClient.do("GET", "/api/app/platform/team", nil, ip(102)); tr.status != 403 {
		t.Fatalf("expected 403 mfa_required for password session with enrolled passkey, got %d %s", tr.status, tr.raw)
	}
}

// buildTestWebAuthnKeypair creates an ES256 WebAuthn authenticator keypair and
// helpers that produce real WebAuthn attestation and assertion payloads accepted
// by go-webauthn's protocol verifier.
type testPasskeyAuthenticator struct {
	priv   *ecdsa.PrivateKey
	credID []byte
	rpID   string
	origin string
	count  uint32
	noUV   bool // the authenticator doesn't verify the user (no PIN, no biometrics)
}

func (a *testPasskeyAuthenticator) flags(f byte) byte {
	if a.noUV {
		return f &^ 0x04
	}
	return f
}

func newTestPasskeyAuthenticator(t *testing.T, baseURL string) *testPasskeyAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 16)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	return &testPasskeyAuthenticator{
		priv:   priv,
		credID: credID,
		rpID:   u.Hostname(),
		origin: u.Scheme + "://" + u.Host,
	}
}

func (a *testPasskeyAuthenticator) cosePublicKey() []byte {
	x := a.priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := a.priv.PublicKey.Y.FillBytes(make([]byte, 32))
	// Canonical CBOR map {1: 2, 3: -7, -1: 1, -2: bstr(32), -3: bstr(32)}
	var buf bytes.Buffer
	buf.Write([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20})
	buf.Write(x)
	buf.Write([]byte{0x22, 0x58, 0x20})
	buf.Write(y)
	return buf.Bytes()
}

func (a *testPasskeyAuthenticator) registrationResponse(challenge string) map[string]any {
	a.count++
	rpHash := sha256.Sum256([]byte(a.rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(a.flags(0x45)) // UP | UV | AT
	_ = binary.Write(&authData, binary.BigEndian, a.count)
	authData.Write(make([]byte, 16)) // zero AAGUID
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(a.credID)))
	authData.Write(a.credID)
	authData.Write(a.cosePublicKey())
	adBytes := authData.Bytes()

	// CBOR map {"fmt": "none", "attStmt": {}, "authData": bstr(adBytes)}
	var attObj bytes.Buffer
	attObj.WriteByte(0xa3)
	attObj.Write([]byte{0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e'})
	attObj.Write([]byte{0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0})
	attObj.Write([]byte{0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a'})
	if len(adBytes) < 256 {
		attObj.Write([]byte{0x58, byte(len(adBytes))})
	} else {
		attObj.WriteByte(0x59)
		_ = binary.Write(&attObj, binary.BigEndian, uint16(len(adBytes)))
	}
	attObj.Write(adBytes)

	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   challenge,
		"origin":      a.origin,
		"crossOrigin": false,
	})
	credIDB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	return map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj.Bytes()),
			"transports":        []string{"internal"},
		},
	}
}

func (a *testPasskeyAuthenticator) authenticationResponse(t *testing.T, challenge string) map[string]any {
	t.Helper()
	a.count++
	rpHash := sha256.Sum256([]byte(a.rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(a.flags(0x05)) // UP | UV
	_ = binary.Write(&authData, binary.BigEndian, a.count)
	adBytes := authData.Bytes()

	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      a.origin,
		"crossOrigin": false,
	})
	cdHash := sha256.Sum256(clientData)
	signedPayload := append(append([]byte{}, adBytes...), cdHash[:]...)
	digest := sha256.Sum256(signedPayload)
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	credIDB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	return map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(adBytes),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	}
}

func TestBatchC_Point9_PasskeyLiveProvenanceAndRegistrationUpgrade(t *testing.T) {
	h, _ := newMultiDomainHarness(t, map[string]string{
		"SESSION_IDLE_MINUTES":   "15",
		"SESSION_ABSOLUTE_HOURS": "12",
	})
	ctx := context.Background()

	orgID := h.createOrg("Passkey MFA Org")
	userEmail := unique("pkuser")
	userID := h.createUser(userEmail, pw, true, false)
	h.addMember(orgID, userID, "consultant")
	policyRaw, _ := json.Marshal(map[string]any{
		"mfaMode":            "all_users_required",
		"mfaGracePeriodDays": 0,
	})
	if _, err := h.pool.Exec(ctx, `update organisations set security_policy = $2 where id = $1`, orgID, policyRaw); err != nil {
		t.Fatal(err)
	}

	u, _ := url.Parse(h.base)
	auth := newTestPasskeyAuthenticator(t, h.base)

	// Sign in with password + rememberMe=false so we also verify dontRemember,
	// absolute_expires_at preservation, and IdP provenance clearing on registration.
	regClient := h.client()
	if r := regClient.do("POST", "/api/auth/sign-in/email", map[string]any{
		"email": userEmail, "password": pw, "rememberMe": false,
	}, ip(103)); r.status != 200 {
		t.Fatalf("password sign-in: %d %s", r.status, r.raw)
	}
	regClient.http.Jar.SetCookies(u, []*http.Cookie{{Name: authz.ActiveOrganisationCookie, Value: orgID, Path: "/"}})

	// Snapshot original session token and tighten its absolute_expires_at to +2h
	// while seeding stale IdP provenance columns to verify registration clears them.
	var origTok string
	tightAbs := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	if err := h.pool.QueryRow(ctx, `update sessions
set absolute_expires_at = $2,
    auth_provider_id = 'untrusted-oidc',
    auth_issuer = 'https://untrusted.example',
    auth_client_id = 'untrusted-cid'
where user_id = $1
returning token`, userID, tightAbs).Scan(&origTok); err != nil {
		t.Fatal(err)
	}

	// Initially MFA-blocked on password session.
	if tr := regClient.do("GET", "/api/app/platform/team", nil, ip(104)); tr.status != 403 {
		t.Fatalf("expected 403 mfa_required before passkey enrolment, got %d %s", tr.status, tr.raw)
	}

	// (c) MFA-blocked user enrols their first passkey via WebAuthn verify-registration:
	// session must rotate/upgrade to auth_method='passkey', clear IdP columns, preserve
	// dontRemember and absolute_expires_at, and unblock access immediately!
	optsResp := regClient.do("GET", "/api/auth/passkey/generate-register-options?name=WorkKey", nil, ip(105))
	if optsResp.status != 200 {
		t.Fatalf("generate-register-options: %d %s", optsResp.status, optsResp.raw)
	}
	regChallenge, _ := optsResp.body["challenge"].(string)
	verResp := regClient.do("POST", "/api/auth/passkey/verify-registration", map[string]any{
		"name":     "WorkKey",
		"response": auth.registrationResponse(regChallenge),
	}, ip(106))
	if verResp.status != 200 {
		t.Fatalf("verify-registration: %d %s", verResp.status, verResp.raw)
	}
	// Verify Set-Cookie issued a new session token WITHOUT Max-Age (dontRemember preserved).
	sawSessionSetCookie := false
	for _, sc := range verResp.header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, h.deps.Sessions.Names.SessionToken+"=") {
			sawSessionSetCookie = true
			if strings.Contains(sc, "Max-Age=") {
				t.Fatalf("upgraded dontRemember passkey session cookie must omit Max-Age: %q", sc)
			}
		}
	}
	if !sawSessionSetCookie {
		t.Fatalf("verify-registration must re-issue session cookie, got headers: %v", verResp.header.Values("Set-Cookie"))
	}
	// Old session token must be deleted and new session must have auth_method='passkey'
	// with cleared IdP columns and preserved absolute_expires_at.
	var oldCount int
	_ = h.pool.QueryRow(ctx, `select count(*) from sessions where token = $1`, origTok).Scan(&oldCount)
	if oldCount != 0 {
		t.Fatal("old password session token was not deleted after passkey registration upgrade")
	}
	var newMethod, newProv, newIssuer, newClient *string
	var newAbs time.Time
	if err := h.pool.QueryRow(ctx, `select auth_method, auth_provider_id, auth_issuer, auth_client_id, absolute_expires_at
from sessions where user_id = $1 order by created_at desc limit 1`, userID).
		Scan(&newMethod, &newProv, &newIssuer, &newClient, &newAbs); err != nil {
		t.Fatal(err)
	}
	if newMethod == nil || *newMethod != "passkey" || newProv != nil || newIssuer != nil || newClient != nil {
		t.Fatalf("upgraded session provenance = (%v, %v, %v, %v), want (passkey, nil, nil, nil)", newMethod, newProv, newIssuer, newClient)
	}
	if newAbs.After(tightAbs.Add(time.Second)) {
		t.Fatalf("upgraded session extended absolute_expires_at from %v to %v", tightAbs, newAbs)
	}
	// Immediately unblocked without signing out!
	sr := regClient.do("GET", "/api/app/session", nil, ip(107))
	mfaMap := sr.body["mfa"].(map[string]any)
	if mfaMap["satisfied"] != true || mfaMap["blocked"] != false {
		t.Fatalf("session after passkey registration must be unblocked immediately, got %+v", mfaMap)
	}
	if tr := regClient.do("GET", "/api/app/platform/team", nil, ip(108)); tr.status != 200 {
		t.Fatalf("expected 200 immediately after passkey registration, got %d %s", tr.status, tr.raw)
	}

	// (a) A NEW single-factor password sign-in for the same user (who now has an
	// enrolled passkey) MUST STILL be MFA-blocked!
	pwClient := h.signIn(userEmail, pw, ip(109))
	pwClient.http.Jar.SetCookies(u, []*http.Cookie{{Name: authz.ActiveOrganisationCookie, Value: orgID, Path: "/"}})
	sr = pwClient.do("GET", "/api/app/session", nil, ip(110))
	mfaMap = sr.body["mfa"].(map[string]any)
	if mfaMap["satisfied"] != false || mfaMap["blocked"] != true {
		t.Fatalf("password sign-in with enrolled passkey must stay MFA-blocked, got %+v", mfaMap)
	}
	if tr := pwClient.do("GET", "/api/app/platform/team", nil, ip(111)); tr.status != 403 {
		t.Fatalf("expected 403 mfa_required on password session despite enrolled passkey, got %d %s", tr.status, tr.raw)
	}

	// (b) Signing in with the enrolled passkey via WebAuthn verify-authentication
	// produces auth_method='passkey' and satisfies MFA!
	pkClient := h.client()
	authOpts := pkClient.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, ip(112))
	if authOpts.status != 200 {
		t.Fatalf("generate-authenticate-options: %d %s", authOpts.status, authOpts.raw)
	}
	authChallenge, _ := authOpts.body["challenge"].(string)
	authVer := pkClient.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{
		"response": auth.authenticationResponse(t, authChallenge),
	}, ip(113))
	if authVer.status != 200 {
		t.Fatalf("verify-authentication: %d %s", authVer.status, authVer.raw)
	}
	pkClient.http.Jar.SetCookies(u, []*http.Cookie{{Name: authz.ActiveOrganisationCookie, Value: orgID, Path: "/"}})
	sr = pkClient.do("GET", "/api/app/session", nil, ip(114))
	mfaMap = sr.body["mfa"].(map[string]any)
	if mfaMap["satisfied"] != true || mfaMap["blocked"] != false {
		t.Fatalf("passkey sign-in must satisfy MFA requirement, got %+v", mfaMap)
	}
	if tr := pkClient.do("GET", "/api/app/platform/team", nil, ip(115)); tr.status != 200 {
		t.Fatalf("expected 200 for passkey-authenticated session, got %d %s", tr.status, tr.raw)
	}
}

func TestBatchC_Point10_ZeroLockoutSecretRotationAndReencrypt(t *testing.T) {
	secretA := "test-rotation-key-alpha-" + strings.Repeat("a", 24)
	secretB := "test-rotation-key-bravo-" + strings.Repeat("b", 24)

	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	h, swapHandler := newMultiDomainHarness(t, map[string]string{
		"BETTER_AUTH_SECRET": secretA,
	})
	ctx := context.Background()

	// Helper to rebuild server with new secret config (simulating restart).
	restartWith := func(primary, previous string) {
		vars := map[string]string{
			"BETTER_AUTH_URL":            h.base,
			"TRUSTED_ORIGINS":            h.base,
			"BETTER_AUTH_SECRET":         primary,
			"REQUIRE_EMAIL_VERIFICATION": "false",
			"NODE_ENV":                   "test",
			"GOOGLE_CLIENT_ID":           "test-google-client-id",
			"GOOGLE_CLIENT_SECRET":       "test-google-client-secret",
		}
		if previous != "" {
			vars["BETTER_AUTH_PREVIOUS_SECRET"] = previous
		}
		cfg, err := config.FromEnv(func(k string) string { return vars[k] })
		if err != nil {
			t.Fatal(err)
		}
		deps := server.NewDeps(ctx, cfg, db.New(h.pool))
		deps.Email = h.mail
		next, err := server.New(deps, []server.Domain{
			{Name: "authfederation", Register: authfederation.Register},
			{Name: "authcore", Register: func(r app.Router, d *app.Deps) error {
				if err := authcore.Register(r, d); err != nil {
					return err
				}
				authcore.SetPasswordCheckForTests(r, d, func(context.Context, string) (bool, error) { return false, nil })
				return nil
			}},
			{Name: "platform", Register: platform.Register},
		})
		if err != nil {
			t.Fatal(err)
		}
		h.deps = deps
		swapHandler(next)
	}

	// 1. Under Secret A: create users, enrol TOTP + backup codes, create base32:-prefixed TOTP row,
	// create active session, create encrypted OAuth tokens + legacy plaintext token.
	u1Email := unique("rot1")
	u1ID := h.createUser(u1Email, pw, true, false)
	u2Email := unique("rot2")
	u2ID := h.createUser(u2Email, pw, true, false)
	orgID := h.createOrg("Rotation Org")
	h.addMember(orgID, u1ID, "organisation_owner")
	h.addMember(orgID, u2ID, "consultant")

	c1 := h.signIn(u1Email, pw, ip(110))
	en := c1.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(111))
	if en.status != 200 {
		t.Fatalf("2fa enable: %d %s", en.status, en.raw)
	}
	totpKey := authcore.TOTPSecretFromURI(en.body["totpURI"].(string))
	backupCodesRaw := en.body["backupCodes"].([]any)
	backup1 := backupCodesRaw[0].(string)
	backup2 := backupCodesRaw[1].(string)
	if r := c1.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(totpKey, time.Now())}, ip(112)); r.status != 200 {
		t.Fatalf("2fa verify: %d %s", r.status, r.raw)
	}

	// User 2: has a base32:-prefixed TOTP secret + encrypted backup codes + encrypted OAuth tokens + legacy plaintext token under Secret A.
	rawB32Key := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef0123"))
	encB32Secret := authcore.SymmetricEncryptForTests(secretA, "base32:"+rawB32Key)
	encU2Backups := authcore.SymmetricEncryptForTests(secretA, `["aaaaa-bbbbb","ccccc-ddddd"]`)
	if _, err := h.pool.Exec(ctx, `update users set two_factor_enabled = true where id = $1`, u2ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, true)`, u2ID, encB32Secret, encU2Backups); err != nil {
		t.Fatal(err)
	}
	encAT := authcore.SymmetricEncryptForTests(secretA, "oauth-access-token-secret-a")
	encRT := authcore.SymmetricEncryptForTests(secretA, "oauth-refresh-token-secret-a")
	var oauthAcctID string
	if err := h.pool.QueryRow(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token) values ($1, 'google', $2, $3, $4) returning id::text`,
		u2ID, "sub-"+unique("g"), encAT, encRT).Scan(&oauthAcctID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `insert into accounts (user_id, provider_id, account_id, access_token) values ($1, 'github', $2, 'gho_legacy_plaintext_token')`,
		u2ID, "sub-"+unique("gh")); err != nil {
		t.Fatal(err)
	}

	// Also mint a valid and an expired verify-email JWT under Secret A.
	unverifiedEmail := unique("rotverify")
	_ = h.createUser(unverifiedEmail, pw, false, false)
	validVerifyJWT := authcore.EmailVerificationTokenForTests(secretA, unverifiedEmail)
	expiredVerifyJWT := authcore.ExpiredEmailVerificationTokenForTests(secretA, unverifiedEmail)

	// 2. Restart with BETTER_AUTH_SECRET=B and BETTER_AUTH_PREVIOUS_SECRET=A.
	restartWith(secretB, secretA)

	// 2a. Existing active browser session cookie signed under A still works and is re-signed under B!
	sr := c1.do("GET", "/api/app/session", nil, ip(113))
	if sr.status != 200 {
		t.Fatalf("existing session under [B, A] failed: %d %s", sr.status, sr.raw)
	}
	// Verify cookie was upgraded to B by checking Set-Cookie on c1's response.
	if sc := sr.header.Get("Set-Cookie"); !strings.Contains(sc, "better-auth.session_token=") {
		t.Fatalf("expected active session cookie to be re-signed with B, got Set-Cookie=%q", sc)
	}

	// 2b. Expired verify-email JWT signed under A must preserve TOKEN_EXPIRED (not INVALID_TOKEN).
	expResp := h.client().do("GET", "/api/auth/verify-email?token="+url.QueryEscape(expiredVerifyJWT), nil, ip(114))
	if expResp.status != 401 || expResp.body["code"] != "TOKEN_EXPIRED" {
		t.Fatalf("expired JWT under prev secret: status=%d body=%s", expResp.status, expResp.raw)
	}
	okVerify := h.client().do("GET", "/api/auth/verify-email?token="+url.QueryEscape(validVerifyJWT), nil, ip(115))
	if okVerify.status != 200 {
		t.Fatalf("valid JWT under prev secret failed: %d %s", okVerify.status, okVerify.raw)
	}

	// 2c. User 1 signs in with password + TOTP code under [B, A] -> succeeds and auto-re-encrypts two_factor under B!
	c1New := h.client()
	si := c1New.do("POST", "/api/auth/sign-in/email", map[string]any{"email": u1Email, "password": pw}, ip(116))
	if si.status != 200 || si.body["twoFactorRedirect"] != true {
		t.Fatalf("u1 sign-in 2fa challenge: %d %s", si.status, si.raw)
	}
	vt := c1New.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{
		"code": authcore.TOTPCodeForTests(totpKey, time.Now()),
	}, ip(117))
	if vt.status != 200 {
		t.Fatalf("u1 verify-totp under [B, A]: %d %s", vt.status, vt.raw)
	}
	// Verify u1's two_factor.secret now decrypts with B!
	var u1StoredSecret string
	_ = h.pool.QueryRow(ctx, `select secret from two_factor where user_id = $1`, u1ID).Scan(&u1StoredSecret)
	if _, err := authcore.SymmetricDecryptForTests(secretB, u1StoredSecret); err != nil {
		t.Fatalf("u1 two_factor.secret was not auto-re-encrypted under B: %v", err)
	}

	// 2d. User 1 signs in with backup code under [B, A] -> succeeds!
	c1Backup := h.client()
	_ = c1Backup.do("POST", "/api/auth/sign-in/email", map[string]any{"email": u1Email, "password": pw}, ip(118))
	vb := c1Backup.do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup1}, ip(119))
	if vb.status != 200 {
		t.Fatalf("u1 verify-backup-code under [B, A]: %d %s", vb.status, vb.raw)
	}

	// 2e. User 2 signs in with TOTP (base32:-prefixed secret encrypted under A) and fetches
	// OAuth access token via /api/auth/get-access-token -> decrypts A-encrypted access_token and auto-re-encrypts under B!
	// Insert a second encrypted OAuth account on u1 so ReencryptAuthSecrets still has an un-upgraded access_token to migrate too.
	encU1AT := authcore.SymmetricEncryptForTests(secretA, "oauth-u1-access-token-secret-a")
	encU1RT := authcore.SymmetricEncryptForTests(secretA, "oauth-u1-refresh-token-secret-a")
	if _, err := h.pool.Exec(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token) values ($1, 'google', $2, $3, $4)`,
		u1ID, "sub-"+unique("g1"), encU1AT, encU1RT); err != nil {
		t.Fatal(err)
	}
	c2Live := h.client()
	_ = c2Live.do("POST", "/api/auth/sign-in/email", map[string]any{"email": u2Email, "password": pw}, ip(125))
	if r := c2Live.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(rawB32Key, time.Now())}, ip(126)); r.status != 200 {
		t.Fatalf("u2 verify-totp under [B, A]: %d %s", r.status, r.raw)
	}
	gat := c2Live.do("POST", "/api/auth/get-access-token", map[string]any{"accountId": oauthAcctID}, ip(127))
	if gat.status != 200 || gat.body["accessToken"] != "oauth-access-token-secret-a" {
		t.Fatalf("get-access-token under [B, A]: status=%d body=%s", gat.status, gat.raw)
	}
	// Verify u2's access_token was auto-re-encrypted under Secret B on read!
	var autoReencAT string
	_ = h.pool.QueryRow(ctx, `select access_token from accounts where id = $1`, oauthAcctID).Scan(&autoReencAT)
	if got, err := authcore.SymmetricDecryptForTests(secretB, autoReencAT); err != nil || got != "oauth-access-token-secret-a" {
		t.Fatalf("u2 access_token was not auto-re-encrypted under B on read: got=%q err=%v", got, err)
	}
	// Also insert a third user with untouched Secret-A TOTP so CLI reencrypt-auth-secrets migrates both two_factor and accounts rows.
	u3Email := unique("rot3")
	u3ID := h.createUser(u3Email, pw, true, true)
	encU3Secret := authcore.SymmetricEncryptForTests(secretA, "base32:"+rawB32Key)
	encU3Backups := authcore.SymmetricEncryptForTests(secretA, `["11111-22222"]`)
	if _, err := h.pool.Exec(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, true)`, u3ID, encU3Secret, encU3Backups); err != nil {
		t.Fatal(err)
	}

	// 3. Run `reencrypt-auth-secrets --dry-run` first, then real run, then idempotent second run.
	var dryBuf bytes.Buffer
	dryRep, err := authcore.ReencryptAuthSecrets(ctx, db.New(h.pool), secretB, secretA, authcore.ReencryptOptions{DryRun: true}, &dryBuf)
	if err != nil {
		t.Fatalf("dry-run reencrypt: %v", err)
	}
	if dryRep.TotalFailed != 0 || dryRep.TwoFactorSecrets.Reencrypted < 1 || dryRep.AccountAccessTokens.Reencrypted < 1 || dryRep.AccountAccessTokens.SkippedPlaintext < 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	// Ensure zero secrets appear in CLI output.
	for _, secretVal := range []string{secretA, secretB, rawB32Key, "oauth-access-token-secret-a", "oauth-refresh-token-secret-a", "gho_legacy_plaintext_token"} {
		if strings.Contains(dryBuf.String(), secretVal) {
			t.Fatalf("reencrypt output leaked secret material!")
		}
	}

	var runBuf bytes.Buffer
	runRep, err := authcore.ReencryptAuthSecrets(ctx, db.New(h.pool), secretB, secretA, authcore.ReencryptOptions{DryRun: false}, &runBuf)
	if err != nil {
		t.Fatalf("reencrypt: %v", err)
	}
	if runRep.TotalFailed != 0 || runRep.TwoFactorSecrets.Reencrypted < 1 || runRep.AccountAccessTokens.Reencrypted < 1 || runRep.AccountRefreshTokens.Reencrypted < 1 {
		t.Fatalf("unexpected reencrypt report: %+v", runRep)
	}
	// Idempotent second run must reencrypt 0 rows and fail 0 rows.
	secondRep, err := authcore.ReencryptAuthSecrets(ctx, db.New(h.pool), secretB, secretA, authcore.ReencryptOptions{DryRun: false}, nil)
	if err != nil {
		t.Fatalf("second reencrypt: %v", err)
	}
	if secondRep.TotalFailed != 0 || secondRep.TwoFactorSecrets.Reencrypted != 0 || secondRep.TwoFactorBackupCodes.Reencrypted != 0 || secondRep.AccountAccessTokens.Reencrypted != 0 || secondRep.AccountRefreshTokens.Reencrypted != 0 {
		t.Fatalf("second reencrypt was not idempotent: %+v", secondRep)
	}

	// Verify base32: prefix was preserved losslessly on u2!
	var u2StoredSecret string
	_ = h.pool.QueryRow(ctx, `select secret from two_factor where user_id = $1`, u2ID).Scan(&u2StoredSecret)
	decU2, err := authcore.SymmetricDecryptForTests(secretB, u2StoredSecret)
	if err != nil || decU2 != "base32:"+rawB32Key {
		t.Fatalf("u2 base32: secret after reencrypt = %q err=%v, want %q", decU2, err, "base32:"+rawB32Key)
	}
	// Verify OAuth tokens on u2 decrypt with B!
	var storedAT, storedRT string
	_ = h.pool.QueryRow(ctx, `select access_token, refresh_token from accounts where id = $1`, oauthAcctID).Scan(&storedAT, &storedRT)
	if got, err := authcore.SymmetricDecryptForTests(secretB, storedAT); err != nil || got != "oauth-access-token-secret-a" {
		t.Fatalf("reencrypted access_token = %q err=%v", got, err)
	}
	if got, err := authcore.SymmetricDecryptForTests(secretB, storedRT); err != nil || got != "oauth-refresh-token-secret-a" {
		t.Fatalf("reencrypted refresh_token = %q err=%v", got, err)
	}

	// 4. Restart with ONLY BETTER_AUTH_SECRET=B (remove previous secret A):
	// active upgraded session (c1), u1 TOTP, u1 second backup code, and u2 base32: TOTP ALL work!
	restartWith(secretB, "")

	if sr := c1.do("GET", "/api/app/session", nil, ip(120)); sr.status != 200 {
		t.Fatalf("upgraded c1 session failed after removing secret A: %d %s", sr.status, sr.raw)
	}
	c1After := h.client()
	_ = c1After.do("POST", "/api/auth/sign-in/email", map[string]any{"email": u1Email, "password": pw}, ip(121))
	if r := c1After.do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup2}, ip(122)); r.status != 200 {
		t.Fatalf("u1 backup code failed after removing secret A: %d %s", r.status, r.raw)
	}
	c2After := h.client()
	_ = c2After.do("POST", "/api/auth/sign-in/email", map[string]any{"email": u2Email, "password": pw}, ip(123))
	if r := c2After.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(rawB32Key, time.Now())}, ip(124)); r.status != 200 {
		t.Fatalf("u2 base32: TOTP failed after removing secret A: %d %s", r.status, r.raw)
	}
}
