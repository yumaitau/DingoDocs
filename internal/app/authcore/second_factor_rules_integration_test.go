package authcore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/app/authcore"
	"dingodocs/internal/app/authfederation"
	"dingodocs/internal/app/platform"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/server"
)

// These tests talk HTTP and SQL only, so they describe behaviour and not how
// it is built.

// peer builds another server on the harness's database with its own settings.
func (h *harness) peer(env map[string]string) (*app.Deps, http.Handler) {
	h.t.Helper()
	vars := map[string]string{
		"BETTER_AUTH_URL": h.base, "TRUSTED_ORIGINS": h.base, "NODE_ENV": "test",
		"BETTER_AUTH_SECRET": "batch-c-secret-a-0123456789abcdef", "REQUIRE_EMAIL_VERIFICATION": "false",
	}
	for k, v := range env {
		vars[k] = v
	}
	cfg, err := config.FromEnv(func(k string) string { return vars[k] })
	if err != nil {
		h.t.Fatal(err)
	}
	deps := server.NewDeps(context.Background(), cfg, db.New(h.pool))
	deps.Email = h.mail
	handler, err := server.New(deps, []server.Domain{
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
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { authcore.WaitAdminNotificationsForTests(deps) })
	return deps, handler
}

func (h *harness) mfaOrg(userID, role string) string {
	h.t.Helper()
	org := h.createOrg("Second Factor Org")
	h.addMember(org, userID, role)
	if _, err := h.pool.Exec(context.Background(), `update organisations set security_policy = '{"mfaMode":"all_users_required","mfaGracePeriodDays":0}' where id = $1`, org); err != nil {
		h.t.Fatal(err)
	}
	return org
}

func (h *harness) in(c *client, org string) *client {
	u, _ := url.Parse(h.base)
	c.http.Jar.SetCookies(u, []*http.Cookie{{Name: authz.ActiveOrganisationCookie, Value: org, Path: "/"}})
	return c
}

func (c *client) registerPasskey(a *testPasskeyAuthenticator, n int) resp {
	o := c.do("GET", "/api/auth/passkey/generate-register-options", nil, ip(n))
	if o.status != 200 {
		return o
	}
	return c.do("POST", "/api/auth/passkey/verify-registration", map[string]any{"name": "Key", "response": a.registrationResponse(o.body["challenge"].(string))}, ip(n))
}

func (c *client) passkeySignIn(a *testPasskeyAuthenticator, n int) resp {
	c.h.t.Helper()
	o := c.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, ip(n))
	if o.status != 200 {
		c.h.t.Fatal(o.status, o.raw)
	}
	return c.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": a.authenticationResponse(c.h.t, o.body["challenge"].(string))}, ip(n))
}

func (c *client) enrolTOTP(n int) (key string, last resp) {
	en := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(n))
	if en.status != 200 {
		return "", en
	}
	u, _ := url.Parse(en.body["totpURI"].(string))
	key = u.Query().Get("secret")
	return key, c.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(key, time.Now())}, ip(n))
}

func mustStatus(t *testing.T, what string, r resp, want int) {
	t.Helper()
	if r.status != want {
		t.Fatalf("%s: got %d, want %d: %s", what, r.status, want, r.raw)
	}
}

const factorSessionCode = "SECOND_FACTOR_SESSION_REQUIRED"

func mustNeedSecondFactor(t *testing.T, what string, r resp) {
	t.Helper()
	if r.status != 403 || r.body["code"] != factorSessionCode {
		t.Fatalf("%s from a session without second factor: got %d %s, want 403 %s", what, r.status, r.raw, factorSessionCode)
	}
}

func TestChangingSecondFactorsNeedsASecondFactorSession(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	email := unique("factorchange")
	id := h.createUser(email, pw, true, false)
	org := h.mfaOrg(id, "consultant")
	key := newTestPasskeyAuthenticator(t, h.base)

	// The first factor comes from a password session, also while blocked.
	owner := h.in(h.signIn(email, pw, ip(1)), org)
	mustStatus(t, "team before enrolment", owner.do("GET", "/api/app/platform/team", nil, ip(1)), 403)
	// A half-finished authenticator setup from before the passkey existed.
	pending := h.in(h.signIn(email, pw, ip(2)), org)
	en := pending.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(2))
	mustStatus(t, "start authenticator setup", en, 200)
	uri, _ := url.Parse(en.body["totpURI"].(string))
	pendingKey := uri.Query().Get("secret")
	mustStatus(t, "first passkey", owner.registerPasskey(key, 3), 200)
	mustStatus(t, "team after enrolment", owner.do("GET", "/api/app/platform/team", nil, ip(3)), 200)

	// The password alone changes nothing from now on.
	other := h.in(h.signIn(email, pw, ip(4)), org)
	mustNeedSecondFactor(t, "add passkey", other.registerPasskey(newTestPasskeyAuthenticator(t, h.base), 4))
	_, r := other.enrolTOTP(5)
	mustNeedSecondFactor(t, "add authenticator", r)
	mustNeedSecondFactor(t, "finish the earlier setup", pending.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(pendingKey, time.Now())}, ip(6)))
	var pkID string
	if err := h.pool.QueryRow(context.Background(), `select id::text from passkeys where user_id = $1`, id).Scan(&pkID); err != nil {
		t.Fatal(err)
	}
	mustNeedSecondFactor(t, "delete passkey", other.do("POST", "/api/auth/passkey/delete-passkey", map[string]any{"id": pkID}, ip(7)))
	mustStatus(t, "team from the password session", other.do("GET", "/api/app/platform/team", nil, ip(8)), 403)
	mustStatus(t, "owner's session still works", owner.do("GET", "/api/app/platform/team", nil, ip(8)), 200)

	// Signed in with the passkey, adding an authenticator works.
	viaKey := h.in(h.client(), org)
	mustStatus(t, "passkey sign-in", viaKey.passkeySignIn(key, 9), 200)
	totp, r := viaKey.enrolTOTP(10)
	mustStatus(t, "authenticator from a passkey session", r, 200)

	// "Trust this device" skips the code, so that session is not enough either.
	code := func() map[string]any {
		return map[string]any{"code": authcore.TOTPCodeForTests(totp, time.Now()), "trustDevice": true}
	}
	trusted := h.client()
	si := trusted.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, ip(11))
	if si.body["twoFactorRedirect"] != true {
		t.Fatal(si.raw)
	}
	mustStatus(t, "code", trusted.do("POST", "/api/auth/two-factor/verify-totp", code(), ip(11)), 200)
	si = trusted.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, ip(12))
	if si.status != 200 || si.body["twoFactorRedirect"] == true {
		t.Fatal("trusted device should skip the code", si.status, si.raw)
	}
	for path, body := range map[string]map[string]any{
		"/api/auth/two-factor/generate-backup-codes": {"password": pw},
		"/api/auth/two-factor/get-totp-uri":          {"password": pw},
		"/api/auth/two-factor/disable":               {"password": pw},
	} {
		mustNeedSecondFactor(t, path, trusted.do("POST", path, body, ip(13)))
	}
	// The refusal forgets the trusted device, so signing in again asks for the
	// code and the person gets on.
	si = trusted.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, ip(14))
	if si.body["twoFactorRedirect"] != true {
		t.Fatal("signing in again must ask for the code", si.raw)
	}
	mustStatus(t, "code", trusted.do("POST", "/api/auth/two-factor/verify-totp", code(), ip(14)), 200)
	mustStatus(t, "recovery codes after the code", trusted.do("POST", "/api/auth/two-factor/generate-backup-codes", map[string]any{"password": pw}, ip(15)), 200)

	// Or the code is entered in the running session.
	si = trusted.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, ip(16))
	if si.body["twoFactorRedirect"] == true {
		t.Fatal("device was trusted again", si.raw)
	}
	mustStatus(t, "code in the session", trusted.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(totp, time.Now())}, ip(16)), 200)
	mustStatus(t, "remove authenticator", trusted.do("POST", "/api/auth/two-factor/disable", map[string]any{"password": pw}, ip(17)), 200)
}

func TestPlatformAdminResetsLostSecondFactors(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	ctx := context.Background()
	makeAdmin := func(name string) (string, string) {
		e := unique(name)
		id := h.createUser(e, pw, true, false)
		if _, err := h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, id); err != nil {
			t.Fatal(err)
		}
		return e, id
	}
	adminEmail, adminID := makeAdmin("resetadmin")
	_, watcherID := makeAdmin("resetwatcher")
	h.addMember(h.createOrg("Watcher Org"), watcherID, "organisation_owner")
	email := unique("lostkey")
	id := h.createUser(email, pw, true, false)
	org := h.mfaOrg(id, "consultant")
	lost := newTestPasskeyAuthenticator(t, h.base)
	person := h.in(h.signIn(email, pw, ip(20)), org)
	mustStatus(t, "passkey", person.registerPasskey(lost, 20), 200)
	if _, r := person.enrolTOTP(21); r.status != 200 {
		t.Fatal(r.status, r.raw)
	}

	reset := func(c *client, target string, n int) resp {
		return c.do("POST", "/api/auth/admin/reset-second-factors", map[string]any{"userId": target}, ip(n))
	}
	admin := h.signIn(adminEmail, pw, ip(22))
	if r := reset(person, adminID, 23); r.status != 403 {
		t.Fatal("not an administrator", r.status, r.raw)
	}
	if r := reset(admin, adminID, 23); r.status != 400 {
		t.Fatal("own account", r.status, r.raw)
	}
	// An administrator who has a second factor needs it for this.
	adminKey := newTestPasskeyAuthenticator(t, h.base)
	mustStatus(t, "administrator's passkey", h.signIn(adminEmail, pw, ip(24)).registerPasskey(adminKey, 24), 200)
	mustNeedSecondFactor(t, "reset", reset(admin, id, 25))
	mustNeedSecondFactor(t, "switch authenticator off", admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": id, "data": map[string]any{"twoFactorEnabled": false}}, ip(25)))
	viaKey := h.client()
	mustStatus(t, "administrator signs in with passkey", viaKey.passkeySignIn(adminKey, 26), 200)

	// Never while impersonating.
	imp := h.client()
	mustStatus(t, "administrator signs in with passkey", imp.passkeySignIn(adminKey, 27), 200)
	victim := h.createUser(unique("impersonated"), pw, true, false)
	mustStatus(t, "impersonate", imp.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": victim}, ip(27)), 200)
	if r := reset(imp, id, 28); r.status != 403 || r.body["code"] != "IMPERSONATION_NOT_ALLOWED" {
		t.Fatal("while impersonating", r.status, r.raw)
	}

	mustStatus(t, "reset", reset(viaKey, id, 29), 200)
	authcore.WaitAdminNotificationsForTests(h.deps)
	var passkeys, totps, sessions, audits, notices int
	var enabled bool
	if err := h.pool.QueryRow(ctx, `select (select count(*) from passkeys where user_id = $1), (select count(*) from two_factor where user_id = $1),
 (select count(*) from sessions where user_id = $1), (select two_factor_enabled from users where id = $1),
 (select count(*) from audit_events where action = 'platform_admin.user.second_factors_reset' and target_id = $1::text and actor_id = $2),
 (select count(*) from notifications where event_type = 'platform_admin.user.second_factors_reset' and user_id = $3)`, id, adminID, watcherID).
		Scan(&passkeys, &totps, &sessions, &enabled, &audits, &notices); err != nil {
		t.Fatal(err)
	}
	if passkeys != 0 || totps != 0 || sessions != 0 || enabled || audits != 1 || notices != 1 {
		t.Fatalf("after reset: passkeys=%d authenticators=%d sessions=%d enabled=%v audits=%d notices=%d", passkeys, totps, sessions, enabled, audits, notices)
	}
	// The person is back: password, then a new first factor.
	back := h.in(h.signIn(email, pw, ip(30)), org)
	mustStatus(t, "blocked until enrolled", back.do("GET", "/api/app/platform/team", nil, ip(30)), 403)
	mustStatus(t, "new passkey", back.registerPasskey(newTestPasskeyAuthenticator(t, h.base), 31), 200)
	mustStatus(t, "team", back.do("GET", "/api/app/platform/team", nil, ip(31)), 200)
}

// The steps for a server whose only administrator lost the passkey are run
// exactly as they are printed in the manual.
func TestDocumentedRecoveryOfTheOnlyAdministrator(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/admin/admin-sops.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "<!-- recovery-sql -->")
	if !ok {
		t.Fatal("docs/admin/admin-sops.md has no recovery steps")
	}
	_, rest, _ = strings.Cut(rest, "```sql")
	sql, _, _ := strings.Cut(rest, "```")
	h, _ := newMultiDomainHarness(t, nil)
	email := unique("onlyadmin")
	id := h.createUser(email, pw, true, false)
	org := h.mfaOrg(id, "organisation_owner")
	c := h.in(h.signIn(email, pw, ip(35)), org)
	mustStatus(t, "passkey", c.registerPasskey(newTestPasskeyAuthenticator(t, h.base), 35), 200)
	if !strings.Contains(sql, "admin@example.com") {
		t.Fatal("expected the placeholder admin@example.com in the steps")
	}
	if _, err := h.pool.Exec(context.Background(), strings.ReplaceAll(sql, "admin@example.com", email)); err != nil {
		t.Fatal(err)
	}
	if n := h.sessionCount(id); n != 0 {
		t.Fatal("sessions left", n)
	}
	if h.auditCount(`target_id = $1 and action = 'platform_admin.user.second_factors_reset'`, id) != 1 {
		t.Fatal("the steps must leave an audit event")
	}
	c = h.in(h.signIn(email, pw, ip(36)), org)
	mustStatus(t, "new passkey", c.registerPasskey(newTestPasskeyAuthenticator(t, h.base), 36), 200)
	mustStatus(t, "team", c.do("GET", "/api/app/platform/team", nil, ip(36)), 200)
}

func TestPasskeyCountsAsMFAOnlyWithUserVerification(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	email := unique("nouv")
	id := h.createUser(email, pw, true, false)
	org := h.mfaOrg(id, "consultant")
	key := newTestPasskeyAuthenticator(t, h.base)
	key.noUV = true
	blocked := func(what string, c *client, n int) {
		t.Helper()
		r := c.do("GET", "/api/app/platform/team", nil, ip(n))
		if r.status != 403 || !strings.Contains(r.raw, "PIN") || !strings.Contains(r.raw, "authenticator app") {
			t.Fatalf("%s: got %d %s, want 403 that says what to do", what, r.status, r.raw)
		}
		s := h.appSessionMFA(c, n)
		if s["blocked"] != true || !strings.Contains(toText(s["message"]), "PIN") {
			t.Fatalf("%s: /api/app/session mfa = %v", what, s)
		}
	}

	c := h.in(h.signIn(email, pw, ip(40)), org)
	mustStatus(t, "registration still works", c.registerPasskey(key, 40), 200)
	blocked("registered without verification", c, 41)

	viaKey := h.in(h.client(), org)
	mustStatus(t, "sign-in still works", viaKey.passkeySignIn(key, 42), 200)
	blocked("signed in without verification", viaKey, 43)
	// The security key alone must not add a factor that does count.
	mustNeedSecondFactor(t, "add passkey", viaKey.registerPasskey(newTestPasskeyAuthenticator(t, h.base), 44))

	// Way out 1: the key gets a PIN.
	key.noUV = false
	pin := h.in(h.client(), org)
	mustStatus(t, "sign-in with PIN", pin.passkeySignIn(key, 45), 200)
	mustStatus(t, "team with PIN", pin.do("GET", "/api/app/platform/team", nil, ip(45)), 200)

	// Way out 2: an authenticator app, set up with the password.
	email2 := unique("nouv2")
	id2 := h.createUser(email2, pw, true, false)
	h.addMember(org, id2, "consultant")
	key2 := newTestPasskeyAuthenticator(t, h.base)
	key2.noUV = true
	mustStatus(t, "registration", h.signIn(email2, pw, ip(46)).registerPasskey(key2, 46), 200)
	c2 := h.in(h.client(), org)
	mustStatus(t, "sign-in", c2.passkeySignIn(key2, 47), 200)
	if _, r := c2.enrolTOTP(48); r.status != 200 {
		t.Fatal("authenticator app", r.status, r.raw)
	}
	mustStatus(t, "team with authenticator", c2.do("GET", "/api/app/platform/team", nil, ip(48)), 200)
	// With an authenticator on the account, the key alone is still one factor.
	c3 := h.in(h.client(), org)
	mustStatus(t, "sign-in", c3.passkeySignIn(key2, 49), 200)
	blocked("key alone with an authenticator on the account", c3, 49)
}

func toText(v any) string { s, _ := v.(string); return s }

func (h *harness) appSessionMFA(c *client, n int) map[string]any {
	h.t.Helper()
	r := c.do("GET", "/api/app/session", nil, ip(n))
	if r.status != 200 {
		h.t.Fatal(r.status, r.raw)
	}
	m, _ := r.body["mfa"].(map[string]any)
	return m
}

func TestLoweredLimitsReachExistingSessions(t *testing.T) {
	h, swap := newMultiDomainHarness(t, map[string]string{"SESSION_IDLE_MINUTES": "480", "SESSION_ABSOLUTE_HOURS": "12"})
	ctx := context.Background()
	email := unique("lowered")
	id := h.createUser(email, pw, true, false)
	_, short := h.peer(map[string]string{"SESSION_IDLE_MINUTES": "15", "SESSION_ABSOLUTE_HOURS": "4"})
	_, long := h.peer(map[string]string{"SESSION_IDLE_MINUTES": "480", "SESSION_ABSOLUTE_HOURS": "12"})
	set := func(created, used time.Duration) *client {
		t.Helper()
		swap(long)
		_, _ = h.pool.Exec(ctx, `delete from sessions where user_id = $1`, id)
		c := h.signIn(email, pw, ip(50))
		if _, err := h.pool.Exec(ctx, `update sessions set created_at = now() - $2::interval, updated_at = now() - $3::interval,
 expires_at = now() - $3::interval + interval '8 hours', absolute_expires_at = now() - $2::interval + interval '12 hours' where user_id = $1`,
			id, created.String(), used.String()); err != nil {
			t.Fatal(err)
		}
		return c
	}
	alive := func(c *client) bool {
		r := c.do("GET", "/api/auth/get-session", nil, ip(51))
		return r.status == 200 && strings.TrimSpace(r.raw) != "null"
	}
	left := func() (idle, total time.Duration) {
		t.Helper()
		var e, a time.Time
		if err := h.pool.QueryRow(ctx, `select expires_at, absolute_expires_at from sessions where user_id = $1`, id).Scan(&e, &a); err != nil {
			t.Fatal(err)
		}
		return time.Until(e), time.Until(a)
	}

	t.Run("inactive for five hours", func(t *testing.T) {
		c := set(5*time.Hour+30*time.Minute, 5*time.Hour)
		swap(short)
		if alive(c) {
			t.Fatal("survived a 15-minute limit")
		}
	})
	t.Run("signed in five hours ago and active", func(t *testing.T) {
		c := set(5*time.Hour, time.Minute)
		swap(short)
		if alive(c) {
			t.Fatal("survived a 4-hour limit")
		}
	})
	t.Run("signed in an hour ago and active", func(t *testing.T) {
		c := set(time.Hour, 10*time.Minute)
		swap(short)
		if !alive(c) {
			t.Fatal("an active session must survive")
		}
		if idle, total := left(); idle > 15*time.Minute || total > 3*time.Hour+time.Minute {
			t.Fatalf("limits left = %v idle, %v total; want at most 15m and 3h", idle, total)
		}
	})
	t.Run("a server with the long limits can't lengthen it again", func(t *testing.T) {
		c := set(time.Hour, 10*time.Minute)
		swap(short)
		if !alive(c) {
			t.Fatal("an active session must survive")
		}
		if _, err := h.pool.Exec(ctx, `update sessions set expires_at = now() + interval '5 minutes' where user_id = $1`, id); err != nil {
			t.Fatal(err)
		}
		swap(long)
		if !alive(c) {
			t.Fatal("session lost on the other server")
		}
		if idle, _ := left(); idle > 15*time.Minute+time.Second || idle < 14*time.Minute {
			t.Fatalf("after the server with long limits: %v idle, want 15m", idle)
		}
	})
	t.Run("raising the limits changes new sessions only", func(t *testing.T) {
		swap(short)
		_, _ = h.pool.Exec(ctx, `delete from sessions where user_id = $1`, id)
		c := h.signIn(email, pw, ip(52))
		if _, err := h.pool.Exec(ctx, `update sessions set expires_at = now() + interval '5 minutes' where user_id = $1`, id); err != nil {
			t.Fatal(err)
		}
		swap(long)
		if !alive(c) {
			t.Fatal("session lost after raising the limits")
		}
		if idle, total := left(); idle > 15*time.Minute+time.Second || total > 4*time.Hour+time.Second {
			t.Fatalf("lengthened: %v idle, %v total", idle, total)
		}
	})
}

func TestEarlierLimitsKeepRememberMeOff(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	h.deps.Sessions.SetLimits(8*time.Hour, 12*time.Hour, "legacy_preserved", false)
	ctx := context.Background()
	email := unique("notremembered")
	id := h.createUser(email, pw, true, false)
	c := h.client()
	mustStatus(t, "sign in", c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw, "rememberMe": false}, ip(55)), 200)
	check := func(when string) {
		t.Helper()
		var exp time.Time
		if err := h.pool.QueryRow(ctx, `select expires_at from sessions where user_id = $1`, id).Scan(&exp); err != nil {
			t.Fatal(err)
		}
		if d := time.Until(exp); d < 11*time.Hour+55*time.Minute || d > 12*time.Hour {
			t.Fatalf("%s: session ends in %v, want 12h as before", when, d)
		}
	}
	check("after sign-in")
	r := c.do("GET", "/api/app/session", nil, ip(56))
	mustStatus(t, "session", r, 200)
	check("after a request")
	if limits, _ := r.body["sessionLimits"].(map[string]any); limits["idleSeconds"] != float64(43200) {
		t.Fatalf("the browser must be told this session's own limit, got %v", r.body["sessionLimits"])
	}
}

// Two servers on one database, in every step of the documented order.
func TestSignInSecretChangeWithTwoServers(t *testing.T) {
	a := "rotation-secret-a-" + strings.Repeat("a", 24)
	b := "rotation-secret-b-" + strings.Repeat("b", 24)
	h, swap := newMultiDomainHarness(t, map[string]string{"BETTER_AUTH_SECRET": a})
	conf := func(primary, second string) http.Handler {
		env := map[string]string{"BETTER_AUTH_SECRET": primary}
		if second != "" {
			env["BETTER_AUTH_PREVIOUS_SECRET"] = second
		}
		_, handler := h.peer(env)
		return handler
	}
	before, prepared, swapped, after := conf(a, ""), conf(a, b), conf(b, a), conf(b, "")

	swap(before)
	email := unique("twoservers")
	h.createUser(email, pw, true, false)
	c := h.signIn(email, pw, ip(60))
	en := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(60))
	mustStatus(t, "enable", en, 200)
	uri, _ := url.Parse(en.body["totpURI"].(string))
	totp := uri.Query().Get("secret")
	backup := en.body["backupCodes"].([]any)
	mustStatus(t, "verify", c.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(totp, time.Now())}, ip(60)), 200)
	n := 61
	next := func() int { n++; return n }
	used := 0

	step := func(name string, one, two http.Handler, oneSecret, twoSecret string) {
		t.Helper()
		for _, pair := range []struct {
			first, second http.Handler
			secret        string
		}{{one, two, oneSecret}, {two, one, twoSecret}} {
			// The session moves between the servers, and each may sign its cookie.
			for _, s := range []http.Handler{pair.first, pair.second, pair.first} {
				swap(s)
				if r := c.do("GET", "/api/app/session", nil, ip(next())); r.status != 200 {
					t.Fatalf("%s: session cookie: %d %s", name, r.status, r.raw)
				}
			}
			signIn := func(path string, body map[string]any) {
				t.Helper()
				p := h.client()
				swap(pair.first)
				if r := p.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, ip(next())); r.body["twoFactorRedirect"] != true {
					t.Fatalf("%s: password: %d %s", name, r.status, r.raw)
				}
				swap(pair.second)
				if r := p.do("POST", path, body, ip(next())); r.status != 200 {
					t.Fatalf("%s: %s: %d %s", name, path, r.status, r.raw)
				}
			}
			signIn("/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(totp, time.Now())})
			signIn("/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup[used]})
			used++
			fresh := unique("link")
			h.createUser(fresh, pw, false, false)
			swap(pair.second)
			link := authcore.EmailVerificationTokenForTests(pair.secret, fresh)
			if r := h.client().do("GET", "/api/auth/verify-email?token="+url.QueryEscape(link), nil, ip(next())); r.status != 200 {
				t.Fatalf("%s: verification link: %d %s", name, r.status, r.raw)
			}
		}
	}
	step("first rollout", before, prepared, a, a)
	step("second rollout", prepared, swapped, a, b)
	// Every server has the new secret first: re-encrypt, then drop the old one.
	rep, err := authcore.ReencryptAuthSecrets(context.Background(), db.New(h.pool), b, a, authcore.ReencryptOptions{}, nil)
	if err != nil || rep.TwoFactorSecrets.Failed != 0 && rep.TwoFactorSecrets.Reencrypted == 0 {
		t.Fatal(err, rep)
	}
	swap(swapped)
	mustStatus(t, "cookie re-signed", c.do("GET", "/api/app/session", nil, ip(next())), 200)
	step("removing the old secret", swapped, after, b, b)

	// Why the first rollout is needed: without it, a server that only knows the
	// old secret can't read what a server with the new one has written.
	swap(before)
	if r := c.do("GET", "/api/app/session", nil, ip(next())); r.status == 200 {
		t.Fatal("control: a server with only the old secret read a cookie signed with the new one")
	}
}

func TestReencryptNamesFailedRows(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	ctx := context.Background()
	a, b := "reencrypt-a-"+strings.Repeat("a", 24), "reencrypt-b-"+strings.Repeat("b", 24)
	email := unique("failedrow")
	id := h.createUser(email, pw, true, false)
	foreign := authcore.SymmetricEncryptForTests("some-other-secret-entirely-0123456789", "secret-value-x")
	var tf, acct string
	if err := h.pool.QueryRow(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, true) returning id::text`,
		id, foreign, authcore.SymmetricEncryptForTests(a, `["aaaaa-bbbbb"]`)).Scan(&tf); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `insert into accounts (user_id, provider_id, account_id, refresh_token) values ($1, 'google', $2, $3) returning id::text`, id, unique("sub"), foreign).Scan(&acct); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = h.pool.Exec(context.Background(), `delete from two_factor where id = $1`, tf)
		_, _ = h.pool.Exec(context.Background(), `delete from accounts where id = $1`, acct)
	})
	var out bytes.Buffer
	if _, err := authcore.ReencryptAuthSecrets(ctx, db.New(h.pool), b, a, authcore.ReencryptOptions{DryRun: true}, &out); err != nil {
		t.Fatal(err)
	}
	var rep struct {
		FailedRows []struct{ Table, Column, ID, Reason string }
		NextSteps  []string
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range rep.FailedRows {
		if f.Reason == "" {
			t.Fatalf("no reason: %+v", f)
		}
		found[f.Table+"."+f.Column+" "+f.ID] = true
	}
	if !found["two_factor.secret "+tf] || !found["accounts.refresh_token "+acct] || found["two_factor.backup_codes "+tf] || len(rep.NextSteps) == 0 {
		t.Fatalf("report doesn't name the failed rows and what to do:\n%s", out.String())
	}
	for _, v := range []string{foreign, "secret-value-x", email, a, b} {
		if strings.Contains(out.String(), v) {
			t.Fatal("the report contains a value")
		}
	}
}

func TestSavingTheOIDCOptionSwitchesItOn(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	ctx := context.Background()
	email := unique("oidcoption")
	id := h.createUser(email, pw, true, false)
	org := h.createOrg("OIDC Option Org")
	h.addMember(org, id, "organisation_owner")
	// As an earlier version stored it.
	if _, err := h.pool.Exec(ctx, `update organisations set security_policy = '{"mfaMode":"all_users_required","mfaGracePeriodDays":0,
 "sso":{"protocol":"oidc","issuer":"https://sso.example.com","clientId":"c","idpEnforcesMfa":true}}' where id = $1`, org); err != nil {
		t.Fatal(err)
	}
	// Signed in with password and code to change settings, and through the provider.
	owner := h.in(h.signIn(email, pw, ip(70)), org)
	if _, r := owner.enrolTOTP(70); r.status != 200 {
		t.Fatal(r.status, r.raw)
	}
	person := unique("viaprovider")
	personID := h.createUser(person, pw, true, false)
	h.addMember(org, personID, "consultant")
	via := h.in(h.signIn(person, pw, ip(71)), org)
	if _, err := h.pool.Exec(ctx, `update sessions set auth_method = 'oidc', auth_provider_id = 'oidc', auth_issuer = 'https://sso.example.com', auth_client_id = 'c' where user_id = $1`, personID); err != nil {
		t.Fatal(err)
	}
	mustStatus(t, "before saving", via.do("GET", "/api/app/platform/team", nil, ip(71)), 403)
	settings := func() map[string]any {
		r := owner.do("GET", "/api/app/platform/settings", nil, ip(72))
		mustStatus(t, "settings", r, 200)
		sso, _ := r.body["sso"].(map[string]any)
		return sso
	}
	if s := settings(); s["idpEnforcesMfa"] != true || s["idpMfaNeedsSaving"] != true {
		t.Fatalf("settings must say that the option needs saving: %v", s)
	}
	r := owner.do("POST", "/api/app/platform/save-sso-policy", map[string]any{"protocol": "oidc", "issuer": "https://sso.example.com", "clientId": "c", "idpEnforcesMfa": "on"}, ip(73))
	if r.status != 200 || !strings.Contains(r.raw, "now count as multi-factor authentication") {
		t.Fatal(r.status, r.raw)
	}
	if s := settings(); s["idpMfaNeedsSaving"] != false {
		t.Fatalf("after saving: %v", s)
	}
	mustStatus(t, "after saving", via.do("GET", "/api/app/platform/team", nil, ip(74)), 200)
	r = owner.do("POST", "/api/app/platform/save-sso-policy", map[string]any{"protocol": "oidc", "issuer": "https://accounts.google.com", "clientId": "c", "idpEnforcesMfa": "on"}, ip(75))
	if r.status != 200 || !strings.Contains(r.raw, "verify your Google Workspace domain") {
		t.Fatal(r.status, r.raw)
	}
}

// Organisation A lets SAML sign-ins skip the authenticator code. That counts
// for A only: B asks for the code, and gets it in the running session.
func TestSkippedCodeDoesNotCountForAnotherOrganisation(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	ctx := context.Background()
	email := unique("samlmember")
	id := h.createUser(email, pw, true, false)
	a, b := h.mfaOrg(id, "consultant"), h.mfaOrg(id, "consultant")
	if _, err := h.pool.Exec(ctx, `update organisations set security_policy = security_policy || '{"sso":{"protocol":"saml","issuer":"https://idp-a.example/saml","idpEnforcesMfa":true}}' where id = $1`, a); err != nil {
		t.Fatal(err)
	}
	c := h.signIn(email, pw, ip(80))
	key, r := c.enrolTOTP(80)
	mustStatus(t, "authenticator", r, 200)
	mustStatus(t, "B after the code", h.in(c, b).do("GET", "/api/app/platform/team", nil, ip(80)), 200)
	// The same session, as if it came from A's identity provider.
	if _, err := h.pool.Exec(ctx, `update sessions set auth_method = 'saml', auth_provider_id = 'saml:' || $2, auth_issuer = 'https://idp-a.example/saml' where user_id = $1`, id, a); err != nil {
		t.Fatal(err)
	}
	mustStatus(t, "A trusts its provider", h.in(c, a).do("GET", "/api/app/platform/team", nil, ip(81)), 200)
	mustStatus(t, "B does not", h.in(c, b).do("GET", "/api/app/platform/team", nil, ip(81)), 403)
	if mfa := h.appSessionMFA(c, 82); mfa["blocked"] != true || !strings.Contains(toText(mfa["message"]), "did not ask for the code") {
		t.Errorf("what the person is told: %v", mfa)
	}
	mustStatus(t, "code in the session", c.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(key, time.Now())}, ip(83)), 200)
	mustStatus(t, "B after the code", c.do("GET", "/api/app/platform/team", nil, ip(83)), 200)
}

func TestPasskeyChangesAreRecorded(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	ctx := context.Background()
	email := unique("auditkey")
	id := h.createUser(email, pw, true, false)
	org := h.createOrg("Passkey Audit Org")
	h.addMember(org, id, "consultant")
	c := h.signIn(email, pw, ip(85))
	added := c.registerPasskey(newTestPasskeyAuthenticator(t, h.base), 85)
	mustStatus(t, "add", added, 200)
	pk := toText(added.body["id"])
	mustStatus(t, "remove", c.do("POST", "/api/auth/passkey/delete-passkey", map[string]any{"id": pk}, ip(86)), 200)
	for action, verified := range map[string]string{"authentication.passkey.added": "true", "authentication.passkey.removed": ""} {
		var n int
		if err := h.pool.QueryRow(ctx, `select count(*) from audit_events where action = $1 and organisation_id = $2 and actor_id = $3 and target_type = 'passkey'
 and target_id = $4 and metadata->>'name' = 'Key' and coalesce(metadata->>'userVerified', '') = $5 and ip_address is not null`, action, org, id, pk, verified).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s recorded %d times, %v", action, n, err)
		}
	}
}

// Account security names the limit of this session, not the installation's.
func TestAccountSecurityShowsTheSessionsOwnLimit(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	h.deps.Sessions.SetLimits(8*time.Hour, 12*time.Hour, "legacy_preserved", false)
	email := unique("ownlimit")
	id := h.createUser(email, pw, true, false)
	org := h.createOrg("Own Limit Org")
	h.addMember(org, id, "consultant")
	c := h.in(h.client(), org)
	mustStatus(t, "sign in", c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw, "rememberMe": false}, ip(88)), 200)
	r := c.do("GET", "/api/app/authcore/account-security", nil, ip(88))
	mustStatus(t, "account security", r, 200)
	if limits, _ := r.body["sessionLimits"].(map[string]any); limits["idleSeconds"] != float64(43200) {
		t.Errorf("shows %v, want 12 hours", r.body["sessionLimits"])
	}
}
