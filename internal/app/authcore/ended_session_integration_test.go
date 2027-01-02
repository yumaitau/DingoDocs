package authcore_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/app/authcore"
)

// resetMeanwhile lets request run until it waits for the person's row, then
// finishes a reset of the second factors, as the administrator's action does,
// and returns what the request answers.
func (h *harness) resetMeanwhile(userID string, request func() resp) resp {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var pid int
	if err := tx.QueryRow(ctx, `select pg_backend_pid() from users where id = $1 for update`, userID).Scan(&pid); err != nil {
		h.t.Fatal(err)
	}
	answer := make(chan resp, 1)
	go func() { answer <- request() }()
	for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
		select {
		case r := <-answer:
			h.t.Fatalf("the request did not wait for the person's row: %d %s", r.status, r.raw)
		default:
		}
		if err := h.pool.QueryRow(ctx, `select exists (select 1 from pg_stat_activity where $1 = any(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			h.t.Fatal(err)
		}
	}
	for _, q := range []string{
		`update users set two_factor_enabled = false where id = $1`, `delete from two_factor where user_id = $1`,
		`delete from passkeys where user_id = $1`, `delete from sessions where user_id = $1`,
	} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			h.t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		h.t.Fatal(err)
	}
	return <-answer
}

func (h *harness) mustHaveNothingLeft(what, userID string, r resp) {
	h.t.Helper()
	var sessions, passkeys, authenticators int
	var enabled bool
	if err := h.pool.QueryRow(context.Background(), `select (select count(*) from sessions where user_id = $1), (select count(*) from passkeys where user_id = $1),
 (select count(*) from two_factor where user_id = $1), (select two_factor_enabled from users where id = $1)`, userID).Scan(&sessions, &passkeys, &authenticators, &enabled); err != nil {
		h.t.Fatal(err)
	}
	if r.status != 401 || sessions != 0 || passkeys != 0 || authenticators != 0 || enabled {
		h.t.Errorf("%s: %d %s, left: %d sessions, %d passkeys, %d authenticators, required: %v", what, r.status, r.raw, sessions, passkeys, authenticators, enabled)
	}
}

// A session that ends while its request is under way changes nothing more.
func TestEndedSessionCannotFinishChangingSecondFactors(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	person := func(name string, n int) (string, *client) {
		email := unique(name)
		id := h.createUser(email, pw, true, false)
		return id, h.signIn(email, pw, ip(n))
	}
	startSetup := func(c *client, n int) string {
		r := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(n))
		mustStatus(t, "start authenticator setup", r, 200)
		uri, _ := url.Parse(r.body["totpURI"].(string))
		return uri.Query().Get("secret")
	}

	id, c := person("endedpasskey", 60)
	h.mustHaveNothingLeft("add a passkey", id, h.resetMeanwhile(id, func() resp { return c.registerPasskey(newTestPasskeyAuthenticator(t, h.base), 60) }))

	id, c = person("endedsetup", 61)
	h.mustHaveNothingLeft("start an authenticator", id, h.resetMeanwhile(id, func() resp {
		return c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(61))
	}))

	id, c = person("endedconfirm", 62)
	key := startSetup(c, 62)
	h.mustHaveNothingLeft("confirm an authenticator", id, h.resetMeanwhile(id, func() resp {
		return c.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(key, time.Now())}, ip(62))
	}))

	id, c = person("endedpassword", 63)
	h.mustHaveNothingLeft("change the password", id, h.resetMeanwhile(id, func() resp {
		return c.do("POST", "/api/auth/change-password", map[string]any{"currentPassword": pw, "newPassword": "Another-Password-2027!", "revokeOtherSessions": true}, ip(63))
	}))

	// A code belongs to the setup it was shown for, not to a later one.
	id, c = person("newsetup", 64)
	old := startSetup(c, 64)
	startSetup(c, 65)
	if r := c.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(old, time.Now())}, ip(65)); r.status == 200 {
		t.Errorf("code of an earlier setup: %d %s", r.status, r.raw)
	}
	var enabled bool
	if err := h.pool.QueryRow(context.Background(), `select two_factor_enabled from users where id = $1`, id).Scan(&enabled); err != nil || enabled {
		t.Errorf("authenticator required %v, %v", enabled, err)
	}
}

// Ending an impersonation works whatever has become of the administrator's own
// session, and is always recorded.
func TestImpersonationEndsWithoutTheAdministratorsSession(t *testing.T) {
	h, _ := newMultiDomainHarness(t, nil)
	ctx := context.Background()
	for name, c := range map[string]struct {
		before string // SQL on the administrator ($1)
		cookie bool   // the browser still has the administrator's cookie
		status int
		code   string
	}{
		"idle":            {`update sessions set expires_at = now() - interval '1 minute' where user_id = $1`, true, 401, "ADMIN_SESSION_ENDED"},
		"total limit":     {`update sessions set absolute_expires_at = now() - interval '1 minute' where user_id = $1`, true, 401, "ADMIN_SESSION_ENDED"},
		"signed out":      {`delete from sessions where user_id = $1`, true, 401, "ADMIN_SESSION_ENDED"},
		"cookie missing":  {`select $1::uuid`, false, 401, "ADMIN_SESSION_ENDED"},
		"session is fine": {`select $1::uuid`, true, 200, ""},
	} {
		t.Run(name, func(t *testing.T) {
			adminEmail := unique("impadmin")
			adminID := h.createUser(adminEmail, pw, true, false)
			if _, err := h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID); err != nil {
				t.Fatal(err)
			}
			target := h.createUser(unique("imptarget"), pw, true, false)
			admin := h.signIn(adminEmail, pw, ip(70))
			mustStatus(t, "impersonate", admin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": target}, ip(70)), 200)
			if _, err := h.pool.Exec(ctx, c.before, adminID); err != nil {
				t.Fatal(err)
			}
			if !c.cookie {
				u, _ := url.Parse(h.base)
				for _, c := range admin.http.Jar.Cookies(u) {
					if strings.Contains(c.Name, "admin_session") {
						admin.http.Jar.SetCookies(u, []*http.Cookie{{Name: c.Name, Path: "/", MaxAge: -1}})
					}
				}
			}
			r := admin.do("POST", "/api/auth/admin/stop-impersonating", map[string]any{}, ip(71))
			if r.status != c.status || c.code != "" && r.body["code"] != c.code {
				t.Errorf("answer %d %s", r.status, r.raw)
			}
			var live, recorded int
			if err := h.pool.QueryRow(ctx, `select (select count(*) from sessions where impersonated_by = $1::text),
 (select count(*) from audit_events where action = 'platform_admin.impersonation.stopped' and target_id = $2::text and actor_id = $1::uuid and (metadata->>'ownSessionRestored')::boolean = $3)`, adminID, target, c.status == 200).Scan(&live, &recorded); err != nil {
				t.Fatal(err)
			}
			if live != 0 || recorded != 1 {
				t.Errorf("%d impersonations still run, %d ends recorded", live, recorded)
			}
			// Afterwards the browser is the administrator again, or nobody.
			who := admin.do("GET", "/api/auth/get-session", nil, ip(72))
			if user, _ := who.body["user"].(map[string]any); (c.status == 200) != (user != nil) || user != nil && user["id"] != adminID {
				t.Errorf("signed in as %s", who.raw)
			}
		})
	}
}
