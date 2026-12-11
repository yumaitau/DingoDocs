package seed_test

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app/tooling/seed"
	"dingodocs/internal/app/tooling/testdb"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
	"dingodocs/internal/db/migrate"
	"dingodocs/internal/db/migrations"
)

// The homelab seed must be re-runnable on a long-lived database: a second run
// resets passwords, 2FA, bans and lockout rows for both identities and does
// not duplicate fixtures.
func TestHomelabSeedResetsIdentitiesAgainstDatabase(t *testing.T) {
	// Own database: this seed rewrites the demo admin's credentials, which
	// the other seed tests on TEST_DATABASE_URL rely on.
	shared, sharedURL := testdb.Open(t)
	ctx := context.Background()
	name := fmt.Sprintf("dingodocs_homelabseed_%d_e2e", time.Now().UnixNano())
	if _, err := shared.Exec(ctx, "create database "+name); err != nil {
		t.Skipf("cannot create a scratch database: %v", err)
	}
	t.Cleanup(func() {
		if _, err := shared.Exec(context.Background(), "drop database if exists "+name+" with (force)"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	u, _ := url.Parse(sharedURL)
	u.Path = "/" + name
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := migrate.Run(ctx, pool, migrations.FS); err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	opts := seed.HomelabOptions{
		AdminEmail: "e2e-admin@homelab.invalid", AdminPassword: "first-admin-pass",
		ReviewerEmail: "e2e-reviewer@homelab.invalid", ReviewerPassword: "first-reviewer-pass",
	}
	if err := seed.Homelab(ctx, database, seed.HomelabOptions{}); err != seed.ErrHomelabCredentials {
		t.Fatalf("missing credentials: got %v", err)
	}
	if err := seed.Homelab(ctx, database, opts); err != nil {
		t.Fatal(err)
	}
	// Dirty the identities the way a failed E2E run can.
	for _, sql := range []string{
		`update users set banned = true, two_factor_enabled = true where id = '` + seed.HomelabReviewerID + `'`,
		`insert into login_attempts (identifier, succeeded) values ('e2e-admin@homelab.invalid', false)`,
	} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	opts.AdminPassword, opts.ReviewerPassword = "second-admin-pass", "second-reviewer-pass"
	if err := seed.Homelab(ctx, database, opts); err != nil {
		t.Fatal(err)
	}
	for id, password := range map[string]string{seed.UserID: "second-admin-pass", seed.HomelabReviewerID: "second-reviewer-pass"} {
		var hash string
		var banned, twoFactor bool
		if err := pool.QueryRow(ctx, `select a.password, u.banned, u.two_factor_enabled from accounts a join users u on u.id = a.user_id
where a.user_id = $1 and a.provider_id = 'credential'`, id).Scan(&hash, &banned, &twoFactor); err != nil {
			t.Fatal(err)
		}
		if ok, err := session.VerifyPassword(hash, password); err != nil || !ok {
			t.Fatalf("%s password not reset: %v", id, err)
		}
		if banned || twoFactor {
			t.Fatalf("%s not reset: banned=%v twoFactor=%v", id, banned, twoFactor)
		}
	}
	var attempts, findings, members int
	if err := pool.QueryRow(ctx, `select (select count(*) from login_attempts where identifier = 'e2e-admin@homelab.invalid'),
  (select count(*) from findings where id = $1), (select count(*) from organisation_members where organisation_id = $2)`,
		seed.FindingID, seed.OrganisationID).Scan(&attempts, &findings, &members); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 || findings != 1 || members != 2 { // admin + reviewer only
		t.Fatalf("attempts=%d findings=%d members=%d", attempts, findings, members)
	}
}
