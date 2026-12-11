package db

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Ports the core of src/db/tenant.integration.test.ts: WithTenant sets the
// role + app.organisation_id for the transaction only, nests as a savepoint
// for the same organisation and refuses a different one.
func TestWithTenantScopesTransaction(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	d := New(pool)
	org := "0193b1a2-7c3d-7e4f-8a9b-0c1d2e3f4a5b"
	other := "0193b1a2-7c3d-7e4f-8a9b-0c1d2e3f4a5c"
	enforce, err := d.TenantRoleAvailable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = d.WithTenant(ctx, org, func(ctx context.Context) error {
		var setting, role string
		if err := d.Q(ctx).QueryRow(ctx, `select current_setting('app.organisation_id', true), current_user`).Scan(&setting, &role); err != nil {
			return err
		}
		if setting != org {
			t.Fatalf("app.organisation_id = %q", setting)
		}
		if enforce && role != TenantRole {
			t.Fatalf("role = %q", role)
		}
		if CurrentOrganisationID(ctx) != org {
			t.Fatal("scope missing from ctx")
		}
		// Nested same org => savepoint; failure inside rolls back only it.
		_ = d.WithTenant(ctx, org, func(ctx context.Context) error {
			_, _ = d.Q(ctx).Exec(ctx, `select 1/0`)
			return errors.New("boom")
		})
		var one int
		if err := d.Q(ctx).QueryRow(ctx, `select 1`).Scan(&one); err != nil {
			t.Fatalf("outer tx must survive a failed savepoint: %v", err)
		}
		if err := d.WithTenant(ctx, other, func(context.Context) error { return nil }); !errors.Is(err, ErrTenantScopeMismatch) {
			t.Fatalf("expected mismatch, got %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Pooled connection must not keep the setting.
	var setting *string
	_ = pool.QueryRow(ctx, `select nullif(current_setting('app.organisation_id', true), '')`).Scan(&setting)
	if setting != nil {
		t.Fatalf("setting leaked: %v", *setting)
	}
	if err := d.WithTenant(ctx, "not-a-uuid", func(context.Context) error { return nil }); err == nil {
		t.Fatal("non-uuid must be refused")
	}
}

func TestRLSHidesOtherTenantRows(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	d := New(pool)
	if ok, _ := d.TenantRoleAvailable(ctx); !ok {
		t.Skip("tenant role not usable on this server")
	}
	var a, b string
	_ = pool.QueryRow(ctx, `insert into organisations (name, slug) values ('RLS A', 'rls-a-'||substr(md5(random()::text),1,8)) returning id`).Scan(&a)
	_ = pool.QueryRow(ctx, `insert into organisations (name, slug) values ('RLS B', 'rls-b-'||substr(md5(random()::text),1,8)) returning id`).Scan(&b)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from clients where organisation_id in ($1,$2)`, a, b)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id in ($1,$2)`, a, b)
	})
	if _, err := pool.Exec(ctx, `insert into clients (organisation_id, name) values ($1, 'Client of B')`, b); err != nil {
		t.Fatal(err)
	}
	err = d.WithTenant(ctx, a, func(ctx context.Context) error {
		var n int
		if err := d.Q(ctx).QueryRow(ctx, `select count(*) from clients where organisation_id = $1`, b).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Fatalf("tenant A saw %d rows of tenant B", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
