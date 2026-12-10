// Package testdb opens TEST_DATABASE_URL for tooling's database tests and
// applies the embedded migrations first (the same migrate.Run as
// `dingodocs migrate`, serialised by its advisory lock), so the tests work
// on a fresh, unmigrated _e2e database. Tests skip when TEST_DATABASE_URL
// is unset or is not a disposable loopback _e2e database.
package testdb

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app/tooling/seed"
	"dingodocs/internal/db/migrate"
	"dingodocs/internal/db/migrations"
)

// Open returns a migrated pool and its URL, closed when the test ends.
func Open(t testing.TB) (*pgxpool.Pool, string) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	if seed.RequireDisposable(url) != nil {
		t.Skip("TEST_DATABASE_URL is not a disposable _e2e database")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := migrate.Run(ctx, pool, migrations.FS); err != nil {
		t.Fatalf("migrate %s: %v", "TEST_DATABASE_URL", err)
	}
	return pool, url
}
