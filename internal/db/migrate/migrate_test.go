package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/db/migrations"
)

func repoRoot(t *testing.T) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}

// While the Next.js app still exists, the embedded copy must stay
// byte-identical to src/db/migrations (drizzle hashes the bytes).
func TestEmbeddedMatchesDrizzleFolder(t *testing.T) {
	src := filepath.Join(repoRoot(t), "src", "db", "migrations")
	if _, err := os.Stat(src); err != nil {
		t.Skip("src/db/migrations removed; Go copy is authoritative")
	}
	err := fs.WalkDir(migrations.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		embedded, _ := fs.ReadFile(migrations.FS, path)
		original, err := os.ReadFile(filepath.Join(src, path))
		if err != nil {
			t.Errorf("%s missing from src/db/migrations", path)
			return nil
		}
		if !bytes.Equal(embedded, original) {
			t.Errorf("%s differs from src/db/migrations", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(src)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			if _, err := fs.Stat(migrations.FS, e.Name()); err != nil {
				t.Errorf("%s not embedded", e.Name())
			}
		}
	}
}

func TestReadHashesFileBytes(t *testing.T) {
	ms, err := Read(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) < 18 {
		t.Fatalf("expected the journal entries, got %d", len(ms))
	}
	body, _ := fs.ReadFile(migrations.FS, ms[0].Tag+".sql")
	sum := sha256.Sum256(body)
	if ms[0].Hash != hex.EncodeToString(sum[:]) {
		t.Fatal("hash must be sha256 of file bytes")
	}
	if ms[0].Tag != "0000_shocking_dreadnoughts" || ms[0].FolderMillis != 1783750630547 {
		t.Fatalf("unexpected first entry %+v", ms[0].Tag)
	}
	for i := 1; i < len(ms); i++ {
		if ms[i].FolderMillis <= ms[i-1].FolderMillis {
			t.Fatalf("journal 'when' must increase: %s", ms[i].Tag)
		}
	}
}

func TestReadErrorsAndStatementBreakpoints(t *testing.T) {
	if _, err := Read(fstest.MapFS{}); err == nil {
		t.Fatal("expected error when meta/_journal.json is missing")
	}
	if _, err := Read(fstest.MapFS{
		"meta/_journal.json": &fstest.MapFile{Data: []byte("{invalid")},
	}); err == nil {
		t.Fatal("expected error on invalid _journal.json")
	}
	if _, err := Read(fstest.MapFS{
		"meta/_journal.json": &fstest.MapFile{Data: []byte(`{"entries":[{"idx":0,"when":1,"tag":"0000_missing","breakpoints":true}]}`)},
	}); err == nil {
		t.Fatal("expected error when referenced sql file is missing")
	}

	ms, err := Read(fstest.MapFS{
		"meta/_journal.json": &fstest.MapFile{Data: []byte(`{"entries":[{"idx":0,"when":42,"tag":"0000_init","breakpoints":true}]}`)},
		"0000_init.sql":      &fstest.MapFile{Data: []byte("create table a (id int);--> statement-breakpoint\ncreate table b (id int);")},
	})
	if err != nil {
		t.Fatalf("Read valid synthetic fs: %v", err)
	}
	if len(ms) != 1 || len(ms[0].Statements) != 2 || ms[0].FolderMillis != 42 {
		t.Fatalf("unexpected migration result: %+v", ms)
	}
}

// TEST_MIGRATE_ADMIN_URL points at a server where the test may create and
// drop databases (e.g. postgres://postgres:postgres@127.0.0.1:55433/postgres).
func TestRunFreshDatabaseThenNoop(t *testing.T) {
	admin := os.Getenv("TEST_MIGRATE_ADMIN_URL")
	if admin == "" {
		t.Skip("TEST_MIGRATE_ADMIN_URL is not set")
	}
	ctx := context.Background()
	name := fmt.Sprintf("dingodocs_gomigrate_%d_e2e", time.Now().UnixNano())
	adminPool, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	// t.Cleanup (not defer): cleanups run after the test body's defers, so
	// the admin pool must still be open when the database is dropped.
	t.Cleanup(adminPool.Close)
	if _, err := adminPool.Exec(ctx, "create database "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := adminPool.Exec(context.Background(), "drop database if exists "+name+" with (force)"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	u, _ := url.Parse(admin)
	u.Path = "/" + name
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	ms, _ := Read(migrations.FS)
	first, err := Run(ctx, pool, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Applied) != len(ms) {
		t.Fatalf("applied %d of %d", len(first.Applied), len(ms))
	}
	second, err := Run(ctx, pool, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Applied) != 0 {
		t.Fatalf("second run applied %v", second.Applied)
	}
	var rows int
	var lastHash string
	if err := pool.QueryRow(ctx, `select count(*), (select hash from drizzle.__drizzle_migrations order by created_at desc limit 1) from drizzle.__drizzle_migrations`).Scan(&rows, &lastHash); err != nil {
		t.Fatal(err)
	}
	if rows != len(ms) || lastHash != ms[len(ms)-1].Hash {
		t.Fatalf("journal rows %d hash %s", rows, lastHash)
	}
	var tables int
	_ = pool.QueryRow(ctx, `select count(*) from information_schema.tables where table_schema='public'`).Scan(&tables)
	if tables < 74 {
		t.Fatalf("expected the full schema, got %d tables", tables)
	}
}

// TEST_DRIZZLE_MIGRATED_URL is a database already migrated by drizzle-kit
// (pnpm db:migrate). The Go runner must recognise every row and do nothing.
func TestRunIsNoopOnDrizzleMigratedDatabase(t *testing.T) {
	target := os.Getenv("TEST_DRIZZLE_MIGRATED_URL")
	if target == "" {
		t.Skip("TEST_DRIZZLE_MIGRATED_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ms, _ := Read(migrations.FS)
	rows, err := pool.Query(ctx, `select hash, created_at from drizzle.__drizzle_migrations order by created_at`)
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	for rows.Next() {
		var hash string
		var createdAt int64
		if err := rows.Scan(&hash, &createdAt); err != nil {
			t.Fatal(err)
		}
		if i >= len(ms) || ms[i].Hash != hash || ms[i].FolderMillis != createdAt {
			t.Fatalf("drizzle row %d (%s, %d) does not match Go journal", i, hash, createdAt)
		}
		i++
	}
	if i != len(ms) {
		t.Fatalf("drizzle applied %d, Go knows %d", i, len(ms))
	}
	pending, err := Pending(ctx, pool, migrations.FS)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending %v err %v", pending, err)
	}
	result, err := Run(ctx, pool, migrations.FS)
	if err != nil || len(result.Applied) != 0 {
		t.Fatalf("applied %v err %v", result.Applied, err)
	}
}
