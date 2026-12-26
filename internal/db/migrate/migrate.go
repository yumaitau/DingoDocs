// Package migrate applies the embedded SQL migrations with the exact
// semantics of drizzle-orm 0.45 (pg-core/dialect.js migrate +
// migrator.js readMigrationFiles), so databases migrated by drizzle-kit or
// dist/migrate.cjs are recognised and vice versa:
//
//   - journal entries come from meta/_journal.json in order;
//   - hash = hex(sha256(file bytes));  created_at = journal "when" (ms);
//   - table drizzle.__drizzle_migrations(id serial, hash text, created_at bigint);
//   - the last applied row is the one with the greatest created_at; every
//     migration whose "when" is greater is applied, all in ONE transaction;
//   - each file is split on "--> statement-breakpoint" and every chunk is
//     executed as-is (simple protocol, like sql.raw).
//
// scripts/run-migrations.ts additionally held pg_advisory_lock(1376323284)
// on a dedicated connection around migrate(); Run does the same.
package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LockID is the advisory lock used by scripts/run-migrations.ts.
const LockID int64 = 1_376_323_284

const breakpoint = "--> statement-breakpoint"

// Migration is one journal entry.
type Migration struct {
	Tag          string
	FolderMillis int64
	Hash         string
	Statements   []string
}

type journal struct {
	Entries []struct {
		Idx         int    `json:"idx"`
		When        int64  `json:"when"`
		Tag         string `json:"tag"`
		Breakpoints bool   `json:"breakpoints"`
	} `json:"entries"`
}

// Read loads migrations from fsys (root containing *.sql and meta/).
func Read(fsys fs.FS) ([]Migration, error) {
	raw, err := fs.ReadFile(fsys, "meta/_journal.json")
	if err != nil {
		return nil, fmt.Errorf("can't find meta/_journal.json file: %w", err)
	}
	var j journal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("invalid _journal.json: %w", err)
	}
	out := make([]Migration, 0, len(j.Entries))
	for _, e := range j.Entries {
		body, err := fs.ReadFile(fsys, e.Tag+".sql")
		if err != nil {
			return nil, fmt.Errorf("no file %s.sql found: %w", e.Tag, err)
		}
		sum := sha256.Sum256(body)
		out = append(out, Migration{
			Tag:          e.Tag,
			FolderMillis: e.When,
			Hash:         hex.EncodeToString(sum[:]),
			Statements:   strings.Split(string(body), breakpoint),
		})
	}
	return out, nil
}

// Result reports what Run did.
type Result struct {
	Applied []string // tags applied in this run
}

// Run takes the advisory lock and applies pending migrations.
func Run(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS) (Result, error) {
	migrations, err := Read(fsys)
	if err != nil {
		return Result{}, err
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return Result{}, err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "select pg_advisory_lock($1)", LockID); err != nil {
		return Result{}, err
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, "select pg_advisory_unlock($1)", LockID)
	}()
	return apply(ctx, conn.Conn(), migrations)
}

func apply(ctx context.Context, conn *pgx.Conn, migrations []Migration) (Result, error) {
	var result Result
	if _, err := conn.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS "drizzle"`); err != nil {
		return result, err
	}
	if _, err := conn.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS "drizzle"."__drizzle_migrations" (
				id SERIAL PRIMARY KEY,
				hash text NOT NULL,
				created_at bigint
			)
		`); err != nil {
		return result, err
	}
	var last *int64
	row := conn.QueryRow(ctx, `select created_at from "drizzle"."__drizzle_migrations" order by created_at desc limit 1`)
	var createdAt *int64
	switch err := row.Scan(&createdAt); err {
	case nil:
		last = createdAt
	case pgx.ErrNoRows:
	default:
		return result, err
	}
	err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, m := range migrations {
			if last != nil && *last >= m.FolderMillis {
				continue
			}
			for _, stmt := range m.Statements {
				// Simple protocol, like drizzle's sql.raw (no parameters).
				if _, err := tx.Exec(ctx, stmt, pgx.QueryExecModeSimpleProtocol); err != nil {
					return fmt.Errorf("migration %s: %w", m.Tag, err)
				}
			}
			if _, err := tx.Exec(ctx, `insert into "drizzle"."__drizzle_migrations" ("hash", "created_at") values($1, $2)`, m.Hash, m.FolderMillis); err != nil {
				return err
			}
			result.Applied = append(result.Applied, m.Tag)
		}
		return nil
	})
	if err != nil {
		result.Applied = nil
	}
	return result, err
}

// Pending lists tags that Run would apply (read-only).
func Pending(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS) ([]string, error) {
	migrations, err := Read(fsys)
	if err != nil {
		return nil, err
	}
	var exists bool
	if err := pool.QueryRow(ctx, `select to_regclass('drizzle.__drizzle_migrations') is not null`).Scan(&exists); err != nil {
		return nil, err
	}
	var last *int64
	if exists {
		if err := pool.QueryRow(ctx, `select max(created_at) from "drizzle"."__drizzle_migrations"`).Scan(&last); err != nil {
			return nil, err
		}
	}
	var out []string
	for _, m := range migrations {
		if last == nil || *last < m.FolderMillis {
			out = append(out, m.Tag)
		}
	}
	return out, nil
}
