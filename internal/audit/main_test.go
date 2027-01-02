package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/db/migrate"
	"dingodocs/internal/db/migrations"
)

// The delivery worker claims due events of the whole table, and the overall
// status counts all of them. Tests of other packages run at the same time and
// store such events too, so these tests get a database of their own.
func TestMain(m *testing.M) {
	remove, err := ownDatabase()
	if err != nil {
		fmt.Fprintln(os.Stderr, "database for the audit tests:", err)
		os.Exit(1)
	}
	code := m.Run()
	remove()
	os.Exit(code)
}

func ownDatabase() (remove func(), err error) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		return func() {}, nil
	}
	ctx := context.Background()
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, err
	}
	server, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	var random [6]byte
	_, _ = rand.Read(random[:])
	name := "dingodocs_audit_" + hex.EncodeToString(random[:]) + "_e2e"
	if _, err := server.Exec(ctx, "create database "+name+" template template0"); err != nil {
		server.Close()
		return nil, err
	}
	remove = func() {
		if _, err := server.Exec(ctx, "drop database if exists "+name+" with (force)"); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		server.Close()
	}
	u.Path = "/" + name
	pool, err := pgxpool.New(ctx, u.String())
	if err == nil {
		_, err = migrate.Run(ctx, pool, migrations.FS)
		pool.Close()
	}
	if err != nil {
		remove()
		return nil, err
	}
	return remove, os.Setenv("TEST_DATABASE_URL", u.String())
}
