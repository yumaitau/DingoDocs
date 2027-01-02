// Package dbtest gives the tests of a package a database of their own.
//
// Packages are tested at the same time on TEST_DATABASE_URL. That is fine for
// rows that belong to an organisation, but not for tests that read or change
// something of the whole installation: the delivery queue, or the session
// limits, which shorten every session there is.
package dbtest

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

// Main runs the tests of a package on a new, migrated database, and removes it
// afterwards. Without TEST_DATABASE_URL it only runs them. Call it from TestMain.
func Main(m *testing.M) {
	remove, err := ownDatabase()
	if err != nil {
		fmt.Fprintln(os.Stderr, "database for these tests:", err)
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
	name := "dingodocs_own_" + hex.EncodeToString(random[:]) + "_e2e"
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
