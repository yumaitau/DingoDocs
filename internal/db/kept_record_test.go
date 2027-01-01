package db

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestIsKeptRecord(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&pgconn.PgError{Code: "P0001", Message: "audit_events is append-only"}, true},
		{fmt.Errorf("delete: %w", &pgconn.PgError{Code: "23503"}), true},
		{&pgconn.PgError{Code: "23001"}, true},
		{&pgconn.PgError{Code: "P0001", Message: "another trigger"}, false},
		{&pgconn.PgError{Code: "23505"}, false},
		{errors.New("connection reset"), false},
		{nil, false},
	} {
		if got := IsKeptRecord(c.err); got != c.want {
			t.Errorf("%v: %v", c.err, got)
		}
	}
}
