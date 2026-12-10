package db

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// JSON parity types. Drizzle (postgres-js, mode default) returned:
//   - timestamptz -> JS Date -> JSON "2026-01-02T03:04:05.678Z" (UTC, ms)
//   - date        -> string "2026-01-02"
//   - numeric     -> string "7.5" (exact text from Postgres)
// Use these in response structs so /api/v1 JSON stays byte-compatible.

// Time is a timestamptz that marshals like JS Date.toJSON().
type Time struct{ time.Time }

// JSTime formats t like Date.prototype.toISOString().
func JSTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (t Time) MarshalJSON() ([]byte, error) { return json.Marshal(JSTime(t.Time)) }

func (t *Time) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.Parse(time.RFC3339Nano, s)
	t.Time = v
	return err
}

func (t *Time) ScanTimestamptz(v pgtype.Timestamptz) error {
	if !v.Valid {
		return fmt.Errorf("cannot scan NULL into db.Time (use *db.Time)")
	}
	t.Time = v.Time
	return nil
}

func (t Time) TimestamptzValue() (pgtype.Timestamptz, error) {
	return pgtype.Timestamptz{Time: t.Time, Valid: true}, nil
}

// Date is a SQL date that marshals as "YYYY-MM-DD".
type Date struct{ time.Time }

func (d Date) String() string { return d.Format("2006-01-02") }

func (d Date) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Date) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.Parse("2006-01-02", s)
	d.Time = v
	return err
}

func (d *Date) ScanDate(v pgtype.Date) error {
	if !v.Valid {
		return fmt.Errorf("cannot scan NULL into db.Date (use *db.Date)")
	}
	d.Time = v.Time
	return nil
}

func (d Date) DateValue() (pgtype.Date, error) {
	return pgtype.Date{Time: d.Time, Valid: true}, nil
}

// Numeric: scan numeric columns with a ::text cast into string / *string
// (e.g. `select cvss_score::text`) to keep Postgres' exact representation.
