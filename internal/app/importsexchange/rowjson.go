package importsexchange

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

//go:generate python3 -I tools/gen_tables.py

// column is one Drizzle column: TS property (JSON key), SQL name, SQL type.
type column struct{ key, name, sqlType string }

// rowJSON returns a SQL expression that renders a row of `table` (reachable
// as `alias`) exactly like a Drizzle select did after JSON serialisation:
// camelCase keys in schema order, timestamps as JS Date.toJSON() strings,
// numerics and dates as strings, jsonb raw. keys selects (and orders) a
// subset; empty means every column.
func rowJSON(table, alias string, keys ...string) string {
	cols, ok := tableColumns[table]
	if !ok {
		panic("rowJSON: unknown table " + table)
	}
	if len(keys) > 0 {
		byKey := map[string]column{}
		for _, c := range cols {
			byKey[c.key] = c
		}
		cols = cols[:0:0]
		for _, k := range keys {
			c, ok := byKey[k]
			if !ok {
				panic(fmt.Sprintf("rowJSON: %s has no column %s", table, k))
			}
			cols = append(cols, c)
		}
	}
	if len(cols) > 50 {
		panic("rowJSON: json_build_object takes at most 50 pairs")
	}
	parts := make([]string, 0, len(cols))
	for _, c := range cols {
		parts = append(parts, "'"+c.key+"', "+jsonValueSQL(alias+"."+c.name, c.sqlType))
	}
	return "json_build_object(" + strings.Join(parts, ", ") + ")::text"
}

func jsonValueSQL(ref, sqlType string) string {
	switch {
	case sqlType == "timestamp with time zone":
		return jsTimeSQL(ref)
	case strings.HasPrefix(sqlType, "numeric"), sqlType == "date":
		return ref + "::text"
	}
	return ref
}

// jsTimeSQL renders a timestamptz like Date.prototype.toJSON().
func jsTimeSQL(ref string) string {
	return `to_char(` + ref + ` at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
}

// compactJSON compacts Postgres json text output.
func compactJSON(raw string) json.RawMessage {
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(raw)); err != nil {
		return json.RawMessage(raw)
	}
	return b.Bytes()
}
