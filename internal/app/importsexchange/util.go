package importsexchange

import (
	"context"
	"encoding/json"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
)

// errExchangeScope mirrors ExchangeScopeError (404 not_found).
func errExchangeScope() *apperr.Error {
	e := apperr.NotFound("The requested exchange resource was not found")
	e.Name = "ExchangeScopeError"
	return e
}

func isNoRows(err error) bool { return db.IsNoRows(err) }

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func newUUID() string { return uuid.NewString() }

// zodUUID is z.string().uuid() (RFC 9562 versions 1-8, nil and max).
var zodUUID = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`)

func isZodUUID(s string) bool { return zodUUID.MatchString(s) }

func jsNow() string { return db.JSTime(time.Now()) }

// orderedJSON builds a metadata object (jsonb normalises key order anyway).
func orderedJSON(kv ...any) map[string]any {
	out := make(map[string]any, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// auditRow is a raw audit_events insert. data-exchange.ts and
// uploadEvidenceWith inserted audit rows directly (no request metadata, no
// SIEM forwarding), unlike recordAudit; keep that.
type auditRow struct {
	OrganisationID, ActorID, Action, TargetType, TargetID string
	Metadata, PreviousValues                              map[string]any
}

func insertAudit(ctx context.Context, d *app.Deps, a auditRow) error {
	a.Metadata = audit.ApplyImpersonation(ctx, &a.ActorID, a.Metadata)
	meta, _ := json.Marshal(a.Metadata)
	if a.Metadata == nil {
		meta = []byte("{}")
	}
	var prev any
	if a.PreviousValues != nil {
		b, _ := json.Marshal(a.PreviousValues)
		prev = string(b)
	}
	// audit_events has no RLS; Q(ctx) commits with the surrounding transaction.
	_, err := d.DB.Q(ctx).Exec(ctx, `insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata, previous_values)
values ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb)`,
		nullable(a.OrganisationID), nullable(a.ActorID), a.Action, a.TargetType, nullable(a.TargetID), string(meta), prev)
	return err
}

// assertWritable mirrors assertEngagementWritable.
func assertWritable(status string, archivedAt *time.Time) error {
	if archivedAt != nil || status == "archived" || status == "cancelled" {
		return apperr.EngagementReadOnly()
	}
	return nil
}

// toFixed1 is Number.prototype.toFixed(1) (ties round away from zero, using
// the exact binary value like ECMAScript) with guards against non-finite inputs.
func toFixed1(x float64) string {
	if math.IsNaN(x) {
		return "NaN"
	}
	if math.IsInf(x, 1) {
		return "Infinity"
	}
	if math.IsInf(x, -1) {
		return "-Infinity"
	}
	if math.Abs(x) >= 1e21 {
		return strconv.FormatFloat(x, 'g', -1, 64)
	}
	neg := x < 0
	if neg {
		x = -x
	}
	r := new(big.Rat).SetFloat64(x)
	r.Mul(r, big.NewRat(10, 1))
	r.Add(r, big.NewRat(1, 2))
	n := new(big.Int).Quo(r.Num(), r.Denom()) // floor for non-negative values
	s := n.String()
	if len(s) == 1 {
		s = "0" + s
	}
	out := s[:len(s)-1] + "." + s[len(s)-1:]
	if neg && n.Sign() > 0 {
		return "-" + out
	}
	return out
}

// positiveDays mirrors positiveDays (src/lib/clients/policy.ts):
// `typeof value === "number" ? value : Number(value)`, finite, in
// (0, 36500], floored. Number() is scanner.ToNumber (trims, accepts hex,
// Infinity and single-element arrays like JavaScript).
func positiveDays(v any) (int, bool) {
	days := scanner.ToNumber(v)
	if math.IsNaN(days) || math.IsInf(days, 0) || days <= 0 || days > 36_500 {
		return 0, false
	}
	return int(math.Floor(days)), true
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func scannerStringify(v any) string { return scanner.Stringify(v) }
