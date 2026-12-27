package authz

import (
	"context"
	"encoding/json"
	"math"
	"path"
	"strings"
	"time"

	"dingodocs/internal/db"
)

// Ports src/lib/auth/mfa-policy.ts.

const (
	MFARequiredMessage = "Multi-factor authentication is required"
	MFAEnrolmentPath   = "/account/security"
)

var mfaAdminRoles = map[string]bool{
	string(PlatformAdministrator): true, string(OrganisationOwner): true,
	string(OrganisationAdministrator): true, string(ClientAdministrator): true,
}

// MFADecision mirrors MfaEnforcementDecision.
type MFADecision struct {
	InScope          bool `json:"inScope"`
	Satisfied        bool `json:"satisfied"`
	Blocked          bool `json:"blocked"`
	RecordEnforcedAt bool `json:"recordEnforcedAt"`
}

// MFAInput mirrors MfaEnforcementInput. GraceDays is the raw JSON value.
type MFAInput struct {
	MFAMode          string
	Role             string
	TwoFactorEnabled bool
	MFAEnforcedAt    *time.Time
	GraceDays        any
	Now              time.Time
}

func graceDaysFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

// DecideMFAEnforcement mirrors decideMfaEnforcement.
func DecideMFAEnforcement(in MFAInput) MFADecision {
	inScope := in.MFAMode == "all_users_required" || (in.MFAMode == "admin_required" && mfaAdminRoles[in.Role])
	if !inScope {
		return MFADecision{}
	}
	record := in.MFAEnforcedAt == nil
	if in.TwoFactorEnabled {
		return MFADecision{InScope: true, Satisfied: true, RecordEnforcedAt: record}
	}
	const maxGraceDays = 36500 // ~100 years; prevents time.Duration int64 overflow
	grace, ok := graceDaysFloat(in.GraceDays)
	if in.Now.IsZero() || !ok || math.IsNaN(grace) || math.IsInf(grace, 0) || grace <= 0 || grace > maxGraceDays {
		return MFADecision{InScope: true, Blocked: true, RecordEnforcedAt: record}
	}
	started := in.Now
	if in.MFAEnforcedAt != nil {
		started = *in.MFAEnforcedAt
	}
	deadline := started.Add(time.Duration(grace * float64(24*time.Hour)))
	return MFADecision{InScope: true, Blocked: !in.Now.Before(deadline), RecordEnforcedAt: record}
}

func pathnameOnly(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

func hasUnsafePathSyntax(p string) bool {
	if strings.Contains(p, "\\") {
		return true
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return true
		}
	}
	lower := strings.ToLower(p)
	return strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00")
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func cleanAllowlistPath(p string) (string, bool) {
	raw := pathnameOnly(p)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.Contains(raw, "//") {
		return "", false
	}
	if hasUnsafePathSyntax(raw) || hasDotSegment(raw) {
		return "", false
	}
	return path.Clean(raw), true
}

func isAPIPath(raw string) bool {
	if !strings.HasPrefix(raw, "/") {
		return false
	}
	clean := path.Clean(raw)
	return clean == "/api" || strings.HasPrefix(clean, "/api/")
}

// IsAccountSecurityPath mirrors isAccountSecurityPath.
func IsAccountSecurityPath(p string) bool {
	clean, ok := cleanAllowlistPath(p)
	if !ok {
		return false
	}
	return clean == MFAEnrolmentPath || strings.HasPrefix(clean, MFAEnrolmentPath+"/")
}

// IsAuthAPIPath mirrors isAuthApiPath.
func IsAuthAPIPath(p string) bool {
	clean, ok := cleanAllowlistPath(p)
	if !ok {
		return false
	}
	return clean == "/api/auth" || strings.HasPrefix(clean, "/api/auth/")
}

// MFAEffect is allow | redirect | deny.
type MFAEffect string

const (
	MFAAllow    MFAEffect = "allow"
	MFARedirect MFAEffect = "redirect"
	MFADeny     MFAEffect = "deny"
)

// MFAAccessDecision mirrors mfaAccessDecision. In Go, "serverAction" means
// any non-GET/HEAD request (including every /api/app mutation).
func MFAAccessDecision(blocked bool, pathname, method string) MFAEffect {
	if !blocked || IsAuthAPIPath(pathname) {
		return MFAAllow
	}
	action := method != "GET" && method != "HEAD"
	if !action && IsAccountSecurityPath(pathname) {
		return MFAAllow
	}
	raw := pathnameOnly(pathname)
	if action || raw == "" || !strings.HasPrefix(raw, "/") || hasUnsafePathSyntax(raw) || isAPIPath(raw) {
		return MFADeny
	}
	return MFARedirect
}

// LoadMFAEnforcement mirrors loadMfaEnforcement (records mfa_enforced_at the
// first time a user is in scope). users/organisations: no RLS (system path).
func LoadMFAEnforcement(ctx context.Context, d *db.DB, userID, organisationID, role string) (MFADecision, error) {
	// Malformed identifiers fail closed (blocked) rather than reaching a uuid
	// cast (SQLSTATE 22P02) or silently skipping the MFA guard.
	if !db.IsUUID(userID) || !db.IsUUID(organisationID) {
		return MFADecision{InScope: true, Blocked: true}, nil
	}
	now := time.Now()
	var twoFactor bool
	var enforcedAt *time.Time
	var policyRaw []byte
	err := d.System().QueryRow(ctx, `select u.two_factor_enabled, u.mfa_enforced_at, o.security_policy
from users u join organisations o on o.id = $2
where u.id = $1 and o.deleted_at is null limit 1`, userID, organisationID).Scan(&twoFactor, &enforcedAt, &policyRaw)
	found := true
	if db.IsNoRows(err) {
		found, err = false, nil
	}
	if err != nil {
		return MFADecision{}, err
	}
	var policy map[string]any
	_ = json.Unmarshal(policyRaw, &policy)
	mode, _ := policy["mfaMode"].(string)
	decision := DecideMFAEnforcement(MFAInput{
		MFAMode: mode, Role: role, TwoFactorEnabled: twoFactor,
		MFAEnforcedAt: enforcedAt, GraceDays: policy["mfaGracePeriodDays"], Now: now,
	})
	if decision.RecordEnforcedAt && found {
		if _, err := d.System().Exec(ctx, `update users set mfa_enforced_at = $2 where id = $1 and mfa_enforced_at is null`, userID, now); err != nil {
			return decision, err
		}
	}
	return decision, nil
}
