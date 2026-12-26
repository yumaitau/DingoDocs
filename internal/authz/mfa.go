package authz

import (
	"context"
	"encoding/json"
	"math"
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
	grace, ok := in.GraceDays.(float64)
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

// IsAccountSecurityPath mirrors isAccountSecurityPath.
func IsAccountSecurityPath(p string) bool {
	p = pathnameOnly(p)
	return p == MFAEnrolmentPath || strings.HasPrefix(p, MFAEnrolmentPath+"/")
}

// IsAuthAPIPath mirrors isAuthApiPath.
func IsAuthAPIPath(p string) bool {
	p = pathnameOnly(p)
	return p == "/api/auth" || strings.HasPrefix(p, "/api/auth/")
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
	if action || pathname == "" || strings.HasPrefix(pathname, "/api/") {
		return MFADeny
	}
	return MFARedirect
}

// LoadMFAEnforcement mirrors loadMfaEnforcement (records mfa_enforced_at the
// first time a user is in scope). users/organisations: no RLS (system path).
func LoadMFAEnforcement(ctx context.Context, d *db.DB, userID, organisationID, role string) (MFADecision, error) {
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
