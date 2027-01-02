package authz

import (
	"context"
	"encoding/json"
	"math"
	"net/url"
	"path"
	"strings"
	"time"

	"dingodocs/internal/auth/session"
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
	// Message tells a blocked person what to do next ("" = nothing specific).
	Message string `json:"message,omitempty"`
}

// What a person blocked by the MFA requirement is told when a passkey or
// another organisation's sign-in is involved, because "set up MFA" alone would send them the wrong way.
const (
	MFAPasskeyUnverifiedMessage = "Your passkey signed you in without checking a PIN, fingerprint or face, so it does not count as multi-factor authentication. Set a PIN or biometrics for the passkey and sign in with it again, or use an authenticator app: set one up in Account security, or sign in with your password and code if you already have one."
	MFAPasskeyNotUsedMessage    = "This account has a passkey. Sign out, then sign in with the passkey to continue. If you no longer have it, ask a platform administrator to reset your sign-in methods."
)

// MFACodeNotAskedMessage is for a sign-in through another organisation's
// identity provider, which skipped the authenticator code.
const MFACodeNotAskedMessage = "You signed in through the identity provider of another organisation, which did not ask for the code of your authenticator app. Sign out, then sign in with your password and code to continue here."

// MFAInput mirrors MfaEnforcementInput. GraceDays is the raw JSON value.
// HasPasskey is true only when the user has a registered passkey AND the live
// session was authenticated with a passkey.
type MFAInput struct {
	MFAMode          string
	Role             string
	TwoFactorEnabled bool
	HasPasskey       bool
	TrustedIdPMFA    bool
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
	if in.TwoFactorEnabled || in.HasPasskey || in.TrustedIdPMFA {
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

// normaliseOIDCIssuer canonicalises an OIDC issuer URL for comparison:
// trims whitespace, lowercases scheme and host, and strips trailing slashes.
func normaliseOIDCIssuer(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimRight(s, "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// IsTrustedIdPMFASession evaluates live whether a session's authentication
// provenance satisfies the organisation's trusted-IdP MFA policy. It never
// trusts linked accounts alone (preventing password-login bypass and
// cross-organisation IdP bleed) and never grants trust to impersonation.
func IsTrustedIdPMFASession(organisationID string, policy map[string]any, prov session.AuthProvenance) bool {
	if organisationID == "" || policy == nil {
		return false
	}
	method := strings.TrimSpace(prov.Method)
	if method == "" || method == "impersonation" {
		return false
	}
	sso, ok := policy["sso"].(map[string]any)
	if !ok {
		return false
	}
	enforces, _ := sso["idpEnforcesMfa"].(bool)
	if !enforces {
		return false
	}
	protocol, _ := sso["protocol"].(string)
	configuredIssuer, _ := sso["issuer"].(string)
	configuredIssuer = strings.TrimSpace(configuredIssuer)
	configuredClientID, _ := sso["clientId"].(string)
	configuredClientID = strings.TrimSpace(configuredClientID)
	switch protocol {
	case "saml":
		if method != "saml" {
			return false
		}
		if strings.TrimSpace(prov.ProviderID) != "saml:"+organisationID {
			return false
		}
		if configuredIssuer == "" || strings.TrimSpace(prov.Issuer) == "" {
			return false
		}
		if strings.TrimSpace(prov.Issuer) != configuredIssuer {
			return false
		}
		return true
	case "oidc":
		if method != "oidc" {
			return false
		}
		if configuredIssuer == "" || strings.TrimSpace(prov.Issuer) == "" {
			return false
		}
		if normaliseOIDCIssuer(prov.Issuer) != normaliseOIDCIssuer(configuredIssuer) {
			return false
		}
		if configuredClientID == "" || strings.TrimSpace(prov.ClientID) == "" {
			return false
		}
		if strings.TrimSpace(prov.ClientID) != configuredClientID {
			return false
		}
		// The option had no effect for OIDC in earlier versions, so a stored
		// setting alone changes nothing: somebody has to save it again.
		if confirmed, _ := sso[OIDCMFAConfirmedKey].(bool); !confirmed {
			return false
		}
		return oidcTenantTrusted(policy, configuredIssuer, prov.Tenant)
	default:
		return false
	}
}

// OIDCMFAConfirmedKey marks, inside security_policy.sso, that "the identity
// provider enforces MFA" was saved for an OIDC provider by a version in which
// it takes effect.
const OIDCMFAConfirmedKey = "idpMfaOidcConfirmed"

// OIDCIssuerKind says what, beside the issuer, separates one organisation's
// accounts from everybody else's at an identity provider.
type OIDCIssuerKind int

const (
	// OIDCIssuerDedicated: the issuer itself belongs to the organisation.
	OIDCIssuerDedicated OIDCIssuerKind = iota
	// OIDCIssuerGoogle: one issuer for every Google account; the hd claim
	// names the Workspace domain.
	OIDCIssuerGoogle
	// OIDCIssuerMicrosoft: the issuer names one directory; the tid claim must
	// agree with it.
	OIDCIssuerMicrosoft
	// OIDCIssuerShared: anybody can have an account there and nothing tells
	// them apart.
	OIDCIssuerShared
)

// microsoftPersonalTenant is the directory of all personal Microsoft accounts.
const microsoftPersonalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"

var sharedOIDCHosts = map[string]bool{
	"appleid.apple.com": true, "account.apple.com": true, "gitlab.com": true, "slack.com": true,
	"www.linkedin.com": true, "www.facebook.com": true, "api.login.yahoo.com": true, "id.twitch.tv": true,
	"login.salesforce.com": true, "www.paypal.com": true, "discord.com": true,
}

// ClassifyOIDCIssuer returns the kind and, for Microsoft, the directory ID the
// issuer names ("" when it doesn't name exactly one organisation's directory).
func ClassifyOIDCIssuer(issuer string) (OIDCIssuerKind, string) {
	raw := strings.TrimSpace(issuer)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return OIDCIssuerShared, ""
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "accounts.google.com":
		return OIDCIssuerGoogle, ""
	case strings.HasPrefix(host, "login.microsoftonline.") || host == "login.partner.microsoftonline.cn" ||
		host == "login.windows.net" || strings.HasPrefix(host, "sts.windows.") || host == "login.live.com":
		tenant := strings.ToLower(strings.SplitN(strings.Trim(u.Path, "/"), "/", 2)[0])
		if !db.IsUUID(tenant) || tenant == microsoftPersonalTenant {
			tenant = ""
		}
		return OIDCIssuerMicrosoft, tenant
	case sharedOIDCHosts[host]:
		return OIDCIssuerShared, ""
	}
	return OIDCIssuerDedicated, ""
}

// VerifiedDomains returns the organisation's domains proven by DNS record.
func VerifiedDomains(policy map[string]any) []string {
	list, _ := policy["scimDomains"].([]any)
	var out []string
	for _, item := range list {
		entry, _ := item.(map[string]any)
		domain, _ := entry["domain"].(string)
		verifiedAt, _ := entry["verifiedAt"].(string)
		if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" && strings.TrimSpace(verifiedAt) != "" {
			out = append(out, domain)
		}
	}
	return out
}

func oidcTenantTrusted(policy map[string]any, issuer, tenant string) bool {
	tenant = strings.ToLower(strings.TrimSpace(tenant))
	kind, directory := ClassifyOIDCIssuer(issuer)
	switch kind {
	case OIDCIssuerDedicated:
		return true
	case OIDCIssuerGoogle:
		for _, domain := range VerifiedDomains(policy) {
			if tenant != "" && tenant == domain {
				return true
			}
		}
		return false
	case OIDCIssuerMicrosoft:
		return directory != "" && tenant == directory
	}
	return false
}

// SessionUsedSecondFactor reports whether a session was itself signed in with
// a second factor: a passkey that verified the user, an authenticator or
// backup code, or an identity provider whose MFA is trusted. Second factors
// belong to the account, not to one organisation, so the provider has to be
// trusted by every organisation the person is an active member of; otherwise
// one organisation's provider could add a factor that satisfies another's rule.
func SessionUsedSecondFactor(ctx context.Context, d *db.DB, userID string, prov session.AuthProvenance) (bool, error) {
	switch strings.TrimSpace(prov.Method) {
	case session.MethodPasskey, session.MethodPasswordSecondFactor:
		return true, nil
	case "saml", "oidc":
	default:
		return false, nil
	}
	if !db.IsUUID(userID) {
		return false, nil
	}
	rows, err := d.Q(ctx).Query(ctx, `select o.id::text, o.security_policy from organisation_members m
join organisations o on o.id = m.organisation_id
where m.user_id = $1 and m.deleted_at is null and o.deleted_at is null`, userID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	count := 0
	trusted := true
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return false, err
		}
		var policy map[string]any
		_ = json.Unmarshal(raw, &policy)
		count++
		trusted = trusted && IsTrustedIdPMFASession(id, policy, prov)
	}
	return trusted && count > 0, rows.Err()
}

// LoadMFAEnforcement mirrors loadMfaEnforcement (records mfa_enforced_at the
// first time a user is in scope) without session provenance. Callers with a
// live browser session should prefer LoadMFAEnforcementForSession.
func LoadMFAEnforcement(ctx context.Context, d *db.DB, userID, organisationID, role string) (MFADecision, error) {
	return LoadMFAEnforcementForSession(ctx, d, userID, organisationID, role, session.AuthProvenance{})
}

// LoadMFAEnforcementForSession evaluates the organisation's MFA requirement
// against the user's TOTP enrolment, live passkey session provenance (requiring
// both a registered passkey and a session in which a passkey verified the
// user), and live session provenance against the organisation's SSO policy.
// A passkey sign-in without user verification is one factor: it satisfies
// nothing, also when the account has an authenticator it did not ask for.
// users/passkeys/organisations: no RLS (system path).
func LoadMFAEnforcementForSession(ctx context.Context, d *db.DB, userID, organisationID, role string, prov session.AuthProvenance) (MFADecision, error) {
	// Malformed identifiers fail closed (blocked) rather than reaching a uuid
	// cast (SQLSTATE 22P02) or silently skipping the MFA guard.
	if !db.IsUUID(userID) || !db.IsUUID(organisationID) {
		return MFADecision{InScope: true, Blocked: true}, nil
	}
	now := time.Now()
	var twoFactor bool
	var hasPasskey, passkeyCounts bool
	var enforcedAt *time.Time
	var policyRaw []byte
	err := d.System().QueryRow(ctx, `select u.two_factor_enabled,
       exists (select 1 from passkeys p where p.user_id = u.id) as has_passkey,
       exists (select 1 from passkeys p where p.user_id = u.id and p.user_verified is not false) as passkey_counts,
       u.mfa_enforced_at, o.security_policy
from users u join organisations o on o.id = $2
where u.id = $1 and o.deleted_at is null limit 1`, userID, organisationID).Scan(&twoFactor, &hasPasskey, &passkeyCounts, &enforcedAt, &policyRaw)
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
	method := strings.TrimSpace(prov.Method)
	passkeyMFA := hasPasskey && method == session.MethodPasskey
	unverifiedPasskey := method == session.MethodPasskeyUnverified
	trustedIdP := IsTrustedIdPMFASession(organisationID, policy, prov)
	// An organisation that trusts its provider lets SAML sign-ins skip the
	// authenticator code. That is its own decision and proves nothing to others.
	codeSkipped := method == "saml"
	decision := DecideMFAEnforcement(MFAInput{
		MFAMode: mode, Role: role, TwoFactorEnabled: twoFactor && !unverifiedPasskey && !codeSkipped, HasPasskey: passkeyMFA,
		TrustedIdPMFA: trustedIdP, MFAEnforcedAt: enforcedAt, GraceDays: policy["mfaGracePeriodDays"], Now: now,
	})
	if decision.Blocked {
		switch {
		case twoFactor && codeSkipped:
			decision.Message = MFACodeNotAskedMessage
		case unverifiedPasskey || (hasPasskey && !passkeyCounts):
			decision.Message = MFAPasskeyUnverifiedMessage
		case hasPasskey:
			decision.Message = MFAPasskeyNotUsedMessage
		}
	}
	if decision.RecordEnforcedAt && found {
		if _, err := d.System().Exec(ctx, `update users set mfa_enforced_at = $2 where id = $1 and mfa_enforced_at is null`, userID, now); err != nil {
			return decision, err
		}
	}
	return decision, nil
}
