package authfederation

import (
	"context"
	"encoding/json"

	"dingodocs/internal/db"
)

// ScimDomain mirrors SecurityPolicy["scimDomains"][number]. verifiedAt is
// an ISO string; absent until verified.
type ScimDomain struct {
	Domain     string  `json:"domain"`
	Token      string  `json:"token"`
	VerifiedAt *string `json:"verifiedAt,omitempty"`
}

// SSOPolicy mirrors SecurityPolicy["sso"].
type SSOPolicy struct {
	Protocol              string            `json:"protocol"`
	Issuer                string            `json:"issuer"`
	ClientID              string            `json:"clientId"`
	ClientSecretEncrypted string            `json:"clientSecretEncrypted,omitempty"`
	EntryPoint            string            `json:"entryPoint,omitempty"`
	Certificate           string            `json:"certificate,omitempty"`
	GroupRoles            map[string]string `json:"groupRoles,omitempty"`
	EmailAttribute        string            `json:"emailAttribute,omitempty"`
	GroupsAttribute       string            `json:"groupsAttribute,omitempty"`
	JITProvisioning       bool              `json:"jitProvisioning,omitempty"`
	AllowIdpInitiated     bool              `json:"allowIdpInitiated,omitempty"`
	IdpEnforcesMFA        bool              `json:"idpEnforcesMfa,omitempty"`
}

// SecurityPolicy is the subset of organisations.security_policy this
// domain reads. Writes go through rawPolicy so unknown keys (mfaMode, …)
// survive untouched, like `{ ...policy, scimDomains }` in TS.
type SecurityPolicy struct {
	ScimGroupRoles map[string]string `json:"scimGroupRoles,omitempty"`
	ScimDomains    []ScimDomain      `json:"scimDomains,omitempty"`
	SSO            *SSOPolicy        `json:"sso,omitempty"`
}

func parsePolicy(raw []byte) SecurityPolicy {
	var p SecurityPolicy
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	return p
}

// rawPolicy keeps every key of the stored jsonb (in a map; key order in
// jsonb is normalised by Postgres anyway).
type rawPolicy map[string]json.RawMessage

func parseRawPolicy(raw []byte) rawPolicy {
	p := rawPolicy{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	return p
}

func (p rawPolicy) domains() []ScimDomain {
	var out []ScimDomain
	if v, ok := p["scimDomains"]; ok {
		_ = json.Unmarshal(v, &out)
	}
	return out
}

func (p rawPolicy) setDomains(domains []ScimDomain) {
	if domains == nil {
		domains = []ScimDomain{}
	}
	b, _ := json.Marshal(domains)
	p["scimDomains"] = b
}

// IsVerifiedScimDomain mirrors isVerifiedScimDomain (exact match only).
func IsVerifiedScimDomain(policy SecurityPolicy, domain string) bool {
	if domain == "" {
		return false
	}
	for _, d := range policy.ScimDomains {
		if d.Domain == domain && d.VerifiedAt != nil && *d.VerifiedAt != "" {
			return true
		}
	}
	return false
}

// loadSecurityPolicy reads an organisation's policy (any deleted state,
// like scim.ts loadSecurityPolicy). organisations has no RLS.
func loadSecurityPolicy(ctx context.Context, q db.Querier, organisationID string) (SecurityPolicy, error) {
	var raw []byte
	err := q.QueryRow(ctx, `select security_policy from organisations where id = $1 limit 1`, organisationID).Scan(&raw)
	if err != nil && !db.IsNoRows(err) {
		return SecurityPolicy{}, err
	}
	return parsePolicy(raw), nil
}
