package authfederation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
)

// Ports src/server/services/domain-verification.ts.

const (
	ScimDomainTxtPrefix       = "_dingodocs-verification"
	txtValuePrefix            = "dingodocs-domain-verification="
	maxDomainsPerOrganisation = 20
)

// SharedEmailProviderDomains mirrors sharedEmailProviderDomains.
var SharedEmailProviderDomains = []string{
	"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
	"yahoo.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com",
	"gmx.com", "bigpond.com",
}

var publicSecondLevelLabels = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "co": true, "ac": true, "id": true, "asn": true,
}

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	tldPattern   = regexp.MustCompile(`^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
)

// ScimDomainError mirrors ScimDomainError (user-facing message).
type ScimDomainError struct{ Message string }

func (e *ScimDomainError) Error() string      { return e.Message }
func (e *ScimDomainError) UserFacing() string { return e.Message }

func domainErr(format string, args ...any) error {
	return &ScimDomainError{Message: fmt.Sprintf(format, args...)}
}

func validLabel(label string) bool {
	return labelPattern.MatchString(label) && !strings.HasPrefix(label, "-") && !strings.HasSuffix(label, "-")
}

// jsTrim mirrors String.prototype.trim for the whitespace we care about.
func jsTrim(s string) string { return strings.TrimSpace(s) }

// NormaliseScimDomain mirrors normaliseScimDomain.
func NormaliseScimDomain(input string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(jsTrim(input)), ".")
	labels := strings.Split(domain, ".")
	ok := len(domain) <= 253 && len(labels) >= 2 && tldPattern.MatchString(labels[len(labels)-1])
	if ok {
		for _, l := range labels {
			if !validLabel(l) {
				ok = false
				break
			}
		}
	}
	if !ok {
		return "", domainErr("Enter a valid domain name, such as example.com")
	}
	if len(labels) == 2 && publicSecondLevelLabels[labels[0]] {
		return "", domainErr("%s is a public suffix and can't be claimed", domain)
	}
	for _, p := range SharedEmailProviderDomains {
		if domain == p || strings.HasSuffix(domain, "."+p) {
			return "", domainErr("%s is a shared email provider and can't be claimed", domain)
		}
	}
	return domain, nil
}

// ScimDomainTxtName mirrors scimDomainTxtName.
func ScimDomainTxtName(domain string) string { return ScimDomainTxtPrefix + "." + domain }

// ScimDomainTxtValue mirrors scimDomainTxtValue.
func ScimDomainTxtValue(token string) string { return txtValuePrefix + token }

// EmailDomain mirrors emailDomain; "" means undefined.
func EmailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(jsTrim(email[at+1:])), ".")
}

// TxtResolver mirrors TxtResolver: TXT records as chunk lists.
type TxtResolver func(ctx context.Context, hostname string) ([][]string, error)

const defaultDNSTimeout = 10 * time.Second

// DefaultTxtResolver uses the system resolver with a bounded timeout. Go's
// LookupTXT already joins the character-strings of one record, so each record
// is a single chunk.
func DefaultTxtResolver(ctx context.Context, hostname string) ([][]string, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()
	records, err := net.DefaultResolver.LookupTXT(lookupCtx, hostname)
	if err != nil {
		return nil, err
	}
	out := make([][]string, len(records))
	for i, r := range records {
		out[i] = []string{r}
	}
	return out, nil
}

// TxtRecordMatches mirrors txtRecordMatches.
func TxtRecordMatches(ctx context.Context, domain, token string, resolver TxtResolver) bool {
	if resolver == nil {
		resolver = DefaultTxtResolver
	}
	records, err := resolver(ctx, ScimDomainTxtName(domain))
	if err != nil {
		return false
	}
	expected := ScimDomainTxtValue(token)
	for _, chunks := range records {
		if strings.TrimSpace(strings.Join(chunks, "")) == expected {
			return true
		}
	}
	return false
}

// DomainActor is { organisationId, userId }.
type DomainActor struct{ OrganisationID, UserID string }

// DomainService implements the SCIM domain functions against the DB. All
// tables involved (organisations, audit_events) have no RLS; the queries
// use Q(ctx) so they join a caller's transaction when one exists.
type DomainService struct {
	DB       *db.DB
	Audit    *audit.Logger
	Resolver TxtResolver
	Now      func() time.Time
}

func (s *DomainService) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *DomainService) loadPolicy(ctx context.Context, organisationID string) (rawPolicy, error) {
	var raw []byte
	err := s.DB.Q(ctx).QueryRow(ctx, `select security_policy from organisations where id = $1 and deleted_at is null limit 1`, organisationID).Scan(&raw)
	if db.IsNoRows(err) {
		return nil, domainErr("Organisation not found")
	}
	if err != nil {
		return nil, err
	}
	return parseRawPolicy(raw), nil
}

// ListScimDomains mirrors listScimDomains.
func (s *DomainService) ListScimDomains(ctx context.Context, organisationID string) ([]ScimDomain, error) {
	p, err := s.loadPolicy(ctx, organisationID)
	if err != nil {
		return nil, err
	}
	d := p.domains()
	if d == nil {
		d = []ScimDomain{}
	}
	return d, nil
}

func (s *DomainService) lockPolicy(ctx context.Context, organisationID string) (rawPolicy, error) {
	var raw []byte
	err := s.DB.Q(ctx).QueryRow(ctx, `select security_policy from organisations where id = $1 and deleted_at is null limit 1 for update`, organisationID).Scan(&raw)
	if db.IsNoRows(err) {
		return nil, domainErr("Organisation not found")
	}
	if err != nil {
		return nil, err
	}
	return parseRawPolicy(raw), nil
}

func (s *DomainService) savePolicy(ctx context.Context, organisationID string, p rawPolicy) error {
	b, err := jsonMarshal(p)
	if err != nil {
		return err
	}
	_, err = s.DB.Q(ctx).Exec(ctx, `update organisations set security_policy = $2, updated_at = $3 where id = $1`, organisationID, b, s.now())
	return err
}

func (s *DomainService) audit(ctx context.Context, actor DomainActor, action, domain string, extra map[string]any) error {
	metadata := map[string]any{"domain": domain}
	for k, v := range extra {
		metadata[k] = v
	}
	return insertAudit(ctx, s.Audit, s.DB, auditRow{
		OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: action,
		TargetType: "scim_domain", TargetID: domain, Metadata: metadata,
	})
}

// AddScimDomain mirrors addScimDomain.
func (s *DomainService) AddScimDomain(ctx context.Context, actor DomainActor, input string) (ScimDomain, error) {
	if audit.IsImpersonating(ctx) {
		return ScimDomain{}, apperr.PermissionDenied("scim_domain:manage", audit.ImpersonationRefusalMessage("change verified SCIM domains"))
	}
	domain, err := NormaliseScimDomain(input)
	if err != nil {
		return ScimDomain{}, err
	}
	var entry ScimDomain
	err = s.DB.Tx(ctx, func(ctx context.Context) error {
		p, err := s.lockPolicy(ctx, actor.OrganisationID)
		if err != nil {
			return err
		}
		domains := p.domains()
		for _, d := range domains {
			if d.Domain == domain {
				return domainErr("%s has already been added", domain)
			}
		}
		if len(domains) >= maxDomainsPerOrganisation {
			return domainErr("An organisation can have at most %d SCIM domains", maxDomainsPerOrganisation)
		}
		token := make([]byte, 16)
		if _, err := rand.Read(token); err != nil {
			return err
		}
		entry = ScimDomain{Domain: domain, Token: hex.EncodeToString(token)}
		p.setDomains(append(domains, entry))
		if err := s.savePolicy(ctx, actor.OrganisationID, p); err != nil {
			return err
		}
		return s.audit(ctx, actor, "scim.domain.added", domain, nil)
	})
	return entry, err
}

// VerifyScimDomain mirrors verifyScimDomain. The DNS lookup happens before
// any lock is taken.
func (s *DomainService) VerifyScimDomain(ctx context.Context, actor DomainActor, input string) (ScimDomain, error) {
	if audit.IsImpersonating(ctx) {
		return ScimDomain{}, apperr.PermissionDenied("scim_domain:manage", audit.ImpersonationRefusalMessage("change verified SCIM domains"))
	}
	domain, err := NormaliseScimDomain(input)
	if err != nil {
		return ScimDomain{}, err
	}
	list, err := s.ListScimDomains(ctx, actor.OrganisationID)
	if err != nil {
		return ScimDomain{}, err
	}
	var pending *ScimDomain
	for i := range list {
		if list[i].Domain == domain {
			pending = &list[i]
			break
		}
	}
	if pending == nil {
		return ScimDomain{}, domainErr("%s has not been added", domain)
	}
	if pending.VerifiedAt != nil && *pending.VerifiedAt != "" {
		return *pending, nil
	}
	if !TxtRecordMatches(ctx, domain, pending.Token, s.Resolver) {
		return ScimDomain{}, domainErr("TXT record %s with value %s was not found", ScimDomainTxtName(domain), ScimDomainTxtValue(pending.Token))
	}
	var verified ScimDomain
	err = s.DB.Tx(ctx, func(ctx context.Context) error {
		p, err := s.lockPolicy(ctx, actor.OrganisationID)
		if err != nil {
			return err
		}
		domains := p.domains()
		index := -1
		for i, d := range domains {
			if d.Domain == domain && d.Token == pending.Token {
				index = i
				break
			}
		}
		if index < 0 {
			return domainErr("%s changed during verification", domain)
		}
		q := s.DB.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "scim-domain:"+domain); err != nil {
			return err
		}
		var claimed string
		err = q.QueryRow(ctx, `select id from organisations
where id <> $1 and deleted_at is null
  and jsonb_path_exists(security_policy, '$.scimDomains[*] ? (@.domain == $d && exists(@.verifiedAt))', jsonb_build_object('d', $2::text))
limit 1`, actor.OrganisationID, domain).Scan(&claimed)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if claimed != "" {
			return domainErr("%s is already verified by another organisation", domain)
		}
		at := db.JSTime(s.now())
		verified = domains[index]
		verified.VerifiedAt = &at
		domains[index] = verified
		p.setDomains(domains)
		if err := s.savePolicy(ctx, actor.OrganisationID, p); err != nil {
			return err
		}
		return s.audit(ctx, actor, "scim.domain.verified", domain, nil)
	})
	return verified, err
}

// RemoveScimDomain mirrors removeScimDomain (no validation of the input
// beyond trim/lowercase/trailing dot, so malformed legacy rows can go).
func (s *DomainService) RemoveScimDomain(ctx context.Context, actor DomainActor, input string) error {
	if audit.IsImpersonating(ctx) {
		return apperr.PermissionDenied("scim_domain:manage", audit.ImpersonationRefusalMessage("change verified SCIM domains"))
	}
	domain := strings.TrimSuffix(strings.ToLower(jsTrim(input)), ".")
	return s.DB.Tx(ctx, func(ctx context.Context) error {
		p, err := s.lockPolicy(ctx, actor.OrganisationID)
		if err != nil {
			return err
		}
		domains := p.domains()
		index := -1
		for i, d := range domains {
			if d.Domain == domain {
				index = i
				break
			}
		}
		if index < 0 {
			return domainErr("%s has not been added", domain)
		}
		existing := domains[index]
		rest := append(append([]ScimDomain{}, domains[:index]...), domains[index+1:]...)
		p.setDomains(rest)
		if err := s.savePolicy(ctx, actor.OrganisationID, p); err != nil {
			return err
		}
		return s.audit(ctx, actor, "scim.domain.removed", domain, map[string]any{
			"wasVerified": existing.VerifiedAt != nil && *existing.VerifiedAt != "",
		})
	})
}
