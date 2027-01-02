package integrationsops

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// APIScopes mirrors apiScopes (src/lib/api/scopes.ts), in order.
var APIScopes = []string{
	"engagements:read", "engagements:write", "clients:read", "findings:read",
	"findings:write", "reports:read", "tasks:read", "tasks:write",
	"evidence:write", "notes:write", "imports:write", "webhooks:manage",
	"notifications:manage",
}

// Key lifetime (src/lib/api/key-lifetime.ts).
const (
	MaxAPIKeyLifetimeDays     = 365
	DefaultAPIKeyLifetimeDays = 90
	day                       = 24 * time.Hour
)

// AssertAPIKeyExpiry mirrors assertApiKeyExpiry.
func AssertAPIKeyExpiry(expiresAt, now time.Time) error {
	if expiresAt.IsZero() {
		return apperr.Domain("API key expiry is not a valid date")
	}
	if !expiresAt.After(now) {
		return apperr.Domain("API key expiry must be in the future")
	}
	if expiresAt.After(now.Add(MaxAPIKeyLifetimeDays * day)) {
		return apperr.Domain(fmt.Sprintf("API key expiry must be within %d days", MaxAPIKeyLifetimeDays))
	}
	return nil
}

// APIKeyDateBounds mirrors apiKeyDateBounds (UTC dates).
func APIKeyDateBounds(now time.Time) (minDate, maxDate, defaultValue string) {
	d := func(offset int) string { return now.Add(time.Duration(offset) * day).UTC().Format("2006-01-02") }
	return d(0), d(MaxAPIKeyLifetimeDays), d(DefaultAPIKeyLifetimeDays)
}

// APIKeyExpiryFromDate mirrors apiKeyExpiryFromDate: end of the chosen UTC
// day, capped at the maximum lifetime; "" means the default lifetime.
func APIKeyExpiryFromDate(date string, now time.Time) (time.Time, error) {
	if date == "" {
		return now.Add(DefaultAPIKeyLifetimeDays * day), nil
	}
	if len(date) != 10 {
		return time.Time{}, apperr.Domain("API key expiry is not a valid date")
	}
	endOfDay, err := time.Parse(time.RFC3339Nano, date+"T23:59:59.999Z")
	if err != nil {
		return time.Time{}, apperr.Domain("API key expiry is not a valid date")
	}
	maxTime := now.Add(MaxAPIKeyLifetimeDays * day)
	if _, maxDate, _ := APIKeyDateBounds(now); date > maxDate {
		return time.Time{}, apperr.Domain(fmt.Sprintf("API key expiry must be within %d days", MaxAPIKeyLifetimeDays))
	}
	expires := endOfDay
	if maxTime.Before(expires) {
		expires = maxTime
	}
	if err := AssertAPIKeyExpiry(expires, now); err != nil {
		return time.Time{}, err
	}
	return expires, nil
}

// CredentialInput mirrors createApiCredential's input.
type CredentialInput struct {
	Name               string
	Kind               string // personal | service
	Scopes             []string
	ServiceAccountName string
	ExpiresAt          time.Time
}

// Credential is createApiCredential's result.
type Credential struct {
	ID        string
	KeyPrefix string
	Plaintext string
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("integrationsops: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// CreateAPICredential mirrors createApiCredential. api_keys and
// service_accounts have no RLS; the TS code used a plain db.transaction.
func (s *Service) CreateAPICredential(ctx context.Context, a authz.Actor, in CredentialInput) (Credential, error) {
	if in.Kind != "personal" && in.Kind != "service" {
		return Credential{}, apperr.Domain("API key kind must be personal or service")
	}
	trimmedName := strings.TrimSpace(in.Name)
	if trimmedName == "" {
		return Credential{}, apperr.Domain("API key name is required")
	}
	if utf8.RuneCountInString(trimmedName) > 100 {
		return Credential{}, apperr.Domain("API key name must be at most 100 characters")
	}
	scopes := uniqueStrings(in.Scopes)
	if len(scopes) == 0 || len(scopes) > 50 {
		return Credential{}, apperr.Domain("API key must include between 1 and 50 scopes")
	}
	for _, scope := range scopes {
		if !slices.Contains(APIScopes, scope) {
			return Credential{}, apperr.Domain("API key contains an unsupported scope")
		}
	}
	var serviceAccountName string
	if in.Kind == "service" {
		serviceAccountName = strings.TrimSpace(in.ServiceAccountName)
		if serviceAccountName == "" {
			return Credential{}, apperr.Domain("Service account name is required")
		}
		if utf8.RuneCountInString(serviceAccountName) > 100 {
			return Credential{}, apperr.Domain("Service account name must be at most 100 characters")
		}
	}
	if err := AssertAPIKeyExpiry(in.ExpiresAt, s.now()); err != nil {
		return Credential{}, err
	}
	if err := authz.RefuseImpersonation(ctx, a, "api_key:create", "create API keys"); err != nil {
		return Credential{}, err
	}
	if !db.IsUUID(a.OrganisationID) {
		return Credential{}, apperr.Domain("Organisation was not found")
	}
	if in.Kind == "personal" && !db.IsUUID(a.UserID) {
		return Credential{}, apperr.Domain("API key does not have an attributable owner")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return Credential{}, apperr.Domain("API key does not have an attributable owner")
	}
	prefix := "dd_svc"
	if in.Kind == "personal" {
		prefix = "dd_pat"
	}
	plaintext := prefix + "_" + randomToken(32)
	keyPrefix := prefix + "_" + plaintext[len(prefix)+1:len(prefix)+9]
	var out Credential
	err := s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var serviceAccountID, userID any
		metadata := map[string]any{"kind": in.Kind, "scopes": scopes}
		if in.Kind == "service" {
			// An existing name adds a key to that account, so a key can be
			// rotated without losing the identity. The no-op update locks the row
			// and returns it.
			var id string
			var disabled bool
			if err := q.QueryRow(ctx, `insert into service_accounts (organisation_id, name, created_by)
values ($1, $2, $3)
on conflict (organisation_id, name) do update set name = excluded.name
returning id::text, disabled_at is not null`, a.OrganisationID, serviceAccountName, nullable(a.UserID)).Scan(&id, &disabled); err != nil {
				return err
			}
			if disabled {
				return apperr.Conflict("This service account is disabled")
			}
			serviceAccountID = id
			metadata["serviceAccountId"] = id
		} else {
			userID = a.UserID
		}
		if err := q.QueryRow(ctx, `insert into api_keys
(organisation_id, name, kind, user_id, service_account_id, key_prefix, key_hash, scopes, created_by, expires_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) returning id::text, key_prefix`,
			a.OrganisationID, trimmedName, in.Kind, userID, serviceAccountID,
			keyPrefix, authz.TokenHash(plaintext), scopes, nullable(a.UserID), in.ExpiresAt,
		).Scan(&out.ID, &out.KeyPrefix); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "api_key.created", "api_key", out.ID, metadata)
	})
	if err != nil {
		return Credential{}, err
	}
	out.Plaintext = plaintext
	return out, nil
}

// RevokeAPICredential mirrors revokeApiCredential.
func (s *Service) RevokeAPICredential(ctx context.Context, a authz.Actor, apiKeyID string) error {
	if !db.IsUUID(apiKeyID) || !db.IsUUID(a.OrganisationID) {
		return apperr.Domain("Active API key was not found")
	}
	// api_keys: no RLS (bearer lookup is pre-organisation).
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		var id string
		err := s.D.DB.Q(ctx).QueryRow(ctx, `update api_keys set revoked_at = now()
where id = $1 and organisation_id = $2 and revoked_at is null returning id::text`, apiKeyID, a.OrganisationID).Scan(&id)
		if err != nil {
			if isNoRows(err) {
				return apperr.Domain("Active API key was not found")
			}
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "api_key.revoked", "api_key", id, nil)
	})
}
