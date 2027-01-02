package authz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"slices"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
)

// Ports authenticateApiRequest from src/lib/api/authentication.ts.
// Keys: "dd_pat_<base64url(32)>" (personal) or "dd_svc_..." (service);
// api_keys.key_hash = hex(sha256(plaintext)). Creation/revocation is owned by
// integrations-ops (createApiCredential) and must use TokenHash.

const maxBearerHeaderLength = len("Bearer ") + 256

// bearerPattern is the strict form AuthenticateAPIKey accepts (real dd_pat_ /
// dd_svc_ tokens are far shorter than 256 characters).
var bearerPattern = regexp.MustCompile(`^Bearer ([A-Za-z0-9_-]{20,256})$`)

// legacyBearerPattern is the original bearerToken() pattern. BearerToken keeps
// it so callers that read "" as "no bearer token" see no change in behaviour.
var legacyBearerPattern = regexp.MustCompile(`^Bearer ([A-Za-z0-9_-]{20,})$`)

// TokenHash mirrors tokenHash().
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func authorizationHeader(r *http.Request) (string, bool) {
	if r == nil {
		return "", true
	}
	values := r.Header.Values("Authorization")
	switch len(values) {
	case 0:
		return "", true
	case 1:
		return values[0], true
	default:
		return "", false
	}
}

func parseBearerToken(header string) string {
	if len(header) > maxBearerHeaderLength {
		return ""
	}
	m := bearerPattern.FindStringSubmatch(header)
	if m == nil {
		return ""
	}
	return m[1]
}

// BearerToken mirrors bearerToken(): the token or "". Its contract is
// deliberately unchanged (first Authorization header, no upper length bound):
// returning "" for duplicate or oversized headers could turn a malformed
// bearer request into a cookie-session fallback in a caller. The stricter
// duplicate-header and length checks live in AuthenticateAPIKey, which fails
// those requests with 401 instead.
func BearerToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	m := legacyBearerPattern.FindStringSubmatch(r.Header.Get("Authorization"))
	if m == nil {
		return ""
	}
	return m[1]
}

// validAPIKeyPrincipal mirrors api_keys_principal_check (migration 0006) as
// defence in depth: a personal key has exactly a user, a service key has
// exactly an existing, enabled service account in the same organisation, and
// any other kind is refused.
func validAPIKeyPrincipal(kind string, userID, serviceAccountID, serviceAccountRecord *string, serviceDisabledAt *time.Time) bool {
	switch kind {
	case "personal":
		return userID != nil && serviceAccountID == nil
	case "service":
		return serviceAccountID != nil && userID == nil && serviceAccountRecord != nil && serviceDisabledAt == nil
	default:
		return false
	}
}

// AuthenticateAPIKey mirrors authenticateApiRequest. Returns (nil, nil) when
// there is no Authorization header. requiredScope may be "".
func AuthenticateAPIKey(ctx context.Context, d *db.DB, r *http.Request, requiredScope string) (*Actor, error) {
	header, ok := authorizationHeader(r)
	if !ok {
		return nil, apperr.APIAuth("Bearer API key is malformed", 401, "")
	}
	if header == "" {
		return nil, nil
	}
	token := parseBearerToken(header)
	if token == "" {
		return nil, apperr.APIAuth("Bearer API key is malformed", 401, "")
	}
	tokenHash := TokenHash(token)
	// api_keys / service_accounts / organisation_members / users: lookups by
	// hash before any organisation is known (system path, as in TS).
	q := d.System()
	var (
		id, orgID, kind, keyPrefix, keyName                   string
		scopes                                                []string
		userID, createdBy, serviceAccountID, saRecord, saName *string
		serviceDisabledAt                                     *time.Time
	)
	err := q.QueryRow(ctx, `select k.id, k.organisation_id, k.kind, k.key_prefix, k.name, k.scopes, k.user_id, k.created_by, k.service_account_id, sa.id, sa.name, sa.disabled_at
from api_keys k
join organisations o on o.id = k.organisation_id
left join service_accounts sa on sa.id = k.service_account_id and sa.organisation_id = k.organisation_id
where k.key_hash = $1 and o.deleted_at is null and k.revoked_at is null and (k.expires_at is null or k.expires_at > now())
limit 1`, tokenHash).Scan(&id, &orgID, &kind, &keyPrefix, &keyName, &scopes, &userID, &createdBy, &serviceAccountID, &saRecord, &saName, &serviceDisabledAt)
	if db.IsNoRows(err) {
		return nil, apperr.APIAuth("API key is invalid or expired", 401, "")
	}
	if err != nil {
		return nil, err
	}
	if !validAPIKeyPrincipal(kind, userID, serviceAccountID, saRecord, serviceDisabledAt) {
		return nil, apperr.APIAuth("API key is invalid or expired", 401, "")
	}
	actor := &Actor{
		OrganisationID: orgID,
		APIKeyID:       id,
		APIKeyKind:     kind,
		APIKeyPrefix:   keyPrefix,
		APIKeyName:     keyName,
		Scopes:         scopes,
	}
	if saName != nil {
		actor.ServiceAccountName = *saName
	}
	switch kind {
	case "personal":
		actor.UserID = *userID
	case "service":
		actor.ServiceAccountID = *serviceAccountID
		if createdBy != nil {
			actor.UserID = *createdBy
		}
	}
	audit.SetPrincipal(ctx, audit.Principal{
		OrganisationID:   orgID,
		ActorID:          actor.UserID,
		ServiceAccountID: actor.ServiceAccountID,
	})
	audit.SetAPIKey(ctx, audit.APIKeyAttribution{
		APIKeyID:           actor.APIKeyID,
		APIKeyKind:         actor.APIKeyKind,
		APIKeyPrefix:       actor.APIKeyPrefix,
		ServiceAccountID:   actor.ServiceAccountID,
		ServiceAccountName: actor.ServiceAccountName,
	})
	if kind == "personal" {
		var role string
		var banned bool
		var banExpires, disabledAt *time.Time
		err := q.QueryRow(ctx, `select m.role, u.banned, u.ban_expires, u.disabled_at
from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null limit 1`, orgID, *userID).Scan(&role, &banned, &banExpires, &disabledAt)
		if db.IsNoRows(err) {
			return nil, apperr.APIAuth("API key owner is no longer a member", 401, "")
		}
		if err != nil {
			return nil, err
		}
		if disabledAt != nil || (banned && (banExpires == nil || banExpires.After(time.Now()))) {
			return nil, apperr.APIAuth("API key owner is disabled", 401, "")
		}
		if IsClientRole(role) {
			return nil, apperr.APIAuth("Client accounts must use the restricted client portal", 403, "client_portal_required")
		}
		actor.Role = role
	}
	if requiredScope != "" && !slices.Contains(scopes, requiredScope) {
		return nil, apperr.APIAuth("API key does not grant "+requiredScope, 403, "insufficient_scope")
	}
	// Re-check revocation and expiry so a key revoked while this request was
	// in flight is refused instead of being stamped as used.
	tag, err := q.Exec(ctx, `update api_keys set last_used_at = now()
where id = $1 and organisation_id = $2 and revoked_at is null and (expires_at is null or expires_at > now())`, id, orgID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, apperr.APIAuth("API key is invalid or expired", 401, "")
	}
	return actor, nil
}
