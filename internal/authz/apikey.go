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
	"dingodocs/internal/db"
)

// Ports authenticateApiRequest from src/lib/api/authentication.ts.
// Keys: "dd_pat_<base64url(32)>" (personal) or "dd_svc_..." (service);
// api_keys.key_hash = hex(sha256(plaintext)). Creation/revocation is owned by
// integrations-ops (createApiCredential) and must use TokenHash.

var bearerPattern = regexp.MustCompile(`^Bearer ([A-Za-z0-9_-]{20,})$`)

// TokenHash mirrors tokenHash().
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// BearerToken mirrors bearerToken(): the token or "".
func BearerToken(r *http.Request) string {
	m := bearerPattern.FindStringSubmatch(r.Header.Get("Authorization"))
	if m == nil {
		return ""
	}
	return m[1]
}

// AuthenticateAPIKey mirrors authenticateApiRequest. Returns (nil, nil) when
// there is no Authorization header. requiredScope may be "".
func AuthenticateAPIKey(ctx context.Context, d *db.DB, r *http.Request, requiredScope string) (*Actor, error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return nil, nil
	}
	m := bearerPattern.FindStringSubmatch(header)
	if m == nil {
		return nil, apperr.APIAuth("Bearer API key is malformed", 401, "")
	}
	// api_keys / service_accounts / organisation_members / users: lookups by
	// hash before any organisation is known — system path, as in TS.
	q := d.System()
	var (
		id, orgID                                     string
		scopes                                        []string
		userID, createdBy, serviceAccountID, saRecord *string
		serviceDisabledAt                             *time.Time
	)
	err := q.QueryRow(ctx, `select k.id, k.organisation_id, k.scopes, k.user_id, k.created_by, k.service_account_id, sa.id, sa.disabled_at
from api_keys k
join organisations o on o.id = k.organisation_id
left join service_accounts sa on sa.id = k.service_account_id and sa.organisation_id = k.organisation_id
where k.key_hash = $1 and o.deleted_at is null and k.revoked_at is null and (k.expires_at is null or k.expires_at > now())
limit 1`, TokenHash(m[1])).Scan(&id, &orgID, &scopes, &userID, &createdBy, &serviceAccountID, &saRecord, &serviceDisabledAt)
	if db.IsNoRows(err) || (err == nil && ((userID == nil && serviceAccountID == nil) || (serviceAccountID != nil && (saRecord == nil || serviceDisabledAt != nil)))) {
		return nil, apperr.APIAuth("API key is invalid or expired", 401, "")
	}
	if err != nil {
		return nil, err
	}
	actor := &Actor{OrganisationID: orgID, APIKeyID: id, Scopes: scopes}
	if userID != nil {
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
	if _, err := q.Exec(ctx, `update api_keys set last_used_at = now() where id = $1 and organisation_id = $2`, id, orgID); err != nil {
		return nil, err
	}
	switch {
	case userID != nil:
		actor.UserID = *userID
	case createdBy != nil:
		actor.UserID = *createdBy
	}
	if serviceAccountID != nil {
		actor.ServiceAccountID = *serviceAccountID
	}
	return actor, nil
}
