package authfederation

import (
	"context"
	"sync"
	"time"

	"dingodocs/internal/db"
)

// Ports src/lib/auth/saml-cache.ts. verification_tokens has no RLS; these
// rows use their own purposes and plain identifiers, so they never collide
// with Better Auth's hashed identifiers.

const (
	samlRequestPurpose   = "saml_request"
	samlAssertionPurpose = "saml_assertion"
)

func samlRequestKey(organisationID, requestID string) string {
	return "saml-request:" + organisationID + ":" + requestID
}

// dbRequestCache mirrors createSamlRequestCache(organisationId).
type dbRequestCache struct {
	db             *db.DB
	organisationID string
	now            func() time.Time
	mu             sync.Mutex
	consumed       map[string]string
}

func newRequestCache(d *db.DB, organisationID string, now func() time.Time) *dbRequestCache {
	if now == nil {
		now = time.Now
	}
	return &dbRequestCache{db: d, organisationID: organisationID, now: now, consumed: map[string]string{}}
}

// Save mirrors saveAsync (value = the IssueInstant string node-saml saves).
func (c *dbRequestCache) Save(ctx context.Context, key, value string) error {
	_, err := c.db.System().Exec(ctx, `insert into verification_tokens (identifier, value, purpose, expires_at) values ($1, $2, $3, $4)`,
		samlRequestKey(c.organisationID, key), value, samlRequestPurpose, c.now().Add(SAMLRequestTTL))
	return err
}

// Get mirrors getAsync: atomically consumes an unexpired row; memoised
// because node-saml reads the same ID twice within one validation.
func (c *dbRequestCache) Get(ctx context.Context, key string) (string, bool, error) {
	c.mu.Lock()
	if v, ok := c.consumed[key]; ok {
		c.mu.Unlock()
		return v, true, nil
	}
	c.mu.Unlock()
	var value string
	err := c.db.System().QueryRow(ctx, `delete from verification_tokens where identifier = $1 and purpose = $2 and expires_at > $3 returning value`,
		samlRequestKey(c.organisationID, key), samlRequestPurpose, c.now()).Scan(&value)
	if db.IsNoRows(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	c.mu.Lock()
	c.consumed[key] = value
	c.mu.Unlock()
	return value, true, nil
}

// Remove mirrors removeAsync.
func (c *dbRequestCache) Remove(ctx context.Context, key string) error {
	if key == "" {
		return nil
	}
	c.mu.Lock()
	delete(c.consumed, key)
	c.mu.Unlock()
	_, err := c.db.System().Exec(ctx, `delete from verification_tokens where identifier = $1 and purpose = $2`, samlRequestKey(c.organisationID, key), samlRequestPurpose)
	return err
}

// ReserveSAMLAssertionID mirrors reserveSamlAssertionId: insert-if-absent
// under an advisory lock; false for any existing tombstone (expired or not).
func ReserveSAMLAssertionID(ctx context.Context, d *db.DB, organisationID, assertionID string, expiresAt, now time.Time) (bool, error) {
	if !expiresAt.After(now) {
		return false, nil
	}
	identifier := "saml-assertion:" + organisationID + ":" + assertionID
	reserved := false
	err := d.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := d.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, identifier); err != nil {
			return err
		}
		var id string
		err := q.QueryRow(ctx, `select id from verification_tokens where identifier = $1 and purpose = $2 limit 1`, identifier, samlAssertionPurpose).Scan(&id)
		if err == nil {
			return nil
		}
		if !db.IsNoRows(err) {
			return err
		}
		if _, err := q.Exec(ctx, `insert into verification_tokens (identifier, value, purpose, expires_at) values ($1, 'used', $2, $3)`, identifier, samlAssertionPurpose, expiresAt); err != nil {
			return err
		}
		reserved = true
		return nil
	})
	return reserved, err
}
