package seed

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
)

// Port of tests/testerarmy/support/seed.ts: synthetic identities and rows
// the Tester Army suites rely on, on top of the demo seed. Only for a
// disposable loopback database whose name ends in _e2e.

// ErrNotDisposable mirrors "Disposable local database required".
var ErrNotDisposable = errors.New("Disposable local database required")

// ErrNoPassword mirrors the missing TESTERARMY_PASSWORD error.
var ErrNoPassword = errors.New("Use pnpm test:e2e:army to seed test identities")

// RequireDisposable checks DATABASE_URL like the TS seed did.
func RequireDisposable(databaseURL string) error {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return ErrNotDisposable
	}
	host := u.Hostname()
	if strings.Contains(u.Host, "[") {
		host = "[" + host + "]"
	}
	if !strings.HasSuffix(u.Path, "_e2e") || (host != "127.0.0.1" && host != "localhost" && host != "[::1]") {
		return ErrNotDisposable
	}
	return nil
}

// Tester Army fixed ids.
const (
	ArmyPortalUserID   = "0197f30f-122c-7000-8000-000000000101"
	ArmyNewcomerUserID = "0197f30f-122c-7000-8000-000000000102"
	ArmyContactID      = "0197f30f-122c-7000-8000-000000000103"
	ArmyFindingID      = "0197f30f-122c-7000-8000-000000000104"
	ArmyReviewerUserID = "0197f30f-122c-7000-8000-000000000105"
	ArmyNotification1  = "0197f30f-122c-7000-8000-000000000106"
	ArmyNotification2  = "0197f30f-122c-7000-8000-000000000107"
	ArmyQAUserID       = "0197f30f-122c-7000-8000-000000000108"
)

// TesterArmy seeds the Tester Army fixtures with `password` for every
// synthetic identity. Statements run one by one outside a transaction, as
// in TS.
func TesterArmy(ctx context.Context, database *db.DB, password string, hash func(string) (string, error)) error {
	if password == "" {
		return errors.New("Test password required")
	}
	if hash == nil {
		hash = session.HashPassword
	}
	q := database.System() // owner connection, like the TS seed
	for _, n := range []struct {
		id, title string
		actionURL any
	}{
		{ArmyNotification1, "Army navigation notification", "/clients"},
		{ArmyNotification2, "Army bulk notification", nil},
	} {
		// Keep fixtures on the inbox's first page while other workflows emit events.
		createdAt := time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond)
		if _, err := q.Exec(ctx, `insert into notifications (id, organisation_id, user_id, event_type, title, action_url, created_at)
values ($1, $2, $3, 'testerarmy.shell', $4, $5, $6)
on conflict (id) do update set read_at = null, created_at = excluded.created_at`,
			n.id, OrganisationID, UserID, n.title, n.actionURL, createdAt); err != nil {
			return err
		}
	}
	for _, u := range []struct{ name, id string }{
		{"portal", ArmyPortalUserID},
		{"newcomer", ArmyNewcomerUserID},
		{"reviewer", ArmyReviewerUserID},
		{"qa", ArmyQAUserID},
	} {
		if _, err := q.Exec(ctx, `insert into users (id, name, email, email_verified) values ($1, $2, $3, true) on conflict do nothing`,
			u.id, "Tester Army "+u.name, u.name+"@testerarmy.invalid"); err != nil {
			return err
		}
		insertHash, err := hash(password)
		if err != nil {
			return err
		}
		updateHash, err := hash(password)
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `insert into accounts (user_id, provider_id, account_id, password) values ($1, 'credential', $2, $3)
on conflict (provider_id, account_id) do update set password = $4`, u.id, u.id, insertHash, updateHash); err != nil {
			return err
		}
	}
	// Reviewer and QA are distinct from the admin author: findings need
	// separate peer review, QA approval and publication identities.
	joined := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := q.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at)
values ($1, $2, 'organisation_administrator', $4), ($1, $3, 'organisation_administrator', $4) on conflict do nothing`,
		OrganisationID, ArmyReviewerUserID, ArmyQAUserID, joined); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, client_visible, approved_version, published_at, executive_summary, remediation)
values ($1, $2, $3, 'ARMY-PORTAL-001', 'Synthetic published portal finding', 'medium', 'published', true, 1, $4,
  'Synthetic finding for client portal tests.', 'Apply synthetic fix and request verification.') on conflict do nothing`,
		ArmyFindingID, OrganisationID, EngagementID, time.Now().UTC().Truncate(time.Millisecond)); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, 'client_user', $3) on conflict do nothing`,
		OrganisationID, ArmyPortalUserID, time.Now().UTC().Truncate(time.Millisecond)); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `insert into client_contacts (id, organisation_id, client_id, user_id, name, email)
values ($1, $2, $3, $4, 'Tester Army portal', 'portal@testerarmy.invalid') on conflict do nothing`,
		ArmyContactID, OrganisationID, ClientID, ArmyPortalUserID); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
values ($1, $2, $3, 'standard') on conflict do nothing`, OrganisationID, EngagementID, ArmyContactID)
	return err
}
