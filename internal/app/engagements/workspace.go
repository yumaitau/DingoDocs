package engagements

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

// Port of src/server/services/engagement-workspace.ts and
// engagement-guards.ts. Every function uses d.DB.Tx (db.transaction): a
// savepoint inside a tenant scope, an owner transaction outside one.

// Service implements the engagements domain services and the
// app.EngagementWorkspace port.
type Service struct {
	d *app.Deps
}

// NewService builds the service over shared deps.
func NewService(d *app.Deps) *Service { return &Service{d: d} }

// Actor mirrors WorkspaceActor (+ the optional serviceAccountId that
// createTimelineEntry accepts).
type Actor struct {
	OrganisationID   string
	UserID           string
	ServiceAccountID string
}

func actorOf(a authz.Actor) Actor {
	return Actor{OrganisationID: a.OrganisationID, UserID: a.UserID, ServiceAccountID: a.ServiceAccountID}
}

// EngagementStatuses in enum order.
var EngagementStatuses = []string{
	"proposed", "scoping", "scheduled", "ready", "testing", "reporting", "peer_review",
	"quality_assurance", "client_review", "retesting", "complete", "archived", "cancelled",
}

// TransitionGraph mirrors transitionGraph / nextStatuses.
var TransitionGraph = map[string][]string{
	"proposed":          {"scoping", "cancelled"},
	"scoping":           {"scheduled", "cancelled"},
	"scheduled":         {"ready", "scoping", "cancelled"},
	"ready":             {"testing", "scheduled", "cancelled"},
	"testing":           {"reporting", "cancelled"},
	"reporting":         {"peer_review", "testing", "cancelled"},
	"peer_review":       {"quality_assurance", "reporting", "cancelled"},
	"quality_assurance": {"client_review", "reporting", "cancelled"},
	"client_review":     {"retesting", "complete", "reporting", "cancelled"},
	"retesting":         {"reporting", "complete", "cancelled"},
	"complete":          {"archived", "retesting"},
	"archived":          {},
	"cancelled":         {"scoping", "archived"},
}

var engagementRoles = []string{"engagement_manager", "lead_consultant", "consultant", "reviewer", "read_only"}

// ReadOnlyEngagementStatuses mirrors readOnlyEngagementStatuses.
var ReadOnlyEngagementStatuses = []string{"archived", "cancelled"}

// IsEngagementWritable mirrors isEngagementWritable.
func IsEngagementWritable(status string, archivedAt *time.Time) bool {
	return archivedAt == nil && !slices.Contains(ReadOnlyEngagementStatuses, status)
}

// AssertEngagementWritableRow mirrors assertEngagementWritable.
func AssertEngagementWritableRow(status string, archivedAt *time.Time) error {
	if !IsEngagementWritable(status, archivedAt) {
		return apperr.EngagementReadOnly()
	}
	return nil
}

func timePtr(t *db.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.Time
	return &v
}

// record mirrors the services' direct `tx.insert(auditEvents)`: no request
// metadata, no redaction pass and no SIEM forwarding (only recordAudit did
// those). It commits with the surrounding transaction.
func (s *Service) record(ctx context.Context, e audit.Event) error {
	e.Metadata = audit.ApplyImpersonation(ctx, &e.ActorID, e.Metadata)
	metadata := e.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	_, err := s.d.DB.Q(ctx).Exec(ctx, `insert into audit_events
(organisation_id, actor_id, action, target_type, target_id, metadata, previous_values, new_values)
values ($1, $2, $3, $4, $5, $6, $7, $8)`,
		nullable(e.OrganisationID), nullable(e.ActorID), e.Action, e.TargetType, nullable(e.TargetID),
		jsonValue(metadata), jsonValue(e.PreviousValues), jsonValue(e.NewValues))
	return err
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func jsonValue(m map[string]any) any {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	return json.RawMessage(b)
}

// requireEngagement mirrors the private requireEngagement helper.
func (s *Service) requireEngagement(ctx context.Context, a Actor, engagementID string, allowReadOnly bool) (Engagement, error) {
	lockClause := ""
	if !allowReadOnly {
		lockClause = " for share"
	}
	return s.requireEngagementWithLock(ctx, a, engagementID, allowReadOnly, lockClause)
}

func (s *Service) requireEngagementWithLock(ctx context.Context, a Actor, engagementID string, allowReadOnly bool, lockClause string) (Engagement, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) {
		return Engagement{}, errScope("")
	}
	if !db.IsUUID(a.UserID) {
		return Engagement{}, apperr.EngagementAccess()
	}
	if _, err := s.d.Checker.AssertEngagementAccess(ctx, a.UserID, a.OrganisationID, engagementID); err != nil {
		return Engagement{}, err
	}
	joinLock := lockClause
	switch lockClause {
	case " for share":
		joinLock = " for share of e, c"
	case " for no key update":
		joinLock = " for no key update of e for share of c"
	case " for update":
		joinLock = " for update of e for share of c"
	}
	e, err := scanEngagement(s.d.DB.Q(ctx).QueryRow(ctx, `select `+engagementColumns+` from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`+joinLock, engagementID, a.OrganisationID))
	if db.IsNoRows(err) {
		return Engagement{}, errScope("")
	}
	if err != nil {
		return Engagement{}, err
	}
	if !allowReadOnly {
		if err := AssertEngagementWritableRow(e.Status, timePtr(e.ArchivedAt)); err != nil {
			return Engagement{}, err
		}
	}
	return e, nil
}

func (s *Service) requireDraftScope(ctx context.Context, a Actor, engagementID, scopeVersionID string) (ScopeVersion, error) {
	if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
		return ScopeVersion{}, err
	}
	if !db.IsUUID(scopeVersionID) {
		return ScopeVersion{}, errTransition("Scope version is not editable")
	}
	v, err := scanScopeVersion(s.d.DB.Q(ctx).QueryRow(ctx, `select `+scopeVersionColumns+` from scope_versions
where id = $1 and organisation_id = $2 and engagement_id = $3 and status = 'draft' limit 1 for update`,
		scopeVersionID, a.OrganisationID, engagementID))
	if db.IsNoRows(err) {
		return ScopeVersion{}, errTransition("Scope version is not editable")
	}
	return v, err
}

func unique(ids []string) []string {
	out := []string{}
	for _, id := range ids {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// requireIDs mirrors requireScopeItemIds / requireAssetIds. Non-UUID ids are
// rejected before Postgres casts them to uuid[], and matched rows are locked
// in deterministic id order so concurrent soft-deletes cannot slip past links.
func (s *Service) requireIDs(ctx context.Context, table, organisationID, engagementID string, ids []string, deleted bool) ([]string, error) {
	if len(ids) == 0 {
		return []string{}, nil
	}
	u := unique(ids)
	for _, id := range u {
		if !db.IsUUID(id) {
			return nil, errScope("")
		}
	}
	extra := ""
	if deleted {
		extra = " and deleted_at is null"
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select id from `+table+`
where organisation_id = $1 and engagement_id = $2 and id = any($3::uuid[])`+extra+` order by id asc for share`, organisationID, engagementID, u)
	found, err := collectStrings(rows, err)
	if err != nil {
		return nil, err
	}
	if len(found) != len(u) {
		return nil, errScope("")
	}
	return found, nil
}

func collectStrings(rows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---- scope ---------------------------------------------------------------

// CreateScopeDraft mirrors createScopeDraft.
func (s *Service) CreateScopeDraft(ctx context.Context, a Actor, engagementID, changeSummary string) (ScopeVersion, error) {
	var out ScopeVersion
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagementWithLock(ctx, a, engagementID, false, " for update"); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		latest, err := scanScopeVersion(q.QueryRow(ctx, `select `+scopeVersionColumns+` from scope_versions
where organisation_id = $1 and engagement_id = $2 order by version desc limit 1`, a.OrganisationID, engagementID))
		hasLatest := err == nil
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if hasLatest && latest.Status == "draft" {
			out = latest
			return nil
		}
		next := 1
		if hasLatest {
			next = latest.Version + 1
		}
		draft, err := scanScopeVersion(q.QueryRow(ctx, `insert into scope_versions
(organisation_id, engagement_id, version, status, change_summary, created_by)
values ($1, $2, $3, 'draft', $4, $5) returning `+scopeVersionColumns, a.OrganisationID, engagementID, next, changeSummary, a.UserID))
		if err != nil {
			return err
		}
		if hasLatest {
			if _, err := q.Exec(ctx, `insert into scope_items
(organisation_id, engagement_id, scope_version_id, name, type, value, environment, owner, business_criticality,
 technical_criticality, scope_status, exclusion_reason, testing_restrictions, approved_methods, tags, notes)
select $1, $2, $3, name, type, value, environment, owner, business_criticality, technical_criticality, scope_status,
 exclusion_reason, testing_restrictions, approved_methods, tags, notes
from scope_items where organisation_id = $1 and engagement_id = $2 and scope_version_id = $4`, a.OrganisationID, engagementID, draft.ID, latest.ID); err != nil {
				return err
			}
		}
		if err := s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "scope.version.created",
			TargetType: "scope_version", TargetID: draft.ID,
			Metadata: map[string]any{"engagementId": engagementID, "version": draft.Version},
		}); err != nil {
			return err
		}
		out = draft
		return nil
	})
	return out, err
}

// ScopeItemInput mirrors addScopeItem input.
type ScopeItemInput struct {
	EngagementID, ScopeVersionID, Name, Type, Value string
	Environment                                     *string
	ScopeStatus                                     string
	ExclusionReason, TestingRestrictions            *string
	ApprovedMethods                                 []string
}

// AddScopeItem mirrors addScopeItem.
func (s *Service) AddScopeItem(ctx context.Context, a Actor, in ScopeItemInput) (ScopeItem, error) {
	if in.ScopeStatus == "excluded" && strings.TrimSpace(deref(in.ExclusionReason)) == "" {
		return ScopeItem{}, errTransition("Excluded scope requires a reason")
	}
	if in.ApprovedMethods == nil {
		in.ApprovedMethods = []string{}
	}
	var out ScopeItem
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireDraftScope(ctx, a, in.EngagementID, in.ScopeVersionID); err != nil {
			return err
		}
		item, err := scanScopeItem(s.d.DB.Q(ctx).QueryRow(ctx, `insert into scope_items
(organisation_id, engagement_id, scope_version_id, name, type, value, environment, scope_status, exclusion_reason,
 testing_restrictions, approved_methods)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) returning `+scopeItemColumns,
			a.OrganisationID, in.EngagementID, in.ScopeVersionID, in.Name, in.Type, in.Value, in.Environment,
			in.ScopeStatus, in.ExclusionReason, in.TestingRestrictions, in.ApprovedMethods))
		if err != nil {
			return err
		}
		out = item
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "scope.item.created",
			TargetType: "scope_item", TargetID: item.ID, Metadata: map[string]any{"engagementId": in.EngagementID},
		})
	})
	return out, err
}

// UpdateScopeItemInput mirrors updateScopeItem input.
type UpdateScopeItemInput struct {
	EngagementID, ScopeVersionID, ItemID, Name, Value, ScopeStatus string
	ExclusionReason, TestingRestrictions                           *string
	// Nil leaves these as they are.
	Type, Environment *string
	ApprovedMethods   []string
}

// UpdateScopeItem mirrors updateScopeItem. Drizzle skips undefined set()
// values, so an absent testingRestrictions leaves the column untouched.
func (s *Service) UpdateScopeItem(ctx context.Context, a Actor, in UpdateScopeItemInput) (ScopeItem, error) {
	if in.ScopeStatus == "excluded" && strings.TrimSpace(deref(in.ExclusionReason)) == "" {
		return ScopeItem{}, errTransition("Excluded scope requires a reason")
	}
	var out ScopeItem
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireDraftScope(ctx, a, in.EngagementID, in.ScopeVersionID); err != nil {
			return err
		}
		if !db.IsUUID(in.ItemID) {
			return errScope("")
		}
		var args db.Args
		sets := []string{
			"name = " + args.Add(in.Name),
			"value = " + args.Add(in.Value),
			"scope_status = " + args.Add(in.ScopeStatus),
		}
		if in.ScopeStatus == "excluded" {
			sets = append(sets, "exclusion_reason = "+args.Add(in.ExclusionReason))
		} else {
			sets = append(sets, "exclusion_reason = null")
		}
		if in.TestingRestrictions != nil {
			sets = append(sets, "testing_restrictions = "+args.Add(*in.TestingRestrictions))
		}
		if in.Type != nil {
			sets = append(sets, "type = "+args.Add(*in.Type))
		}
		if in.Environment != nil {
			sets = append(sets, "environment = "+args.Add(emptyToNil(in.Environment)))
		}
		if in.ApprovedMethods != nil {
			sets = append(sets, "approved_methods = "+args.Add(in.ApprovedMethods))
		}
		sets = append(sets, "updated_at = "+args.Add(time.Now()))
		where := db.And(
			"id = "+args.Add(in.ItemID), "organisation_id = "+args.Add(a.OrganisationID),
			"engagement_id = "+args.Add(in.EngagementID), "scope_version_id = "+args.Add(in.ScopeVersionID))
		item, err := scanScopeItem(s.d.DB.Q(ctx).QueryRow(ctx, `update scope_items set `+strings.Join(sets, ", ")+
			` where `+where+` returning `+scopeItemColumns, args.Values()...))
		if db.IsNoRows(err) {
			return errScope("")
		}
		if err != nil {
			return err
		}
		out = item
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "scope.item.updated",
			TargetType: "scope_item", TargetID: item.ID, Metadata: map[string]any{"engagementId": in.EngagementID},
		})
	})
	return out, err
}

// DeleteScopeItem removes a scope item from a draft scope version on a
// writable engagement and records an audit event. Approved versions are
// immutable and cannot be modified.
func (s *Service) DeleteScopeItem(ctx context.Context, a Actor, engagementID, scopeVersionID, itemID string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireDraftScope(ctx, a, engagementID, scopeVersionID); err != nil {
			return err
		}
		if !db.IsUUID(itemID) {
			return apperr.NotFound("Scope item was not found")
		}
		var name, value string
		err := s.d.DB.Q(ctx).QueryRow(ctx, `delete from scope_items
where id = $1 and organisation_id = $2 and engagement_id = $3 and scope_version_id = $4
returning name, value`, itemID, a.OrganisationID, engagementID, scopeVersionID).Scan(&name, &value)
		if db.IsNoRows(err) {
			return apperr.NotFound("Scope item was not found")
		}
		if err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "scope.item.deleted",
			TargetType: "scope_item", TargetID: itemID,
			Metadata: map[string]any{
				"engagementId":   engagementID,
				"scopeVersionId": scopeVersionID,
				"name":           name,
				"value":          value,
			},
		})
	})
}

// ApproveScopeVersion mirrors approveScopeVersion.
func (s *Service) ApproveScopeVersion(ctx context.Context, a Actor, engagementID, scopeVersionID string) (ScopeVersion, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) {
		return ScopeVersion{}, errScope("")
	}
	if !db.IsUUID(a.UserID) {
		return ScopeVersion{}, apperr.EngagementAccess()
	}
	if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.EngagementEdit, engagementID); err != nil {
		return ScopeVersion{}, err
	}
	var out ScopeVersion
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		version, err := s.requireDraftScope(ctx, a, engagementID, scopeVersionID)
		if err != nil {
			return err
		}
		if version.CreatedBy == a.UserID {
			return errTransition("Scope must be approved by someone other than its author")
		}
		q := s.d.DB.Q(ctx)
		var one string
		err = q.QueryRow(ctx, `select id from scope_items where organisation_id = $1 and engagement_id = $2 and scope_version_id = $3 limit 1`,
			a.OrganisationID, engagementID, scopeVersionID).Scan(&one)
		if db.IsNoRows(err) {
			return errTransition("Scope cannot be approved empty")
		}
		if err != nil {
			return err
		}
		approved, err := scanScopeVersion(q.QueryRow(ctx, `update scope_versions set status = 'approved', approved_by = $1,
approved_at = $2 where id = $3 and organisation_id = $4 and engagement_id = $5 and status = 'draft' returning `+scopeVersionColumns, a.UserID, time.Now(), version.ID, a.OrganisationID, engagementID))
		if db.IsNoRows(err) {
			return errTransition("Scope version is no longer a draft")
		}
		if err != nil {
			return err
		}
		out = approved
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "scope.version.approved",
			TargetType: "scope_version", TargetID: approved.ID,
			Metadata: map[string]any{"engagementId": engagementID, "version": approved.Version},
		})
	})
	return out, err
}

// ---- assets --------------------------------------------------------------

// AssetInput mirrors createAsset input.
type AssetInput struct {
	EngagementID, Name, Type, Identifier string
	Environment, Owner, Criticality      *string
	ScopeItemIDs                         []string
}

// CreateAsset mirrors createAsset. If an asset with the same identifier was
// previously soft-deleted on this engagement, it is revived with the new
// metadata and scope links so re-adding a removed asset works cleanly.
func (s *Service) CreateAsset(ctx context.Context, a Actor, in AssetInput) (Asset, error) {
	var out Asset
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		linked, err := s.requireIDs(ctx, "scope_items", a.OrganisationID, in.EngagementID, in.ScopeItemIDs, false)
		if err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var existingID string
		var deletedAt *time.Time
		err = q.QueryRow(ctx, `select id::text, deleted_at from assets
where organisation_id = $1 and engagement_id = $2 and identifier = $3 limit 1 for update`,
			a.OrganisationID, in.EngagementID, in.Identifier).Scan(&existingID, &deletedAt)
		var asset Asset
		if err == nil {
			if deletedAt == nil {
				return errTransition("An asset with this identifier already exists on this engagement")
			}
			asset, err = scanAsset(q.QueryRow(ctx, `update assets
set deleted_at = null, name = $1, type = $2, environment = $3, owner = $4, criticality = $5, updated_at = now()
where id = $6 and organisation_id = $7 and engagement_id = $8 returning `+assetColumns,
				in.Name, in.Type, in.Environment, in.Owner, in.Criticality, existingID, a.OrganisationID, in.EngagementID))
			if err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `delete from asset_scope_items where organisation_id = $1 and asset_id = $2`,
				a.OrganisationID, asset.ID); err != nil {
				return err
			}
		} else if !db.IsNoRows(err) {
			return err
		} else {
			asset, err = scanAsset(q.QueryRow(ctx, `insert into assets
(organisation_id, engagement_id, name, type, identifier, environment, owner, criticality)
values ($1, $2, $3, $4, $5, $6, $7, $8) returning `+assetColumns,
				a.OrganisationID, in.EngagementID, in.Name, in.Type, in.Identifier, in.Environment, in.Owner, in.Criticality))
			if db.IsUniqueViolation(err) {
				return errTransition("An asset with this identifier already exists on this engagement")
			}
			if err != nil {
				return err
			}
		}
		for _, id := range linked {
			if _, err := q.Exec(ctx, `insert into asset_scope_items (organisation_id, asset_id, scope_item_id) values ($1, $2, $3)`,
				a.OrganisationID, asset.ID, id); err != nil {
				return err
			}
		}
		out = asset
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "asset.created",
			TargetType: "asset", TargetID: asset.ID, Metadata: map[string]any{"engagementId": in.EngagementID},
		})
	})
	return out, err
}

// UpdateAssetInput updates an existing engagement asset's metadata.
type UpdateAssetInput struct {
	EngagementID, AssetID, Name, Type, Identifier string
	Environment, Owner, Criticality               *string
	ExpectedUpdatedAt                             *time.Time
}

// UpdateAsset updates a non-deleted asset on a writable engagement and records
// an audit event. When ExpectedUpdatedAt is set, refuses stale edits.
func (s *Service) UpdateAsset(ctx context.Context, a Actor, in UpdateAssetInput) (Asset, error) {
	var out Asset
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		if !db.IsUUID(in.AssetID) {
			return apperr.NotFound("Asset was not found")
		}
		q := s.d.DB.Q(ctx)
		var currentUpdatedAt time.Time
		if err := q.QueryRow(ctx, `select updated_at from assets where id = $1 and organisation_id = $2 and engagement_id = $3 and deleted_at is null limit 1 for update`,
			in.AssetID, a.OrganisationID, in.EngagementID).Scan(&currentUpdatedAt); err != nil {
			if db.IsNoRows(err) {
				return apperr.NotFound("Asset was not found")
			}
			return err
		}
		if in.ExpectedUpdatedAt != nil && db.JSTime(currentUpdatedAt) != db.JSTime(*in.ExpectedUpdatedAt) {
			return apperr.Conflict("This asset changed in another window. Reload before saving.")
		}
		asset, err := scanAsset(q.QueryRow(ctx, `update assets
set name = $1, type = $2, identifier = $3, environment = $4, owner = $5, criticality = $6, updated_at = greatest(now(), updated_at + interval '1 millisecond')
where id = $7 and organisation_id = $8 and engagement_id = $9 and deleted_at is null returning `+assetColumns,
			in.Name, in.Type, in.Identifier, in.Environment, in.Owner, in.Criticality, in.AssetID, a.OrganisationID, in.EngagementID))
		if db.IsUniqueViolation(err) {
			return errTransition("An asset with this identifier already exists on this engagement")
		}
		if db.IsNoRows(err) {
			return apperr.NotFound("Asset was not found")
		}
		if err != nil {
			return err
		}
		out = asset
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "asset.updated",
			TargetType: "asset", TargetID: asset.ID,
			Metadata: map[string]any{"engagementId": in.EngagementID, "identifier": asset.Identifier},
		})
	})
	return out, err
}

// DeleteAsset soft-deletes an asset on a writable engagement, detaches its
// scope links, and records an audit event.
func (s *Service) DeleteAsset(ctx context.Context, a Actor, engagementID, assetID string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		if !db.IsUUID(assetID) {
			return apperr.NotFound("Asset was not found")
		}
		q := s.d.DB.Q(ctx)
		var name, identifier string
		err := q.QueryRow(ctx, `update assets set deleted_at = now(), updated_at = now()
where id = $1 and organisation_id = $2 and engagement_id = $3 and deleted_at is null returning name, identifier`,
			assetID, a.OrganisationID, engagementID).Scan(&name, &identifier)
		if db.IsNoRows(err) {
			return apperr.NotFound("Asset was not found")
		}
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `delete from asset_scope_items where organisation_id = $1 and asset_id = $2`,
			a.OrganisationID, assetID); err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "asset.deleted",
			TargetType: "asset", TargetID: assetID,
			Metadata: map[string]any{"engagementId": engagementID, "name": name, "identifier": identifier},
		})
	})
}

// ---- rules of engagement -------------------------------------------------

// RulesInput mirrors createRulesVersion input.
type RulesInput struct {
	EngagementID                                                                 string
	PermittedTestTimes                                                           *string
	SourceIPAddresses, ApprovedTooling, ProhibitedTechniques                     []string
	StopTestingProcedure, EscalationProcedure, EvidenceHandling, DataDestruction *string
}

// CreateRulesVersion mirrors createRulesVersion.
func (s *Service) CreateRulesVersion(ctx context.Context, a Actor, in RulesInput) (Rules, error) {
	var out Rules
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagementWithLock(ctx, a, in.EngagementID, false, " for update"); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var latest int
		err := q.QueryRow(ctx, `select version from rules_of_engagement where organisation_id = $1 and engagement_id = $2
order by version desc limit 1`, a.OrganisationID, in.EngagementID).Scan(&latest)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		rules, err := scanRules(q.QueryRow(ctx, `insert into rules_of_engagement
(organisation_id, engagement_id, version, permitted_test_times, source_ip_addresses, approved_tooling,
 prohibited_techniques, stop_testing_procedure, escalation_procedure, evidence_handling, data_destruction, created_by)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) returning `+rulesColumns,
			a.OrganisationID, in.EngagementID, latest+1, in.PermittedTestTimes, nonNil(in.SourceIPAddresses),
			nonNil(in.ApprovedTooling), nonNil(in.ProhibitedTechniques), in.StopTestingProcedure, in.EscalationProcedure,
			in.EvidenceHandling, in.DataDestruction, a.UserID))
		if err != nil {
			return err
		}
		out = rules
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "rules.created",
			TargetType: "rules_of_engagement", TargetID: rules.ID,
			Metadata: map[string]any{"engagementId": in.EngagementID, "version": rules.Version},
		})
	})
	return out, err
}

// ApproveRules mirrors approveRules.
func (s *Service) ApproveRules(ctx context.Context, a Actor, engagementID, rulesID string) (Rules, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) {
		return Rules{}, errScope("")
	}
	if !db.IsUUID(a.UserID) {
		return Rules{}, apperr.EngagementAccess()
	}
	if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.EngagementEdit, engagementID); err != nil {
		return Rules{}, err
	}
	if !db.IsUUID(rulesID) {
		return Rules{}, errScope("")
	}
	var out Rules
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		rules, err := scanRules(s.d.DB.Q(ctx).QueryRow(ctx, `update rules_of_engagement set approved_at = $1
where id = $2 and organisation_id = $3 and engagement_id = $4 and approved_at is null returning `+rulesColumns,
			time.Now(), rulesID, a.OrganisationID, engagementID))
		if db.IsNoRows(err) {
			return errScope("")
		}
		if err != nil {
			return err
		}
		out = rules
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "rules.approved",
			TargetType: "rules_of_engagement", TargetID: rules.ID,
			Metadata: map[string]any{"engagementId": engagementID, "version": rules.Version},
		})
	})
	return out, err
}

// RuleAcknowledgement is a rule_acknowledgements row.
type RuleAcknowledgement struct {
	ID             string  `json:"id"`
	OrganisationID string  `json:"organisationId"`
	RulesID        string  `json:"rulesId"`
	UserID         string  `json:"userId"`
	AcknowledgedAt db.Time `json:"acknowledgedAt"`
}

// AcknowledgeRules mirrors acknowledgeRules (nil when already acknowledged).
func (s *Service) AcknowledgeRules(ctx context.Context, a Actor, engagementID, rulesID string) (*RuleAcknowledgement, error) {
	var out *RuleAcknowledgement
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		if !db.IsUUID(rulesID) {
			return errScope("")
		}
		q := s.d.DB.Q(ctx)
		var id string
		var approvedAt *time.Time
		err := q.QueryRow(ctx, `select r.id, r.approved_at from rules_of_engagement r
join engagement_members m on m.engagement_id = r.engagement_id and m.organisation_id = r.organisation_id
where r.id = $1 and r.organisation_id = $2 and r.engagement_id = $3 and m.user_id = $4 and m.deleted_at is null
limit 1 for share of r, m`, rulesID, a.OrganisationID, engagementID, a.UserID).Scan(&id, &approvedAt)
		if db.IsNoRows(err) {
			return errScope("")
		}
		if err != nil {
			return err
		}
		if approvedAt == nil {
			return errTransition("Rules must be approved first")
		}
		var ack RuleAcknowledgement
		err = q.QueryRow(ctx, `insert into rule_acknowledgements (organisation_id, rules_id, user_id) values ($1, $2, $3)
on conflict do nothing returning id, organisation_id, rules_id, user_id, acknowledged_at`, a.OrganisationID, id, a.UserID).
			Scan(&ack.ID, &ack.OrganisationID, &ack.RulesID, &ack.UserID, &ack.AcknowledgedAt)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &ack
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "rules.acknowledged",
			TargetType: "rules_of_engagement", TargetID: id, Metadata: map[string]any{"engagementId": engagementID},
		})
	})
	return out, err
}

// ---- team ----------------------------------------------------------------

// EngagementMember is an engagement_members row.
type EngagementMember struct {
	ID             string   `json:"id"`
	OrganisationID string   `json:"organisationId"`
	EngagementID   string   `json:"engagementId"`
	UserID         string   `json:"userId"`
	Role           string   `json:"role"`
	AssignedAt     db.Time  `json:"assignedAt"`
	DeletedAt      *db.Time `json:"deletedAt"`
}

// AssignEngagementMember mirrors assignEngagementMember.
func (s *Service) AssignEngagementMember(ctx context.Context, a Actor, engagementID, userID, role string) (EngagementMember, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) {
		return EngagementMember{}, errScope("")
	}
	if !db.IsUUID(a.UserID) {
		return EngagementMember{}, apperr.EngagementAccess()
	}
	roles, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.EngagementManageMembers, engagementID)
	if err != nil {
		return EngagementMember{}, err
	}
	if !slices.Contains(engagementRoles, role) {
		return EngagementMember{}, errTransition("Role cannot be assigned to an engagement")
	}
	var best authz.Role
	for _, r := range roles {
		if best == "" || authz.RoleRank[r] < authz.RoleRank[best] {
			best = r
		}
	}
	if best == "" || !authz.CanGrantRole(best, authz.Role(role)) {
		return EngagementMember{}, errScope("Cannot assign a more privileged role")
	}
	if !db.IsUUID(userID) {
		return EngagementMember{}, errScope("User is not an active member")
	}
	var out EngagementMember
	var engagementName string
	joined := false
	err = s.d.DB.Tx(ctx, func(ctx context.Context) error {
		e, err := s.requireEngagement(ctx, a, engagementID, false)
		if err != nil {
			return err
		}
		engagementName = e.Name
		// organisation_members/users have no RLS.
		var memberRole string
		err = s.d.DB.Q(ctx).QueryRow(ctx, `select m.role::text from organisation_members m
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) limit 1 for share of m, u`, a.OrganisationID, userID).Scan(&memberRole)
		if db.IsNoRows(err) {
			return errScope("User is not an active member")
		}
		if err != nil {
			return err
		}
		if authz.IsClientRole(memberRole) {
			return errScope("Client accounts must use portal access grants")
		}
		var existingEngRole string
		var existingDeletedAt *time.Time
		err = s.d.DB.Q(ctx).QueryRow(ctx, `select role::text, deleted_at from engagement_members
where organisation_id = $1 and engagement_id = $2 and user_id = $3 limit 1 for update`,
			a.OrganisationID, engagementID, userID).Scan(&existingEngRole, &existingDeletedAt)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		joined = existingEngRole == "" || existingDeletedAt != nil
		if existingDeletedAt == nil && existingEngRole != "" && !authz.CanGrantRole(best, authz.Role(existingEngRole)) {
			return errScope("Cannot change a more privileged member")
		}
		err = s.d.DB.Q(ctx).QueryRow(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
values ($1, $2, $3, $4)
on conflict (engagement_id, user_id) do update set role = excluded.role, deleted_at = null, assigned_at = $5
where engagement_members.organisation_id = excluded.organisation_id
returning id, organisation_id, engagement_id, user_id, role::text, assigned_at, deleted_at`,
			a.OrganisationID, engagementID, userID, role, time.Now()).
			Scan(&out.ID, &out.OrganisationID, &out.EngagementID, &out.UserID, &out.Role, &out.AssignedAt, &out.DeletedAt)
		if err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "engagement.member.assigned",
			TargetType: "engagement_member", TargetID: out.ID,
			Metadata: map[string]any{"engagementId": engagementID, "userId": userID, "role": role},
		})
	})
	if err == nil && joined {
		s.notifyPeople(ctx, a, engagementID, "engagement.member_added", "You were added to "+engagementName, "", userID)
	}
	return out, err
}

// RemoveEngagementMember soft-deletes an active engagement member after
// checking engagement membership permission, role hierarchy, and last-manager
// safety for non-organisation-wide managers.
func (s *Service) RemoveEngagementMember(ctx context.Context, a Actor, engagementID, userID string) error {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) {
		return errScope("")
	}
	if !db.IsUUID(a.UserID) {
		return apperr.EngagementAccess()
	}
	roles, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.EngagementManageMembers, engagementID)
	if err != nil {
		return err
	}
	var best authz.Role
	orgWide := false
	for _, r := range roles {
		if best == "" || authz.RoleRank[r] < authz.RoleRank[best] {
			best = r
		}
		if r == authz.PlatformAdministrator || r == authz.OrganisationOwner || r == authz.OrganisationAdministrator {
			orgWide = true
		}
	}
	if best == "" {
		return errScope("Cannot remove a more privileged member")
	}
	if !db.IsUUID(userID) {
		return apperr.NotFound("Engagement member was not found")
	}
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var existingID, existingRole string
		err := q.QueryRow(ctx, `select id::text, role::text from engagement_members
where organisation_id = $1 and engagement_id = $2 and user_id = $3 and deleted_at is null limit 1 for update`,
			a.OrganisationID, engagementID, userID).Scan(&existingID, &existingRole)
		if db.IsNoRows(err) {
			return apperr.NotFound("Engagement member was not found")
		}
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(best, authz.Role(existingRole)) {
			return errScope("Cannot remove a more privileged member")
		}
		if existingRole == "engagement_manager" && !orgWide {
			var remaining int
			if err := q.QueryRow(ctx, `select count(*)::int from engagement_members
where organisation_id = $1 and engagement_id = $2 and role = 'engagement_manager' and deleted_at is null`,
				a.OrganisationID, engagementID).Scan(&remaining); err != nil {
				return err
			}
			if remaining <= 1 {
				return errTransition("Assign another engagement manager before removing the last manager")
			}
		}
		if _, err := q.Exec(ctx, `update engagement_members set deleted_at = now() where id = $1 and organisation_id = $2 and deleted_at is null`,
			existingID, a.OrganisationID); err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "engagement.member.removed",
			TargetType: "engagement_member", TargetID: existingID,
			Metadata: map[string]any{"engagementId": engagementID, "userId": userID, "role": existingRole},
		})
	})
}

// ---- notes ---------------------------------------------------------------

// NoteInput mirrors createWorkspaceNote input.
type NoteInput struct {
	EngagementID, Title, Body, Kind string
	Visibility                      string // "" = team
	AssetIDs                        []string
}

// CreateWorkspaceNote mirrors createWorkspaceNote.
func (s *Service) CreateWorkspaceNote(ctx context.Context, a Actor, in NoteInput) (Note, error) {
	if in.Visibility == "" {
		in.Visibility = "team"
	}
	var out Note
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if in.Visibility == "client" && a.ServiceAccountID != "" {
			return apperr.PermissionDenied(string(authz.FindingApprove), "service accounts cannot make notes client visible")
		}
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		if in.Visibility == "client" {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, in.EngagementID); err != nil {
				return err
			}
		}
		linked, err := s.requireIDs(ctx, "assets", a.OrganisationID, in.EngagementID, in.AssetIDs, true)
		if err != nil {
			return err
		}
		content, _ := json.Marshal(map[string]any{"type": "doc", "text": in.Body})
		q := s.d.DB.Q(ctx)
		note, err := scanNote(q.QueryRow(ctx, `insert into notes (organisation_id, engagement_id, title, kind, content, visibility, author_id)
values ($1, $2, $3, $4, $5, $6, $7) returning `+noteColumns,
			a.OrganisationID, in.EngagementID, in.Title, in.Kind, json.RawMessage(content), in.Visibility, a.UserID))
		if err != nil {
			return err
		}
		for _, id := range linked {
			if _, err := q.Exec(ctx, `insert into asset_notes (organisation_id, asset_id, note_id) values ($1, $2, $3)`,
				a.OrganisationID, id, note.ID); err != nil {
				return err
			}
		}
		out = note
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: in.Kind + ".created",
			TargetType: "note", TargetID: note.ID,
			Metadata: map[string]any{"engagementId": in.EngagementID, "visibility": note.Visibility},
		})
	})
	return out, err
}

// UpdateNoteInput updates an existing workspace note or testing journal entry.
type UpdateNoteInput struct {
	EngagementID, NoteID, Title, Body, Kind, Visibility string
}

// UpdateWorkspaceNote updates a non-deleted note on a writable engagement.
// Private notes remain author-only; non-authors need engagement:edit; client
// visibility requires finding:approve.
func (s *Service) UpdateWorkspaceNote(ctx context.Context, a Actor, in UpdateNoteInput) (Note, error) {
	if in.Visibility == "" {
		in.Visibility = "team"
	}
	var out Note
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if in.Visibility == "client" && a.ServiceAccountID != "" {
			return apperr.PermissionDenied(string(authz.FindingApprove), "service accounts cannot make notes client visible")
		}
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		if !db.IsUUID(in.NoteID) {
			return apperr.NotFound("Note was not found")
		}
		q := s.d.DB.Q(ctx)
		existing, err := scanNote(q.QueryRow(ctx, `select `+noteColumns+` from notes
where id = $1 and organisation_id = $2 and engagement_id = $3 and deleted_at is null limit 1 for update`,
			in.NoteID, a.OrganisationID, in.EngagementID))
		if db.IsNoRows(err) {
			return apperr.NotFound("Note was not found")
		}
		if err != nil {
			return err
		}
		isAuthor := existing.AuthorID != nil && *existing.AuthorID == a.UserID
		if existing.Visibility == "private" && !isAuthor {
			return apperr.NotFound("Note was not found")
		}
		required := authz.ScopeManage
		if !isAuthor {
			required = authz.EngagementEdit
		}
		if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, required, in.EngagementID); err != nil {
			return err
		}
		if in.Visibility == "client" || existing.Visibility == "client" {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, in.EngagementID); err != nil {
				return err
			}
		}
		content, _ := json.Marshal(map[string]any{"type": "doc", "text": in.Body})
		updated, err := scanNote(q.QueryRow(ctx, `update notes
set title = $1, kind = $2, content = $3, visibility = $4, version = version + 1, updated_at = now()
where id = $5 and organisation_id = $6 and engagement_id = $7 and deleted_at is null returning `+noteColumns,
			in.Title, in.Kind, json.RawMessage(content), in.Visibility, in.NoteID, a.OrganisationID, in.EngagementID))
		if db.IsNoRows(err) {
			return apperr.NotFound("Note was not found")
		}
		if err != nil {
			return err
		}
		out = updated
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: in.Kind + ".updated",
			TargetType: "note", TargetID: updated.ID,
			Metadata: map[string]any{"engagementId": in.EngagementID, "visibility": updated.Visibility, "version": updated.Version},
		})
	})
	return out, err
}

// DeleteWorkspaceNote soft-deletes a note on a writable engagement and records
// an audit event.
func (s *Service) DeleteWorkspaceNote(ctx context.Context, a Actor, engagementID, noteID string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		if !db.IsUUID(noteID) {
			return apperr.NotFound("Note was not found")
		}
		q := s.d.DB.Q(ctx)
		existing, err := scanNote(q.QueryRow(ctx, `select `+noteColumns+` from notes
where id = $1 and organisation_id = $2 and engagement_id = $3 and deleted_at is null limit 1 for update`,
			noteID, a.OrganisationID, engagementID))
		if db.IsNoRows(err) {
			return apperr.NotFound("Note was not found")
		}
		if err != nil {
			return err
		}
		isAuthor := existing.AuthorID != nil && *existing.AuthorID == a.UserID
		if existing.Visibility == "private" && !isAuthor {
			return apperr.NotFound("Note was not found")
		}
		required := authz.ScopeManage
		if !isAuthor {
			required = authz.EngagementEdit
		}
		if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, required, engagementID); err != nil {
			return err
		}
		if existing.Visibility == "client" {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, engagementID); err != nil {
				return err
			}
		}
		if _, err := q.Exec(ctx, `update notes set deleted_at = now(), updated_at = now()
where id = $1 and organisation_id = $2 and engagement_id = $3 and deleted_at is null`,
			noteID, a.OrganisationID, engagementID); err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: existing.Kind + ".deleted",
			TargetType: "note", TargetID: noteID,
			Metadata: map[string]any{"engagementId": engagementID, "visibility": existing.Visibility},
		})
	})
}

// ---- timeline ------------------------------------------------------------

var attackID = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
var attackSplit = regexp.MustCompile(`[\s,]+`)

// ParseAttackMappings mirrors parseAttackMappings.
func ParseAttackMappings(value string) []string {
	mappings := []string{}
	if value == "" {
		return mappings
	}
	seen := map[string]bool{}
	for _, token := range attackSplit.Split(value, -1) {
		if !attackID.MatchString(token) || seen[token] {
			continue
		}
		seen[token] = true
		mappings = append(mappings, token)
		if len(mappings) == 20 {
			break
		}
	}
	return mappings
}

// DetectionStatuses are the permitted purple-team detection outcomes on a timeline event.
var DetectionStatuses = []string{"detected", "alerted", "blocked", "missed", "not_tested"}

// TimelineInput mirrors createTimelineEntry input plus red-team oplog and
// purple-team detection fields.
type TimelineInput struct {
	EngagementID        string
	OccurredAt          time.Time
	EndedAt             *time.Time
	Phase               string
	Operator            *string
	SourceHost          *string
	DestinationHost     *string
	Tool                *string
	Description         string
	Commands            *string
	CommandOutput       *string
	ClientVisible       bool
	AttackMappings      string
	DetectionStatus     *string
	DetectionNotes      *string
	TimeToDetectSeconds *int
	// EvidenceIDs replaces the linked files; nil leaves them as they are.
	EvidenceIDs *[]string
	// ExpectedVersion refuses a correction of an entry that changed meanwhile.
	ExpectedVersion *int
}

const maxTimeToDetectSeconds = 315_360_000

func validateOplogFields(in TimelineInput) error {
	if in.EndedAt != nil && in.EndedAt.Before(in.OccurredAt) {
		return errTransition("End time must not be earlier than occurred time")
	}
	if s := deref(in.DetectionStatus); s != "" && !slices.Contains(DetectionStatuses, s) {
		return errTransition("Invalid detection status")
	}
	if in.TimeToDetectSeconds != nil && (*in.TimeToDetectSeconds < 0 || *in.TimeToDetectSeconds > maxTimeToDetectSeconds) {
		return errTransition("Time to detect must be an integer between 0 and 315360000 seconds")
	}
	return nil
}

// CreateTimelineEntry mirrors createTimelineEntry.
func (s *Service) CreateTimelineEntry(ctx context.Context, a Actor, in TimelineInput) (TimelineEvent, error) {
	if err := validateOplogFields(in); err != nil {
		return TimelineEvent{}, err
	}
	var out TimelineEvent
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if in.ClientVisible && a.ServiceAccountID != "" {
			return apperr.PermissionDenied(string(authz.FindingApprove), "service accounts cannot make timeline entries client visible")
		}
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		if in.ClientVisible {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, in.EngagementID); err != nil {
				return err
			}
		}
		mappings, _ := json.Marshal(ParseAttackMappings(in.AttackMappings))
		entry, err := scanTimeline(s.d.DB.Q(ctx).QueryRow(ctx, `insert into timeline_events
(organisation_id, engagement_id, occurred_at, ended_at, phase, operator, source_host, destination_host, tool,
 description, commands, command_output, consultant_id, client_visible, attack_mappings,
 detection_status, detection_notes, time_to_detect_seconds)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) returning `+timelineColumns,
			a.OrganisationID, in.EngagementID, in.OccurredAt, in.EndedAt, in.Phase, emptyToNil(in.Operator),
			emptyToNil(in.SourceHost), emptyToNil(in.DestinationHost), emptyToNil(in.Tool), in.Description,
			emptyToNil(in.Commands), emptyToNil(in.CommandOutput), a.UserID, in.ClientVisible, json.RawMessage(mappings),
			emptyToNil(in.DetectionStatus), emptyToNil(in.DetectionNotes), in.TimeToDetectSeconds))
		if err != nil {
			return err
		}
		metadata := map[string]any{"engagementId": in.EngagementID}
		if in.EvidenceIDs != nil {
			_, linked, err := s.setTimelineEvidence(ctx, a, in.EngagementID, entry.ID, *in.EvidenceIDs)
			if err != nil {
				return err
			}
			if len(linked) > 0 {
				metadata["evidenceIds"] = linked
			}
		}
		rules, err := s.engagementRules(ctx, a.OrganisationID, in.EngagementID)
		if err != nil {
			return err
		}
		created := []TimelineEvent{entry}
		if err := s.completeTimeline(ctx, a, in.EngagementID, rules, created); err != nil {
			return err
		}
		out = created[0]
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "timeline.entry.created",
			TargetType: "timeline_event", TargetID: entry.ID, Metadata: metadata,
		})
	})
	return out, err
}

// DeleteTimelineEntry removes a timeline event on a writable engagement and
// records an audit event.
func (s *Service) DeleteTimelineEntry(ctx context.Context, a Actor, engagementID, entryID string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		if !db.IsUUID(entryID) {
			return apperr.NotFound("Timeline event was not found")
		}
		q := s.d.DB.Q(ctx)
		entry, err := scanTimeline(q.QueryRow(ctx, `select `+timelineColumns+` from timeline_events
where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for update`, entryID, a.OrganisationID, engagementID))
		if db.IsNoRows(err) {
			return apperr.NotFound("Timeline event was not found")
		}
		if err != nil {
			return err
		}
		if err := s.requireRecordEditor(ctx, a, engagementID, entry.ConsultantID); err != nil {
			return err
		}
		if entry.ClientVisible {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, engagementID); err != nil {
				return err
			}
		}
		evidenceIDs, err := timelineEvidenceIDs(ctx, q, a.OrganisationID, entryID)
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `delete from timeline_events where id = $1 and organisation_id = $2 and engagement_id = $3`,
			entryID, a.OrganisationID, engagementID); err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "timeline.entry.deleted",
			TargetType: "timeline_event", TargetID: entryID, PreviousValues: timelineValues(entry, evidenceIDs),
			Metadata: map[string]any{"engagementId": engagementID, "phase": entry.Phase, "clientVisible": entry.ClientVisible},
		})
	})
}

// ---- tasks ---------------------------------------------------------------

// TaskInput mirrors createWorkspaceTask input.
type TaskInput struct {
	EngagementID, Title string
	Description         *string
	Priority            string // "" = normal
	AssigneeID          string
	DueAt               *time.Time
	AssetIDs            []string
}

// requireTaskAssignee checks that a task's assignee is an active internal
// member of the organisation who is on the engagement.
func (s *Service) requireTaskAssignee(ctx context.Context, organisationID, engagementID, assigneeID string) error {
	if !db.IsUUID(engagementID) || !db.IsUUID(assigneeID) {
		return errScope("Assignee is not on the engagement")
	}
	var id string
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select em.id from engagement_members em
join organisation_members m on m.organisation_id = em.organisation_id and m.user_id = em.user_id
join users u on u.id = em.user_id
where em.organisation_id = $1 and em.engagement_id = $2 and em.user_id = $3
  and em.deleted_at is null and m.deleted_at is null
  and m.role not in ('client_user', 'client_administrator')
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) limit 1 for share of em, m, u`, organisationID, engagementID, assigneeID).Scan(&id)
	if db.IsNoRows(err) {
		return errScope("Assignee is not on the engagement")
	}
	return err
}

// CreateWorkspaceTask mirrors createWorkspaceTask.
func (s *Service) CreateWorkspaceTask(ctx context.Context, a Actor, in TaskInput) (Task, error) {
	if in.Priority == "" {
		in.Priority = "normal"
	}
	var out Task
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		// Lock the engagement for no-key update upfront because refreshHealth
		// updates health/progress in the same tenant transaction; taking FOR SHARE
		// here would deadlock under concurrent task writes.
		if _, err := s.requireEngagementWithLock(ctx, a, in.EngagementID, false, " for no key update"); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var assignee *string
		if in.AssigneeID != "" {
			if err := s.requireTaskAssignee(ctx, a.OrganisationID, in.EngagementID, in.AssigneeID); err != nil {
				return err
			}
			assignee = &in.AssigneeID
		}
		linked, err := s.requireIDs(ctx, "assets", a.OrganisationID, in.EngagementID, in.AssetIDs, true)
		if err != nil {
			return err
		}
		task, err := scanTask(q.QueryRow(ctx, `insert into tasks
(organisation_id, engagement_id, title, description, priority, assignee_id, due_at, created_by)
values ($1, $2, $3, $4, $5, $6, $7, $8) returning `+taskColumns,
			a.OrganisationID, in.EngagementID, in.Title, in.Description, in.Priority, assignee, in.DueAt, a.UserID))
		if err != nil {
			return err
		}
		for _, id := range linked {
			if _, err := q.Exec(ctx, `insert into asset_tasks (organisation_id, asset_id, task_id) values ($1, $2, $3)`,
				a.OrganisationID, id, task.ID); err != nil {
				return err
			}
		}
		out = task
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "task.created",
			TargetType: "task", TargetID: task.ID, Metadata: map[string]any{"engagementId": in.EngagementID},
		})
	})
	if err != nil {
		return Task{}, err
	}
	if _, err := s.refreshHealth(ctx, a.OrganisationID, in.EngagementID); err != nil {
		return Task{}, err
	}
	s.notifyAssignee(ctx, a, nil, out)
	return out, nil
}

// notifyAssignee tells someone that a task has become theirs.
func (s *Service) notifyAssignee(ctx context.Context, a Actor, previous *string, task Task) {
	if task.AssigneeID == nil || task.EngagementID == nil || deref(previous) == *task.AssigneeID {
		return
	}
	s.notifyPeople(ctx, a, *task.EngagementID, "task.assigned", "Task assigned to you: "+task.Title, "?view=tasks", *task.AssigneeID)
}

func (s *Service) notifyPeople(ctx context.Context, a Actor, engagementID, eventType, title, view string, userIDs ...string) {
	if len(userIDs) == 0 {
		return
	}
	s.d.Events.Emit(ctx, events.Event{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: eventType, Title: title,
		ActionURL: "/engagements/" + engagementID + view, EngagementID: engagementID, Recipients: userIDs,
	})
}

// patchValue is one nullable column in a partial update: an unset value
// leaves the column alone, a set nil clears it.
type patchValue[T any] struct {
	set   bool
	value *T
}

// TaskPatch is a partial task update. Nil and unset fields are unchanged.
type TaskPatch struct {
	Status, Priority, Title *string
	Description, AssigneeID patchValue[string]
	DueAt                   patchValue[time.Time]
}

// fields lists the patched fields by their API names.
func (p TaskPatch) fields() []string {
	out := []string{}
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"status", p.Status != nil}, {"priority", p.Priority != nil}, {"title", p.Title != nil},
		{"description", p.Description.set}, {"dueAt", p.DueAt.set}, {"assigneeId", p.AssigneeID.set},
	} {
		if f.set {
			out = append(out, f.name)
		}
	}
	return out
}

// errTaskNotFound is the /api/v1 404 for a task that is missing, belongs to
// another tenant or sits on an engagement the caller cannot see. The browser
// action keeps its own message (see updateTaskStatus).
var errTaskNotFound = errScope("Task was not found")

// UpdateWorkspaceTask applies a partial update for an /api/v1 caller. Tasks
// the caller cannot see are errTaskNotFound, and the change is audited in the
// same transaction. Free text (title, description) is audited by field name
// only.
func (s *Service) UpdateWorkspaceTask(ctx context.Context, caller authz.Actor, taskID string, patch TaskPatch) (Task, error) {
	var out Task
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		var args db.Args
		where := db.And("t.id = "+args.Add(taskID), "t.organisation_id = "+args.Add(caller.OrganisationID),
			"t.engagement_id is null or (e.deleted_at is null and c.deleted_at is null and c.id is not null)",
			authz.EngagementVisibility(caller, "t.engagement_id", &args))
		var visible string
		err := s.d.DB.Q(ctx).QueryRow(ctx, `select t.id from tasks t
left join engagements e on e.id = t.engagement_id and e.organisation_id = t.organisation_id
left join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` limit 1`, args.Values()...).Scan(&visible)
		if db.IsNoRows(err) {
			return errTaskNotFound
		}
		if err != nil {
			return err
		}
		before, after, err := s.updateTask(ctx, actorOf(caller), taskID, patch)
		if err != nil {
			return err
		}
		fields := patch.fields()
		previous, next := map[string]any{}, map[string]any{}
		for _, f := range fields {
			switch f {
			case "status":
				previous[f], next[f] = before.Status, after.Status
			case "priority":
				previous[f], next[f] = before.Priority, after.Priority
			case "dueAt":
				previous[f], next[f] = before.DueAt, after.DueAt
			case "assigneeId":
				previous[f], next[f] = before.AssigneeID, after.AssigneeID
			}
		}
		out = after
		return s.record(ctx, audit.Event{
			OrganisationID: caller.OrganisationID, ActorID: caller.UserID, Action: "task.updated",
			TargetType: "task", TargetID: after.ID, PreviousValues: previous, NewValues: next,
			Metadata: map[string]any{"engagementId": after.EngagementID, "fields": fields},
		})
	})
	if err != nil {
		return Task{}, err
	}
	return out, nil
}

// updateTask is the locked task write behind both the browser's task status
// action and UpdateWorkspaceTask. It returns the task before and after the
// change, and refreshes the engagement's health. Run it in a tenant scope.
func (s *Service) updateTask(ctx context.Context, a Actor, taskID string, patch TaskPatch) (before, after Task, err error) {
	err = s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		// Acquire locks in parent-before-child order (engagements FOR NO KEY UPDATE,
		// clients FOR SHARE -> tasks FOR UPDATE) so concurrent task updates
		// cannot deadlock on refreshHealth's engagement update or against archival.
		var initialEngID *string
		err := q.QueryRow(ctx, `select engagement_id from tasks where id = $1 and organisation_id = $2 limit 1`,
			taskID, a.OrganisationID).Scan(&initialEngID)
		if db.IsNoRows(err) {
			return errTaskNotFound
		}
		if err != nil {
			return err
		}
		engagementID := deref(initialEngID)
		var engStatus string
		var archivedAt *time.Time
		if engagementID != "" {
			err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for no key update of e for share of c`, engagementID, a.OrganisationID).Scan(&engStatus, &archivedAt)
			if db.IsNoRows(err) {
				return errTaskNotFound
			}
			if err != nil {
				return err
			}
		}
		before, err = scanTask(q.QueryRow(ctx, `select `+taskColumns+` from tasks where id = $1 and organisation_id = $2 limit 1 for update`,
			taskID, a.OrganisationID))
		if db.IsNoRows(err) {
			return errTaskNotFound
		}
		if err != nil {
			return err
		}
		if deref(before.EngagementID) != engagementID {
			return errTransition("Task changed; reload and try again")
		}
		if err := s.authoriseTaskUpdate(ctx, a, before, patch); err != nil {
			return err
		}
		if engagementID != "" {
			if err := AssertEngagementWritableRow(engStatus, archivedAt); err != nil {
				return err
			}
		}
		if patch.AssigneeID.value != nil && (before.AssigneeID == nil || *patch.AssigneeID.value != *before.AssigneeID) {
			if err := s.requireTaskAssignee(ctx, a.OrganisationID, engagementID, *patch.AssigneeID.value); err != nil {
				return err
			}
		}
		var args db.Args
		sets := []string{}
		if patch.Status != nil {
			sets = append(sets, "status = "+args.Add(*patch.Status))
		}
		if patch.Priority != nil {
			sets = append(sets, "priority = "+args.Add(*patch.Priority))
		}
		if patch.Title != nil {
			sets = append(sets, "title = "+args.Add(*patch.Title))
		}
		if patch.Description.set {
			sets = append(sets, "description = "+args.Add(patch.Description.value))
		}
		if patch.DueAt.set {
			sets = append(sets, "due_at = "+args.Add(patch.DueAt.value))
		}
		if patch.AssigneeID.set {
			sets = append(sets, "assignee_id = "+args.Add(patch.AssigneeID.value))
		}
		sets = append(sets, "updated_at = "+args.Add(time.Now()))
		where := db.And("id = "+args.Add(taskID), "organisation_id = "+args.Add(a.OrganisationID))
		after, err = scanTask(q.QueryRow(ctx, `update tasks set `+strings.Join(sets, ", ")+` where `+where+` returning `+taskColumns, args.Values()...))
		return err
	})
	if err != nil {
		return Task{}, Task{}, err
	}
	if after.EngagementID != nil {
		if _, err := s.refreshHealth(ctx, a.OrganisationID, *after.EngagementID); err != nil {
			return Task{}, Task{}, err
		}
	}
	s.notifyAssignee(ctx, a, before.AssigneeID, after)
	return before, after, nil
}

// authoriseTaskUpdate decides who may change a task. Its assignee may move
// its status; anything else needs scope:manage on the engagement. Service
// accounts never hold scope:manage, so they follow the task creation rule:
// finding:create, and a creator who can access the engagement.
func (s *Service) authoriseTaskUpdate(ctx context.Context, a Actor, task Task, patch TaskPatch) error {
	engagementID := deref(task.EngagementID)
	if a.ServiceAccountID != "" {
		principal := authz.Actor{OrganisationID: a.OrganisationID, UserID: a.UserID, ServiceAccountID: a.ServiceAccountID}
		if err := s.d.Checker.AuthorisePrincipal(ctx, principal, authz.FindingCreate, engagementID); err != nil {
			return err
		}
		if engagementID == "" {
			// No engagement to be a member of: the creator needs an
			// organisation-wide role, as for any engagement-bound permission.
			_, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingCreate, "")
			return err
		}
		_, err := s.d.Checker.AssertEngagementAccess(ctx, a.UserID, a.OrganisationID, engagementID)
		if e, ok := apperr.As(err); ok && e.Status == 404 {
			return errTaskNotFound
		}
		return err
	}
	statusOnly := slices.Equal(patch.fields(), []string{"status"})
	if statusOnly && task.AssigneeID != nil && *task.AssigneeID == a.UserID {
		return nil
	}
	_, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.ScopeManage, engagementID)
	return err
}

// ---- time ----------------------------------------------------------------

// TimeInput mirrors logWorkspaceTime input.
type TimeInput struct {
	EngagementID, Category, Hours string
	Description                   *string
	StartedAt                     time.Time
	Billable                      *bool // nil = true
}

// jsNumber mirrors Number(string) for the decimal inputs used here.
func jsNumber(s string) float64 {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0
	}
	if strings.ContainsAny(t, "_") || strings.HasPrefix(strings.ToLower(t), "0x") || strings.HasSuffix(t, ".") && strings.Count(t, ".") > 1 {
		return math.NaN()
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil {
		return math.NaN()
	}
	return f
}

// LogWorkspaceTime mirrors logWorkspaceTime.
func (s *Service) LogWorkspaceTime(ctx context.Context, a Actor, in TimeInput) (TimeEntry, error) {
	hours := jsNumber(in.Hours)
	if math.IsNaN(hours) || math.IsInf(hours, 0) || hours <= 0 || hours > 24 {
		return TimeEntry{}, errTransition("Hours must be greater than 0 and at most 24")
	}
	fixed := strconv.FormatFloat(hours, 'f', 2, 64)
	if fixed == "0.00" {
		return TimeEntry{}, errTransition("Hours must be greater than 0 and at most 24")
	}
	billable := true
	if in.Billable != nil {
		billable = *in.Billable
	}
	var out TimeEntry
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		entry, err := scanTimeEntry(s.d.DB.Q(ctx).QueryRow(ctx, `insert into time_entries
(organisation_id, engagement_id, user_id, category, hours, description, started_at, billable)
values ($1, $2, $3, $4, $5::numeric, $6, $7, $8) returning `+timeEntryColumns,
			a.OrganisationID, in.EngagementID, a.UserID, in.Category, fixed, in.Description, in.StartedAt, billable))
		if err != nil {
			return err
		}
		out = entry
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "time_entry.created",
			TargetType: "time_entry", TargetID: entry.ID,
			Metadata: map[string]any{"engagementId": in.EngagementID, "hours": fixed},
		})
	})
	return out, err
}

// DeleteTimeEntry removes a time entry on a writable engagement and records an
// audit event. An actor can remove their own entry with scope:manage, or any
// engagement entry with engagement:edit.
func (s *Service) DeleteTimeEntry(ctx context.Context, a Actor, engagementID, entryID string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		if !db.IsUUID(entryID) {
			return apperr.NotFound("Time entry was not found")
		}
		q := s.d.DB.Q(ctx)
		var ownerID, category, hours string
		var billable bool
		err := q.QueryRow(ctx, `select user_id::text, category, hours::text, billable from time_entries
where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for update`,
			entryID, a.OrganisationID, engagementID).Scan(&ownerID, &category, &hours, &billable)
		if db.IsNoRows(err) {
			return apperr.NotFound("Time entry was not found")
		}
		if err != nil {
			return err
		}
		required := authz.ScopeManage
		if ownerID != a.UserID {
			required = authz.EngagementEdit
		}
		if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, required, engagementID); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `delete from time_entries where id = $1 and organisation_id = $2 and engagement_id = $3`,
			entryID, a.OrganisationID, engagementID); err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "time_entry.deleted",
			TargetType: "time_entry", TargetID: entryID,
			Metadata: map[string]any{
				"engagementId": engagementID,
				"userId":       ownerID,
				"category":     category,
				"hours":        hours,
				"billable":     billable,
			},
		})
	})
}

// ---- status transitions --------------------------------------------------

// TransitionEngagement mirrors transitionEngagement.
func (s *Service) TransitionEngagement(ctx context.Context, a Actor, engagementID, toStatus string, reason *string) (Engagement, error) {
	var out Engagement
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		e, err := s.requireEngagementWithLock(ctx, a, engagementID, true, " for update")
		if err != nil {
			return err
		}
		p := authz.EngagementEdit
		if toStatus == "archived" || toStatus == "cancelled" {
			p = authz.EngagementArchive
		}
		if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, p, engagementID); err != nil {
			return err
		}
		if !slices.Contains(TransitionGraph[e.Status], toStatus) {
			return errTransition(fmt.Sprintf("Cannot transition engagement from %s to %s", e.Status, toStatus))
		}
		now := time.Now()
		archivedAt := timePtr(e.ArchivedAt)
		if toStatus == "archived" {
			archivedAt = &now
		}
		q := s.d.DB.Q(ctx)
		updated, err := scanEngagement(q.QueryRow(ctx, `update engagements e set status = $1, version = $2, updated_at = $3,
archived_at = $4 where e.id = $5 and e.organisation_id = $6 and e.deleted_at is null and e.version = $7 returning `+engagementColumns,
			toStatus, e.Version+1, now, archivedAt, engagementID, a.OrganisationID, e.Version))
		if db.IsNoRows(err) {
			return errTransition("Engagement changed; reload and try again")
		}
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `insert into engagement_transitions (organisation_id, engagement_id, from_status, to_status, reason, actor_id)
values ($1, $2, $3, $4, $5, $6)`, a.OrganisationID, engagementID, e.Status, toStatus, reason, a.UserID); err != nil {
			return err
		}
		var reasonValue any
		if reason != nil {
			reasonValue = *reason
		}
		out = updated
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "engagement.status.changed",
			TargetType: "engagement", TargetID: engagementID,
			PreviousValues: map[string]any{"status": e.Status},
			NewValues:      map[string]any{"status": toStatus},
			Metadata:       map[string]any{"reason": reasonValue},
		})
	})
	if err != nil {
		return Engagement{}, err
	}
	if scored, err := s.refreshHealth(ctx, a.OrganisationID, engagementID); err != nil {
		return Engagement{}, err
	} else if scored != nil {
		out.Health, out.Progress, out.UpdatedAt = scored.Health, scored.Progress, db.Time{Time: scored.UpdatedAt}
	}
	return out, nil
}

// ---- app.EngagementWorkspace port ---------------------------------------

// Port adapts Service to app.EngagementWorkspace.
type Port struct{ S *Service }

var _ app.EngagementWorkspace = Port{}

// CreateNote implements the port (createWorkspaceNote).
func (p Port) CreateNote(ctx context.Context, a authz.Actor, in app.NoteInput) (string, error) {
	note, err := p.S.CreateWorkspaceNote(ctx, actorOf(a), NoteInput{
		EngagementID: in.EngagementID, Title: in.Title, Body: in.Body, Kind: in.Kind,
		Visibility: in.Visibility, AssetIDs: in.AssetIDs,
	})
	return note.ID, err
}

// CreateTimelineEntry implements the port (createTimelineEntry).
func (p Port) CreateTimelineEntry(ctx context.Context, a authz.Actor, in app.TimelineInput) (string, error) {
	var commands *string
	if in.Commands != "" {
		commands = &in.Commands
	}
	entry, err := p.S.CreateTimelineEntry(ctx, actorOf(a), TimelineInput{
		EngagementID: in.EngagementID, OccurredAt: in.OccurredAt, Phase: in.Phase, Description: in.Description,
		Commands: commands, ClientVisible: in.ClientVisible, AttackMappings: in.AttackMappings,
	})
	return entry.ID, err
}

// RefreshHealth implements the port (refreshEngagementHealth).
func (p Port) RefreshHealth(ctx context.Context, organisationID, engagementID string) error {
	return p.S.RefreshHealth(ctx, organisationID, engagementID)
}

// AssertWritable implements the port (assertEngagementWritable for an
// engagement row looked up by id).
func (p Port) AssertWritable(ctx context.Context, organisationID, engagementID string) error {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return errScope("")
	}
	var status string
	var archivedAt *time.Time
	err := p.S.d.DB.Q(ctx).QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, engagementID, organisationID).Scan(&status, &archivedAt)
	if db.IsNoRows(err) {
		return errScope("")
	}
	if err != nil {
		return err
	}
	return AssertEngagementWritableRow(status, archivedAt)
}
