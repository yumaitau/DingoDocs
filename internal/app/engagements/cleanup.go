package engagements

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Cleanup items record what an authorised test left in the client's systems
// and whether it has been removed. This is documentation: nothing here looks
// for, connects to or removes anything.

// CleanupKinds and CleanupStatuses match the checks in migration 0025.
var (
	CleanupKinds    = []string{"file", "account", "persistence", "configuration_change", "other"}
	CleanupStatuses = []string{"left_in_place", "removed", "verified_removed"}
)

const maxCleanupEvidence = 50

func registerCleanup(r app.Router, h *handlers) {
	r.Root.Get("/api/v1/engagements/{id}/cleanup-items", h.listCleanupV1)
	r.Root.Post("/api/v1/engagements/{id}/cleanup-items", detached(h.createCleanupV1))
	base := pagePrefix + "/engagements/{id}"
	r.App.Get(base+"/cleanup", h.pageCleanup)
	r.App.Post(base+"/create-cleanup-item", detached(h.createCleanupItem))
	r.App.Post(base+"/update-cleanup-item", detached(h.updateCleanupItem))
	r.App.Post(base+"/set-cleanup-status", detached(h.setCleanupStatus))
	r.App.Post(base+"/delete-cleanup-item", detached(h.deleteCleanupItem))
}

// CleanupEvidence is a linked evidence file the viewer may open.
type CleanupEvidence struct {
	ID       string `json:"id"`
	Filename string `json:"filename"`
}

type CleanupItem struct {
	ID              string            `json:"id"`
	OrganisationID  string            `json:"organisationId"`
	EngagementID    string            `json:"engagementId"`
	Kind            string            `json:"kind"`
	Host            string            `json:"host"`
	Description     string            `json:"description"`
	PlacedAt        db.Time           `json:"placedAt"`
	Status          string            `json:"status"`
	RemovedBy       *string           `json:"removedBy"`
	RemovedAt       *db.Time          `json:"removedAt"`
	VerifiedBy      *string           `json:"verifiedBy"`
	VerifiedAt      *db.Time          `json:"verifiedAt"`
	TimelineEventID *string           `json:"timelineEventId"`
	ClientVisible   bool              `json:"clientVisible"`
	CreatedBy       *string           `json:"createdBy"`
	CreatedByName   *string           `json:"createdByName"`
	Version         int               `json:"version"`
	CreatedAt       db.Time           `json:"createdAt"`
	UpdatedAt       db.Time           `json:"updatedAt"`
	Evidence        []CleanupEvidence `json:"evidence"`
	// UnavailableEvidence counts linked files the viewer may not open.
	UnavailableEvidence int `json:"unavailableEvidence"`
}

const cleanupSelect = `select ci.id, ci.organisation_id, ci.engagement_id, ci.kind, ci.host, ci.description, ci.placed_at,
ci.status, ci.removed_by, ci.removed_at, ci.verified_by, ci.verified_at, ci.timeline_event_id, ci.client_visible,
ci.created_by, u.name, ci.version, ci.created_at, ci.updated_at from cleanup_items ci left join users u on u.id = ci.created_by`

func scanCleanup(row pgx.Row) (CleanupItem, error) {
	c := CleanupItem{Evidence: []CleanupEvidence{}}
	err := row.Scan(&c.ID, &c.OrganisationID, &c.EngagementID, &c.Kind, &c.Host, &c.Description, &c.PlacedAt,
		&c.Status, &c.RemovedBy, &c.RemovedAt, &c.VerifiedBy, &c.VerifiedAt, &c.TimelineEventID, &c.ClientVisible,
		&c.CreatedBy, &c.CreatedByName, &c.Version, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

// CleanupState is an item's status with who removed and verified it. People
// are names, not accounts: the client's own staff often do the removal.
type CleanupState struct {
	Status     string
	RemovedBy  *string
	RemovedAt  *time.Time
	VerifiedBy *string
	VerifiedAt *time.Time
}

// CleanupInput is what a person writes about an item apart from its state.
type CleanupInput struct {
	EngagementID    string
	Kind            string
	Host            string
	Description     string
	PlacedAt        time.Time
	TimelineEventID string
	EvidenceIDs     []string
	ClientVisible   bool
}

// checked drops details that do not belong to the status and refuses a
// verification without who and when, or dates in an impossible order.
func (st CleanupState) checked(placed time.Time) (CleanupState, error) {
	latest := time.Now().Add(5 * time.Minute)
	if placed.After(latest) {
		return st, errTransition("The time the item was put in place cannot be in the future")
	}
	st.RemovedBy, st.VerifiedBy = emptyToNil(st.RemovedBy), emptyToNil(st.VerifiedBy)
	switch st.Status {
	case "left_in_place":
		return CleanupState{Status: st.Status}, nil
	case "removed":
		st.VerifiedBy, st.VerifiedAt = nil, nil
	case "verified_removed":
		if st.VerifiedBy == nil || st.VerifiedAt == nil {
			return st, errTransition("Record who verified the removal and when")
		}
	default:
		return st, errTransition("Invalid cleanup status")
	}
	// Forms carry minutes only, so compare minutes.
	minute := func(t time.Time) time.Time { return t.Truncate(time.Minute) }
	earliest := minute(placed)
	if st.RemovedAt != nil {
		if minute(*st.RemovedAt).Before(earliest) {
			return st, errTransition("The removal cannot be earlier than the time the item was put in place")
		}
		if st.RemovedAt.After(latest) {
			return st, errTransition("The removal time cannot be in the future")
		}
		earliest = minute(*st.RemovedAt)
	}
	if st.VerifiedAt != nil {
		if minute(*st.VerifiedAt).Before(earliest) {
			return st, errTransition("The verification cannot be earlier than the removal or the time the item was put in place")
		}
		if st.VerifiedAt.After(latest) {
			return st, errTransition("The verification time cannot be in the future")
		}
	}
	return st, nil
}

func (c CleanupItem) state() CleanupState {
	return CleanupState{Status: c.Status, RemovedBy: c.RemovedBy, RemovedAt: timePtr(c.RemovedAt), VerifiedBy: c.VerifiedBy, VerifiedAt: timePtr(c.VerifiedAt)}
}

func (st CleanupState) auditValues() map[string]any {
	stamp := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"status": st.Status, "removedBy": deref(st.RemovedBy), "removedAt": stamp(st.RemovedAt),
		"verifiedBy": deref(st.VerifiedBy), "verifiedAt": stamp(st.VerifiedAt),
	}
}

func (in CleanupInput) auditValues() map[string]any {
	return map[string]any{
		"kind": in.Kind, "host": in.Host, "description": in.Description, "placedAt": in.PlacedAt.UTC().Format(time.RFC3339),
		"timelineEventId": in.TimelineEventID, "evidenceIds": strings.Join(in.EvidenceIDs, ","), "clientVisible": in.ClientVisible,
	}
}

func (c CleanupItem) input(evidenceIDs []string) CleanupInput {
	return CleanupInput{
		EngagementID: c.EngagementID, Kind: c.Kind, Host: c.Host, Description: c.Description, PlacedAt: c.PlacedAt.Time,
		TimelineEventID: deref(c.TimelineEventID), EvidenceIDs: evidenceIDs, ClientVisible: c.ClientVisible,
	}
}

func withValues(a, b map[string]any) map[string]any {
	for k, v := range b {
		a[k] = v
	}
	return a
}

// visibleCleanupEvidence lists the engagement's evidence this actor may see,
// by file name. Service accounts never see restricted or named-user files.
func (s *Service) visibleCleanupEvidence(ctx context.Context, a Actor, engagementID string) ([]CleanupEvidence, error) {
	restricted, err := s.actorCanViewRestricted(ctx, a, engagementID)
	if err != nil {
		return nil, err
	}
	viewer := a.UserID
	if a.ServiceAccountID != "" {
		viewer = ""
	}
	var args db.Args
	where := db.And("ev.organisation_id = "+args.Add(a.OrganisationID), "ev.engagement_id = "+args.Add(engagementID),
		s.evidenceAccessSQL(viewer, restricted, "ev", &args))
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select ev.id, ev.original_filename from evidence ev where `+where+` order by ev.original_filename asc, ev.id asc`, args.Values()...)
	return collect(rows, err, func(row pgx.Row) (CleanupEvidence, error) {
		var e CleanupEvidence
		return e, row.Scan(&e.ID, &e.Filename)
	})
}

// ListCleanupItems returns every item on the engagement, what is still in
// place first. The caller has checked access to the engagement.
func (s *Service) ListCleanupItems(ctx context.Context, a Actor, engagementID string) ([]CleanupItem, []CleanupEvidence, error) {
	q := s.d.DB.Q(ctx)
	rows, err := q.Query(ctx, cleanupSelect+`
join engagements e on e.id = ci.engagement_id and e.organisation_id = ci.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ci.organisation_id = $1 and ci.engagement_id = $2 and e.deleted_at is null and c.deleted_at is null
order by array_position(array['left_in_place','removed','verified_removed'], ci.status), ci.placed_at desc, ci.id`, a.OrganisationID, engagementID)
	items, err := collect(rows, err, scanCleanup)
	if err != nil {
		return nil, nil, err
	}
	files, err := s.visibleCleanupEvidence(ctx, a, engagementID)
	if err != nil {
		return nil, nil, err
	}
	links, err := s.cleanupEvidenceLinks(ctx, a.OrganisationID, engagementID, "")
	if err != nil {
		return nil, nil, err
	}
	for i := range items {
		for _, f := range files {
			if slices.Contains(links[items[i].ID], f.ID) {
				items[i].Evidence = append(items[i].Evidence, f)
			}
		}
		items[i].UnavailableEvidence = len(links[items[i].ID]) - len(items[i].Evidence)
	}
	return items, files, nil
}

// cleanupEvidenceLinks maps item ids to linked evidence ids, including files
// the viewer may not see. itemID "" means every item on the engagement.
func (s *Service) cleanupEvidenceLinks(ctx context.Context, organisationID, engagementID, itemID string) (map[string][]string, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select l.cleanup_item_id::text, l.evidence_id::text from cleanup_item_evidence l
join cleanup_items ci on ci.id = l.cleanup_item_id and ci.organisation_id = l.organisation_id
where l.organisation_id = $1 and ci.engagement_id = $2 and ($3 = '' or ci.id::text = $3) order by l.evidence_id`, organisationID, engagementID, itemID)
	pairs, err := collect(rows, err, func(row pgx.Row) ([2]string, error) {
		var p [2]string
		return p, row.Scan(&p[0], &p[1])
	})
	out := map[string][]string{}
	for _, p := range pairs {
		out[p[0]] = append(out[p[0]], p[1])
	}
	return out, err
}

// checkCleanupLinks refuses records of another engagement and evidence the
// actor may not see. current holds the item's links before the change: a
// link the actor cannot see stays, so saving the form does not drop it.
func (s *Service) checkCleanupLinks(ctx context.Context, a Actor, in *CleanupInput, current []string) error {
	if in.TimelineEventID != "" {
		var found string
		err := s.d.DB.Q(ctx).QueryRow(ctx, `select id from timeline_events where id = $1 and organisation_id = $2 and engagement_id = $3 for key share`,
			in.TimelineEventID, a.OrganisationID, in.EngagementID).Scan(&found)
		if db.IsNoRows(err) {
			return apperr.NotFound("The operation log entry was not found on this engagement")
		}
		if err != nil {
			return err
		}
	}
	if len(in.EvidenceIDs) == 0 && len(current) == 0 {
		in.EvidenceIDs = []string{}
		return nil
	}
	files, err := s.visibleCleanupEvidence(ctx, a, in.EngagementID)
	if err != nil {
		return err
	}
	visible := map[string]bool{}
	for _, f := range files {
		visible[f.ID] = true
	}
	ids := []string{}
	for _, id := range in.EvidenceIDs {
		id = strings.ToLower(id)
		// A link that is already there needs no access to keep.
		if !visible[id] && !slices.Contains(current, id) {
			return apperr.NotFound("The evidence was not found on this engagement")
		}
		ids = append(ids, id)
	}
	for _, id := range current {
		if !visible[id] {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	in.EvidenceIDs = slices.Compact(ids)
	return nil
}

func (s *Service) linkCleanupEvidence(ctx context.Context, organisationID, itemID string, evidenceIDs []string) error {
	q := s.d.DB.Q(ctx)
	if _, err := q.Exec(ctx, `delete from cleanup_item_evidence where organisation_id = $1 and cleanup_item_id = $2 and not evidence_id = any($3::uuid[])`,
		organisationID, itemID, evidenceIDs); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `insert into cleanup_item_evidence (organisation_id, cleanup_item_id, evidence_id)
select $1, $2, unnest($3::uuid[]) on conflict do nothing`, organisationID, itemID, evidenceIDs)
	return err
}

// requireCleanupRelease is the rule for anything the client can see.
func (s *Service) requireCleanupRelease(ctx context.Context, a Actor, engagementID string) error {
	if a.ServiceAccountID != "" {
		return apperr.PermissionDenied(string(authz.FindingApprove), "service accounts cannot make cleanup items client visible")
	}
	_, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, engagementID)
	return err
}

func (s *Service) CreateCleanupItem(ctx context.Context, a Actor, in CleanupInput, st CleanupState) (CleanupItem, error) {
	var out CleanupItem
	st, err := st.checked(in.PlacedAt)
	if err != nil {
		return out, err
	}
	err = s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		if in.ClientVisible {
			if err := s.requireCleanupRelease(ctx, a, in.EngagementID); err != nil {
				return err
			}
		}
		if err := s.checkCleanupLinks(ctx, a, &in, nil); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var id string
		if err := q.QueryRow(ctx, `insert into cleanup_items (organisation_id, engagement_id, kind, host, description, placed_at, status,
removed_by, removed_at, verified_by, verified_at, timeline_event_id, client_visible, created_by)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) returning id`,
			a.OrganisationID, in.EngagementID, in.Kind, in.Host, in.Description, in.PlacedAt, st.Status,
			st.RemovedBy, st.RemovedAt, st.VerifiedBy, st.VerifiedAt, nullable(in.TimelineEventID), in.ClientVisible, a.UserID).Scan(&id); err != nil {
			return err
		}
		if err := s.linkCleanupEvidence(ctx, a.OrganisationID, id, in.EvidenceIDs); err != nil {
			return err
		}
		if out, err = scanCleanup(q.QueryRow(ctx, cleanupSelect+` where ci.id = $1 and ci.organisation_id = $2`, id, a.OrganisationID)); err != nil {
			return err
		}
		files, err := s.visibleCleanupEvidence(ctx, a, in.EngagementID)
		if err != nil {
			return err
		}
		for _, f := range files {
			if slices.Contains(in.EvidenceIDs, f.ID) {
				out.Evidence = append(out.Evidence, f)
			}
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "cleanup.item.created", TargetType: "cleanup_item", TargetID: id,
			NewValues: withValues(in.auditValues(), st.auditValues()), Metadata: map[string]any{"engagementId": in.EngagementID},
		})
	})
	return out, err
}

// changeCleanupItem locks an item and applies the checks every change
// shares: a writable engagement, the author rule of timeline entries, the
// release rule when the client can see it, and the version that was opened.
func (s *Service) changeCleanupItem(ctx context.Context, a Actor, engagementID, itemID string, version int, change func(ctx context.Context, item CleanupItem, evidenceIDs []string) error) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		item, err := scanCleanup(s.d.DB.Q(ctx).QueryRow(ctx, cleanupSelect+`
where ci.id = $1 and ci.organisation_id = $2 and ci.engagement_id = $3 for update of ci`, itemID, a.OrganisationID, engagementID))
		if db.IsNoRows(err) {
			return apperr.NotFound("Cleanup item was not found")
		}
		if err != nil {
			return err
		}
		if err := s.requireRecordEditor(ctx, a, engagementID, item.CreatedBy); err != nil {
			return err
		}
		if item.ClientVisible {
			if err := s.requireCleanupRelease(ctx, a, engagementID); err != nil {
				return err
			}
		}
		if version != item.Version {
			return apperr.Conflict("This cleanup item changed in another window. Reload before saving.")
		}
		links, err := s.cleanupEvidenceLinks(ctx, a.OrganisationID, engagementID, item.ID)
		if err != nil {
			return err
		}
		return change(ctx, item, links[item.ID])
	})
}

func (s *Service) recordCleanupChange(ctx context.Context, a Actor, item CleanupItem, action string, before, after map[string]any) error {
	previous, changed := changedValues(before, after)
	return s.record(ctx, audit.Event{
		OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: action, TargetType: "cleanup_item", TargetID: item.ID,
		PreviousValues: previous, NewValues: changed, Metadata: map[string]any{"engagementId": item.EngagementID, "host": item.Host},
	})
}

// UpdateCleanupItem corrects what is recorded about an item, not its status.
func (s *Service) UpdateCleanupItem(ctx context.Context, a Actor, itemID string, version int, in CleanupInput) error {
	return s.changeCleanupItem(ctx, a, in.EngagementID, itemID, version, func(ctx context.Context, item CleanupItem, evidenceIDs []string) error {
		if in.ClientVisible {
			if err := s.requireCleanupRelease(ctx, a, in.EngagementID); err != nil {
				return err
			}
		}
		if err := s.checkCleanupLinks(ctx, a, &in, evidenceIDs); err != nil {
			return err
		}
		in.PlacedAt = sameMinute(item.PlacedAt.Time, in.PlacedAt)
		if _, err := item.state().checked(in.PlacedAt); err != nil {
			return err
		}
		before, after := item.input(evidenceIDs).auditValues(), in.auditValues()
		if _, changed := changedValues(before, after); len(changed) == 0 {
			return nil
		}
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `update cleanup_items set kind = $3, host = $4, description = $5, placed_at = $6,
timeline_event_id = $7, client_visible = $8, version = version + 1, updated_at = now() where id = $1 and organisation_id = $2`,
			item.ID, a.OrganisationID, in.Kind, in.Host, in.Description, in.PlacedAt, nullable(in.TimelineEventID), in.ClientVisible); err != nil {
			return err
		}
		if err := s.linkCleanupEvidence(ctx, a.OrganisationID, item.ID, in.EvidenceIDs); err != nil {
			return err
		}
		return s.recordCleanupChange(ctx, a, item, "cleanup.item.updated", before, after)
	})
}

// SetCleanupStatus moves an item to any status, back to left in place too:
// a removal recorded by mistake has to be correctable.
func (s *Service) SetCleanupStatus(ctx context.Context, a Actor, engagementID, itemID string, version int, st CleanupState) error {
	return s.changeCleanupItem(ctx, a, engagementID, itemID, version, func(ctx context.Context, item CleanupItem, _ []string) error {
		if item.RemovedAt != nil && st.RemovedAt != nil {
			t := sameMinute(item.RemovedAt.Time, *st.RemovedAt)
			st.RemovedAt = &t
		}
		if item.VerifiedAt != nil && st.VerifiedAt != nil {
			t := sameMinute(item.VerifiedAt.Time, *st.VerifiedAt)
			st.VerifiedAt = &t
		}
		st, err := st.checked(item.PlacedAt.Time)
		if err != nil {
			return err
		}
		before, after := item.state().auditValues(), st.auditValues()
		if _, changed := changedValues(before, after); len(changed) == 0 {
			return nil
		}
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `update cleanup_items set status = $3, removed_by = $4, removed_at = $5, verified_by = $6, verified_at = $7,
version = version + 1, updated_at = now() where id = $1 and organisation_id = $2`,
			item.ID, a.OrganisationID, st.Status, st.RemovedBy, st.RemovedAt, st.VerifiedBy, st.VerifiedAt); err != nil {
			return err
		}
		return s.recordCleanupChange(ctx, a, item, "cleanup.item.status_changed", before, after)
	})
}

// DeleteCleanupItem removes a record made by mistake. The audit event keeps
// everything it said.
func (s *Service) DeleteCleanupItem(ctx context.Context, a Actor, engagementID, itemID string, version int) error {
	return s.changeCleanupItem(ctx, a, engagementID, itemID, version, func(ctx context.Context, item CleanupItem, evidenceIDs []string) error {
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `delete from cleanup_items where id = $1 and organisation_id = $2`, item.ID, a.OrganisationID); err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "cleanup.item.deleted", TargetType: "cleanup_item", TargetID: item.ID,
			PreviousValues: withValues(item.input(evidenceIDs).auditValues(), item.state().auditValues()),
			Metadata:       map[string]any{"engagementId": engagementID, "host": item.Host},
		})
	})
}

// ---- workspace -----------------------------------------------------------

type cleanupTimelineOption struct {
	ID          string  `json:"id"`
	OccurredAt  db.Time `json:"occurredAt"`
	Phase       string  `json:"phase"`
	Description string  `json:"description"`
}

type cleanupPage struct {
	Items    []CleanupItem           `json:"items"`
	Evidence []CleanupEvidence       `json:"evidence"`
	Timeline []cleanupTimelineOption `json:"timeline"`
	// UserName fills in "removed by" for the person recording a removal.
	UserName   string `json:"userName"`
	CanWrite   bool   `json:"canWrite"`
	CanEditAll bool   `json:"canEditAll"`
	CanRelease bool   `json:"canRelease"`
}

func (h *handlers) pageCleanup(w http.ResponseWriter, r *http.Request) {
	actor, id, good := h.engagementID(w, r)
	if !good {
		return
	}
	var page cleanupPage
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		a := actorOf(actor)
		e, err := h.s.requireEngagement(ctx, a, id, true)
		if err != nil {
			return err
		}
		roles, err := h.d.Checker.AssertEngagementAccess(ctx, a.UserID, a.OrganisationID, id)
		if err != nil {
			return err
		}
		writable := AssertEngagementWritableRow(e.Status, timePtr(e.ArchivedAt)) == nil
		for _, role := range roles {
			page.CanWrite = page.CanWrite || writable && authz.HasPermission(role, authz.ScopeManage)
			page.CanEditAll = page.CanEditAll || writable && authz.HasPermission(role, authz.EngagementEdit)
			page.CanRelease = page.CanRelease || writable && authz.HasPermission(role, authz.FindingApprove)
		}
		if page.Items, page.Evidence, err = h.s.ListCleanupItems(ctx, a, id); err != nil {
			return err
		}
		q := h.d.DB.Q(ctx)
		if err := q.QueryRow(ctx, `select name from users where id = $1`, a.UserID).Scan(&page.UserName); err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select id, occurred_at, phase, left(description, 120) from timeline_events
where organisation_id = $1 and engagement_id = $2 order by occurred_at desc, id desc`, a.OrganisationID, id)
		page.Timeline, err = collect(rows, err, func(row pgx.Row) (cleanupTimelineOption, error) {
			var o cleanupTimelineOption
			return o, row.Scan(&o.ID, &o.OccurredAt, &o.Phase, &o.Description)
		})
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, page)
}

var (
	cleanupHostSpec   = strSpec{trim: true, min: 1, max: 240}
	cleanupTextSpec   = strSpec{trim: true, min: 1, max: 10_000}
	cleanupPersonSpec = strSpec{trim: true, max: 160, optional: true}
)

// readCleanupItem reads the item fields of a form, in the person's time zone.
func readCleanupItem(val *v, in input, engagementID, timeZone string) CleanupInput {
	out := CleanupInput{EngagementID: engagementID, ClientVisible: deref(val.str(in, "clientVisible", strSpec{optional: true})) == "on"}
	kind := val.str(in, "kind", strSpec{enum: CleanupKinds})
	host := val.str(in, "host", cleanupHostSpec)
	description := val.str(in, "description", cleanupTextSpec)
	placed := val.formTime(in, "placedAt", timeZone, false)
	event := val.str(in, "timelineEventId", strSpec{uuid: true, literalEmpty: true, optional: true})
	for _, id := range in.all("evidenceIds") {
		if id == "" {
			continue
		}
		val.check([]any{"evidenceIds"}, id, strSpec{uuid: true})
		out.EvidenceIDs = append(out.EvidenceIDs, id)
	}
	if len(out.EvidenceIDs) > maxCleanupEvidence {
		val.add([]any{"evidenceIds"}, "too_big", "Link at most "+strconv.Itoa(maxCleanupEvidence)+" evidence files")
	}
	if val.err() == nil {
		out.Kind, out.Host, out.Description, out.PlacedAt, out.TimelineEventID = *kind, *host, *description, *placed, deref(event)
	}
	return out
}

func readCleanupState(val *v, in input, timeZone string) CleanupState {
	return CleanupState{
		Status:     deref(val.str(in, "status", strSpec{enum: CleanupStatuses})),
		RemovedBy:  val.str(in, "removedBy", cleanupPersonSpec),
		RemovedAt:  val.formTime(in, "removedAt", timeZone, true),
		VerifiedBy: val.str(in, "verifiedBy", cleanupPersonSpec),
		VerifiedAt: val.formTime(in, "verifiedAt", timeZone, true),
	}
}

// formTime reads a datetime-local field. An optional field may be empty.
func (val *v) formTime(in input, key, timeZone string, optional bool) *time.Time {
	raw := val.str(in, key, strSpec{local: true, optional: optional, literalEmpty: optional})
	if deref(raw) == "" {
		return nil
	}
	t, err := ParseDateTimeInTimeZone(*raw, timeZone)
	if err != nil {
		val.add([]any{key}, "invalid_value", err.Error())
		return nil
	}
	return &t
}

// readCleanupTarget reads which item a form changes and the version it shows.
func readCleanupTarget(val *v, in input) (string, int) {
	id := val.str(in, "itemId", strSpec{uuid: true})
	version, err := strconv.Atoi(deref(val.str(in, "expectedVersion", strSpec{trim: true, min: 1, max: 9})))
	if err != nil && val.err() == nil {
		val.add([]any{"expectedVersion"}, "invalid_type", "Invalid input: expected number")
	}
	return deref(id), version
}

func (h *handlers) createCleanupItem(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	item, state := readCleanupItem(&val, in, id, actor.TimeZone), readCleanupState(&val, in, actor.TimeZone)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateCleanupItem(ctx, a, item, state)
		return err
	})
}

func (h *handlers) updateCleanupItem(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	itemID, version := readCleanupTarget(&val, in)
	item := readCleanupItem(&val, in, id, actor.TimeZone)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error { return h.s.UpdateCleanupItem(ctx, a, itemID, version, item) })
}

func (h *handlers) setCleanupStatus(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	itemID, version := readCleanupTarget(&val, in)
	state := readCleanupState(&val, in, actor.TimeZone)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.SetCleanupStatus(ctx, a, id, itemID, version, state)
	})
}

func (h *handlers) deleteCleanupItem(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	itemID, version := readCleanupTarget(&val, in)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error { return h.s.DeleteCleanupItem(ctx, a, id, itemID, version) })
}

// ---- /api/v1/engagements/{id}/cleanup-items --------------------------------

func (h *handlers) listCleanupV1(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "engagements:read")
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var data []CleanupItem
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		data, _, err = h.s.ListCleanupItems(ctx, actorOf(actor), id)
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, dataResponse{Data: data, RequestID: httpx.RequestIDOrNil(r)})
}

func (h *handlers) createCleanupV1(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.APIRead(w, r, "notes:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "notes:write", authz.FindingCreate, id)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	instant := func(key string) *time.Time {
		raw := val.str(in, key, strSpec{datetime: true, optional: true})
		if raw == nil {
			return nil
		}
		t, err := time.Parse(time.RFC3339Nano, *raw)
		if err != nil {
			val.add([]any{key}, "invalid_format", "Invalid ISO datetime")
			return nil
		}
		return &t
	}
	kind := val.str(in, "kind", strSpec{enum: CleanupKinds})
	host := val.str(in, "host", cleanupHostSpec)
	description := val.str(in, "description", cleanupTextSpec)
	placed := instant("placedAt")
	state := CleanupState{
		Status:    deref(val.str(in, "status", strSpec{enum: CleanupStatuses, optional: true})),
		RemovedBy: val.str(in, "removedBy", cleanupPersonSpec), RemovedAt: instant("removedAt"),
		VerifiedBy: val.str(in, "verifiedBy", cleanupPersonSpec), VerifiedAt: instant("verifiedAt"),
	}
	event := val.nullableUUIDOpt(in, "timelineEventId")
	evidence := val.uuidArrayOpt(in, "evidenceIds", maxCleanupEvidence)
	visible := val.boolOpt(in, "clientVisible")
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	if visible != nil && *visible && actor.ServiceAccountID != "" {
		h.v1Error(w, r, apperr.APIAuth("Service account API keys cannot make cleanup items client visible; a human reviewer must release them", 403, "service_account_forbidden"))
		return
	}
	item := CleanupInput{
		EngagementID: id, Kind: *kind, Host: *host, Description: *description, PlacedAt: time.Now(),
		TimelineEventID: deref(event), EvidenceIDs: evidence, ClientVisible: visible != nil && *visible,
	}
	if placed != nil {
		item.PlacedAt = *placed
	}
	if state.Status == "" {
		state.Status = "left_in_place"
	}
	var entry CleanupItem
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		entry, err = h.s.CreateCleanupItem(ctx, actorOf(actor), item, state)
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 201, dataResponse{Data: entry, RequestID: httpx.RequestIDOrNil(r)})
}
