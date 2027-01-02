package engagements

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Server actions (src/server/actions/{clients,engagements,
// engagement-workspace,planning,runbooks}.ts) as
// POST /api/app/engagements/<kebab-name> JSON endpoints. Bound arguments
// (action.bind(null, engagementId)) are path params. Responses follow
// ARCHITECTURE.md §8: {"ok":true,"redirect"?}; failures use
// WriteActionError (typed 4xx envelope, else 422 action_failed with the
// userFacingError message).

const actionFallback = "The action could not be completed"

type actionResult struct {
	OK       bool   `json:"ok"`
	Redirect string `json:"redirect,omitempty"`
	Data     any    `json:"data,omitempty"`
}

func (h *handlers) registerActions(r app.Router) {
	registerRecordEdits(r, h)
	g := r.App
	p := pagePrefix
	// clients.ts
	g.Post(p+"/create-client", detached(h.createClient))
	g.Post(p+"/update-client", detached(h.updateClient))
	g.Post(p+"/create-client-contact", detached(h.createClientContact))
	g.Post(p+"/update-client-contact", detached(h.updateClientContact))
	g.Post(p+"/delete-client-contact", detached(h.deleteClientContact))
	g.Post(p+"/save-client-defaults", detached(h.saveClientDefaults))
	// engagements.ts
	g.Post(p+"/create-engagement", detached(h.createEngagement))
	// engagement-workspace.ts (bound engagementId)
	g.Post(p+"/engagements/{id}/create-scope-draft", detached(h.createScopeDraft))
	g.Post(p+"/engagements/{id}/add-scope-item", detached(h.addScopeItem))
	g.Post(p+"/engagements/{id}/add-scope-targets", detached(h.addScopeTargets))
	g.Post(p+"/engagements/{id}/approve-scope-version", detached(h.approveScopeVersion))
	g.Post(p+"/engagements/{id}/update-scope-item", detached(h.updateScopeItem))
	g.Post(p+"/engagements/{id}/delete-scope-item", detached(h.deleteScopeItem))
	g.Post(p+"/engagements/{id}/create-asset", detached(h.createAsset))
	g.Post(p+"/engagements/{id}/update-asset", detached(h.updateAsset))
	g.Post(p+"/engagements/{id}/delete-asset", detached(h.deleteAsset))
	g.Post(p+"/engagements/{id}/create-rules-version", detached(h.createRulesVersion))
	g.Post(p+"/engagements/{id}/approve-rules", detached(h.approveRules))
	g.Post(p+"/engagements/{id}/acknowledge-rules", detached(h.acknowledgeRules))
	g.Post(p+"/engagements/{id}/assign-engagement-member", detached(h.assignEngagementMember))
	g.Post(p+"/engagements/{id}/remove-engagement-member", detached(h.removeEngagementMember))
	g.Post(p+"/engagements/{id}/create-workspace-note", detached(h.createWorkspaceNote))
	g.Post(p+"/engagements/{id}/update-workspace-note", detached(h.updateWorkspaceNote))
	g.Post(p+"/engagements/{id}/delete-workspace-note", detached(h.deleteWorkspaceNote))
	g.Post(p+"/engagements/{id}/create-timeline-entry", detached(h.createTimelineEntry))
	g.Post(p+"/engagements/{id}/delete-timeline-entry", detached(h.deleteTimelineEntry))
	g.Post(p+"/engagements/{id}/import-oplog", detached(h.importOplog))
	g.Post(p+"/engagements/{id}/create-workspace-task", detached(h.createWorkspaceTask))
	g.Post(p+"/engagements/{id}/update-workspace-task", detached(h.updateWorkspaceTask))
	g.Post(p+"/engagements/{id}/log-workspace-time", detached(h.logWorkspaceTime))
	g.Post(p+"/engagements/{id}/delete-time-entry", detached(h.deleteTimeEntry))
	g.Post(p+"/engagements/{id}/transition-engagement", detached(h.transitionEngagement))
	g.Post(p+"/engagements/{id}/update-details", detached(h.updateEngagementDetails))
	// runbooks.ts
	g.Post(p+"/create-runbook-template", detached(h.createRunbookTemplate))
	g.Post(p+"/revise-runbook-template", detached(h.reviseRunbookTemplate))
	g.Post(p+"/publish-runbook-template", detached(h.publishRunbookTemplate))
	g.Post(p+"/archive-runbook-template", detached(h.archiveRunbookTemplate))
	g.Post(p+"/engagements/{id}/apply-runbook-template", detached(h.applyRunbookTemplate))
	g.Post(p+"/engagements/{id}/runbook-steps/{stepId}/update", detached(h.updateEngagementRunbookStep))
	// planning.ts
	g.Post(p+"/update-task-status", detached(h.updateTaskStatus))
	g.Post(p+"/set-engagement-recurrence", detached(h.setEngagementRecurrence))
	g.Post(p+"/create-next-occurrence", detached(h.createNextOccurrence))
	g.Post(p+"/create-program", detached(h.createProgram))
	g.Post(p+"/update-program", detached(h.updateProgram))
	g.Post(p+"/delete-program", detached(h.deleteProgram))
	g.Post(p+"/assign-engagement-program", detached(h.assignEngagementProgram))
	g.Post(p+"/create-opportunity", detached(h.createOpportunity))
	g.Post(p+"/update-opportunity-stage", detached(h.updateOpportunityStage))
	g.Post(p+"/delete-opportunity", detached(h.deleteOpportunity))
	g.Post(p+"/save-view", detached(h.saveView))
	g.Post(p+"/delete-view", detached(h.deleteView))
	g.Post(p+"/upsert-sla-policy", detached(h.upsertSLAPolicy))
	g.Post(p+"/delete-sla-policy", detached(h.deleteSLAPolicy))
}

func (h *handlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteActionError(w, r, err, actionFallback)
}

func ok(w http.ResponseWriter, redirect string) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, actionResult{OK: true, Redirect: redirect})
}

// tenant runs fn in the actor's tenant scope (the TS actions used the
// global db, which ran on the owner pool; running inside withTenant keeps
// the same predicates and adds RLS as a backstop).
func (h *handlers) tenant(r *http.Request, a authz.Actor, fn func(ctx context.Context) error) error {
	return h.d.Auth.RunInOrganisation(r.Context(), a, fn)
}

// boundEngagement parses the bound engagementId (id.parse(engagementId)).
func boundEngagement(r *http.Request) (string, error) {
	id := chi.URLParam(r, "id")
	return id, uuidParam(id)
}

// ---- clients.ts ----------------------------------------------------------

func (h *handlers) createClient(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	legal := val.str(in, "legalName", strSpec{trim: true, max: 200, optional: true})
	industry := val.str(in, "industry", strSpec{trim: true, max: 100, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	id := uuidV7()
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			if _, err := q.Exec(ctx, `insert into clients (id, organisation_id, name, legal_name, industry) values ($1, $2, $3, $4, $5)`,
				id, actor.OrganisationID, *name, emptyToNil(legal), emptyToNil(industry)); err != nil {
				if db.IsUniqueViolation(err) {
					return errTransition("A client with this name already exists")
				}
				return err
			}
			return h.s.record(ctx, auditEvent(actor, "client.created", "client", id, map[string]any{"name": *name}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "/clients/"+id)
}

func (h *handlers) updateClient(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	clientID := val.str(in, "clientId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	legal := val.str(in, "legalName", strSpec{trim: true, max: 200, optional: true})
	trading := val.str(in, "tradingName", strSpec{trim: true, max: 200, optional: true})
	industry := val.str(in, "industry", strSpec{trim: true, max: 100, optional: true})
	secClass := val.str(in, "securityClassification", strSpec{trim: true, max: 80, optional: true})
	if secClass != nil && *secClass != "" && len([]rune(*secClass)) < 2 {
		val.add([]any{"securityClassification"}, "too_small", "Security classification must be at least 2 characters")
	}
	address := val.str(in, "address", strSpec{trim: true, max: 400, optional: true})
	notes := val.str(in, "notes", strSpec{trim: true, max: 4000, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var prevName, prevSecClass string
			var prevIndustry *string
			if err := q.QueryRow(ctx, `select name, industry, security_classification
from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for update`,
				*clientID, actor.OrganisationID).Scan(&prevName, &prevIndustry, &prevSecClass); db.IsNoRows(err) {
				return apperr.NotFound("Client not found")
			} else if err != nil {
				return err
			}
			nextSecClass := prevSecClass
			if secClass != nil && *secClass != "" {
				nextSecClass = *secClass
			}
			nextIndustry := emptyToNil(industry)
			if _, err := q.Exec(ctx, `update clients
set name = $1, legal_name = $2, trading_name = $3, industry = $4, security_classification = $5,
    address = $6, notes = $7, updated_at = now()
where id = $8 and organisation_id = $9 and deleted_at is null`,
				*name, emptyToNil(legal), emptyToNil(trading), nextIndustry, nextSecClass,
				emptyToNil(address), emptyToNil(notes), *clientID, actor.OrganisationID); err != nil {
				if db.IsUniqueViolation(err) {
					return errTransition("A client with this name already exists")
				}
				return err
			}
			ev := auditEvent(actor, "client.updated", "client", *clientID, nil)
			ev.PreviousValues = map[string]any{
				"name":                   prevName,
				"industry":               prevIndustry,
				"securityClassification": prevSecClass,
			}
			ev.NewValues = map[string]any{
				"name":                   *name,
				"industry":               nextIndustry,
				"securityClassification": nextSecClass,
			}
			return h.s.record(ctx, ev)
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

var clientContactTypes = []string{"security", "primary", "technical", "executive", "billing", "emergency"}

func parseContactEmail(raw string) (string, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || len(trimmed) > 254 || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", false
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || strings.ToLower(addr.Address) != trimmed {
		return "", false
	}
	at := strings.LastIndexByte(trimmed, '@')
	if at <= 0 || !strings.Contains(trimmed[at+1:], ".") {
		return "", false
	}
	return trimmed, true
}

func verifyActiveClientPortalUser(ctx context.Context, q db.Querier, orgID, userID string) error {
	var verifiedUser string
	err := q.QueryRow(ctx, `select u.id from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null
  and m.role in ('client_user', 'client_administrator')
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
limit 1`, orgID, userID).Scan(&verifiedUser)
	if db.IsNoRows(err) {
		return errPlain("Portal user is not an active client member of this organisation")
	}
	return err
}

func (h *handlers) createClientContact(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	clientID := val.str(in, "clientId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	rawEmail := val.str(in, "email", strSpec{trim: true, min: 3, max: 254})
	contactType := val.str(in, "contactType", strSpec{trim: true, optional: true})
	role := val.str(in, "role", strSpec{trim: true, max: 120, optional: true})
	phone := val.str(in, "phone", strSpec{trim: true, max: 50, optional: true})
	rawUserID := val.str(in, "userId", strSpec{trim: true, optional: true})
	ct := "security"
	if contactType != nil && *contactType != "" {
		ct = *contactType
		valid := false
		for _, allowed := range clientContactTypes {
			if ct == allowed {
				valid = true
				break
			}
		}
		if !valid {
			val.add([]any{"contactType"}, "invalid_value", "Invalid contact type")
		}
	}
	var emailVal string
	if rawEmail != nil {
		parsed, okEmail := parseContactEmail(*rawEmail)
		if !okEmail {
			val.add([]any{"email"}, "invalid_format", "Invalid email address")
		} else {
			emailVal = parsed
		}
	}
	var userID *string
	if rawUserID != nil && *rawUserID != "" {
		if !db.IsUUID(*rawUserID) {
			val.add([]any{"userId"}, "invalid_format", "Invalid portal user")
		} else {
			u := *rawUserID
			userID = &u
		}
	}
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	id := uuidV7()
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var existingClient string
			if err := q.QueryRow(ctx, `select id from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`,
				*clientID, actor.OrganisationID).Scan(&existingClient); db.IsNoRows(err) {
				return errPlain("Client not found")
			} else if err != nil {
				return err
			}
			if userID != nil {
				if err := verifyActiveClientPortalUser(ctx, q, actor.OrganisationID, *userID); err != nil {
					return err
				}
			}
			var existingID string
			var deletedAt *time.Time
			err := q.QueryRow(ctx, `select id, deleted_at from client_contacts
where organisation_id = $1 and client_id = $2 and email = $3 limit 1 for update`,
				actor.OrganisationID, *clientID, emailVal).Scan(&existingID, &deletedAt)
			if err == nil {
				if deletedAt == nil {
					return errTransition("A contact with this email already exists for this client")
				}
				id = existingID
				if _, err := q.Exec(ctx, `update client_contacts
set deleted_at = null, name = $1, user_id = $2, phone = $3, role = $4, contact_type = $5
where id = $6 and organisation_id = $7`,
					*name, userID, emptyToNil(phone), emptyToNil(role), ct, id, actor.OrganisationID); err != nil {
					return err
				}
			} else if !db.IsNoRows(err) {
				return err
			} else {
				if _, err := q.Exec(ctx, `insert into client_contacts (id, organisation_id, client_id, user_id, name, email, phone, role, contact_type)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
					id, actor.OrganisationID, *clientID, userID, *name, emailVal, emptyToNil(phone), emptyToNil(role), ct); err != nil {
					if db.IsUniqueViolation(err) {
						return errTransition("A contact with this email already exists for this client")
					}
					return err
				}
			}
			return h.s.record(ctx, auditEvent(actor, "client_contact.created", "client", *clientID, map[string]any{
				"contactId":        id,
				"email":            emailVal,
				"contactType":      ct,
				"portalUserLinked": userID != nil,
			}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

// Contact grants belong to the account that received them. The caller holds
// the contact row lock and has not changed its linked account yet.
func (h *handlers) revokeContactAccess(ctx context.Context, q db.Querier, actor authz.Actor, contactID string) error {
	rows, err := q.Query(ctx, `with revoked as (
  delete from engagement_contacts where organisation_id = $1 and contact_id = $2
  returning engagement_id, contact_id, access_level
)
select r.engagement_id::text, cc.id::text, cc.user_id::text, r.access_level
from revoked r join client_contacts cc on cc.id = r.contact_id and cc.organisation_id = $1`,
		actor.OrganisationID, contactID)
	if err != nil {
		return err
	}
	type revokedContact struct {
		engagementID string
		contactID    string
		portalUserID *string
		accessLevel  string
	}
	var revoked []revokedContact
	for rows.Next() {
		var r revokedContact
		if err := rows.Scan(&r.engagementID, &r.contactID, &r.portalUserID, &r.accessLevel); err != nil {
			rows.Close()
			return err
		}
		revoked = append(revoked, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, r := range revoked {
		meta := map[string]any{
			"contactId":   r.contactID,
			"accessLevel": r.accessLevel,
		}
		if r.portalUserID != nil {
			meta["portalUserId"] = *r.portalUserID
		} else {
			meta["portalUserId"] = nil
		}
		if err := h.s.record(ctx, auditEvent(actor, "portal.access_revoked", "engagement", r.engagementID, meta)); err != nil {
			return err
		}
	}
	return nil
}

func (h *handlers) updateClientContact(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	clientID := val.str(in, "clientId", strSpec{uuid: true})
	contactID := val.str(in, "contactId", strSpec{uuid: true})
	rawUserID := val.str(in, "userId", strSpec{trim: true, optional: true})
	var userID *string
	if rawUserID != nil && *rawUserID != "" {
		if !db.IsUUID(*rawUserID) {
			val.add([]any{"userId"}, "invalid_format", "Invalid portal user")
		} else {
			u := *rawUserID
			userID = &u
		}
	}
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var existingClient string
			if err := q.QueryRow(ctx, `select id from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`,
				*clientID, actor.OrganisationID).Scan(&existingClient); db.IsNoRows(err) {
				return errPlain("Client not found")
			} else if err != nil {
				return err
			}
			var existingEmail string
			var previous *string
			if err := q.QueryRow(ctx, `select email, user_id from client_contacts where id = $1 and client_id = $2 and organisation_id = $3 and deleted_at is null limit 1 for update`,
				*contactID, *clientID, actor.OrganisationID).Scan(&existingEmail, &previous); db.IsNoRows(err) {
				return errPlain("Contact not found")
			} else if err != nil {
				return err
			}
			if userID != nil {
				if previous != nil && strings.EqualFold(*previous, *userID) {
					return nil
				}
				if err := verifyActiveClientPortalUser(ctx, q, actor.OrganisationID, *userID); err != nil {
					return err
				}
			}
			if err := h.revokeContactAccess(ctx, q, actor, *contactID); err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `update client_contacts set user_id = $1 where id = $2 and organisation_id = $3 and deleted_at is null`,
				userID, *contactID, actor.OrganisationID); err != nil {
				return err
			}
			return h.s.record(ctx, auditEvent(actor, "client_contact.updated", "client", *clientID, map[string]any{
				"contactId":        *contactID,
				"email":            existingEmail,
				"portalUserLinked": userID != nil,
			}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) deleteClientContact(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	clientID := val.str(in, "clientId", strSpec{uuid: true})
	contactID := val.str(in, "contactId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var existingClient string
			if err := q.QueryRow(ctx, `select id from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`,
				*clientID, actor.OrganisationID).Scan(&existingClient); db.IsNoRows(err) {
				return errPlain("Client not found")
			} else if err != nil {
				return err
			}
			var existingEmail string
			if err := q.QueryRow(ctx, `select email from client_contacts where id = $1 and client_id = $2 and organisation_id = $3 and deleted_at is null limit 1 for update`,
				*contactID, *clientID, actor.OrganisationID).Scan(&existingEmail); db.IsNoRows(err) {
				return errPlain("Contact not found")
			} else if err != nil {
				return err
			}
			if err := h.revokeContactAccess(ctx, q, actor, *contactID); err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `update client_contacts set deleted_at = now(), user_id = null where id = $1 and organisation_id = $2 and deleted_at is null`,
				*contactID, actor.OrganisationID); err != nil {
				return err
			}
			return h.s.record(ctx, auditEvent(actor, "client_contact.deleted", "client", *clientID, map[string]any{
				"contactId": *contactID,
				"email":     existingEmail,
			}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func emptyToNil(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

// PositiveDays mirrors positiveDays (src/lib/clients/policy.ts).
func PositiveDays(value any) (int, bool) {
	var days float64
	switch t := value.(type) {
	case float64:
		days = t
	case int:
		days = float64(t)
	case string:
		days = jsNumber(t)
	case nil:
		days = 0
	case bool:
		if t {
			days = 1
		}
	default:
		return 0, false
	}
	if math.IsNaN(days) || math.IsInf(days, 0) || days <= 0 || days > 36_500 {
		return 0, false
	}
	return int(math.Floor(days)), true
}

// RetainUntilFromDays mirrors retainUntilFromDays.
func RetainUntilFromDays(days int, ok bool, from time.Time) *time.Time {
	if !ok || days <= 0 || days > 36_500 {
		return nil
	}
	t := from.Add(time.Duration(days) * 24 * time.Hour)
	return &t
}

func retainUntilFromPolicyJSON(retentionRaw *string, from time.Time) *time.Time {
	return retainUntilFromPolicyKey(retentionRaw, "engagementDays", from)
}

func retainUntilFromPolicyKey(retentionRaw *string, key string, from time.Time) *time.Time {
	if retentionRaw == nil || *retentionRaw == "" {
		return nil
	}
	retention := map[string]any{}
	if err := json.Unmarshal([]byte(*retentionRaw), &retention); err != nil {
		return nil
	}
	raw, present := retention[key]
	if !present {
		return nil
	}
	days, hasDays := PositiveDays(raw)
	return RetainUntilFromDays(days, hasDays, from)
}

func (h *handlers) saveClientDefaults(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// .parse({clientId: formData.get("clientId"), pageSize: get || "", ...})
	or := func(key string) string {
		if v := in.formValue(key); v != nil && *v != "" {
			return *v
		}
		return ""
	}
	norm := input{m: map[string]any{}}
	if v := in.formValue("clientId"); v != nil {
		norm.m["clientId"] = *v
	} else {
		norm.m["clientId"] = nil
	}
	for _, k := range []string{"pageSize", "redactionTerms", "evidenceDays", "findingDays", "reportDays", "engagementDays"} {
		norm.m[k] = or(k)
	}
	var val v
	clientID := val.str(norm, "clientId", strSpec{uuid: true})
	pageSize := val.str(norm, "pageSize", strSpec{enum: []string{"", "A4", "LETTER"}})
	redaction := val.str(norm, "redactionTerms", strSpec{trim: true, max: 4_000})
	days := map[string]*int{}
	for _, k := range []string{"evidenceDays", "findingDays", "reportDays", "engagementDays"} {
		s := strings.TrimSpace(norm.m[k].(string))
		if s == "" {
			days[k] = nil
			continue
		}
		if d, valid := PositiveDays(s); valid {
			days[k] = &d
		}
	}
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var prefsRaw, retentionRaw *string
			err := q.QueryRow(ctx, `select report_preferences::text, retention_policy::text from clients
where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for update`, *clientID, actor.OrganisationID).Scan(&prefsRaw, &retentionRaw)
			if db.IsNoRows(err) {
				return errPlain("Client not found")
			}
			if err != nil {
				return err
			}
			prefs := orderedObject(prefsRaw)
			if *pageSize != "" {
				prefs.set("pageSize", *pageSize)
			} else {
				prefs.del("pageSize")
			}
			if *redaction != "" {
				prefs.set("redactionTerms", *redaction)
			} else {
				prefs.del("redactionTerms")
			}
			retention := orderedObject(retentionRaw)
			for _, k := range []string{"evidenceDays", "findingDays", "reportDays", "engagementDays"} {
				if days[k] == nil {
					retention.del(k)
				} else {
					retention.set(k, *days[k])
				}
			}
			_, err = q.Exec(ctx, `update clients set report_preferences = $1, retention_policy = $2, updated_at = $3 where id = $4 and organisation_id = $5 and deleted_at is null`,
				prefs.json(), retention.json(), time.Now(), *clientID, actor.OrganisationID)
			return err
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

// ---- engagements.ts ------------------------------------------------------

func (h *handlers) createEngagement(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 3, max: 160})
	clientID := val.str(in, "clientId", strSpec{uuid: true})
	typ := val.str(in, "type", strSpec{trim: true, min: 3, max: 100})
	start := val.str(in, "startDate", strSpec{date: true})
	end := val.str(in, "endDate", strSpec{date: true})
	reference := chosenReference(&val, in)
	if start != nil && end != nil && *end < *start {
		val.add([]any{"endDate"}, "custom", "End date must be on or after start date")
	}
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	id := uuidV7()
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var found string
			err := q.QueryRow(ctx, `select id from clients where id = $1 and organisation_id = $2 limit 1`, *clientID, actor.OrganisationID).Scan(&found)
			if db.IsNoRows(err) {
				return errPlain("Client is not available in the active organisation")
			}
			if err != nil {
				return err
			}
			// readClientReportDefaults: throws "Client was not found" when deleted.
			var retentionRaw *string
			err = q.QueryRow(ctx, `select retention_policy::text from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`, *clientID, actor.OrganisationID).Scan(&retentionRaw)
			if db.IsNoRows(err) {
				return errPlain("Client was not found")
			}
			if err != nil {
				return err
			}
			retainUntil := retainUntilFromPolicyJSON(retentionRaw, time.Now())
			if reference == "" {
				if reference, err = h.s.nextReference(ctx, actor.OrganisationID, *start); err != nil {
					return err
				}
			}
			if _, err := q.Exec(ctx, `insert into engagements (id, organisation_id, client_id, name, reference, type, status,
start_date, end_date, retain_until) values ($1, $2, $3, $4, $5, $6, 'scoping', $7, $8, $9)`,
				id, actor.OrganisationID, *clientID, *name, reference, *typ, *start, *end, retainUntil); err != nil {
				if db.IsUniqueViolation(err) {
					return errTransition("An engagement with this reference already exists")
				}
				return err
			}
			if _, err := q.Exec(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
values ($1, $2, $3, 'engagement_manager')`, actor.OrganisationID, id, actor.UserID); err != nil {
				return err
			}
			return h.s.record(ctx, auditEvent(actor, "engagement.created", "engagement", id, map[string]any{"reference": reference, "type": *typ}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "/engagements/"+id)
}

// ---- engagement-workspace.ts ---------------------------------------------

var (
	textSpec         = strSpec{trim: true, min: 1, max: 10_000}
	optionalTextSpec = strSpec{trim: true, max: 10_000, optional: true}
)

// workspaceAction runs the shared prologue: internal session check,
// id.parse(engagementId), requirePermission(permission, {engagementId}), then parse(body).
func (h *handlers) workspaceAction(w http.ResponseWriter, r *http.Request, p authz.Permission) (authz.Actor, string, input, bool) {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		h.fail(w, r, err)
		return authz.Actor{}, "", input{}, false
	}
	id, err := boundEngagement(r)
	if err != nil {
		h.fail(w, r, err)
		return authz.Actor{}, "", input{}, false
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, p, id)
	if err != nil {
		h.fail(w, r, err)
		return authz.Actor{}, "", input{}, false
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return authz.Actor{}, "", input{}, false
	}
	return actor, id, in, true
}

func (h *handlers) finish(w http.ResponseWriter, r *http.Request, actor authz.Actor, fn func(ctx context.Context, a Actor) error) {
	if err := h.tenant(r, actor, func(ctx context.Context) error { return fn(ctx, actorOf(actor)) }); err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) createScopeDraft(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	summary := val.str(in, "changeSummary", strSpec{trim: true, min: 3, max: 500})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateScopeDraft(ctx, a, id, *summary)
		return err
	})
}

func (h *handlers) addScopeItem(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	versionID := val.str(in, "scopeVersionId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	typ := val.str(in, "type", strSpec{trim: true, min: 2, max: 80})
	value := val.str(in, "value", strSpec{trim: true, min: 1, max: 2_000})
	env := val.str(in, "environment", strSpec{trim: true, max: 80, optional: true})
	status := val.str(in, "scopeStatus", strSpec{enum: []string{"in_scope", "excluded"}})
	exclusion := val.str(in, "exclusionReason", optionalTextSpec)
	restrictions := val.str(in, "testingRestrictions", optionalTextSpec)
	methods := val.str(in, "approvedMethods", strSpec{max: 10_000, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.AddScopeItem(ctx, a, ScopeItemInput{
			EngagementID: id, ScopeVersionID: *versionID, Name: *name, Type: *typ, Value: *value, Environment: env,
			ScopeStatus: *status, ExclusionReason: exclusion, TestingRestrictions: restrictions, ApprovedMethods: list(deref(methods)),
		})
		return err
	})
}

func (h *handlers) approveScopeVersion(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.EngagementEdit)
	if !good {
		return
	}
	var val v
	versionID := val.str(in, "scopeVersionId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.ApproveScopeVersion(ctx, a, id, *versionID)
		return err
	})
}

func (h *handlers) updateScopeItem(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	versionID := val.str(in, "scopeVersionId", strSpec{uuid: true})
	itemID := val.str(in, "itemId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	typ := val.str(in, "type", strSpec{trim: true, min: 2, max: 80, optional: true})
	env := val.str(in, "environment", strSpec{trim: true, max: 80, optional: true})
	methods := val.str(in, "approvedMethods", strSpec{max: 10_000, optional: true})
	value := val.str(in, "value", strSpec{trim: true, min: 1, max: 2_000})
	status := val.str(in, "scopeStatus", strSpec{enum: []string{"in_scope", "excluded"}})
	exclusion := val.str(in, "exclusionReason", optionalTextSpec)
	restrictions := val.str(in, "testingRestrictions", optionalTextSpec)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	var approved []string
	if methods != nil {
		approved = append([]string{}, list(*methods)...)
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.UpdateScopeItem(ctx, a, UpdateScopeItemInput{
			Type: typ, Environment: env, ApprovedMethods: approved,
			EngagementID: id, ScopeVersionID: *versionID, ItemID: *itemID, Name: *name, Value: *value,
			ScopeStatus: *status, ExclusionReason: exclusion, TestingRestrictions: restrictions,
		})
		return err
	})
}

func (h *handlers) deleteScopeItem(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	versionID := val.str(in, "scopeVersionId", strSpec{uuid: true})
	itemID := val.str(in, "itemId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.DeleteScopeItem(ctx, a, id, *versionID, *itemID)
	})
}

// validUUIDs filters getAll() values: invalid ids would make the Postgres
// uuid cast fail (a DB error -> fallback message in TS); treat them as a
// scope miss, which the TS user also saw as a failed action.
func validUUIDs(field string, ids []string) ([]string, error) {
	if len(ids) > 100 {
		return nil, apperr.Validation(apperr.Issue{Code: "too_big", Path: []any{field}, Message: "Too big: expected array to have <=100 items"})
	}
	for _, id := range ids {
		if !db.IsUUID(id) {
			return nil, errPlain(actionFallback)
		}
	}
	return ids, nil
}

func (h *handlers) createAsset(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	typ := val.str(in, "type", strSpec{trim: true, min: 2, max: 80})
	identifier := val.str(in, "identifier", strSpec{trim: true, min: 1, max: 2_000})
	env := val.str(in, "environment", strSpec{trim: true, max: 80, optional: true})
	owner := val.str(in, "owner", strSpec{trim: true, max: 160, optional: true})
	crit := val.str(in, "criticality", strSpec{trim: true, max: 40, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	scopeIDs, err := validUUIDs("scopeItemIds", in.all("scopeItemIds"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateAsset(ctx, a, AssetInput{
			EngagementID: id, Name: *name, Type: *typ, Identifier: *identifier, Environment: env, Owner: owner,
			Criticality: crit, ScopeItemIDs: scopeIDs,
		})
		return err
	})
}

func (h *handlers) updateAsset(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	assetID := val.str(in, "assetId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	typ := val.str(in, "type", strSpec{trim: true, min: 2, max: 80})
	identifier := val.str(in, "identifier", strSpec{trim: true, min: 1, max: 2_000})
	env := val.str(in, "environment", strSpec{trim: true, max: 80, optional: true})
	owner := val.str(in, "owner", strSpec{trim: true, max: 160, optional: true})
	crit := val.str(in, "criticality", strSpec{trim: true, max: 40, optional: true})
	rawExpected := val.str(in, "expectedUpdatedAt", strSpec{trim: true, max: 64, optional: true})
	var expectedUpdatedAt *time.Time
	if rawExpected != nil && *rawExpected != "" {
		t, err := time.Parse(time.RFC3339Nano, *rawExpected)
		if err != nil {
			val.add([]any{"expectedUpdatedAt"}, "invalid_value", "Invalid timestamp")
		} else {
			expectedUpdatedAt = &t
		}
	}
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.UpdateAsset(ctx, a, UpdateAssetInput{
			EngagementID: id, AssetID: *assetID, Name: *name, Type: *typ, Identifier: *identifier,
			Environment: emptyToNil(env), Owner: emptyToNil(owner), Criticality: emptyToNil(crit),
			ExpectedUpdatedAt: expectedUpdatedAt,
		})
		return err
	})
}

func (h *handlers) deleteAsset(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	assetID := val.str(in, "assetId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.DeleteAsset(ctx, a, id, *assetID)
	})
}

func (h *handlers) createRulesVersion(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	times := val.str(in, "permittedTestTimes", optionalTextSpec)
	ips := val.str(in, "sourceIpAddresses", strSpec{max: 10_000, optional: true})
	tooling := val.str(in, "approvedTooling", strSpec{max: 10_000, optional: true})
	prohibited := val.str(in, "prohibitedTechniques", strSpec{max: 10_000, optional: true})
	stop := val.str(in, "stopTestingProcedure", textSpec)
	escalation := val.str(in, "escalationProcedure", textSpec)
	evidence := val.str(in, "evidenceHandling", textSpec)
	destruction := val.str(in, "dataDestruction", textSpec)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateRulesVersion(ctx, a, RulesInput{
			EngagementID: id, PermittedTestTimes: times, SourceIPAddresses: list(deref(ips)),
			ApprovedTooling: list(deref(tooling)), ProhibitedTechniques: list(deref(prohibited)),
			StopTestingProcedure: stop, EscalationProcedure: escalation, EvidenceHandling: evidence, DataDestruction: destruction,
		})
		return err
	})
}

func (h *handlers) rulesAction(w http.ResponseWriter, r *http.Request, p authz.Permission, fn func(ctx context.Context, a Actor, engagementID, rulesID string) error) {
	actor, id, in, good := h.workspaceAction(w, r, p)
	if !good {
		return
	}
	var val v
	rulesID := val.str(in, "rulesId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error { return fn(ctx, a, id, *rulesID) })
}

func (h *handlers) approveRules(w http.ResponseWriter, r *http.Request) {
	h.rulesAction(w, r, authz.EngagementEdit, func(ctx context.Context, a Actor, e, id string) error {
		_, err := h.s.ApproveRules(ctx, a, e, id)
		return err
	})
}

func (h *handlers) acknowledgeRules(w http.ResponseWriter, r *http.Request) {
	h.rulesAction(w, r, authz.ScopeManage, func(ctx context.Context, a Actor, e, id string) error {
		_, err := h.s.AcknowledgeRules(ctx, a, e, id)
		return err
	})
}

func (h *handlers) assignEngagementMember(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.EngagementManageMembers)
	if !good {
		return
	}
	var val v
	userID := val.str(in, "userId", strSpec{uuid: true})
	role := val.str(in, "role", strSpec{enum: engagementRoles})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.AssignEngagementMember(ctx, a, id, *userID, *role)
		return err
	})
}

func (h *handlers) removeEngagementMember(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.EngagementManageMembers)
	if !good {
		return
	}
	var val v
	userID := val.str(in, "userId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.RemoveEngagementMember(ctx, a, id, *userID)
	})
}

func (h *handlers) createWorkspaceNote(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	title := val.str(in, "title", strSpec{trim: true, min: 2, max: 200})
	body := val.str(in, "body", textSpec)
	kind := val.str(in, "kind", strSpec{enum: []string{"note", "testing_journal"}})
	visibility := val.str(in, "visibility", strSpec{enum: []string{"private", "team", "client"}})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	assetIDs, err := validUUIDs("assetIds", in.all("assetIds"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateWorkspaceNote(ctx, a, NoteInput{
			EngagementID: id, Title: *title, Body: *body, Kind: *kind, Visibility: *visibility, AssetIDs: assetIDs,
		})
		return err
	})
}

func (h *handlers) updateWorkspaceNote(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	noteID := val.str(in, "noteId", strSpec{uuid: true})
	title := val.str(in, "title", strSpec{trim: true, min: 2, max: 200})
	body := val.str(in, "body", textSpec)
	kind := val.str(in, "kind", strSpec{enum: []string{"note", "testing_journal"}})
	visibility := val.str(in, "visibility", strSpec{enum: []string{"private", "team", "client"}})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.UpdateWorkspaceNote(ctx, a, UpdateNoteInput{
			EngagementID: id, NoteID: *noteID, Title: *title, Body: *body, Kind: *kind, Visibility: *visibility,
		})
		return err
	})
}

func (h *handlers) deleteWorkspaceNote(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	noteID := val.str(in, "noteId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.DeleteWorkspaceNote(ctx, a, id, *noteID)
	})
}

func (h *handlers) createTimelineEntry(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	fields := readTimelineFields(&val, in)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	input, err := fields.input(id, actor.TimeZone)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateTimelineEntry(ctx, a, input)
		return err
	})
}

func (h *handlers) deleteTimelineEntry(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	entryID := val.str(in, "entryId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.DeleteTimelineEntry(ctx, a, id, *entryID)
	})
}

func (h *handlers) createWorkspaceTask(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	title := val.str(in, "title", strSpec{trim: true, min: 2, max: 200})
	description := val.str(in, "description", optionalTextSpec)
	priority := val.str(in, "priority", strSpec{enum: taskPriorities})
	assignee := val.str(in, "assigneeId", strSpec{uuid: true, literalEmpty: true, optional: true})
	dueAt := val.str(in, "dueAt", strSpec{optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	var due *time.Time
	if deref(dueAt) != "" {
		t, err := ParseDateTimeInTimeZone(*dueAt, actor.TimeZone)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		due = &t
	}
	assetIDs, err := validUUIDs("assetIds", in.all("assetIds"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateWorkspaceTask(ctx, a, TaskInput{
			EngagementID: id, Title: *title, Description: description, Priority: *priority,
			AssigneeID: deref(assignee), DueAt: due, AssetIDs: assetIDs,
		})
		return err
	})
}

func (h *handlers) updateWorkspaceTask(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	taskID := val.str(in, "taskId", strSpec{uuid: true})
	title := val.str(in, "title", strSpec{trim: true, min: 2, max: 200})
	description := val.str(in, "description", optionalTextSpec)
	priority := val.str(in, "priority", strSpec{enum: taskPriorities})
	assignee := val.str(in, "assigneeId", strSpec{uuid: true, literalEmpty: true, optional: true})
	dueAt := val.str(in, "dueAt", strSpec{optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	var due *time.Time
	if deref(dueAt) != "" {
		t, err := ParseDateTimeInTimeZone(*dueAt, actor.TimeZone)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		due = &t
	}
	err := h.tenant(r, actor, func(ctx context.Context) error {
		var engID *string
		err := h.d.DB.Q(ctx).QueryRow(ctx, `select engagement_id::text from tasks where id = $1 and organisation_id = $2 limit 1`,
			*taskID, actor.OrganisationID).Scan(&engID)
		if db.IsNoRows(err) || deref(engID) != id {
			return apperr.NotFound("Task was not found")
		}
		if err != nil {
			return err
		}
		_, err = h.s.UpdateWorkspaceTask(ctx, actor, *taskID, TaskPatch{
			Title:       title,
			Priority:    priority,
			Description: patchValue[string]{set: true, value: emptyToNil(description)},
			AssigneeID:  patchValue[string]{set: true, value: emptyToNil(assignee)},
			DueAt:       patchValue[time.Time]{set: true, value: due},
		})
		return err
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) logWorkspaceTime(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	fields := readTimeFields(&val, in)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	input, err := fields.input(id, actor.TimeZone)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.LogWorkspaceTime(ctx, a, input)
		return err
	})
}

func (h *handlers) deleteTimeEntry(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	entryID := val.str(in, "entryId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.DeleteTimeEntry(ctx, a, id, *entryID)
	})
}

func (h *handlers) transitionEngagement(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	id, err := boundEngagement(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if err := h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.Checker.AssertActorEngagementAccess(ctx, actor, id)
	}); err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	to := val.str(in, "toStatus", strSpec{enum: EngagementStatuses})
	reason := val.str(in, "reason", strSpec{trim: true, max: 500, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	p := authz.EngagementEdit
	if *to == "archived" || *to == "cancelled" {
		p = authz.EngagementArchive
	}
	actor, _, err = h.d.Auth.RequirePermission(w, r, p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.TransitionEngagement(ctx, a, id, *to, reason)
		return err
	})
}

// ---- runbooks.ts ---------------------------------------------------------

func (h *handlers) createRunbookTemplate(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	template, err := readRunbookTemplate(in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.CreateRunbookTemplate(ctx, a, template)
		return err
	})
}

// readRunbookTemplate reads the form that creates or revises a runbook.
func readRunbookTemplate(in input) (TemplateInput, error) {
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 3, max: 160})
	description := val.str(in, "description", strSpec{trim: true, max: 2_000, optional: true})
	types := val.str(in, "assessmentTypes", strSpec{max: 10_000, optional: true})
	tags := val.str(in, "tags", strSpec{max: 10_000, optional: true})
	if err := val.err(); err != nil {
		return TemplateInput{}, err
	}
	trimAll := func(values []string) []string {
		for i := range values {
			values[i] = strings.TrimSpace(values[i])
		}
		return values
	}
	titles := trimAll(in.all("stepTitle"))
	objectives := trimAll(in.all("stepObjective"))
	procedures := trimAll(in.all("stepProcedure"))
	expected := trimAll(in.all("stepExpectedEvidence"))
	optional := in.all("stepRequired")
	at := func(values []string, i int) *string {
		if i < len(values) {
			return &values[i]
		}
		return nil
	}
	steps := []TemplateStepInput{}
	for i, title := range titles {
		procedure := ""
		if i < len(procedures) {
			procedure = procedures[i]
		}
		if title == "" && procedure == "" {
			continue
		}
		required := i >= len(optional) || optional[i] != "false"
		steps = append(steps, TemplateStepInput{Title: title, Objective: at(objectives, i), Procedure: procedure, ExpectedEvidence: at(expected, i), Required: &required})
	}
	// z.array(step).min(1).max(50).parse(steps)
	var sv v
	if len(steps) < 1 {
		sv.add([]any{}, "too_small", "Too small: expected array to have >=1 items")
	}
	if len(steps) > 50 {
		sv.add([]any{}, "too_big", "Too big: expected array to have <=50 items")
	}
	for i, st := range steps {
		if n := jsLen(st.Title); n < 2 {
			sv.add([]any{i, "title"}, "too_small", "Too small: expected string to have >=2 characters")
		} else if n > 160 {
			sv.add([]any{i, "title"}, "too_big", "Too big: expected string to have <=160 characters")
		}
		if st.Objective != nil && jsLen(*st.Objective) > 1_000 {
			sv.add([]any{i, "objective"}, "too_big", "Too big: expected string to have <=1000 characters")
		}
		if n := jsLen(st.Procedure); n < 3 {
			sv.add([]any{i, "procedure"}, "too_small", "Too small: expected string to have >=3 characters")
		} else if n > 10_000 {
			sv.add([]any{i, "procedure"}, "too_big", "Too big: expected string to have <=10000 characters")
		}
		if st.ExpectedEvidence != nil && jsLen(*st.ExpectedEvidence) > 1_000 {
			sv.add([]any{i, "expectedEvidence"}, "too_big", "Too big: expected string to have <=1000 characters")
		}
	}
	if err := sv.err(); err != nil {
		return TemplateInput{}, err
	}
	return TemplateInput{
		Name: *name, Description: description, AssessmentTypes: list(deref(types)), Tags: list(deref(tags)), Steps: steps,
	}, nil
}

func (h *handlers) publishRunbookTemplate(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	templateID := val.str(in, "templateId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.PublishRunbookTemplate(ctx, a, *templateID)
		return err
	})
}

func (h *handlers) archiveRunbookTemplate(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	templateID := val.str(in, "templateId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.ArchiveRunbookTemplate(ctx, a, *templateID)
		return err
	})
}

func (h *handlers) applyRunbookTemplate(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.EngagementEdit)
	if !good {
		return
	}
	var val v
	templateID := val.str(in, "templateId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.ApplyRunbookTemplate(ctx, a, id, *templateID)
		return err
	})
}

// optionalID mirrors z.preprocess(v => v === "" || v == null ? null : v,
// z.string().uuid().nullable()).
func (val *v) optionalID(in input, key string) *string {
	raw, present := in.get(key)
	if !present || raw == nil {
		return nil
	}
	if s, isStr := raw.(string); isStr && s == "" {
		return nil
	}
	return val.str(in, key, strSpec{uuid: true})
}

func (h *handlers) updateEngagementRunbookStep(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		h.fail(w, r, err)
		return
	}
	id, err := boundEngagement(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	stepID := chi.URLParam(r, "stepId")
	if err := uuidParam(stepID); err != nil {
		h.fail(w, r, err)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ScopeManage, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	status := val.str(in, "status", strSpec{enum: runbookStepStatuses})
	notes := val.str(in, "notes", strSpec{trim: true, max: 10_000, optional: true})
	findingID := val.optionalID(in, "findingId")
	evidenceID := val.optionalID(in, "evidenceId")
	taskID := val.optionalID(in, "taskId")
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.UpdateEngagementRunbookStep(ctx, a, StepUpdate{
			EngagementID: id, StepID: stepID, Status: *status, Notes: notes, FindingID: findingID, EvidenceID: evidenceID, TaskID: taskID,
			KeepFinding: !in.has("findingId"), KeepEvidence: !in.has("evidenceId"), KeepTask: !in.has("taskId"),
		})
		return err
	})
}

// ---- planning.ts ---------------------------------------------------------

func (h *handlers) updateTaskStatus(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	norm := input{m: map[string]any{"taskId": nil, "status": nil}}
	if v := in.formValue("taskId"); v != nil {
		norm.m["taskId"] = *v
	}
	if v := in.formValue("status"); v != nil {
		norm.m["status"] = *v
	}
	var val v
	taskID := val.str(norm, "taskId", strSpec{uuid: true})
	status := val.str(norm, "status", strSpec{enum: taskStatuses})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		_, _, err := h.s.updateTask(ctx, actorOf(actor), *taskID, TaskPatch{Status: status})
		if errors.Is(err, errTaskNotFound) {
			return errPlain("Task not found")
		}
		return err
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

var recurrenceValues = []string{"weekly", "monthly", "quarterly", "yearly", ""}

func (h *handlers) setEngagementRecurrence(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	engagementID := val.str(in, "engagementId", strSpec{uuid: true})
	recurrence := val.str(in, "recurrence", strSpec{enum: recurrenceValues})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementEdit, *engagementID)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var engStatus string
		var archivedAt *time.Time
		if err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for update of e for share of c`, *engagementID, actor.OrganisationID).Scan(&engStatus, &archivedAt); db.IsNoRows(err) {
			return errPlain("Engagement not found")
		} else if err != nil {
			return err
		}
		if !IsEngagementWritable(engStatus, archivedAt) {
			return apperr.EngagementReadOnly()
		}
		_, err := q.Exec(ctx, `update engagements set recurrence = $1, updated_at = $2
where id = $3 and organisation_id = $4 and deleted_at is null`, emptyToNil(recurrence), time.Now(), *engagementID, actor.OrganisationID)
		return err
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

// addPeriod moves a date on by one recurrence. A day the later month does not
// have becomes that month's last day, so 31 January recurs on 28 February
// rather than in March.
func addPeriod(isoDate, recurrence string) string {
	d, err := time.Parse("2006-01-02", isoDate)
	if err != nil {
		return isoDate
	}
	months := 3
	switch recurrence {
	case "weekly":
		return d.AddDate(0, 0, 7).Format("2006-01-02")
	case "monthly":
		months = 1
	case "yearly":
		months = 12
	}
	next := d.AddDate(0, months, 0)
	if next.Day() != d.Day() {
		next = next.AddDate(0, 0, -next.Day())
	}
	return next.Format("2006-01-02")
}

func (h *handlers) createNextOccurrence(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	engagementID := val.str(in, "engagementId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	carryFindingsRaw, _ := in.get("carryOverFindings")
	carryFindings := carryFindingsRaw == "on" || carryFindingsRaw == "true" || carryFindingsRaw == true
	var createdID string
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var args db.Args
			where := db.And("e.id = "+args.Add(*engagementID), "e.organisation_id = "+args.Add(actor.OrganisationID),
				"e.deleted_at is null", "c.deleted_at is null", authz.EngagementVisibility(actor, "e.id", &args))
			// Lock the source engagement and client upfront in canonical parent order
			// (engagements/clients FOR SHARE -> programs FOR SHARE) to close TOCTOU races.
			src, err := scanEngagement(q.QueryRow(ctx, `select `+engagementColumns+` from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` limit 1 for share of e, c`, args.Values()...))
			if db.IsNoRows(err) {
				return errPlain("Engagement not found")
			}
			if err != nil {
				return err
			}
			rec := deref(src.Recurrence)
			if rec == "" || !slices.Contains(recurrenceValues, rec) {
				return errPlain("Engagement has no recurrence")
			}
			if src.StartDate == nil || src.EndDate == nil {
				return errPlain("Engagement needs start and end dates")
			}
			start := addPeriod(src.StartDate.String(), rec)
			end := addPeriod(src.EndDate.String(), rec)
			var deadline *string
			if src.ReportingDeadline != nil {
				d := addPeriod(src.ReportingDeadline.String(), rec)
				deadline = &d
			}
			newID := uuidV7()
			reference, err := h.s.nextReference(ctx, actor.OrganisationID, start)
			if err != nil {
				return err
			}
			var retentionRaw *string
			err = q.QueryRow(ctx, `select retention_policy::text from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`,
				src.ClientID, actor.OrganisationID).Scan(&retentionRaw)
			if db.IsNoRows(err) {
				return errPlain("Client not found")
			}
			if err != nil {
				return err
			}
			now := time.Now()
			retainUntil := retainUntilFromPolicyKey(retentionRaw, "engagementDays", now)
			findingRetainUntil := retainUntilFromPolicyKey(retentionRaw, "findingDays", now)
			programID := src.ProgramID
			if programID != nil && *programID != "" {
				var liveProgram string
				err := q.QueryRow(ctx, `select id from programs where id = $1 and organisation_id = $2 and client_id = $3 and deleted_at is null limit 1 for share`,
					*programID, actor.OrganisationID, src.ClientID).Scan(&liveProgram)
				if db.IsNoRows(err) {
					programID = nil
				} else if err != nil {
					return err
				}
			}
			if _, err := q.Exec(ctx, `insert into engagements (id, organisation_id, client_id, name, reference, type, status,
start_date, end_date, reporting_deadline, objectives, assumptions, constraints, dependencies, security_classification,
tags, program_id, recurrence, retain_until) values ($1, $2, $3, $4, $5, $6, 'proposed', $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
				newID, actor.OrganisationID, src.ClientID, src.Name, reference, src.Type, start, end, deadline,
				src.Objectives, src.Assumptions, src.Constraints, src.Dependencies, src.SecurityClassification,
				src.Tags, programID, src.Recurrence, retainUntil); err != nil {
				if db.IsUniqueViolation(err) {
					return errTransition("An engagement with this reference already exists")
				}
				return err
			}
			if _, err := q.Exec(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
values ($1, $2, $3, 'engagement_manager')`, actor.OrganisationID, newID, actor.UserID); err != nil {
				return err
			}
			added, findingsCarried, err := h.s.carryOver(ctx, actor.OrganisationID, src.ID, src.Reference, newID, actor.UserID, findingRetainUntil, carryFindings)
			if err != nil {
				return err
			}
			h.s.notifyPeople(ctx, actorOf(actor), newID, "engagement.member_added", "You were added to "+src.Name, "", added...)
			createdID = newID
			return h.s.record(ctx, auditEvent(actor, "engagement.created", "engagement", newID, map[string]any{
				"reference": reference, "type": src.Type, "source": "recurrence", "sourceEngagementId": src.ID, "carriedOverFindings": findingsCarried,
			}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "/engagements/"+createdID)
}

func (h *handlers) createProgram(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	clientID := val.str(in, "clientId", strSpec{uuid: true})
	yearRaw := val.str(in, "year", strSpec{optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	var year *int
	if deref(yearRaw) != "" {
		var yv v
		n := yv.coerceInt(input{m: map[string]any{"year": *yearRaw}}, "year", 0, 2000, 2100)
		if len(yv.issues) > 0 {
			for i := range yv.issues {
				yv.issues[i].Path = []any{}
			}
			h.fail(w, r, yv.err())
			return
		}
		year = &n
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			if err := h.requireClient(ctx, actor, *clientID); err != nil {
				return err
			}
			var id string
			if err := q.QueryRow(ctx, `insert into programs (organisation_id, client_id, name, year) values ($1, $2, $3, $4) returning id::text`,
				actor.OrganisationID, *clientID, *name, year).Scan(&id); err != nil {
				return err
			}
			return h.s.record(ctx, auditEvent(actor, "program.created", "program", id, map[string]any{
				"clientId": *clientID, "name": *name, "year": year,
			}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) updateProgram(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	programID := val.str(in, "programId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	yearRaw := val.str(in, "year", strSpec{optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	var year *int
	if deref(yearRaw) != "" {
		var yv v
		n := yv.coerceInt(input{m: map[string]any{"year": *yearRaw}}, "year", 0, 2000, 2100)
		if len(yv.issues) > 0 {
			for i := range yv.issues {
				yv.issues[i].Path = []any{}
			}
			h.fail(w, r, yv.err())
			return
		}
		year = &n
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var prevName string
			var prevYear *int
			if err := q.QueryRow(ctx, `select name, year from programs where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for update`,
				*programID, actor.OrganisationID).Scan(&prevName, &prevYear); db.IsNoRows(err) {
				return apperr.NotFound("Program was not found")
			} else if err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `update programs set name = $1, year = $2 where id = $3 and organisation_id = $4 and deleted_at is null`,
				*name, year, *programID, actor.OrganisationID); err != nil {
				return err
			}
			ev := auditEvent(actor, "program.updated", "program", *programID, nil)
			ev.PreviousValues = map[string]any{"name": prevName, "year": prevYear}
			ev.NewValues = map[string]any{"name": *name, "year": year}
			return h.s.record(ctx, ev)
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) deleteProgram(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	programID := val.str(in, "programId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var prevName string
			var prevYear *int
			if err := q.QueryRow(ctx, `select name, year from programs where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for update`,
				*programID, actor.OrganisationID).Scan(&prevName, &prevYear); db.IsNoRows(err) {
				return apperr.NotFound("Program was not found")
			} else if err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `update engagements set program_id = null, updated_at = now()
where organisation_id = $1 and program_id = $2 and deleted_at is null and archived_at is null and status not in ('archived', 'cancelled')`,
				actor.OrganisationID, *programID); err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `update programs set deleted_at = now() where id = $1 and organisation_id = $2 and deleted_at is null`,
				*programID, actor.OrganisationID); err != nil {
				return err
			}
			return h.s.record(ctx, auditEvent(actor, "program.deleted", "program", *programID, map[string]any{
				"name": prevName, "year": prevYear,
			}))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) requireClient(ctx context.Context, actor authz.Actor, clientID string) error {
	var found string
	err := h.d.DB.Q(ctx).QueryRow(ctx, `select id from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`,
		clientID, actor.OrganisationID).Scan(&found)
	if db.IsNoRows(err) {
		return errPlain("Client not found")
	}
	return err
}

func (h *handlers) assignEngagementProgram(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	engagementID := val.str(in, "engagementId", strSpec{uuid: true})
	programID := val.str(in, "programId", strSpec{uuid: true, literalEmpty: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementEdit, *engagementID)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var engClientID, engStatus string
		var archivedAt *time.Time
		if err := q.QueryRow(ctx, `select e.client_id, e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for update of e for share of c`, *engagementID, actor.OrganisationID).Scan(&engClientID, &engStatus, &archivedAt); db.IsNoRows(err) {
			return errPlain("Engagement not found")
		} else if err != nil {
			return err
		}
		if !IsEngagementWritable(engStatus, archivedAt) {
			return apperr.EngagementReadOnly()
		}
		if *programID != "" {
			var programClientID string
			err := q.QueryRow(ctx, `select client_id from programs where id = $1 and organisation_id = $2 and deleted_at is null limit 1 for share`,
				*programID, actor.OrganisationID).Scan(&programClientID)
			if db.IsNoRows(err) {
				return errPlain("Program not found")
			}
			if err != nil {
				return err
			}
			if programClientID != engClientID {
				return errPlain("Program does not belong to the engagement's client")
			}
		}
		_, err := q.Exec(ctx, `update engagements set program_id = $1, updated_at = $2
where id = $3 and organisation_id = $4 and deleted_at is null`, emptyToNil(programID), time.Now(), *engagementID, actor.OrganisationID)
		return err
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

var opportunityStages = []string{"lead", "scoped", "proposal", "won", "lost"}

func (h *handlers) createOpportunity(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	clientID := val.str(in, "clientId", strSpec{uuid: true, literalEmpty: true, optional: true})
	stage := val.str(in, "stage", strSpec{enum: opportunityStages})
	value := val.str(in, "value", strSpec{trim: true, max: 80, optional: true})
	sow := val.str(in, "sowTemplate", strSpec{trim: true, max: 20_000, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		if deref(clientID) != "" {
			if err := h.requireClient(ctx, actor, *clientID); err != nil {
				return err
			}
		}
		_, err := h.d.DB.Q(ctx).Exec(ctx, `insert into opportunities (organisation_id, client_id, name, stage, value, sow_template)
values ($1, $2, $3, $4, $5, $6)`, actor.OrganisationID, emptyToNil(clientID), *name, *stage, emptyToNil(value), emptyToNil(sow))
		return err
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) updateOpportunityStage(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	oppID := val.str(in, "opportunityId", strSpec{uuid: true})
	stage := val.str(in, "stage", strSpec{enum: opportunityStages})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var args db.Args
		idArg := args.Add(*oppID)
		orgArg := args.Add(actor.OrganisationID)
		conds := []string{
			"o.id = " + idArg,
			"o.organisation_id = " + orgArg,
			"o.deleted_at is null",
			"(o.client_id is null or c.id is not null)",
		}
		if vis := authz.ClientVisibility(actor, "o.client_id", &args); vis != "" {
			conds = append(conds, "(o.client_id is null or "+vis+")")
		}
		var prevStage string
		err := q.QueryRow(ctx, `select o.stage from opportunities o
left join clients c on c.id = o.client_id and c.organisation_id = `+orgArg+` and c.deleted_at is null
where `+db.And(conds...)+` limit 1 for update of o`, args.Values()...).Scan(&prevStage)
		if db.IsNoRows(err) {
			return errPlain("Opportunity not found")
		}
		if err != nil {
			return err
		}
		if prevStage == *stage {
			return nil
		}
		if _, err := q.Exec(ctx, `update opportunities set stage = $1 where id = $2 and organisation_id = $3 and deleted_at is null`,
			*stage, *oppID, actor.OrganisationID); err != nil {
			return err
		}
		return h.s.record(ctx, auditInput{
			OrganisationID: actor.OrganisationID,
			ActorID:        actor.UserID,
			Action:         "opportunity.stage_updated",
			TargetType:     "opportunity",
			TargetID:       *oppID,
			PreviousValues: map[string]any{"stage": prevStage},
			NewValues:      map[string]any{"stage": *stage},
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) deleteOpportunity(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	oppID := val.str(in, "opportunityId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var args db.Args
		idArg := args.Add(*oppID)
		orgArg := args.Add(actor.OrganisationID)
		conds := []string{
			"o.id = " + idArg,
			"o.organisation_id = " + orgArg,
			"o.deleted_at is null",
			"(o.client_id is null or c.id is not null)",
		}
		if vis := authz.ClientVisibility(actor, "o.client_id", &args); vis != "" {
			conds = append(conds, "(o.client_id is null or "+vis+")")
		}
		var name, stage string
		err := q.QueryRow(ctx, `select o.name, o.stage from opportunities o
left join clients c on c.id = o.client_id and c.organisation_id = `+orgArg+` and c.deleted_at is null
where `+db.And(conds...)+` limit 1 for update of o`, args.Values()...).Scan(&name, &stage)
		if db.IsNoRows(err) {
			return errPlain("Opportunity not found")
		}
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update opportunities set deleted_at = now() where id = $1 and organisation_id = $2 and deleted_at is null`,
			*oppID, actor.OrganisationID); err != nil {
			return err
		}
		return h.s.record(ctx, auditInput{
			OrganisationID: actor.OrganisationID,
			ActorID:        actor.UserID,
			Action:         "opportunity.deleted",
			TargetType:     "opportunity",
			TargetID:       *oppID,
			PreviousValues: map[string]any{"name": name, "stage": stage},
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) saveView(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 1, max: 120})
	resource := val.str(in, "resource", strSpec{enum: []string{"tasks", "analytics"}})
	filters := val.str(in, "filtersJson", strSpec{min: 2, max: 8_000})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	var parsed any
	if err := json.Unmarshal([]byte(*filters), &parsed); err != nil {
		// JSON.parse SyntaxError: a plain Error whose message reaches the UI.
		h.fail(w, r, errPlain("Unexpected token in JSON"))
		return
	}
	if _, isObj := parsed.(map[string]any); !isObj {
		h.fail(w, r, errPlain("Filters must be a JSON object"))
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		_, err := h.d.DB.Q(ctx).Exec(ctx, `insert into saved_views (organisation_id, user_id, name, resource, filters)
values ($1, $2, $3, $4, $5)`, actor.OrganisationID, actor.UserID, *name, *resource, json.RawMessage(*filters))
		return err
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) deleteView(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	viewID := val.str(in, "viewId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		tag, err := h.d.DB.Q(ctx).Exec(ctx, `delete from saved_views where id = $1 and organisation_id = $2 and user_id = $3`,
			*viewID, actor.OrganisationID, actor.UserID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return apperr.NotFound("Saved view was not found")
		}
		return nil
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

var severities = []string{"informational", "low", "medium", "high", "critical"}

func (h *handlers) upsertSLAPolicy(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	norm := input{m: map[string]any{"severity": nil, "days": nil}}
	if v := in.formValue("severity"); v != nil {
		norm.m["severity"] = *v
	}
	if v := in.formValue("days"); v != nil {
		norm.m["days"] = *v
	}
	clientRaw := ""
	if v := in.formValue("clientId"); v != nil {
		clientRaw = *v
	}
	norm.m["clientId"] = clientRaw
	var val v
	severity := val.str(norm, "severity", strSpec{enum: severities})
	var days int
	if norm.m["days"] == nil {
		// z.coerce.number() on null is 0 → too_small.
		val.add([]any{"days"}, "too_small", "Too small: expected number to be >=1")
	} else {
		days = val.coerceInt(norm, "days", 0, 1, 3650)
	}
	clientID := val.str(norm, "clientId", strSpec{uuid: true, literalEmpty: true, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			cid := emptyToNil(clientID)
			if cid != nil {
				if err := h.requireClient(ctx, actor, *cid); err != nil {
					return err
				}
			}
			lockKey := "sla_policy:" + actor.OrganisationID + ":" + deref(cid) + ":" + *severity
			if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
				return err
			}
			var existing string
			var err error
			if cid != nil {
				err = q.QueryRow(ctx, `select id from sla_policies where organisation_id = $1 and severity = $2 and client_id = $3 limit 1 for update`,
					actor.OrganisationID, *severity, *cid).Scan(&existing)
			} else {
				err = q.QueryRow(ctx, `select id from sla_policies where organisation_id = $1 and severity = $2 and client_id is null limit 1 for update`,
					actor.OrganisationID, *severity).Scan(&existing)
			}
			switch {
			case err == nil:
				_, err = q.Exec(ctx, `update sla_policies set days = $1 where id = $2 and organisation_id = $3`, days, existing, actor.OrganisationID)
			case db.IsNoRows(err):
				_, err = q.Exec(ctx, `insert into sla_policies (organisation_id, client_id, severity, days) values ($1, $2, $3, $4)`,
					actor.OrganisationID, cid, *severity, days)
			}
			return err
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func (h *handlers) deleteSLAPolicy(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ClientManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	policyID := val.str(in, "policyId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	err = h.tenant(r, actor, func(ctx context.Context) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			var severity string
			var days int
			var clientID *string
			err := h.d.DB.Q(ctx).QueryRow(ctx, `delete from sla_policies where id = $1 and organisation_id = $2 returning severity::text, days, client_id::text`,
				*policyID, actor.OrganisationID).Scan(&severity, &days, &clientID)
			if db.IsNoRows(err) {
				return apperr.NotFound("SLA policy was not found")
			}
			if err != nil {
				return err
			}
			meta := map[string]any{"severity": severity, "days": days}
			if clientID != nil {
				meta["clientId"] = *clientID
			}
			return h.s.record(ctx, auditEvent(actor, "sla_policy.deleted", "sla_policy", *policyID, meta))
		})
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ok(w, "")
}

func auditEvent(a authz.Actor, action, targetType, targetID string, metadata map[string]any) auditInput {
	return auditInput{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: action, TargetType: targetType, TargetID: targetID, Metadata: metadata}
}

var _ = apperr.Domain
