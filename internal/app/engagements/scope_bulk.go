package engagements

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

const maxBulkTargets = 500

type scopeTarget struct{ name, value string }

// parseScopeTargets reads one target per line, written as "target" or
// "name | target". Repeated targets are kept once.
func parseScopeTargets(text string) ([]scopeTarget, error) {
	var out []scopeTarget
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, named := strings.Cut(line, "|")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !named {
			value = name
			if utf8.RuneCountInString(name) > 160 {
				name = string([]rune(name)[:160])
			}
		}
		switch {
		case value == "":
			return nil, errTransition(fmt.Sprintf("Line %d needs a target after the |", i+1))
		case utf8.RuneCountInString(name) < 2 || utf8.RuneCountInString(name) > 160:
			return nil, errTransition(fmt.Sprintf("Line %d needs a name of 2 to 160 characters", i+1))
		case utf8.RuneCountInString(value) > 2_000:
			return nil, errTransition(fmt.Sprintf("Line %d has a target longer than 2,000 characters", i+1))
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		if out = append(out, scopeTarget{name, value}); len(out) > maxBulkTargets {
			return nil, errTransition(fmt.Sprintf("Add at most %d targets at a time", maxBulkTargets))
		}
	}
	if len(out) == 0 {
		return nil, errTransition("Enter at least one target")
	}
	return out, nil
}

// BulkScopeInput adds many in-scope targets that share their details.
type BulkScopeInput struct {
	EngagementID, ScopeVersionID, Type string
	Targets                            []scopeTarget
	Environment, TestingRestrictions   *string
	ApprovedMethods                    []string
	CreateAssets                       bool
}

// BulkScopeResult counts what AddScopeTargets did.
type BulkScopeResult struct {
	Added   int `json:"added"`
	Skipped int `json:"skipped"`
	Assets  int `json:"assets"`
}

// AddScopeTargets adds in-scope targets to a draft, skipping any the draft
// already lists (including excluded ones, which must not come back into scope
// unnoticed). It can also record each as an asset.
func (s *Service) AddScopeTargets(ctx context.Context, a Actor, in BulkScopeInput) (BulkScopeResult, error) {
	var out BulkScopeResult
	names, values := make([]string, len(in.Targets)), make([]string, len(in.Targets))
	for i, t := range in.Targets {
		names[i], values[i] = t.name, t.value
	}
	if in.ApprovedMethods == nil {
		in.ApprovedMethods = []string{}
	}
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireDraftScope(ctx, a, in.EngagementID, in.ScopeVersionID); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		rows, err := q.Query(ctx, `insert into scope_items
(organisation_id, engagement_id, scope_version_id, name, type, value, environment, scope_status, testing_restrictions, approved_methods)
select $1, $2, $3, t.name, $4, t.value, $5, 'in_scope', $6, $7
from unnest($8::text[], $9::text[]) with ordinality as t(name, value, position)
where not exists (select 1 from scope_items s where s.organisation_id = $1 and s.scope_version_id = $3 and s.value = t.value)
order by t.position returning id::text`,
			a.OrganisationID, in.EngagementID, in.ScopeVersionID, in.Type, emptyToNil(in.Environment), emptyToNil(in.TestingRestrictions),
			in.ApprovedMethods, names, values)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		out = BulkScopeResult{Added: len(ids), Skipped: len(in.Targets) - len(ids)}
		if len(ids) == 0 {
			return nil
		}
		if in.CreateAssets {
			// An asset removed earlier comes back; a current one is left alone.
			tag, err := q.Exec(ctx, `insert into assets (organisation_id, engagement_id, name, type, identifier, environment)
select organisation_id, engagement_id, name, type, value, environment from scope_items where id = any($1::uuid[]) and organisation_id = $2
on conflict (engagement_id, identifier) do update
set deleted_at = null, name = excluded.name, type = excluded.type, environment = excluded.environment, updated_at = now()
where assets.deleted_at is not null`, ids, a.OrganisationID)
			if err != nil {
				return err
			}
			out.Assets = int(tag.RowsAffected())
			if _, err := q.Exec(ctx, `insert into asset_scope_items (organisation_id, asset_id, scope_item_id)
select s.organisation_id, a.id, s.id from scope_items s
join assets a on a.organisation_id = s.organisation_id and a.engagement_id = s.engagement_id and a.identifier = s.value and a.deleted_at is null
where s.id = any($1::uuid[]) and s.organisation_id = $2 on conflict do nothing`, ids, a.OrganisationID); err != nil {
				return err
			}
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "scope.items.created",
			TargetType: "scope_version", TargetID: in.ScopeVersionID,
			Metadata: map[string]any{"engagementId": in.EngagementID, "items": out.Added, "assets": out.Assets},
		})
	})
	return out, err
}

func (h *handlers) addScopeTargets(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	versionID := val.str(in, "scopeVersionId", strSpec{uuid: true})
	text := val.str(in, "targets", strSpec{min: 1, max: 200_000})
	typ := val.str(in, "type", strSpec{trim: true, min: 2, max: 80})
	env := val.str(in, "environment", strSpec{trim: true, max: 80, optional: true})
	restrictions := val.str(in, "testingRestrictions", optionalTextSpec)
	methods := val.str(in, "approvedMethods", strSpec{max: 10_000, optional: true})
	createAssets, _ := in.get("createAssets")
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	targets, err := parseScopeTargets(*text)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var result BulkScopeResult
	if err := h.tenant(r, actor, func(ctx context.Context) error {
		result, err = h.s.AddScopeTargets(ctx, actorOf(actor), BulkScopeInput{
			EngagementID: id, ScopeVersionID: *versionID, Type: *typ, Targets: targets, Environment: env,
			TestingRestrictions: restrictions, ApprovedMethods: list(deref(methods)), CreateAssets: createAssets == "on",
		})
		return err
	}); err != nil {
		h.fail(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Data: result})
}
