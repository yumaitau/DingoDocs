package authfederation

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Port of src/server/services/scim.integration.test.ts (service level) plus
// HTTP checks of the SCIM routes.
func TestSCIMIntegration(t *testing.T) {
	e := newTestEnv(t, nil)
	ctx := context.Background()
	ids := map[string]string{"orgA": uuid.NewString(), "orgB": uuid.NewString(), "owner": uuid.NewString(), "shared": uuid.NewString(), "outsider": uuid.NewString(), "squatter": uuid.NewString()}
	domain := "scim-" + ids["orgA"] + ".test.invalid"
	newEmail := "scim-new-" + ids["orgA"] + "@" + domain
	unverifiedDomainEmail := "scim-nope-" + ids["orgA"] + "@other-" + ids["orgA"] + ".test.invalid"
	claimDomain := "claim-" + ids["orgA"] + ".test.invalid"
	email := func(key string) string { return "scim-" + key + "-" + ids[key] + "@" + domain }
	for _, k := range []string{"owner", "shared", "outsider", "squatter"} {
		e.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, $4)`, ids[k], "SCIM "+k, email(k), k != "squatter")
	}
	pol, _ := json.Marshal(map[string]any{"scimDomains": []any{
		map[string]any{"domain": domain, "token": "fixture", "verifiedAt": time.Now().UTC().Format(time.RFC3339)},
		map[string]any{"domain": "other-" + ids["orgA"] + ".test.invalid", "token": "pending"},
	}})
	e.exec(`insert into organisations (id, slug, name, security_policy) values ($1, $2, 'SCIM A', $3), ($4, $5, 'SCIM B', '{}')`,
		ids["orgA"], "scim-a-"+ids["orgA"], string(pol), ids["orgB"], "scim-b-"+ids["orgB"])
	e.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner'), ($1, $3, 'read_only'), ($4, $3, 'consultant'), ($4, $5, 'consultant')`,
		ids["orgA"], ids["owner"], ids["shared"], ids["orgB"], ids["outsider"])
	t.Cleanup(func() {
		var extra []string
		rows, _ := e.pool.Query(e.ctx, `select id::text from users where email = any($1) or email like $2`, []string{newEmail, unverifiedDomainEmail}, "%"+ids["orgA"]+"%")
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			extra = append(extra, s)
		}
		rows.Close()
		e.cleanup([]string{ids["orgA"], ids["orgB"]}, append([]string{ids["owner"], ids["shared"], ids["outsider"], ids["squatter"]}, extra...))
	})
	svc := &ScimService{DB: e.DB}
	// The routes run these inside RunInOrganisation; do the same.
	inOrg := func(org string, fn func(ctx context.Context) error) error {
		return e.DB.WithTenant(ctx, org, fn)
	}
	create := func(org string, in CreateScimUserInput) (ScimUser, error) {
		var u ScimUser
		err := inOrg(org, func(ctx context.Context) error {
			var err error
			u, err = svc.CreateScimUser(ctx, org, in)
			return err
		})
		return u, err
	}
	type member struct {
		ID, Role                     string
		DeletedAt, SessionsRevokedAt *time.Time
	}
	membership := func(org, user string) *member {
		var m member
		err := e.pool.QueryRow(e.ctx, `select id::text, role::text, deleted_at, sessions_revoked_at from organisation_members where organisation_id = $1 and user_id = $2`, org, user).
			Scan(&m.ID, &m.Role, &m.DeletedAt, &m.SessionsRevokedAt)
		if err != nil {
			return nil
		}
		return &m
	}
	type userRow struct {
		Name, Email string
		DisabledAt  *time.Time
	}
	user := func(id string) userRow {
		var u userRow
		_ = e.pool.QueryRow(e.ctx, `select name, email, disabled_at from users where id = $1`, id).Scan(&u.Name, &u.Email, &u.DisabledAt)
		return u
	}
	reqErr := func(err error) *ScimRequestError {
		var re *ScimRequestError
		if errors.As(err, &re) {
			return re
		}
		return nil
	}

	t.Run("rejects malformed emails with control characters or missing local part", func(t *testing.T) {
		for _, bad := range []string{"@" + domain, "bad\r\n@" + domain, "has space@" + domain} {
			if _, err := create(ids["orgA"], CreateScimUserInput{UserName: bad}); !errors.Is(err, ErrScimUserNameNotEmail) {
				t.Fatalf("userName %q: got %v, want ErrScimUserNameNotEmail", bad, err)
			}
		}
	})

	t.Run("rejects creates whose email domain is not verified for the organisation", func(t *testing.T) {
		sub := "someone-" + ids["orgA"] + "@x." + domain
		for _, u := range []string{unverifiedDomainEmail, sub} {
			_, err := create(ids["orgA"], CreateScimUserInput{UserName: u})
			if re := reqErr(err); re == nil || re.Status != 403 || re.ScimType != "invalidValue" {
				t.Fatal(u, err)
			}
		}
		if _, err := create(ids["orgB"], CreateScimUserInput{UserName: newEmail}); reqErr(err) == nil || reqErr(err).Status != 403 {
			t.Fatal(err)
		}
		if e.count(`select count(*)::int from users where email = any($1)`, []string{unverifiedDomainEmail, sub, newEmail}) != 0 {
			t.Fatal("users created")
		}
	})

	t.Run("refuses to adopt an existing unverified account", func(t *testing.T) {
		_, err := create(ids["orgA"], CreateScimUserInput{UserName: email("squatter")})
		if re := reqErr(err); re == nil || re.Status != 409 || re.ScimType != "uniqueness" {
			t.Fatal(err)
		}
		if membership(ids["orgA"], ids["squatter"]) != nil {
			t.Fatal("membership created")
		}
	})

	t.Run("attaches a verified-domain user from another organisation without mutating them", func(t *testing.T) {
		before := user(ids["outsider"])
		inactive := false
		res, err := create(ids["orgA"], CreateScimUserInput{UserName: strings.ToUpper(before.Email), Name: "Hijacked Name", Active: &inactive})
		if err != nil || res.ID != ids["outsider"] || res.Active {
			t.Fatal(res, err)
		}
		after := user(ids["outsider"])
		if after.Name != before.Name || after.DisabledAt != nil || membership(ids["orgA"], ids["outsider"]).Role != "read_only" || membership(ids["orgB"], ids["outsider"]).DeletedAt != nil {
			t.Fatal("mutated")
		}
	})

	t.Run("creates new users without touching global disabled state", func(t *testing.T) {
		res, err := create(ids["orgA"], CreateScimUserInput{UserName: newEmail, Name: "New Person"})
		if err != nil || res.UserName != newEmail || !res.Active || user(res.ID).DisabledAt != nil {
			t.Fatal(res, err)
		}
		b, _ := json.Marshal(res)
		want := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"` + res.ID + `","userName":"` + newEmail + `","name":{"formatted":"New Person"},"active":true,"emails":[{"value":"` + newEmail + `","primary":true}],"meta":{"resourceType":"User"}}`
		if string(b) != want {
			t.Fatalf("shape %s", b)
		}
	})

	patch := func(org, userID string, ops []ScimOperation) *ScimUser {
		var u *ScimUser
		if err := inOrg(org, func(ctx context.Context) error {
			var err error
			u, err = svc.PatchScimUser(ctx, org, userID, ops)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return u
	}
	get := func(org, userID string) *ScimUser {
		var u *ScimUser
		_ = inOrg(org, func(ctx context.Context) error {
			var err error
			u, err = svc.GetScimUser(ctx, org, userID)
			return err
		})
		return u
	}

	t.Run("deactivates tenant-locally via a string 'False' and reactivates the same row", func(t *testing.T) {
		original := membership(ids["orgA"], ids["shared"])
		pending := func(org string) int {
			return e.count(`select count(*)::int from organisation_invitations where organisation_id = $1 and email = (select email from users where id = $2) and revoked_at is null`, org, ids["shared"])
		}
		for _, org := range []string{ids["orgA"], ids["orgB"]} {
			e.exec(`insert into organisation_invitations (organisation_id, email, role, token_hash, expires_at)
select $1, email, 'consultant', gen_random_uuid()::text, now() + interval '1 day' from users where id = $2`, org, ids["shared"])
		}
		if u := patch(ids["orgA"], ids["shared"], []ScimOperation{{Op: "Replace", Path: "active", Value: "False"}}); u.Active {
			t.Fatal("still active")
		}
		row := membership(ids["orgA"], ids["shared"])
		if row.DeletedAt == nil || row.SessionsRevokedAt == nil || !row.SessionsRevokedAt.Equal(*row.DeletedAt) {
			t.Fatal("deactivation timestamps")
		}
		if pending(ids["orgA"]) != 0 || pending(ids["orgB"]) != 1 {
			t.Fatal("invitations after deactivation", pending(ids["orgA"]), pending(ids["orgB"]))
		}
		other := membership(ids["orgB"], ids["shared"])
		if other.DeletedAt != nil || other.SessionsRevokedAt != nil || user(ids["shared"]).DisabledAt != nil || !get(ids["orgB"], ids["shared"]).Active {
			t.Fatal("other tenant affected")
		}
		patch(ids["orgA"], ids["shared"], []ScimOperation{{Op: "replace", Path: "active", Value: "yes"}, {Op: "replace", Value: map[string]any{"displayName": "x"}}, {Op: "replace", Path: "name.formatted", Value: "Renamed"}})
		if get(ids["orgA"], ids["shared"]).Active || user(ids["shared"]).Name != "SCIM shared" {
			t.Fatal("ignored ops applied")
		}
		if u := patch(ids["orgA"], ids["shared"], []ScimOperation{{Op: "replace", Value: map[string]any{"active": true}}}); !u.Active {
			t.Fatal("reactivate")
		}
		restored := membership(ids["orgA"], ids["shared"])
		if restored.ID != original.ID || restored.DeletedAt != nil {
			t.Fatal("restored row")
		}
		if e.count(`select count(*)::int from audit_events where organisation_id = $1 and target_id = $2 and action in ('scim.user.deactivated','scim.user.reactivated')`, ids["orgA"], ids["shared"]) < 2 {
			t.Fatal("audit")
		}
	})

	t.Run("re-POST of a deactivated member restores the existing membership", func(t *testing.T) {
		original := membership(ids["orgA"], ids["shared"])
		_ = inOrg(ids["orgA"], func(ctx context.Context) error {
			_, err := svc.DisableScimUser(ctx, ids["orgA"], ids["shared"])
			return err
		})
		res, err := create(ids["orgA"], CreateScimUserInput{UserName: user(ids["shared"]).Email})
		if err != nil || !res.Active || membership(ids["orgA"], ids["shared"]).ID != original.ID {
			t.Fatal(res, err)
		}
	})

	t.Run("never deactivates the last organisation owner", func(t *testing.T) {
		err := inOrg(ids["orgA"], func(ctx context.Context) error {
			_, err := svc.DisableScimUser(ctx, ids["orgA"], ids["owner"])
			return err
		})
		if re := reqErr(err); re == nil || re.Status != 409 {
			t.Fatal(err)
		}
		if membership(ids["orgA"], ids["owner"]).DeletedAt != nil {
			t.Fatal("owner deactivated")
		}

		// A disabled second owner must not allow deactivating the sole active owner.
		disabledOwner := uuid.NewString()
		e.exec(`insert into users (id, email, name, email_verified, disabled_at) values ($1, $2, 'Disabled Owner', true, now())`,
			disabledOwner, "disabled-owner-"+disabledOwner[:8]+"@"+domain)
		e.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner')`,
			ids["orgA"], disabledOwner)
		t.Cleanup(func() {
			e.exec(`delete from organisation_members where organisation_id = $1 and user_id = $2`, ids["orgA"], disabledOwner)
			e.exec(`delete from users where id = $1`, disabledOwner)
		})

		err = inOrg(ids["orgA"], func(ctx context.Context) error {
			_, err := svc.DisableScimUser(ctx, ids["orgA"], ids["owner"])
			return err
		})
		if re := reqErr(err); re == nil || re.Status != 409 {
			t.Fatalf("expected 409 when only other owner is disabled, got %v", err)
		}
		if err := inOrg(ids["orgA"], func(ctx context.Context) error {
			_, err := svc.DisableScimUser(ctx, ids["orgA"], disabledOwner)
			return err
		}); err != nil {
			t.Fatalf("expected deactivating disabled second owner to succeed, got %v", err)
		}
		e.exec(`delete from organisation_members where organisation_id = $1 and user_id = $2`, ids["orgA"], disabledOwner)
		e.exec(`delete from users where id = $1`, disabledOwner)
	})

	t.Run("clears a legacy global disable only for single-organisation users", func(t *testing.T) {
		var created string
		_ = e.pool.QueryRow(e.ctx, `select id::text from users where email = $1`, newEmail).Scan(&created)
		e.exec(`update users set disabled_at = now() where id = any($1::uuid[])`, []string{created, ids["shared"]})
		reactivate := []ScimOperation{{Op: "replace", Path: "active", Value: true}}
		if !patch(ids["orgA"], created, reactivate).Active || user(created).DisabledAt != nil {
			t.Fatal("sole membership not cleared")
		}
		patch(ids["orgA"], ids["shared"], reactivate)
		if user(ids["shared"]).DisabledAt == nil {
			t.Fatal("multi-org user cleared")
		}
		e.exec(`update users set disabled_at = null where id = $1`, ids["shared"])
	})

	t.Run("filters by userName case-insensitively and pages results", func(t *testing.T) {
		list := func(q ScimListQuery) (ScimUserList, error) {
			var out ScimUserList
			err := inOrg(ids["orgA"], func(ctx context.Context) error {
				var err error
				out, err = svc.ListScimUsers(ctx, ids["orgA"], q)
				return err
			})
			return out, err
		}
		sharedEmail := user(ids["shared"]).Email
		filtered, _ := list(ScimListQuery{Filter: `UserName EQ "` + strings.ToUpper(sharedEmail) + `"`})
		if filtered.TotalResults != 1 || filtered.Resources[0].ID != ids["shared"] {
			t.Fatal(filtered)
		}
		byEmail, _ := list(ScimListQuery{Filter: `emails.value eq "` + sharedEmail + `"`})
		if byEmail.TotalResults != 1 {
			t.Fatal(byEmail)
		}
		all, _ := list(ScimListQuery{})
		if all.TotalResults != 4 {
			t.Fatal(all.TotalResults)
		}
		two, one := 2.0, 1.0
		page, _ := list(ScimListQuery{StartIndex: &two, Count: &one})
		if page.TotalResults != 4 || page.StartIndex != 2 || page.ItemsPerPage != 1 || page.Resources[0].ID != all.Resources[1].ID {
			t.Fatal(page)
		}
		_, err := list(ScimListQuery{Filter: `name co "x"`})
		if re := reqErr(err); re == nil || re.Status != 400 || re.ScimType != "invalidFilter" {
			t.Fatal(err)
		}
	})

	t.Run("ignores group mappings to protected roles and never changes an owner", func(t *testing.T) {
		sc := ScimOrgContext{OrganisationID: ids["orgA"], SecurityPolicy: SecurityPolicy{ScimGroupRoles: map[string]string{"Owners": "organisation_owner", "Leads": "consultant"}}}
		name := func(s string) *string { return &s }
		var res PatchScimGroupResult
		_ = inOrg(ids["orgA"], func(ctx context.Context) error {
			var err error
			res, err = svc.PatchScimGroup(ctx, sc, "x", PatchScimGroupBody{DisplayName: name("Owners"), Operations: []ScimOperation{{Op: "add", Path: "members", Value: []any{map[string]any{"value": ids["shared"]}}}}})
			return err
		})
		if !res.Ignored || membership(ids["orgA"], ids["shared"]).Role != "read_only" {
			t.Fatal(res)
		}
		_ = inOrg(ids["orgA"], func(ctx context.Context) error {
			_, err := svc.PatchScimGroup(ctx, sc, "x", PatchScimGroupBody{DisplayName: name("Leads"), Operations: []ScimOperation{{Op: "add", Path: "members",
				Value: []any{map[string]any{"value": ids["shared"]}, map[string]any{"value": ids["owner"]}}}}})
			return err
		})
		if membership(ids["orgA"], ids["shared"]).Role != "consultant" || membership(ids["orgA"], ids["owner"]).Role != "organisation_owner" {
			t.Fatal("roles")
		}
	})

	// --- domain verification --------------------------------------------
	ds := &DomainService{DB: e.DB}
	actorA := DomainActor{ids["orgA"], ids["owner"]}
	actorB := DomainActor{ids["orgB"], ids["outsider"]}
	txt := func(v string) TxtResolver {
		return func(context.Context, string) ([][]string, error) { return [][]string{{v}}, nil }
	}
	entry := func(org, name string) *ScimDomain {
		list, _ := ds.ListScimDomains(ctx, org)
		for i := range list {
			if list[i].Domain == name {
				return &list[i]
			}
		}
		return nil
	}

	t.Run("rejects shared providers and duplicates on add", func(t *testing.T) {
		if _, err := ds.AddScimDomain(ctx, actorA, "Gmail.com"); err == nil || !strings.Contains(err.Error(), "shared email provider") {
			t.Fatal(err)
		}
		if _, err := ds.AddScimDomain(ctx, actorA, domain); err == nil || !strings.Contains(err.Error(), "already been added") {
			t.Fatal(err)
		}
	})

	t.Run("does not verify on a DNS mismatch", func(t *testing.T) {
		added, err := ds.AddScimDomain(ctx, actorA, claimDomain+".")
		if err != nil || added.Domain != claimDomain || added.VerifiedAt != nil {
			t.Fatal(added, err)
		}
		ds.Resolver = txt("dingodocs-domain-verification=wrong")
		if _, err := ds.VerifyScimDomain(ctx, actorA, claimDomain); err == nil || !strings.Contains(err.Error(), "was not found") {
			t.Fatal(err)
		}
		if entry(ids["orgA"], claimDomain).VerifiedAt != nil {
			t.Fatal("verified")
		}
	})

	t.Run("verifies via TXT and blocks a second organisation from claiming it", func(t *testing.T) {
		pendingA := entry(ids["orgA"], claimDomain)
		var queried []string
		ds.Resolver = func(_ context.Context, name string) ([][]string, error) {
			queried = append(queried, name)
			return [][]string{{"dingodocs-domain-verification=" + pendingA.Token}}, nil
		}
		v, err := ds.VerifyScimDomain(ctx, actorA, claimDomain)
		if err != nil || v.VerifiedAt == nil || !reflect.DeepEqual(queried, []string{"_dingodocs-verification." + claimDomain}) {
			t.Fatal(v, err, queried)
		}
		pendingB, err := ds.AddScimDomain(ctx, actorB, claimDomain)
		if err != nil {
			t.Fatal(err)
		}
		ds.Resolver = txt("dingodocs-domain-verification=" + pendingB.Token)
		if _, err := ds.VerifyScimDomain(ctx, actorB, claimDomain); err == nil || !strings.Contains(err.Error(), "already verified by another organisation") {
			t.Fatal(err)
		}
		if entry(ids["orgB"], claimDomain).VerifiedAt != nil {
			t.Fatal("B verified")
		}
		created, err := create(ids["orgA"], CreateScimUserInput{UserName: "claimed-" + ids["orgA"] + "@" + claimDomain})
		if err != nil || !created.Active {
			t.Fatal(created, err)
		}
		e.exec(`delete from users where id = $1`, created.ID)
	})

	t.Run("removes domains, releasing the claim and auditing each step", func(t *testing.T) {
		if err := ds.RemoveScimDomain(ctx, actorA, claimDomain); err != nil {
			t.Fatal(err)
		}
		if entry(ids["orgA"], claimDomain) != nil || entry(ids["orgA"], domain).VerifiedAt == nil {
			t.Fatal("remove")
		}
		pendingB := entry(ids["orgB"], claimDomain)
		ds.Resolver = txt("dingodocs-domain-verification=" + pendingB.Token)
		if v, err := ds.VerifyScimDomain(ctx, actorB, claimDomain); err != nil || v.VerifiedAt == nil {
			t.Fatal(v, err)
		}
		if _, err := create(ids["orgA"], CreateScimUserInput{UserName: "again-" + ids["orgA"] + "@" + claimDomain}); reqErr(err) == nil || reqErr(err).Status != 403 {
			t.Fatal(err)
		}
		for _, action := range []string{"scim.domain.added", "scim.domain.verified", "scim.domain.removed"} {
			if e.count(`select count(*)::int from audit_events where organisation_id = $1 and target_type = 'scim_domain' and action = $2`, ids["orgA"], action) < 1 {
				t.Fatal(action)
			}
		}
		var md map[string]any
		_ = e.pool.QueryRow(e.ctx, `select metadata from audit_events where organisation_id = $1 and action = 'scim.domain.removed'`, ids["orgA"]).Scan(&md)
		if md["domain"] != claimDomain || md["wasVerified"] != true {
			t.Fatal(md)
		}
	})

	// --- HTTP routes ------------------------------------------------------
	t.Run("routes: auth, shapes, errors", func(t *testing.T) {
		tokenID, token, _, err := svc.CreateScimToken(ctx, ids["orgA"], ids["owner"])
		if err != nil || !strings.HasPrefix(token, "scim_") || tokenID == "" {
			t.Fatal(err)
		}
		auth := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/scim+json"}
		if r := e.do("GET", "/api/scim/v2/Users", "", nil); r.Code != 401 || r.Body.String() != `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"401","detail":"Bearer token required"}` || r.Header().Get("Content-Type") != "application/scim+json" {
			t.Fatal(r.Code, r.Body.String())
		}
		if r := e.do("GET", "/api/scim/v2/Users", "", map[string]string{"Authorization": "Bearer nope"}); r.Code != 401 || !strings.Contains(r.Body.String(), "Invalid SCIM token") {
			t.Fatal(r.Body.String())
		}
		r := e.do("GET", "/api/scim/v2/Users?count=2&startIndex=1", "", auth)
		var list ScimUserList
		_ = json.Unmarshal(r.Body.Bytes(), &list)
		if r.Code != 200 || list.ItemsPerPage != 2 || list.TotalResults < 4 {
			t.Fatal(r.Code, r.Body.String())
		}
		if r := e.do("GET", "/api/scim/v2/Users?filter=name+co+%22x%22", "", auth); r.Code != 400 || !strings.Contains(r.Body.String(), `"scimType":"invalidFilter"`) {
			t.Fatal(r.Body.String())
		}
		// returns SCIM 404 without querying (route.test.ts)
		for _, m := range []string{"GET", "PATCH", "DELETE"} {
			r := e.do(m, "/api/scim/v2/Users/not-a-uuid", `{"Operations":[]}`, auth)
			if r.Code != 404 || !strings.Contains(r.Body.String(), `"status":"404"`) {
				t.Fatal(m, r.Code, r.Body.String())
			}
		}
		if r := e.do("GET", "/api/scim/v2/Users/"+uuid.NewString(), "", auth); r.Code != 404 || !strings.Contains(r.Body.String(), "User not found") {
			t.Fatal(r.Body.String())
		}
		if r := e.do("POST", "/api/scim/v2/Users", `{"name":{"formatted":"x"}}`, auth); r.Code != 400 || !strings.Contains(r.Body.String(), "userName is required") {
			t.Fatal(r.Body.String())
		}
		if r := e.do("POST", "/api/scim/v2/Users", `{not json`, auth); r.Code != 400 || !strings.Contains(r.Body.String(), "Request body is not valid JSON") {
			t.Fatal(r.Body.String())
		}
		r = e.do("POST", "/api/scim/v2/Users", `{"userName":"http-`+ids["orgA"]+`@`+domain+`","password":"secret"}`, auth)
		if r.Code != 201 || strings.Contains(r.Body.String(), "secret") {
			t.Fatal(r.Code, r.Body.String())
		}
		var created ScimUser
		_ = json.Unmarshal(r.Body.Bytes(), &created)
		if r := e.do("PATCH", "/api/scim/v2/Users/"+created.ID, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, auth); r.Code != 200 || !strings.Contains(r.Body.String(), `"active":false`) {
			t.Fatal(r.Body.String())
		}
		if r := e.do("DELETE", "/api/scim/v2/Users/"+created.ID, "", auth); r.Code != 204 || r.Body.Len() != 0 {
			t.Fatal(r.Code)
		}
		if r := e.do("DELETE", "/api/scim/v2/Users/"+ids["owner"], "", auth); r.Code != 409 || !strings.Contains(r.Body.String(), "Cannot deactivate the last organisation owner") {
			t.Fatal(r.Code, r.Body.String())
		}
		// Groups
		e.exec(`update organisations set security_policy = security_policy || '{"scimGroupRoles":{"Leads":"consultant","Owners":"organisation_owner"}}'::jsonb where id = $1`, ids["orgA"])
		r = e.do("GET", "/api/scim/v2/Groups", "", auth)
		if r.Code != 200 || r.Body.String() != `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"startIndex":1,"itemsPerPage":2,"Resources":[{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"TGVhZHM","displayName":"Leads","meta":{"resourceType":"Group"}},{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"T3duZXJz","displayName":"Owners","meta":{"resourceType":"Group"}}]}` {
			t.Fatal(r.Body.String())
		}
		if r := e.do("PATCH", "/api/scim/v2/Groups", `{}`, auth); r.Code != 400 || !strings.Contains(r.Body.String(), "Group id or displayName required") {
			t.Fatal(r.Body.String())
		}
		if r := e.do("PATCH", "/api/scim/v2/Groups", `{"id":"T3duZXJz"}`, auth); r.Code != 200 || r.Body.String() != `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"T3duZXJz","displayName":"Owners","meta":{"resourceType":"Group"}}` {
			t.Fatal(r.Body.String())
		}
		r = e.do("PATCH", "/api/scim/v2/Groups", `{"id":"TGVhZHM","Operations":[{"op":"Add","path":"members","value":[{"value":"`+ids["outsider"]+`"}]}]}`, auth)
		if r.Code != 200 || r.Body.String() != `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"TGVhZHM","displayName":"Leads","members":[{"value":"`+ids["outsider"]+`"}],"meta":{"resourceType":"Group"}}` {
			t.Fatal(r.Body.String())
		}
		// RFC 7644 standard /Groups/{id} GET and PATCH (Entra ID / Okta).
		if r := e.do("GET", "/api/scim/v2/Groups/TGVhZHM", "", auth); r.Code != 200 || r.Body.String() != `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"TGVhZHM","displayName":"Leads","meta":{"resourceType":"Group"}}` {
			t.Fatalf("GET /Groups/{id} => %d %s", r.Code, r.Body.String())
		}
		if r := e.do("GET", "/api/scim/v2/Groups/unknown-group", "", auth); r.Code != 404 {
			t.Fatalf("GET unknown /Groups/{id} => %d %s, want 404", r.Code, r.Body.String())
		}
		if r := e.do("PATCH", "/api/scim/v2/Groups/TGVhZHM", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":"`+ids["outsider"]+`"}]}]}`, auth); r.Code != 200 || !strings.Contains(r.Body.String(), `"displayName":"Leads"`) || !strings.Contains(r.Body.String(), ids["outsider"]) {
			t.Fatalf("PATCH /Groups/{id} => %d %s", r.Code, r.Body.String())
		}
		if r := e.do("PATCH", "/api/scim/v2/Groups/T3duZXJz", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":"`+ids["outsider"]+`"}]}]}`, auth); r.Code != 200 || strings.Contains(r.Body.String(), `"members"`) {
			t.Fatalf("protected group PATCH /Groups/{id} must ignore role elevation: %d %s", r.Code, r.Body.String())
		}
		// Unknown /Groups/{id} returns 404, and body.displayName cannot retarget /Groups/{id}.
		if r := e.do("PATCH", "/api/scim/v2/Groups/unknown-group", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"displayName":"Leads","Operations":[{"op":"Add","path":"members","value":[{"value":"`+ids["outsider"]+`"}]}]}`, auth); r.Code != 404 {
			t.Fatalf("PATCH unknown /Groups/{id} => %d %s, want 404", r.Code, r.Body.String())
		}
		if r := e.do("PATCH", "/api/scim/v2/Groups/T3duZXJz", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"displayName":"Leads","Operations":[{"op":"Add","path":"members","value":[{"value":"`+ids["outsider"]+`"}]}]}`, auth); r.Code != 200 || !strings.Contains(r.Body.String(), `"displayName":"Owners"`) || strings.Contains(r.Body.String(), `"members"`) {
			t.Fatalf("PATCH /Groups/{id} must not allow body.displayName to override URL group id: %d %s", r.Code, r.Body.String())
		}
		// Preserve untrimmed group names (e.g. " Leads " vs "Leads") through URL id decoding,
		// and cascade read_only demotion to engagement_members, client_user to engagement_members + personal API keys,
		// and SCIM deactivation to engagement_members + personal API keys.
		e.exec(`update organisations set security_policy = security_policy || '{"scimGroupRoles":{"Leads":"consultant"," Leads ":"read_only","Clients":"client_user","Owners":"organisation_owner"}}'::jsonb where id = $1`, ids["orgA"])
		e.exec(`update organisation_members set role = 'consultant', sessions_revoked_at = null where organisation_id = $1 and user_id = $2`, ids["orgA"], ids["shared"])
		multiImpTok := "scim-multi-imp-" + uuid.NewString()
		multiOwnTok := "scim-multi-own-" + uuid.NewString()
		e.exec(`insert into sessions (user_id, token, expires_at) values ($1, $2, now() + interval '4 hours')`, ids["shared"], multiOwnTok)
		e.exec(`insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by) values ($1, $2, now() + interval '1 hour', now() + interval '1 hour', $3)`, ids["outsider"], multiImpTok, ids["shared"])
		t.Cleanup(func() {
			e.exec(`delete from sessions where token in ($1, $2)`, multiImpTok, multiOwnTok)
		})
		scimClientID := uuid.NewString()
		scimEngID := uuid.NewString()
		scimKeyID := uuid.NewString()
		e.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'SCIM Cascade Co')`, scimClientID, ids["orgA"])
		e.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'SCIM Cascade Eng', $4, 'Web', 'testing')`, scimEngID, ids["orgA"], scimClientID, "SCIM-"+scimEngID[:8])
		e.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, ids["orgA"], scimEngID, ids["shared"])
		e.exec(`insert into api_keys (id, organisation_id, kind, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'personal', $3, $3, 'SCIM PAT', 'dd_pat_scim', $4, array['findings:write'])`, scimKeyID, ids["orgA"], ids["shared"], strings.Repeat("b", 64))
		if r := e.do("PATCH", "/api/scim/v2/Groups/IExlYWRzIA", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":"`+ids["shared"]+`"}]}]}`, auth); r.Code != 200 || !strings.Contains(r.Body.String(), `"displayName":" Leads "`) {
			t.Fatalf("PATCH untrimmed /Groups/{id} => %d %s", r.Code, r.Body.String())
		}
		if got := membership(ids["orgA"], ids["shared"]).Role; got != "read_only" {
			t.Fatalf("untrimmed group ' Leads ' mapped role = %q, want read_only", got)
		}
		if membership(ids["orgA"], ids["shared"]).SessionsRevokedAt == nil {
			t.Fatal("SCIM group role change did not set sessions_revoked_at on orgA")
		}
		if membership(ids["orgB"], ids["shared"]).SessionsRevokedAt != nil {
			t.Fatal("SCIM group role change in orgA must not revoke orgB sessions")
		}
		if e.count(`select count(*)::int from sessions where token = $1`, multiImpTok) != 0 {
			t.Fatal("SCIM group role change for multi-org user did not end started impersonation session")
		}
		if e.count(`select count(*)::int from sessions where token = $1`, multiOwnTok) != 1 {
			t.Fatal("SCIM group role change for multi-org user deleted ordinary session for other orgs")
		}
		// Single-org user: SCIM group role change also deletes active rows from sessions.
		singleUser := uuid.NewString()
		e.exec(`insert into users (id, email, name, email_verified) values ($1, $2, 'SCIM Single', true)`, singleUser, "scim-single-"+singleUser[:8]+"@"+domain)
		e.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, ids["orgA"], singleUser)
		e.exec(`insert into sessions (user_id, token, expires_at) values ($1, $2, now() + interval '4 hours')`, singleUser, "scim-tok-"+singleUser)
		t.Cleanup(func() {
			e.exec(`delete from sessions where user_id = $1`, singleUser)
			e.exec(`delete from organisation_members where user_id = $1`, singleUser)
			e.exec(`delete from users where id = $1`, singleUser)
		})
		if r := e.do("PATCH", "/api/scim/v2/Groups/IExlYWRzIA", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":"`+singleUser+`"}]}]}`, auth); r.Code != 200 {
			t.Fatalf("SCIM single-org role change => %d %s", r.Code, r.Body.String())
		}
		if e.count(`select count(*)::int from sessions where user_id = $1`, singleUser) != 0 {
			t.Fatal("SCIM role change did not delete sessions for single-org user")
		}
		var scimEngRole string
		if err := e.pool.QueryRow(ctx, `select role::text from engagement_members where organisation_id = $1 and engagement_id = $2 and user_id = $3 and deleted_at is null`, ids["orgA"], scimEngID, ids["shared"]).Scan(&scimEngRole); err != nil || scimEngRole != "read_only" {
			t.Fatalf("SCIM read_only demotion left engagement role = (%q, %v), want read_only", scimEngRole, err)
		}
		// Moving member to client_user via SCIM ends engagement_members and revokes personal API keys.
		if r := e.do("PATCH", "/api/scim/v2/Groups", `{"displayName":"Clients","Operations":[{"op":"Add","path":"members","value":[{"value":"`+ids["shared"]+`"}]}]}`, auth); r.Code != 200 {
			t.Fatalf("SCIM client_user group patch => %d %s", r.Code, r.Body.String())
		}
		if e.count(`select count(*)::int from engagement_members where organisation_id = $1 and engagement_id = $2 and user_id = $3 and deleted_at is null`, ids["orgA"], scimEngID, ids["shared"]) != 0 {
			t.Fatal("SCIM client_user group change did not end engagement_members")
		}
		if e.count(`select count(*)::int from api_keys where id = $1 and revoked_at is not null`, scimKeyID) != 1 {
			t.Fatal("SCIM client_user group change did not revoke personal API key")
		}
		// SCIM deactivation also ends active engagement_members and revokes personal API keys.
		contact := uuid.NewString()
		e.exec(`insert into client_contacts (id,organisation_id,client_id,user_id,name,email) values ($1,$2,$3,$4,'Reader','reader@example.test')`, contact, ids["orgA"], scimClientID, ids["shared"])
		e.exec(`insert into engagement_contacts (organisation_id,engagement_id,contact_id,access_level) values ($1,$2,$3,'standard')`, ids["orgA"], scimEngID, contact)
		deactKeyID := uuid.NewString()
		e.exec(`update engagement_members set deleted_at = null, role = 'consultant' where organisation_id = $1 and engagement_id = $2 and user_id = $3`, ids["orgA"], scimEngID, ids["shared"])
		e.exec(`insert into api_keys (id, organisation_id, kind, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'personal', $3, $3, 'SCIM Deact PAT', 'dd_pat_sd', $4, array['findings:read'])`, deactKeyID, ids["orgA"], ids["shared"], strings.Repeat("d", 64))
		if r := e.do("DELETE", "/api/scim/v2/Users/"+ids["shared"], "", auth); r.Code != 204 {
			t.Fatalf("SCIM DELETE shared => %d %s", r.Code, r.Body.String())
		}
		if e.count(`select count(*)::int from engagement_members where organisation_id = $1 and user_id = $2 and deleted_at is null`, ids["orgA"], ids["shared"]) != 0 {
			t.Fatal("SCIM deactivation did not end engagement_members")
		}
		if e.count(`select count(*)::int from api_keys where id = $1 and revoked_at is not null`, deactKeyID) != 1 {
			t.Fatal("SCIM deactivation did not revoke personal API key")
		}
		if e.count(`select count(*)::int from audit_events where organisation_id=$1 and actor_id is null and action='portal.access_revoked'
and target_type='engagement' and target_id=$2 and metadata->>'portalUserId'=$3 and metadata->>'contactId'=$4
and metadata->>'accessLevel'='standard' and metadata->>'source'='scim'`, ids["orgA"], scimEngID, ids["shared"], contact) != 1 {
			t.Fatal("missing SCIM portal revocation")
		}
		// A replaced token stops working.
		_, token2, _, _ := svc.CreateScimToken(ctx, ids["orgA"], ids["owner"])
		if r := e.do("GET", "/api/scim/v2/Groups", "", auth); r.Code != 401 {
			t.Fatal("old token still valid")
		}
		if r := e.do("GET", "/api/scim/v2/Groups", "", map[string]string{"Authorization": "bearer " + token2}); r.Code != 200 {
			t.Fatal("new token (case-insensitive scheme)")
		}
		if e.count(`select count(*)::int from audit_events where organisation_id = $1 and action = 'scim.token.created'`, ids["orgA"]) != 2 {
			t.Fatal("token audit")
		}
	})
}
