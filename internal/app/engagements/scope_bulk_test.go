package engagements

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseScopeTargets(t *testing.T) {
	got, err := parseScopeTargets("10.0.0.1\r\n\n Payments API | https://api.test/a,b \n10.0.0.1\n")
	if err != nil || len(got) != 2 || got[0] != (scopeTarget{"10.0.0.1", "10.0.0.1"}) || got[1] != (scopeTarget{"Payments API", "https://api.test/a,b"}) {
		t.Fatal(got, err)
	}
	long, err := parseScopeTargets(strings.Repeat("é", 200))
	if err != nil || long[0].name != strings.Repeat("é", 160) || long[0].value != strings.Repeat("é", 200) {
		t.Fatal(long, err)
	}
	many := ""
	for i := range maxBulkTargets + 1 {
		many += fmt.Sprintf("host-%d\n", i)
	}
	for text, want := range map[string]string{
		"ok.test\nName |": "Line 2 needs a target", "| x.test": "Line 1 needs a name", " \n": "at least one", many: "at most 500",
		strings.Repeat("a", 2_001): "longer than 2,000",
	} {
		if _, err := parseScopeTargets(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.20q => %v, want %q", text, err, want)
		}
	}
}

func TestAddScopeTargets(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	lead, reader := e.user("Bulk Lead"), e.user("Bulk Reader")
	e.member(org, lead, "consultant")
	e.member(org, reader, "read_only")
	eng := e.engagement(org, e.client(org, "Harbour Bulk Co"), "testing", "")
	e.engagementMember(org, eng, lead, "lead_consultant")
	e.engagementMember(org, eng, reader, "read_only")
	cookies := e.sessionCookie(lead, org)
	base := "/api/app/engagements/engagements/" + eng
	if r := e.do("POST", base+"/create-scope-draft", map[string]any{"changeSummary": "Internal ranges"}, cookies, ""); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	draft := stringify(e.scalar(`select id::text from scope_versions where engagement_id = $1`, eng))
	// One target is already excluded, one asset exists and one was removed.
	e.exec(`insert into scope_items (organisation_id, engagement_id, scope_version_id, name, type, value, scope_status, exclusion_reason) values ($1,$2,$3,'Legacy','Host','10.0.0.9','excluded','Fragile')`, org, eng, draft)
	e.exec(`insert into assets (organisation_id, engagement_id, name, type, identifier, deleted_at) values ($1,$2,'Kept name','Host','10.0.0.1',null), ($1,$2,'Old name','Host','10.0.0.2',now())`, org, eng)

	body := map[string]any{"scopeVersionId": draft, "type": "Host", "environment": "Production", "testingRestrictions": "No DoS",
		"approvedMethods": "Manual, Scan", "createAssets": "on", "targets": "10.0.0.1\nDatabase | 10.0.0.2\n10.0.0.3\n10.0.0.9"}
	r := e.do("POST", base+"/add-scope-targets", body, cookies, "")
	data, _ := r.Body["data"].(map[string]any)
	if r.Status != 200 || data["added"] != 3.0 || data["skipped"] != 1.0 || data["assets"] != 2.0 {
		t.Fatal(r.Status, string(r.Raw))
	}
	items := e.scalar(`select string_agg(concat_ws('|', name, value, environment, scope_status, testing_restrictions, array_to_string(approved_methods, '+')), E'\n' order by value) from scope_items where scope_version_id = $1`, draft)
	if want := "10.0.0.1|10.0.0.1|Production|in_scope|No DoS|Manual+Scan\nDatabase|10.0.0.2|Production|in_scope|No DoS|Manual+Scan\n10.0.0.3|10.0.0.3|Production|in_scope|No DoS|Manual+Scan\nLegacy|10.0.0.9|excluded|"; items != want {
		t.Fatalf("items:\n%v\nwant:\n%s", items, want)
	}
	assets := e.scalar(`select string_agg(concat_ws('|', a.name, a.identifier, (select count(*) from asset_scope_items l where l.asset_id = a.id)), ',' order by a.identifier) from assets a where a.engagement_id = $1 and a.deleted_at is null`, eng)
	if assets != "Kept name|10.0.0.1|1,Database|10.0.0.2|1,10.0.0.3|10.0.0.3|1" {
		t.Fatal(assets)
	}
	// Sending the same list again changes nothing.
	r = e.do("POST", base+"/add-scope-targets", body, cookies, "")
	if data, _ = r.Body["data"].(map[string]any); r.Status != 200 || data["added"] != 0.0 || data["skipped"] != 4.0 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where action = 'scope.items.created' and target_id = $1`, draft); n != int32(1) {
		t.Fatal(n)
	}
	body["targets"] = "good.test\n| nameless.test"
	if r := e.do("POST", base+"/add-scope-targets", body, cookies, ""); r.Status != 409 || !strings.Contains(string(r.Raw), "Line 2 needs a name") {
		t.Fatal(r.Status, string(r.Raw))
	}
	body["targets"] = "later.test"
	if r := e.do("POST", base+"/add-scope-targets", body, e.sessionCookie(reader, org), ""); r.Status != 403 {
		t.Fatal(r.Status, string(r.Raw))
	}
	e.exec(`update scope_versions set status = 'approved' where id = $1`, draft)
	if r := e.do("POST", base+"/add-scope-targets", body, cookies, ""); r.Status != 409 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from scope_items where scope_version_id = $1`, draft); n != int32(4) {
		t.Fatal(n)
	}
}
