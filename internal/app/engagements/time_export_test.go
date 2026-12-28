package engagements

import (
	"strings"
	"testing"
)

func TestTimeExportCSV(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	consultant, outsider := e.user("Zoë Consultant"), e.user("Other Consultant")
	e.member(org, consultant, "consultant")
	e.member(org, outsider, "consultant")
	engID := e.engagement(org, e.client(org, "Harbour Time Export"), "testing", "")
	e.engagementMember(org, engID, consultant, "consultant")
	e.exec(`insert into time_entries (organisation_id, engagement_id, user_id, category, hours, billable, description, started_at) values
($1,$2,$3,'Testing',2.5,true,'Login, "reset" and'||chr(10)||'MFA','2026-09-01T23:00:00Z'),
($1,$2,$3,'=cmd()',1,false,null,'2026-09-03T01:00:00Z')`, org, engID, consultant)

	path := "/api/app/engagements/engagements/" + engID + "/time.csv"
	r := e.do("GET", path, nil, e.sessionCookie(consultant, org), "")
	want := "\ufeffStarted,Person,Category,Hours,Billable,Description\r\n" +
		"2026-09-02 09:00,Zoë Consultant,Testing,2.50,Yes,\"Login, \"\"reset\"\" and\r\nMFA\"\r\n" +
		"2026-09-03 11:00,Zoë Consultant,'=cmd(),1.00,No,\r\n"
	if r.Status != 200 || string(r.Raw) != want {
		t.Fatalf("time export => %d\n%q\nwant\n%q", r.Status, r.Raw, want)
	}
	if n := e.scalar(`select count(*)::text from audit_events where action = 'time_entries.exported' and target_id = $1 and actor_id = $2`, engID, consultant); n != "1" {
		t.Fatalf("audit events = %v", n)
	}
	// Someone who is not on the engagement cannot tell it exists.
	if r := e.do("GET", path, nil, e.sessionCookie(outsider, org), ""); r.Status != 404 || strings.Contains(string(r.Raw), "Testing") {
		t.Fatalf("outsider => %d %s", r.Status, r.Raw)
	}
}

func TestTimeExportFilename(t *testing.T) {
	for reference, want := range map[string]string{
		"ENG-2026-001": "time-ENG-2026-001.csv", "A/B \"x\"\r\n": "time-A-B-x.csv", "../..": "time-engagement.csv", "é": "time-engagement.csv",
	} {
		if got := timeExportFilename(reference); got != want {
			t.Errorf("%q => %q, want %q", reference, got, want)
		}
	}
}
