package engagements

import (
	"encoding/json"
	"testing"

	"dingodocs/internal/detection"
)

func TestWorkspaceCountsDetectionAcrossTheWholeLog(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	reader, outsider := e.user("Detection Reader"), e.user("Detection Outsider")
	e.member(org, reader, "read_only")
	e.member(org, outsider, "consultant")
	eng := e.engagement(org, e.client(org, "Detection Co"), "testing", "")
	e.engagementMember(org, eng, reader, "read_only")
	e.exec(`insert into timeline_events (organisation_id, engagement_id, occurred_at, phase, description, attack_mappings, detection_status, time_to_detect_seconds, client_visible) values
($1,$2,now(),'A','a','["T1059","T1078"]','alerted',30,true), ($1,$2,now(),'B','b','["T1059"]','blocked',61,false),
($1,$2,now(),'C','c','["T1558.003"]','missed',null,false), ($1,$2,now(),'D','d','[]',null,null,false), ($1,$2,now(),'E','e','[]','not_tested',null,false)`, org, eng)
	path := "/api/app/engagements/engagements/" + eng + "/workspace"
	r := e.do("GET", path, nil, e.sessionCookie(reader, org), "")
	var body struct {
		Detection detection.Summary `json:"detection"`
	}
	if err := json.Unmarshal(r.Raw, &body); err != nil || r.Status != 200 {
		t.Fatal(r.Status, err)
	}
	s := body.Detection
	if s.Entries != 5 || s.Outcomes != (detection.Counts{Missed: 1, Alerted: 1, Blocked: 1, NotTested: 1, NotRecorded: 1}) ||
		s.MedianSeconds == nil || *s.MedianSeconds != 45.5 || s.TimedEntries != 2 || s.WithoutTechnique.Entries != 2 {
		t.Fatalf("%+v", s)
	}
	if len(s.Techniques) != 3 || s.Techniques[0].ID != "T1558.003" || s.Techniques[1].Entries != 2 {
		t.Fatalf("%+v", s.Techniques)
	}
	if r := e.do("GET", path, nil, e.sessionCookie(outsider, org), ""); r.Status != 404 && r.Status != 403 {
		t.Fatal("somebody without access reads the figures", r.Status)
	}
}
