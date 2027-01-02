package engagements

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"dingodocs/internal/audit"
	"dingodocs/internal/httpx"
)

func TestClientErasure(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	client := e.client(org, "Leaving")
	keep := e.client(org, "Remaining")
	eng := e.engagement(org, client, "complete", "")
	e.engagement(org, keep, "testing", "")
	owner, consultant := e.user("Owner"), e.user("Tester")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	e.engagementMember(org, eng, consultant, "consultant")
	root := t.TempDir()
	file := func(key string) {
		p := filepath.Join(root, key)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	prefix := org + "/" + client + "/"
	key := prefix + eng + "/evidence.txt"
	unrelated := org + "/" + keep + "/preserve.txt"
	file(unrelated)
	ev, rep, version := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	e.exec(`insert into evidence(id,organisation_id,client_id,engagement_id,storage_provider,storage_key,original_filename,media_type,size_bytes,sha256) values($1,$2,$3,$4,'local',$5,'evidence.txt','text/plain',6,repeat('0',64))`, ev, org, client, eng, key)
	e.exec(`insert into reports(id,organisation_id,client_id,engagement_id,title) values($1,$2,$3,$4,'Report')`, rep, org, client, eng)
	export := prefix + rep + "/v1/current.pdf"
	e.exec(`insert into report_versions(id,organisation_id,report_id,version,content,export_keys) values($1,$2,$3,1,'{}',jsonb_build_object('pdf',$4::text))`, version, org, rep, export)
	e.exec(`insert into comments(organisation_id,target_type,target_id,body) values($1,'report',$2,'test')`, org, rep)
	e.exec(`insert into background_jobs(organisation_id,type,payload) values($1,'report.generate',jsonb_build_object('reportVersionId',$2::text)),($1,'retention.process','{}')`, org, version)
	e.exec(`insert into notifications(organisation_id,event_type,title,action_url) values($1,'report.ready','Report',$2)`, org, "/reports/"+rep)
	draft := httpx.NewUUID()
	e.exec(`insert into ai_assist_runs (id,organisation_id,provider,model,purpose,input_hash,output_draft,confirmation) values
 ($1,$2,'local','local','finding.remediation','sample','erase','sample'),(gen_random_uuid(),$2,'local','local','other','sample','keep','sample')`, draft, org)
	e.exec(`insert into audit_events(organisation_id,action,target_type,target_id,metadata) values($1,'ai.draft.generated','ai_assist_run',$2,jsonb_build_object('evidenceId',$3::text))`, org, draft, ev)
	e.exec(`insert into saved_views(organisation_id,user_id,resource,name,filters) values
 ($1,$2,'analytics','Remove',jsonb_build_object('clientId',$3::text)),($1,$2,'analytics','Keep',jsonb_build_object('clientId',$4::text))`, org, owner, client, keep)
	confirm := "ERASE:" + client
	run := func(arg string) ErasureReceipt {
		t.Helper()
		r, err := EraseClient(e.ctx, e.db, root, org, client, arg)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := EraseClient(e.ctx, e.db, root, org, client, confirm); err == nil {
		t.Fatal("missing local objects allowed")
	}
	file(key)
	file(export)
	file(prefix + rep + "/v1/previous.pdf")
	if _, err := EraseClient(e.ctx, e.db, root, other, client, confirm); err == nil {
		t.Fatal("wrong organisation accepted")
	}
	if _, err := EraseClient(e.ctx, e.db, root, org, client, "ERASE:"+keep); err == nil {
		t.Fatal("wrong confirmation accepted")
	}
	e.exec(`update engagements set retain_until=now()+interval '1 day' where id=$1`, eng)
	if r := run(confirm); !r.Blocked || r.RetainUntil == nil {
		t.Fatalf("future retention ignored: %+v", r)
	}
	e.exec(`update engagements set retain_until=null where id=$1`, eng)
	e.exec(`insert into evidence_legal_holds(organisation_id,evidence_id,reason) values($1,$2,'review')`, org, ev)
	if r := run(confirm); !r.Blocked || r.Holds != 1 {
		t.Fatalf("hold ignored: %+v", r)
	}
	for _, user := range []string{owner, consultant} {
		resp := e.do("GET", "/api/app/engagements/clients/"+client, nil, e.sessionCookie(user, org), "")
		if resp.Status != 200 || (resp.Body["erasure"] != nil) != (user == owner) {
			t.Fatalf("client page erasure visibility, status %d", resp.Status)
		}
	}
	e.exec(`update evidence_legal_holds set released_at=now() where evidence_id=$1`, ev)
	e.exec(`update background_jobs set status='running' where organisation_id=$1 and type='report.generate'`, org)
	if r := run(confirm); !r.Blocked {
		t.Fatal("running job ignored")
	}
	e.exec(`update background_jobs set status='queued' where organisation_id=$1 and type='report.generate'`, org)
	if r := run(""); r.Status != "preview" || r.Jobs != 1 || r.LocalFiles != 3 || r.Versions != 1 {
		t.Fatalf("preview: %+v", r)
	}
	e.exec(`insert into background_jobs(organisation_id,type,payload,idempotency_key) values($1,'retention.process','{}',$2)`, org, "retention.process:"+org)
	done := run(confirm)
	if done.Status != "completed" || run("").Status != "completed" {
		t.Fatalf("receipt: %+v", done)
	}
	if _, err := os.Stat(filepath.Join(root, prefix)); !os.IsNotExist(err) {
		t.Fatal("client files remain")
	}
	if _, err := os.Stat(filepath.Join(root, unrelated)); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int32{"ai_assist_runs": 1, "saved_views": 1, "clients": 1, "engagements": 1, "evidence": 0, "reports": 0, "report_versions": 0, "comments": 0, "notifications": 0} {
		if n := e.scalar("select count(*)::int from "+table+" where organisation_id=$1", org); n != want {
			t.Errorf("%s count %v, want %d", table, n, want)
		}
	}
	// The daily schedule, which the jobs tests run on the same database, adds a
	// keyed job for every organisation. Only the two jobs from above count.
	if left := e.scalar("select coalesce(string_agg(type, ','), '') from background_jobs where organisation_id=$1 and idempotency_key is null", org); left != "retention.process" {
		t.Errorf("jobs left: %v, want only retention.process", left)
	}
}

func TestClientErasureResumesStorage(t *testing.T) {
	e := newEnv(t)
	org, id := e.org(), httpx.NewUUID()
	root := t.TempDir()
	dir := filepath.Join(root, org, id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pending.pdf"), []byte("sample"), 0600); err != nil {
		t.Fatal(err)
	}
	r := ErasureReceipt{OrganisationID: org, ClientID: id, Status: "storage pending", LocalFiles: 1, RecordedAt: time.Now()}
	marker := httpx.NewUUID()
	if err := recordErasure(e.ctx, &audit.Logger{DB: e.db}, r, "client.erasure.pending", marker); err != nil {
		t.Fatal(err)
	}
	if _, err := EraseClient(e.ctx, e.db, t.TempDir(), org, id, "ERASE:"+id); err == nil {
		t.Fatal("wrong cleanup root accepted")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := EraseClient(e.ctx, e.db, root, org, id, "ERASE:"+id); err == nil {
		t.Fatal("missing marker accepted")
	}
	if err := os.WriteFile(markerPath(root, marker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	done, err := EraseClient(e.ctx, e.db, root, org, id, "ERASE:"+id)
	if err != nil || done.Status != "completed" {
		t.Fatalf("cleanup %v %v", done, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("cleanup failed")
	}
}
