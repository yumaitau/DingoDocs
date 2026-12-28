package importsexchange

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/authz"
)

func record(title, severity, asset, detail string, port, cvss float64, refs ...string) pendingItem {
	item := scanner.Item{Title: title, Severity: severity, Description: &detail, References: &refs}
	if asset != "" {
		item.AssetIdentifier = &asset
	}
	if port > 0 {
		n := scanner.Num(port)
		item.Port = &n
	}
	if cvss > 0 {
		n := scanner.Num(cvss)
		item.CvssScore = &n
	}
	return pendingItem{item: item, identifier: title + asset}
}

func TestCombineScannerRecords(t *testing.T) {
	items := []pendingItem{
		record("Weak TLS", "medium", "a.test", "TLS 1.0 is on.", 443, 5.3, "r1"),
		record("Other issue", "medium", "a.test", "Other", 0, 0),
		record("weak TLS ", "medium", "b.test", "TLS 1.0 is on.", 8443, 6.1, "r1", "r2"),
		record("Weak TLS", "medium", "c.test", "TLS 1.1 is on.", 0, 0),
		record("Weak TLS", "high", "d.test", "TLS 1.0 is on.", 0, 0),
	}
	if got := groupPending(items, false); len(got) != 5 {
		t.Fatalf("separate records => %d groups", len(got))
	}
	groups := groupPending(items, true)
	if len(groups) != 3 || len(groups[0].members) != 3 || groups[0].identifier != "Weak TLSa.test" {
		t.Fatalf("%+v", groups)
	}
	got := groups[0].item
	want := "Affected:\n\n- a.test port 443\n- b.test port 8443\n\nTLS 1.0 is on.\n\nAffected:\n\n- c.test\n\nTLS 1.1 is on."
	if *got.Description != want {
		t.Fatalf("detail:\n%s", *got.Description)
	}
	if score, _ := scanner.NumberValue(got.CvssScore); score != 6.1 || strings.Join(*got.References, ",") != "r1,r2" {
		t.Fatal(score, *got.References)
	}
	// A record on its own is left as the scanner wrote it.
	if *groups[1].item.Description != "Other" {
		t.Fatal(*groups[1].item.Description)
	}
}

func TestCombinedTargetsAreInNaturalOrder(t *testing.T) {
	text := *combineItems([]pendingItem{
		record("X", "low", "10.0.0.10", "D", 443, 0), record("X", "low", "10.0.0.9", "D", 8443, 0),
		record("X", "low", "db-2", "D", 0, 0), record("X", "low", "10.0.0.9", "D", 443, 0),
	}).Description
	if !strings.HasPrefix(text, "Affected:\n\n- 10.0.0.9 port 443\n- 10.0.0.9 port 8443\n- 10.0.0.10 port 443\n- db-2\n\nD") {
		t.Fatal(text)
	}
}

func TestCombinedDetailFitsTheEditor(t *testing.T) {
	var same, different []pendingItem
	for i := range 400 {
		host := fmt.Sprintf("host-%d.test", i)
		same = append(same, record("X", "low", host, "Same", 0, 0))
		different = append(different, record("X", "low", host, fmt.Sprintf("%d ", i)+strings.Repeat("é", 900), 0, 0))
	}
	if text := *combineItems(same).Description; !strings.Contains(text, "- 350 more, linked to this finding as assets") || strings.Count(text, "- host-") != 50 {
		t.Fatal(text)
	}
	text := *combineItems(different).Description
	if n := utf8.RuneCountInString(text); n > 20_000 || !strings.Contains(text, "more variations are in the imported scanner file.") {
		t.Fatal(n)
	}
	huge := []pendingItem{record("X", "low", "a", strings.Repeat("z", 50_000), 0, 0), record("X", "low", "b", "short", 0, 0)}
	if n := utf8.RuneCountInString(*combineItems(huge).Description); n > 20_000 {
		t.Fatal(n)
	}
}

func TestCombinedImportCreatesOneFindingForManyHosts(t *testing.T) {
	f := newFixture(t)
	org := f.org("Combine")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: f.user(org, "organisation_owner"), Role: "organisation_owner"}
	source := csvBytes("tls,Weak TLS,medium,a.test,Old protocol", "tls,Weak TLS,medium,b.test,Old protocol", "tls,Weak TLS,medium,c.test,Old protocol", "x,Other,low,a.test,Detail")
	p := f.preview(admin, engagementID, source, "")
	var ids []string
	for _, item := range p.Items {
		ids = append(ids, item.ID)
	}
	applied, err := f.svc.applyScannerImport(f.ctx, admin, p.Run.ID, ids, true)
	if err != nil || len(applied) != 4 {
		t.Fatal(applied, err)
	}
	if n := f.scalar(`select count(*) from findings where engagement_id = $1`, engagementID); n.(int64) != 2 {
		t.Fatalf("findings = %v", n)
	}
	if n := f.scalar(`select count(*) from finding_assets a join findings f on f.id = a.finding_id where f.engagement_id = $1 and f.title = 'Weak TLS'`, engagementID); n.(int64) != 3 {
		t.Fatalf("assets on the combined finding = %v", n)
	}
	if s := f.scalar(`select concat_ws(',', summary->>'selected', summary->>'findings') from import_runs where id = $1`, p.Run.ID); s != "4,2" {
		t.Fatalf("summary = %v", s)
	}
	// The next scan finds every host's record already covered, and a new host.
	again := f.preview(admin, engagementID, append(source, []byte("\ntls,Weak TLS,medium,d.test,Old protocol")...), "")
	var fresh []string
	for _, item := range again.Items {
		if item.Action == "create" {
			fresh = append(fresh, *item.AssetIdentifier)
		}
	}
	if strings.Join(fresh, ",") != "d.test" {
		t.Fatalf("new records = %v", fresh)
	}
	// Two previews open at once cannot import the same records twice.
	other := f.preview(admin, engagementID, csvBytes("q,Late,low,a.test,D", "q,Late,low,b.test,D"), "")
	second := f.preview(admin, engagementID, csvBytes("q,Late,low,a.test,D", "q,Late,low,b.test,D", ""), "")
	for i, run := range []*Preview{other, second} {
		ids = nil
		for _, item := range run.Items {
			ids = append(ids, item.ID)
		}
		applied, err = f.svc.applyScannerImport(f.ctx, admin, run.Run.ID, ids, true)
		if want := []int{2, 0}[i]; err != nil || len(applied) != want {
			t.Fatalf("run %d => %d applied, %v", i, len(applied), err)
		}
	}
}

func TestIngestCanCombineRecords(t *testing.T) {
	f := newFixture(t)
	org := f.org("Combine ingest")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: f.user(org, "organisation_owner"), Role: "organisation_owner"}
	ingest := func(prefix string, combine bool) *Ingested {
		t.Helper()
		source := csvBytes(prefix+",Weak "+prefix+",medium,a.test,Old", prefix+",Weak "+prefix+",medium,b.test,Old", prefix+",Weak "+prefix+",medium,c.test,Old")
		got, err := f.svc.IngestScannerImport(f.ctx, admin, IngestInput{EngagementID: engagementID, Adapter: "csv", Filename: "scan.csv", Bytes: source, Combine: combine})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, c := range []struct {
		prefix  string
		combine bool
		drafts  int64
	}{{"tls", true, 1}, {"ssh", false, 3}} {
		got := ingest(c.prefix, c.combine)
		if n := f.scalar(`select count(*) from findings where engagement_id = $1 and title = $2`, engagementID, "Weak "+c.prefix); n.(int64) != c.drafts {
			t.Fatalf("%s findings = %v", c.prefix, n)
		}
		if want := fmt.Sprintf("Records: 3 (%d new drafts, 0 duplicates skipped)", c.drafts); len(got.Applied) != 3 || !strings.Contains(got.Summary.Note, want) {
			t.Fatalf("%d applied, note %q", len(got.Applied), got.Summary.Note)
		}
	}
}

func TestScannerImportRequestCombine(t *testing.T) {
	parse := func(combine any) (scannerImportRequest, error) {
		return parseScannerImportRequest(func(key string) any {
			if v, ok := map[string]any{"adapter": "csv", "content": "x", "combine": combine}[key]; ok {
				return v
			}
			return jsUndefined{}
		})
	}
	for value, want := range map[any]bool{jsUndefined{}: false, true: true, false: false} {
		if got, err := parse(value); err != nil || got.Combine != want {
			t.Errorf("%v => %v %v", value, got.Combine, err)
		}
	}
	if _, err := parse("yes"); err == nil {
		t.Error("text was accepted as a boolean")
	}
}

func TestLaterScanAddsHostsToTheOpenFinding(t *testing.T) {
	f := newFixture(t)
	org := f.org("Later scan")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: f.user(org, "organisation_owner"), Role: "organisation_owner"}
	scan := func(combine bool, rows ...string) (Summary, []Applied) {
		t.Helper()
		p := f.preview(admin, engagementID, csvBytes(rows...), "")
		var ids []string
		for _, item := range p.Items {
			if item.Action == "create" {
				ids = append(ids, item.ID)
			}
		}
		applied, err := f.svc.applyScannerImport(f.ctx, admin, p.Run.ID, ids, combine)
		if err != nil {
			t.Fatal(err)
		}
		var got Summary
		if err := json.Unmarshal([]byte(f.scalar(`select summary::text from import_runs where id = $1`, p.Run.ID).(string)), &got); err != nil {
			t.Fatal(err)
		}
		return got, applied
	}
	count := func(sql string, args ...any) int64 {
		t.Helper()
		return f.scalar(sql, args...).(int64)
	}
	_, first := scan(true, "tls,Weak TLS,medium,a.test,Old protocol", "tls,Weak TLS,medium,b.test,Old protocol")
	finding := first[0].FindingID
	// The author has since retitled and rewritten it.
	f.exec(`update findings set title = 'TLS needs attention', technical_detail = 'My words', status = 'in_progress' where id = $1`, finding)

	got, applied := scan(true, "tls,Weak TLS,medium,a.test,Old protocol", "tls,weak tls,medium,c.test,TLS 1.1 on c", "new,Other,low,c.test,D", "new,Other,low,d.test,D")
	if len(applied) != 3 || got.Findings == nil || *got.Findings != 1 || got.Updated != 1 || applied[0].FindingID == "" {
		t.Fatalf("%+v %+v", got, applied)
	}
	if n := count(`select count(*) from finding_assets where finding_id = $1`, finding); n != 3 {
		t.Fatalf("assets = %d", n)
	}
	if text := f.scalar(`select technical_detail from findings where id = $1`, finding); text != "My words" {
		t.Fatalf("the author's text became %v", text)
	}
	comment := f.scalar(`select body from comments where target_id = $1 and visibility = 'team'`, finding).(string)
	if !strings.Contains(comment, "found 1 more record of this weakness") || !strings.Contains(comment, "- c.test") || !strings.Contains(comment, "TLS 1.1 on c") {
		t.Fatal(comment)
	}
	// Only new hosts: nothing is created, and the count says so.
	if got, _ = scan(true, "tls,Weak TLS,medium,e.test,Old protocol"); got.Findings == nil || *got.Findings != 0 || got.Updated != 1 {
		t.Fatalf("%+v", got)
	}
	// Combining off keeps records apart.
	if got, _ = scan(false, "tls,Weak TLS,medium,f.test,Old protocol"); got.Updated != 0 || count(`select count(*) from finding_assets where finding_id = $1`, finding) != 4 {
		t.Fatalf("%+v", got)
	}
	// Now two open findings cover the weakness, so a new record joins neither.
	if got, applied = scan(true, "tls,Weak TLS,medium,g.test,Old protocol"); got.Updated != 0 || applied[0].FindingID == finding {
		t.Fatalf("%+v %+v", got, applied)
	}
}

func TestLaterScanLeavesReviewedFindingsAlone(t *testing.T) {
	for _, status := range []string{"ready_for_review", "qa_approved", "published", "closed"} {
		t.Run(status, func(t *testing.T) {
			f := newFixture(t)
			org := f.org("Reviewed")
			_, engagementID := f.engagement(org)
			admin := authz.Actor{OrganisationID: org, UserID: f.user(org, "organisation_owner"), Role: "organisation_owner"}
			apply := func(host string) string {
				t.Helper()
				p := f.preview(admin, engagementID, csvBytes("tls,Weak TLS,medium,"+host+",D"), "")
				applied, err := f.svc.applyScannerImport(f.ctx, admin, p.Run.ID, []string{p.Items[0].ID}, true)
				if err != nil {
					t.Fatal(err)
				}
				return applied[0].FindingID
			}
			first := apply("a.test")
			f.exec(`update findings set status = $2::finding_status where id = $1`, first, status)
			if second := apply("b.test"); second == first {
				t.Fatalf("a %s finding gained an asset", status)
			}
		})
	}
}
