package importsexchange

import (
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
