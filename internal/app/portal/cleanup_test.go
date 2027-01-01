package portal

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPortalShowsOnlyReleasedCleanupItems(t *testing.T) {
	f := setup(t)
	f.exec(`insert into cleanup_items (organisation_id, engagement_id, kind, host, description, placed_at) values
($1, $2, 'file', 'released-host', 'Web shell', now()), ($1, $2, 'account', 'internal-host', 'Staff only', now())`, f.ids["orgA"], f.ids["engagementA"])
	if got := f.mustPortal(f.client, f.ids["engagementA"]); got.Cleanup == nil || len(got.Cleanup) != 0 {
		t.Fatalf("the client sees items nobody released: %+v", got.Cleanup)
	}
	f.exec(`update cleanup_items set client_visible = true, status = 'removed', removed_by = 'Client IT' where organisation_id = $1 and host = 'released-host'`, f.ids["orgA"])
	page := f.mustPortal(f.client, f.ids["engagementA"])
	if len(page.Cleanup) != 1 || page.Cleanup[0].Host != "released-host" || *page.Cleanup[0].RemovedBy != "Client IT" {
		t.Fatalf("%+v", page.Cleanup)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "internal-host") || strings.Contains(string(raw), "Staff only") {
		t.Fatal(string(raw))
	}
}
