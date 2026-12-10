package importsexchange

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"dingodocs/internal/authz"
)

// TestRowJSONMatchesDrizzle compares rowJSON output with JSON.stringify of
// real Drizzle selects (tools/drizzle-rows.mts). It needs node_modules and
// runs only when DRIZZLE_PARITY=1.
func TestRowJSONMatchesDrizzle(t *testing.T) {
	if os.Getenv("DRIZZLE_PARITY") != "1" {
		t.Skip("DRIZZLE_PARITY is not set")
	}
	f := newFixture(t)
	org := f.org("Parity")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	f.exec(`update organisations set security_policy = '{"sso":{"clientId":"x"}}' where id = $1`, org)
	f.exec(`update engagements set start_date = '2026-02-03', tags = '{a,b}', retain_until = '2026-05-06T07:08:09.123456Z' where id = $1`, engagementID)
	f.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, cvss_score, epss_score) values ($1, $2, 'P-1', 'Parity "quoted" é', 'high', 9.0, '0.5')`, org, engagementID)
	p := f.preview(admin, engagementID, []byte("id,title,severity,host,cvss\n1,One,high,a.test,7.25\n2,Two,low,,"), "")
	if _, err := f.svc.ApplyScannerImport(f.ctx, admin, p.Run.ID, []string{p.Items[0].ID}); err != nil {
		t.Fatal(err)
	}

	root, _ := filepath.Abs("../../..")
	cmd := exec.Command(filepath.Join(root, "node_modules/.bin/tsx"), "internal/app/importsexchange/tools/drizzle-rows.mts", org)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "DATABASE_URL="+os.Getenv("TEST_DATABASE_URL"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("tsx: %v %s", err, stderr.String())
	}
	var want map[string][]json.RawMessage
	if err := json.Unmarshal(out, &want); err != nil {
		t.Fatal(err)
	}
	where := map[string]string{"organisations": "t.id = $1"}
	for table, rows := range want {
		cond := where[table]
		if cond == "" {
			cond = "t.organisation_id = $1"
		}
		var got []*json.RawMessage
		err := f.deps.DB.WithTenant(context.Background(), org, func(ctx context.Context) error {
			objects, err := f.svc.selectRows(ctx, table, "", cond+" order by t.ctid", []any{org})
			for _, o := range objects {
				raw := json.RawMessage(scannerStringify(o))
				got = append(got, &raw)
			}
			return err
		})
		if err != nil {
			t.Fatal(table, err)
		}
		if len(got) != len(rows) {
			t.Fatalf("%s: %d rows, want %d", table, len(got), len(rows))
		}
		wantByID := map[string]string{}
		for _, r := range rows {
			var id struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(r, &id)
			wantByID[id.ID] = string(r)
		}
		for _, g := range got {
			var id struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(*g, &id)
			if string(*g) != wantByID[id.ID] {
				t.Errorf("%s row %s:\n got %s\nwant %s", table, id.ID, *g, wantByID[id.ID])
			}
		}
	}
}
