package engagements

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
	"time"
)

// testdata/client-policy.json is produced by gen-client-policy.mjs, which
// runs the real TS policy.ts / client-defaults.ts functions.
type clientPolicyFixture struct {
	Apply []struct {
		Definition  map[string]any `json:"definition"`
		Preferences map[string]any `json:"preferences"`
		Changed     bool           `json:"changed"`
		Result      map[string]any `json:"result"`
	} `json:"apply"`
	Retention []struct {
		Policy map[string]any `json:"policy"`
		Until  *string        `json:"until"`
	} `json:"retention"`
	Positive []struct {
		Value any  `json:"value"`
		Days  *int `json:"days"`
	} `json:"positive"`
}

func loadClientPolicyFixture(t *testing.T) clientPolicyFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/client-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var f clientPolicyFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestApplyClientReportPreferencesMatchesTS(t *testing.T) {
	f := loadClientPolicyFixture(t)
	var port ClientDefaultsPort = Port{}
	for i, c := range f.Apply {
		def, _ := json.Marshal(c.Definition)
		out, changed := port.ApplyClientReportPreferences(def, c.Preferences)
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		if changed != c.Changed || !reflect.DeepEqual(got, c.Result) {
			t.Errorf("case %d %v + %v: got changed=%v %v, want changed=%v %v", i, c.Definition, c.Preferences, changed, got, c.Changed, c.Result)
		}
	}
}

func TestRetentionUntilFromPolicyMatchesTS(t *testing.T) {
	f := loadClientPolicyFixture(t)
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range f.Retention {
		got := Port{}.RetentionUntilFromPolicy(c.Policy, from)
		switch {
		case c.Until == nil && got != nil:
			t.Errorf("%v: got %s, want undefined", c.Policy, got)
		case c.Until != nil && (got == nil || got.UTC().Format("2006-01-02T15:04:05.000Z") != *c.Until):
			t.Errorf("%v: got %v, want %s", c.Policy, got, *c.Until)
		}
	}
}

func TestPositiveDaysMatchesTS(t *testing.T) {
	f := loadClientPolicyFixture(t)
	for _, c := range f.Positive {
		value := c.Value
		if value == "Infinity" {
			value = math.Inf(1)
		}
		days, ok := PositiveDays(value)
		if (c.Days == nil) == ok || (ok && days != *c.Days) {
			t.Errorf("%#v: got %d %v, want %v", c.Value, days, ok, c.Days)
		}
	}
}

// ReadClientReportDefaults through the port: the client's JSON columns, and
// the plain "Client was not found" error for unknown/deleted clients.
func TestReadClientReportDefaultsThroughPort(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	client := e.client(org, "Defaults client")
	e.exec(`update clients set report_preferences = '{"pageSize":"LETTER","redactionTerms":"x"}', retention_policy = '{"evidenceDays":30}' where id = $1`, client)
	deleted := e.client(org, "Gone")
	e.exec(`update clients set deleted_at = now() where id = $1`, deleted)
	port, ok := e.deps.Services.EngagementWorkspace().(ClientDefaultsPort)
	if !ok {
		t.Fatal("installed EngagementWorkspace port does not implement ClientDefaultsPort")
	}
	ctx := context.Background()
	err := e.deps.DB.WithTenant(ctx, org, func(ctx context.Context) error {
		prefs, retention, err := port.ReadClientReportDefaults(ctx, client)
		if err != nil {
			return err
		}
		if prefs["pageSize"] != "LETTER" || retention["evidenceDays"] != float64(30) {
			t.Errorf("%v %v", prefs, retention)
		}
		if until := port.RetentionUntilFromPolicy(retention, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); until == nil || !until.Equal(time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("until %v", until)
		}
		for _, id := range []string{deleted, "0197f30f-122c-7000-8000-00000000dead"} {
			if _, _, err := port.ReadClientReportDefaults(ctx, id); err == nil || err.Error() != "Client was not found" {
				t.Errorf("%s: %v", id, err)
			}
		}
		// Empty JSON columns read back as {} (TS `?? {}`).
		e2 := e.client(org, "Bare")
		p2, r2, err := port.ReadClientReportDefaults(ctx, e2)
		if err != nil || p2 == nil || r2 == nil || len(p2) != 0 || len(r2) != 0 {
			t.Errorf("bare: %v %v %v", p2, r2, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
