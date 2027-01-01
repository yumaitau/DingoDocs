package engagements

import (
	"os"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/db"
)

func TestCheckTimes(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// 3 August 2026 is a Monday.
	for _, c := range []struct{ name, rule, start, end, want string }{
		{"inside office hours", "09:00-17:00 AEST", "2026-08-03T09:00:00+10:00", "2026-08-03T10:00:00+10:00", checkWithin},
		{"before they start", "09:00-17:00 AEST", "2026-08-03T08:59:00+10:00", "", checkOutside},
		{"ends after they close", "9am to 5pm AEST", "2026-08-03T16:30:00+10:00", "2026-08-03T17:30:00+10:00", checkOutside},
		{"runs through the night between two days", "Mon-Fri 09:00-17:00 AEST", "2026-08-03T16:00:00+10:00", "2026-08-04T10:00:00+10:00", checkOutside},
		{"on a weekend", "Weekdays 0900-1700 Australia/Sydney", "2026-08-08T10:00:00+10:00", "", checkOutside},
		{"days written after the time", "09:00 – 17:00 Mon–Fri (AEST)", "2026-08-08T10:00:00+10:00", "", checkOutside},
		{"overnight, second day", "Mon-Thu 18:00-06:00 Australia/Sydney", "2026-08-07T05:00:00+10:00", "", checkWithin},
		{"overnight, not started that day", "Mon-Thu 18:00-06:00 Australia/Sydney", "2026-08-07T19:00:00+10:00", "", checkOutside},
		{"summer time in a named zone", "09:00-17:00 Australia/Sydney", "2026-12-01T09:00:00+11:00", "", checkWithin},
		{"AEST stays UTC+10 in summer", "09:00-17:00 AEST", "2026-12-01T09:00:00+11:00", "", checkOutside},
		{"second clause", "Mon-Fri 09:00-17:00 and Sat 10:00-12:00 UTC+10", "2026-08-08T11:00:00+10:00", "", checkWithin},
		{"two touching windows", "09:00-12:00, 12:00-17:00 UTC", "2026-08-03T11:00:00Z", "2026-08-03T13:00:00Z", checkWithin},
		{"any time", "24/7", "2026-08-03T03:00:00Z", "", checkWithin},
		{"around midnight", "20:00-24:00 and 00:00-02:00 UTC", "2026-08-03T23:30:00Z", "2026-08-04T01:00:00Z", checkWithin},
		// Anything not fully understood is not checked.
		{"words only", "Business hours", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"an exception", "Mon-Fri 09:00-17:00 AEST except public holidays", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"no zone", "09:00-17:00", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"unclear half of the day", "9-5 AEST", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"am or pm on one side", "9-5pm AEST", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"unknown zone", "09:00-17:00 BST", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"impossible time", "09:00-25:00 AEST", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"dates", "3-7 August 09:00-17:00 AEST", "2026-08-03T10:00:00+10:00", "", checkNot},
		// Read wrongly once: each of these must never count as within.
		{"offset after a space", "Mon-Fri 09:00-17:00 UTC +10", "2026-08-03T22:00:00+10:00", "", checkNot},
		{"offset in brackets", "Mon-Fri 09:00-17:00 UTC (+10:00)", "2026-08-03T22:00:00+10:00", "", checkNot},
		{"two zones", "09:00-17:00 AEST, AEDT", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"zones before and after", "AEST 09:00-17:00 UTC", "2026-08-03T22:00:00+10:00", "", checkNot},
		{"days after the first of two windows", "08:00-18:00 Mon-Fri, Sat 09:00-12:00 AEST", "2026-08-09T10:00:00+10:00", "", checkNot},
		{"days between two windows", "09:00-17:00 Mon-Fri, 18:00-20:00 AEST", "2026-08-09T10:00:00+10:00", "", checkNot},
		{"the same over two lines", "08:00-18:00 Mon-Fri\nSat 09:00-12:00 AEST", "2026-08-09T10:00:00+10:00", "", checkNot},
		{"a line without days", "Mon-Fri 09:00-17:00 AEST\n18:00-20:00 AEST", "2026-08-03T10:00:00+10:00", "", checkNot},
		{"daily and named days", "Daily (Mon-Fri) 09:00-17:00 AEST", "2026-08-09T10:00:00+10:00", "", checkNot},
		{"named days and every day", "Mon-Fri, every day 09:00-17:00 AEST", "2026-08-09T10:00:00+10:00", "", checkNot},
		{"afternoon written as 5:00", "Mon-Fri 9:00-5:00 AEST", "2026-08-03T22:00:00+10:00", "", checkNot},
		{"afternoon written as 05:00", "Mon-Fri 09:00-05:00 AEST", "2026-08-03T22:00:00+10:00", "", checkNot},
		{"dotted dates", "03.08-07.08, 09:00-17:00 AEST", "2026-12-25T04:00:00+10:00", "", checkNot},
		{"days without a time", "Mon-Fri; 09:00-17:00 AEST", "2026-08-09T10:00:00+10:00", "", checkNot},
		// Still read.
		{"the same zone twice", "Mon-Fri 09:00-17:00 AEST (UTC+10)", "2026-08-03T10:00:00+10:00", "", checkWithin},
		{"zone first", "AEST 09:00-17:00", "2026-08-03T10:00:00+10:00", "", checkWithin},
		{"two windows for the same days", "Mon-Fri 09:00-12:00, 13:00-17:00 AEST", "2026-08-03T14:00:00+10:00", "", checkWithin},
		{"two windows, lunch", "Mon-Fri 09:00-12:00, 13:00-17:00 AEST", "2026-08-03T12:30:00+10:00", "", checkOutside},
		{"one clause per line", "Mon-Fri 09:00-17:00 AEST\nSat 10:00-12:00 AEST", "2026-08-08T13:00:00+10:00", "", checkOutside},
		{"a zone per clause", "Mon 09:00-17:00 AEST; Tue 09:00-17:00 UTC", "2026-08-04T22:00:00+10:00", "", checkWithin},
		{"nothing written", "", "2026-08-03T10:00:00+10:00", "", checkNot},
	} {
		t.Run(c.name, func(t *testing.T) {
			var ended *time.Time
			if c.end != "" {
				v := at(c.end)
				ended = &v
			}
			got, reason := checkTimes(c.rule, at(c.start), ended)
			if got != c.want {
				t.Fatalf("%q => %s (%s), want %s", c.rule, got, reason, c.want)
			}
			if c.rule != "" && !strings.Contains(reason, strings.Join(strings.Fields(c.rule), " ")) {
				t.Fatalf("reason does not show the rule: %s", reason)
			}
		})
	}
}

func TestCheckSource(t *testing.T) {
	for _, c := range []struct {
		name, source string
		listed       []string
		want         string
	}{
		{"exact", " 203.0.113.10 ", []string{"203.0.113.10"}, checkListed},
		{"with a port", "203.0.113.10:4444", []string{"203.0.113.10"}, checkListed},
		{"in a network", "203.0.113.77", []string{"203.0.113.0/24"}, checkListed},
		{"in a range", "203.0.113.15", []string{"203.0.113.10-203.0.113.20"}, checkListed},
		{"in a short range", "203.0.113.15", []string{"203.0.113.10-20"}, checkListed},
		{"IPv6 written differently", "2001:DB8:0::1", []string{"2001:db8::1"}, checkListed},
		{"a listed name", "Redirector-01", []string{"redirector-01", "203.0.113.10"}, checkListed},
		{"another address", "198.51.100.5", []string{"203.0.113.0/24"}, checkUnlist},
		{"another name", "redirector-02", []string{"redirector-01"}, checkUnlist},
		{"a name against addresses", "redirector-02", []string{"203.0.113.10"}, checkNot},
		{"a placeholder network", "203.0.113.5", []string{"203.0.113.x"}, checkNot},
		{"a word for a rule", "203.0.113.5", []string{"VPN"}, checkNot},
		{"an address against a name", "203.0.113.5", []string{"203.0.113.9", "vpn.example.com"}, checkNot},
		{"name and address in one field", "kali01 (203.0.113.5)", []string{"203.0.113.5", "vpn.example.com"}, checkNot},
		{"a single address as a network", "203.0.113.5/32", []string{"203.0.113.5", "vpn.example.com"}, checkListed},
		{"a name against a network and a name", "kali01", []string{"203.0.113.0/24", "vpn.example.com"}, checkNot},
		{"an unreadable rule", "198.51.100.5", []string{"203.0.113.*"}, checkNot},
		{"no source recorded", "", []string{"203.0.113.10"}, checkNot},
		{"nothing listed", "203.0.113.10", nil, checkNot},
	} {
		if got, reason := checkSource(c.listed, c.source); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, reason, c.want)
		}
	}
}

func TestCheckRulesUsesTheVersionInForce(t *testing.T) {
	when := func(day int) db.Time { return db.Time{Time: time.Date(2026, 8, day, 2, 0, 0, 0, time.UTC)} }
	text := func(s string) *string { return &s }
	first, second := when(3), when(10)
	rules := []Rules{
		{Version: 3, SourceIPAddresses: []string{"192.0.2.1"}, PermittedTestTimes: text("24/7")}, // not approved
		{Version: 2, SourceIPAddresses: []string{"198.51.100.5"}, PermittedTestTimes: text("24/7"), ApprovedAt: &second},
		{Version: 1, SourceIPAddresses: []string{"203.0.113.10"}, PermittedTestTimes: text("24/7"), ApprovedAt: &first},
	}
	for _, c := range []struct {
		day, version   int
		source, result string
		later          bool
	}{
		{5, 1, "203.0.113.10", checkWithin, false},
		{5, 1, "198.51.100.5", checkOutside, false},
		{12, 2, "198.51.100.5", checkWithin, false},
		{12, 2, "192.0.2.1", checkOutside, false},
		{1, 1, "203.0.113.10", checkWithin, true},
	} {
		got := checkRules(rules, TimelineEvent{OccurredAt: when(c.day), SourceHost: text(c.source)})
		if got.Result != c.result || *got.RulesVersion != c.version || got.ApprovedLater != c.later {
			t.Errorf("day %d from %s => %+v", c.day, c.source, got)
		}
	}
	if got := checkRules(rules[:1], TimelineEvent{OccurredAt: when(5), SourceHost: text("192.0.2.1")}); got.Result != checkNot || got.RulesVersion != nil {
		t.Errorf("unapproved rules were used: %+v", got)
	}
}

func TestRulesApprovedDuringAnActivity(t *testing.T) {
	when := func(hour int) db.Time { return db.Time{Time: time.Date(2026, 8, 3, hour, 0, 0, 0, time.UTC)} }
	text := func(s string) *string { return &s }
	first, second, end := when(0), when(5), when(8)
	event := TimelineEvent{OccurredAt: when(2), EndedAt: &end, SourceHost: text("203.0.113.10")}
	rules := []Rules{
		{Version: 2, SourceIPAddresses: []string{"198.51.100.5"}, PermittedTestTimes: text("24/7"), ApprovedAt: &second},
		{Version: 1, SourceIPAddresses: []string{"203.0.113.10"}, PermittedTestTimes: text("24/7"), ApprovedAt: &first},
	}
	if got := checkRules(rules, event); got.Result != checkNot || got.Source != checkNot || got.Time != checkWithin || !strings.Contains(got.SourceReason, "Version 2 was approved during") {
		t.Fatalf("%+v", got)
	}
	rules[0].SourceIPAddresses = []string{"203.0.113.0/24"}
	if got := checkRules(rules, event); got.Result != checkWithin {
		t.Fatalf("%+v", got)
	}
}

// Every example in the user guide's table has to be readable.
func TestGuideExamplesOfPermittedTimesAreRead(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/user-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, found := strings.Cut(string(raw), "| Permitted times")
	if !found {
		t.Fatal("the table of permitted times is missing")
	}
	examples := 0
	for _, line := range strings.Split(table, "\n")[2:] {
		if !strings.HasPrefix(line, "| `") {
			break
		}
		example := strings.Split(line, "`")[1]
		if _, problem := parseTestTimes(example); problem != "" {
			t.Errorf("%s: %s", example, problem)
		}
		examples++
	}
	if examples < 4 {
		t.Fatalf("only %d examples found", examples)
	}
}
