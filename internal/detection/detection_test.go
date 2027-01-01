package detection

import (
	"encoding/json"
	"reflect"
	"testing"
)

func secs(n int) *int { return &n }

func TestSummariseCountsByHand(t *testing.T) {
	got := Summarise([]Entry{
		{Outcome: "missed", Techniques: []string{"T1048"}},
		{Outcome: "alerted", Techniques: []string{"T1558.003", "T1078"}, TimeToDetectSeconds: secs(600)},
		// The same technique three times on one entry counts once.
		{Outcome: "missed", Techniques: []string{"T1078", " t1078 ", "T1078", ""}},
		{Outcome: "missed", Techniques: []string{"T1078"}, TimeToDetectSeconds: secs(5)},
		{Outcome: "detected", TimeToDetectSeconds: secs(60)},
		{Outcome: "blocked", Techniques: []string{"T1059"}, TimeToDetectSeconds: secs(0)},
		{Outcome: "blocked", Techniques: []string{"T1059"}},
		{Outcome: "not_tested", Techniques: []string{"T1595"}, TimeToDetectSeconds: secs(7)},
		{Outcome: "", Techniques: []string{"T1595"}, TimeToDetectSeconds: secs(9)},
		{Outcome: "", Techniques: nil},
		{Outcome: "seen by somebody", Techniques: []string{"  "}},
	})
	minute := 60.0
	want := Summary{
		Group:         Group{11, Counts{Missed: 3, Detected: 1, Alerted: 1, Blocked: 2, NotTested: 1, NotRecorded: 3}},
		MedianSeconds: &minute, MedianTime: "1 min", TimedEntries: 3, UnusedTimes: 3,
		Techniques: []Technique{
			{"T1078", Group{3, Counts{Missed: 2, Alerted: 1}}},
			{"T1048", Group{1, Counts{Missed: 1}}},
			{"T1059", Group{2, Counts{Blocked: 2}}},
			{"T1558.003", Group{1, Counts{Alerted: 1}}},
			{"T1595", Group{2, Counts{NotTested: 1, NotRecorded: 1}}},
		},
		WithoutTechnique: Group{3, Counts{Detected: 1, NotRecorded: 2}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if got.Outcomes.Noticed() != 4 {
		t.Fatal(got.Outcomes.Noticed())
	}
	total := 0
	for _, outcome := range got.Outcomes.List() {
		total += outcome.Count
	}
	if total != got.Entries {
		t.Fatalf("outcomes add up to %d of %d", total, got.Entries)
	}
}

func TestMedian(t *testing.T) {
	for _, c := range []struct {
		name  string
		times []int
		want  any
		text  string
	}{
		{"none", nil, nil, ""},
		{"zero is a time", []int{0}, 0.0, "0 s"},
		{"one", []int{42}, 42.0, "42 s"},
		{"odd", []int{900, 30, 60}, 60.0, "1 min"},
		{"even averages the middle two", []int{900, 30, 60, 121}, 90.5, "1 min 30.5 s"},
		{"two", []int{1, 2}, 1.5, "1.5 s"},
		{"equal values", []int{5, 5, 5, 9}, 5.0, "5 s"},
		{"long", []int{90061}, 90061.0, "1 d 1 h 1 min 1 s"},
		{"whole hours", []int{7200}, 7200.0, "2 h"},
	} {
		entries := []Entry{{Outcome: "missed"}, {Outcome: "detected"}}
		for _, n := range c.times {
			entries = append(entries, Entry{Outcome: "detected", TimeToDetectSeconds: secs(n)})
		}
		got := Summarise(entries)
		if (got.MedianSeconds == nil) != (c.want == nil) || (c.want != nil && *got.MedianSeconds != c.want) || got.MedianTime != c.text || got.TimedEntries != len(c.times) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func TestEmptyLogHasNoMedianAndNoNullLists(t *testing.T) {
	raw, err := json.Marshal(Summarise(nil))
	if err != nil {
		t.Fatal(err)
	}
	zero := `{"missed":0,"detected":0,"alerted":0,"blocked":0,"notTested":0,"notRecorded":0}`
	if want := `{"entries":0,"outcomes":` + zero + `,"medianSeconds":null,"medianTime":"","timedEntries":0,"unusedTimes":0,"techniques":[],"withoutTechnique":{"entries":0,"outcomes":` + zero + `}}`; string(raw) != want {
		t.Fatal(string(raw))
	}
}

func TestParseTechniques(t *testing.T) {
	for raw, want := range map[string][]string{
		`["T1190","t1190"," T1059 "]`: {"T1190", "T1059"},
		`[]`:                          {}, `null`: {}, ``: {},
		`["T1190.001","T1190"]`: {"T1190.001", "T1190"},
	} {
		if got := ParseTechniques([]byte(raw)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", raw, got)
		}
	}
}
