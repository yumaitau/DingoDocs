// Package detection counts operation log entries by what the defenders noticed.
// The engagement workspace and the report section both use it, so their figures
// follow the same rules.
package detection

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Entry is what the figures need to know about one operation log entry.
type Entry struct {
	ID         string   `json:"id"`
	Techniques []string `json:"techniques"`
	// Outcome is empty when nobody recorded one.
	Outcome             string `json:"outcome"`
	TimeToDetectSeconds *int   `json:"timeToDetectSeconds"`
}

// Counts keeps "not tested" and "not recorded" apart from each other and from
// every result.
type Counts struct {
	Missed      int `json:"missed"`
	Detected    int `json:"detected"`
	Alerted     int `json:"alerted"`
	Blocked     int `json:"blocked"`
	NotTested   int `json:"notTested"`
	NotRecorded int `json:"notRecorded"`
}

// Group is a set of entries and their outcomes.
type Group struct {
	Entries  int    `json:"entries"`
	Outcomes Counts `json:"outcomes"`
}

// Technique is the group of entries that name one ATT&CK technique.
type Technique struct {
	ID string `json:"id"`
	Group
}

// Summary holds the figures of one log.
type Summary struct {
	Group
	// MedianSeconds is nil when no entry has a usable time. Times count only
	// for entries recorded as detected, alerted or blocked.
	MedianSeconds *float64 `json:"medianSeconds"`
	MedianTime    string   `json:"medianTime"`
	TimedEntries  int      `json:"timedEntries"`
	// UnusedTimes are times on entries with any other outcome.
	UnusedTimes int `json:"unusedTimes"`
	// Techniques come with the most missed entries first. An entry with
	// several techniques counts under each of them.
	Techniques       []Technique `json:"techniques"`
	WithoutTechnique Group       `json:"withoutTechnique"`
}

// add counts an outcome. Anything unknown is not recorded, never a result.
func (g *Group) add(outcome string) {
	g.Entries++
	switch outcome {
	case "missed":
		g.Outcomes.Missed++
	case "detected":
		g.Outcomes.Detected++
	case "alerted":
		g.Outcomes.Alerted++
	case "blocked":
		g.Outcomes.Blocked++
	case "not_tested":
		g.Outcomes.NotTested++
	default:
		g.Outcomes.NotRecorded++
	}
}

// Noticed is the number of entries recorded as detected, alerted or blocked.
func (c Counts) Noticed() int { return c.Detected + c.Alerted + c.Blocked }

// Outcome is one count with its label.
type Outcome struct {
	Label string
	Count int
}

// List returns every outcome in reading order, missed first.
func (c Counts) List() []Outcome {
	return []Outcome{{"Missed", c.Missed}, {"Detected", c.Detected}, {"Alerted", c.Alerted},
		{"Blocked", c.Blocked}, {"Not tested", c.NotTested}, {"Not recorded", c.NotRecorded}}
}

var techniqueID = regexp.MustCompile(`(?i)^t\d{4}(\.\d{3})?$`)

// Normalise trims technique names and drops empty and repeated ones.
func Normalise(techniques []string) []string {
	out := []string{}
	for _, name := range techniques {
		name = strings.TrimSpace(name)
		if techniqueID.MatchString(name) {
			name = strings.ToUpper(name)
		}
		if name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// ParseTechniques reads the stored list of an entry.
func ParseTechniques(raw []byte) []string {
	var names []string
	_ = json.Unmarshal(raw, &names)
	return Normalise(names)
}

// Summarise counts the entries.
func Summarise(entries []Entry) Summary {
	out := Summary{Techniques: []Technique{}}
	index := map[string]int{}
	var times []int
	for _, e := range entries {
		out.add(e.Outcome)
		if e.TimeToDetectSeconds != nil {
			switch e.Outcome {
			case "detected", "alerted", "blocked":
				times = append(times, *e.TimeToDetectSeconds)
			default:
				out.UnusedTimes++
			}
		}
		techniques := Normalise(e.Techniques)
		if len(techniques) == 0 {
			out.WithoutTechnique.add(e.Outcome)
		}
		for _, id := range techniques {
			i, ok := index[id]
			if !ok {
				i = len(out.Techniques)
				index[id] = i
				out.Techniques = append(out.Techniques, Technique{ID: id})
			}
			out.Techniques[i].add(e.Outcome)
		}
	}
	slices.SortFunc(out.Techniques, func(a, b Technique) int {
		if a.Outcomes.Missed != b.Outcomes.Missed {
			return b.Outcomes.Missed - a.Outcomes.Missed
		}
		return strings.Compare(a.ID, b.ID)
	})
	out.TimedEntries = len(times)
	if n := len(times); n > 0 {
		slices.Sort(times)
		median := float64(times[n/2])
		if n%2 == 0 {
			median = float64(times[n/2-1]+times[n/2]) / 2
		}
		out.MedianSeconds = &median
		out.MedianTime = duration(median)
	}
	return out
}

// duration words a number of seconds exactly, such as "1 h 2 min 30.5 s".
func duration(seconds float64) string {
	whole := int(seconds)
	var parts []string
	for _, unit := range []struct {
		size int
		name string
	}{{86400, "d"}, {3600, "h"}, {60, "min"}} {
		if n := whole / unit.size; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+unit.name)
			whole %= unit.size
			seconds -= float64(n * unit.size)
		}
	}
	if seconds > 0 || len(parts) == 0 {
		parts = append(parts, strconv.FormatFloat(seconds, 'f', -1, 64)+" s")
	}
	return strings.Join(parts, " ")
}
