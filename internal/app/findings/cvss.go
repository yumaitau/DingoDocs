package findings

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// CvssResult is the score of a CVSS vector with all metrics it names.
type CvssResult struct {
	Version string  `json:"version"`
	Score   float64 `json:"score"`
	Rating  string  `json:"rating"`
	Vector  string  `json:"vector"`
}

// cvssMetric is one metric of a version of the standard, in its official order.
type cvssMetric struct {
	name     string
	values   string // separated by spaces
	required bool
}

type cvssPart struct{ metric, value string }

var (
	cvss31Metrics = []cvssMetric{
		{"AV", "N A L P", true}, {"AC", "L H", true}, {"PR", "N L H", true}, {"UI", "N R", true},
		{"S", "U C", true}, {"C", "H L N", true}, {"I", "H L N", true}, {"A", "H L N", true},
		{"E", "X U P F H", false}, {"RL", "X O T W U", false}, {"RC", "X U R C", false},
		{"CR", "X L M H", false}, {"IR", "X L M H", false}, {"AR", "X L M H", false},
		{"MAV", "X N A L P", false}, {"MAC", "X L H", false}, {"MPR", "X N L H", false}, {"MUI", "X N R", false},
		{"MS", "X U C", false}, {"MC", "X N L H", false}, {"MI", "X N L H", false}, {"MA", "X N L H", false},
	}
	cvss40Metrics = []cvssMetric{
		{"AV", "N A L P", true}, {"AC", "L H", true}, {"AT", "N P", true}, {"PR", "N L H", true}, {"UI", "N P A", true},
		{"VC", "H L N", true}, {"VI", "H L N", true}, {"VA", "H L N", true},
		{"SC", "H L N", true}, {"SI", "H L N", true}, {"SA", "H L N", true},
		{"E", "X A P U", false},
		{"CR", "X H M L", false}, {"IR", "X H M L", false}, {"AR", "X H M L", false},
		{"MAV", "X N A L P", false}, {"MAC", "X L H", false}, {"MAT", "X N P", false}, {"MPR", "X N L H", false}, {"MUI", "X N P A", false},
		{"MVC", "X H L N", false}, {"MVI", "X H L N", false}, {"MVA", "X H L N", false},
		{"MSC", "X H L N", false}, {"MSI", "X S H L N", false}, {"MSA", "X S H L N", false},
		// Supplemental metrics describe the weakness and don't change the score.
		{"S", "X N P", false}, {"AU", "X N Y", false}, {"R", "X A U I", false}, {"V", "X D C", false},
		{"RE", "X L M H", false}, {"U", "X Clear Green Amber Red", false},
	}
)

// cvssParts splits a vector without its prefix. It expects valid parts.
func cvssParts(vector string) []cvssPart {
	parts := strings.Split(vector, "/")
	out := make([]cvssPart, len(parts))
	for i, part := range parts {
		out[i].metric, out[i].value, _ = strings.Cut(part, ":")
	}
	return out
}

// parseCvss checks the part of a vector after its prefix against the metrics of
// its version. Version 4.0 prescribes the order, version 3.1 only prefers one.
func parseCvss(prefix, body string, metrics []cvssMetric, ordered bool) (map[string]string, error) {
	position := make(map[string]int, len(metrics))
	for i, metric := range metrics {
		position[metric.name] = i
	}
	values := map[string]string{}
	last, sorted := -1, true
	for _, part := range strings.Split(body, "/") {
		name, value, found := strings.Cut(part, ":")
		if !found || name == "" || value == "" {
			return nil, fmt.Errorf("Invalid CVSS metric segment: %q. Each part needs a metric and a value, for example AV:N, with one / in between", part)
		}
		i, known := position[name]
		if !known {
			return nil, fmt.Errorf("Unknown CVSS metric: %s is not part of %s", name, prefix)
		}
		if !slices.Contains(strings.Fields(metrics[i].values), value) {
			return nil, fmt.Errorf("Unknown CVSS metric value: %s:%s. Allowed for %s: %s", name, value, name, strings.ReplaceAll(metrics[i].values, " ", ", "))
		}
		if _, twice := values[name]; twice {
			return nil, fmt.Errorf("Duplicate CVSS metric: %s", name)
		}
		values[name] = value
		sorted = sorted && i > last
		last = i
	}
	var inOrder []string
	for _, metric := range metrics {
		value, given := values[metric.name]
		if !given && metric.required {
			return nil, fmt.Errorf("Missing required CVSS metric: %s", metric.name)
		}
		if given {
			inOrder = append(inOrder, metric.name+":"+value)
		}
	}
	if ordered && !sorted {
		return nil, fmt.Errorf("The metrics of a CVSS 4.0 vector have a fixed order. Use %s/%s", prefix, strings.Join(inOrder, "/"))
	}
	return values, nil
}

var (
	cvss31AV  = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	cvss31AC  = map[string]float64{"L": 0.77, "H": 0.44}
	cvss31PR  = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvss31PRC = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5} // scope changed
	cvss31UI  = map[string]float64{"N": 0.85, "R": 0.62}
	cvss31CIA = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	cvss31E   = map[string]float64{"": 1, "X": 1, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1}
	cvss31RL  = map[string]float64{"": 1, "X": 1, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1}
	cvss31RC  = map[string]float64{"": 1, "X": 1, "U": 0.92, "R": 0.96, "C": 1}
	cvss31Req = map[string]float64{"": 1, "X": 1, "L": 0.5, "M": 1, "H": 1.5}
)

// roundup31 is the Roundup function of the CVSS v3.1 specification, appendix A.
func roundup31(value float64) float64 {
	n := int(math.Floor(value*100_000 + 0.5))
	if n%10_000 == 0 {
		return float64(n) / 100_000
	}
	return float64(n/10_000+1) / 10
}

// scoreCvss31 follows section 7 of the CVSS v3.1 specification. The score is
// the environmental one if the vector has environmental metrics, otherwise the
// temporal one, which equals the base score when nothing temporal is defined.
func scoreCvss31(m map[string]string) float64 {
	temporal := cvss31E[m["E"]] * cvss31RL[m["RL"]] * cvss31RC[m["RC"]]
	environmental := false
	for _, metric := range []string{"CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"} {
		if value := m[metric]; value != "" && value != "X" {
			environmental = true
		}
	}
	v := func(metric string) string {
		if modified := m["M"+metric]; modified != "" && modified != "X" {
			return modified
		}
		return m[metric]
	}
	changed := v("S") == "C"
	impacts := (1 - cvss31CIA[v("C")]*cvss31Req[m["CR"]]) * (1 - cvss31CIA[v("I")]*cvss31Req[m["IR"]]) * (1 - cvss31CIA[v("A")]*cvss31Req[m["AR"]])
	iss := 1 - impacts
	var impact float64
	switch {
	case environmental && changed:
		iss = math.Min(iss, 0.915)
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss*0.9731-0.02, 13)
	case environmental:
		impact = 6.42 * math.Min(iss, 0.915)
	case changed:
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	default:
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}
	pr := cvss31PR[v("PR")]
	factor := 1.0
	if changed {
		pr, factor = cvss31PRC[v("PR")], 1.08
	}
	exploitability := 8.22 * cvss31AV[v("AV")] * cvss31AC[v("AC")] * pr * cvss31UI[v("UI")]
	return roundup31(roundup31(math.Min(factor*(impact+exploitability), 10)) * temporal)
}

// jsRound rounds halves up, as Math.round does.
func jsRound(v float64) float64 { return math.Floor(v + 0.5) }

// CvssRating is the qualitative rating of a score, the same in both versions.
func CvssRating(score float64) string {
	switch {
	case score <= 0:
		return "None"
	case score < 4:
		return "Low"
	case score < 7:
		return "Medium"
	case score < 9:
		return "High"
	}
	return "Critical"
}

// ScoreCvss checks a CVSS v3.1 or v4.0 vector and calculates its score.
func ScoreCvss(vector string) (CvssResult, error) {
	vector = strings.TrimSpace(vector)
	var out CvssResult
	if body, ok := strings.CutPrefix(vector, "CVSS:3.1/"); ok {
		values, err := parseCvss("CVSS:3.1", body, cvss31Metrics, false)
		if err != nil {
			return out, err
		}
		out = CvssResult{Version: "3.1", Score: scoreCvss31(values), Vector: vector}
	} else if body, ok := strings.CutPrefix(vector, "CVSS:4.0/"); ok {
		values, err := parseCvss("CVSS:4.0", body, cvss40Metrics, true)
		if err != nil {
			return out, err
		}
		out = CvssResult{Version: "4.0", Score: scoreCvss40(values), Vector: vector}
	} else {
		return out, errors.New("CVSS vector must start with CVSS:3.1/ or CVSS:4.0/")
	}
	out.Rating = CvssRating(out.Score)
	return out, nil
}
