package findings

import (
	"errors"
	"math"
	"slices"
	"strings"
)

// Ports src/lib/findings/cvss.ts.

// CvssResult mirrors CvssScoreResult.
type CvssResult struct {
	Version string  `json:"version"`
	Score   float64 `json:"score"`
	Vector  string  `json:"vector"`
}

var (
	av31  = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	ac31  = map[string]float64{"L": 0.77, "H": 0.44}
	prU   = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	prC   = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	ui31  = map[string]float64{"N": 0.85, "R": 0.62}
	cia31 = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}

	required31 = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	allowed31  = map[string][]string{
		"AV": {"N", "A", "L", "P"}, "AC": {"L", "H"}, "PR": {"N", "L", "H"}, "UI": {"N", "R"},
		"S": {"U", "C"}, "C": {"H", "L", "N"}, "I": {"H", "L", "N"}, "A": {"H", "L", "N"},
	}
	required40 = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
	allowed40  = map[string][]string{
		"AV": {"N", "A", "L", "P"}, "AC": {"L", "H"}, "AT": {"N", "P"}, "PR": {"N", "L", "H"},
		"UI": {"N", "P", "A"}, "VC": {"H", "L", "N"}, "VI": {"H", "L", "N"}, "VA": {"H", "L", "N"},
		"SC": {"H", "L", "N"}, "SI": {"H", "L", "N"}, "SA": {"H", "L", "N"},
	}
	wAV = map[string]float64{"N": 1, "A": 0.7, "L": 0.5, "P": 0.2}
	wAC = map[string]float64{"L": 1, "H": 0.45}
	wAT = map[string]float64{"N": 1, "P": 0.55}
	wPR = map[string]float64{"N": 1, "L": 0.55, "H": 0.25}
	wUI = map[string]float64{"N": 1, "P": 0.7, "A": 0.45}
	wV  = map[string]float64{"H": 1, "L": 0.45, "N": 0}
	wS  = map[string]float64{"H": 0.55, "L": 0.25, "N": 0}
)

type metricList struct {
	keys   []string // insertion order (Object.keys)
	values map[string]string
}

func parseMetrics(body string) (metricList, error) {
	m := metricList{values: map[string]string{}}
	for _, part := range strings.Split(body, "/") {
		if part == "" {
			continue
		}
		split := strings.Index(part, ":")
		if split <= 0 {
			return m, errors.New("Invalid CVSS metric segment: " + part)
		}
		key, value := part[:split], part[split+1:]
		if key == "" || value == "" {
			return m, errors.New("Invalid CVSS metric segment: " + part)
		}
		if m.values[key] != "" {
			return m, errors.New("Duplicate CVSS metric: " + key)
		}
		m.values[key] = value
		m.keys = append(m.keys, key)
	}
	return m, nil
}

func requireMetrics(m metricList, required []string, allowed map[string][]string) error {
	for _, key := range required {
		value := m.values[key]
		if value == "" {
			return errors.New("Missing required CVSS metric: " + key)
		}
		if !slices.Contains(allowed[key], value) {
			return errors.New("Unknown CVSS metric value: " + key + ":" + value)
		}
	}
	for _, key := range m.keys {
		if _, ok := allowed[key]; !ok {
			return errors.New("Unknown CVSS metric: " + key)
		}
	}
	return nil
}

// roundup: FIRST.org roundup, smallest tenth >= value.
func roundup(value float64) float64 { return math.Ceil(value*10-1e-9) / 10 }

func scoreCvss31(m map[string]string) float64 {
	scopeChanged := m["S"] == "C"
	iss := 1 - (1-cia31[m["C"]])*(1-cia31[m["I"]])*(1-cia31[m["A"]])
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	pr := prU[m["PR"]]
	if scopeChanged {
		pr = prC[m["PR"]]
	}
	exploitability := 8.22 * av31[m["AV"]] * ac31[m["AC"]] * pr * ui31[m["UI"]]
	if impact <= 0 {
		return 0
	}
	if scopeChanged {
		return roundup(math.Min(1.08*(impact+exploitability), 10))
	}
	return roundup(math.Min(impact+exploitability, 10))
}

func scoreCvss40Approx(m map[string]string) float64 {
	exploitability := wAV[m["AV"]] * wAC[m["AC"]] * wAT[m["AT"]] * wPR[m["PR"]] * wUI[m["UI"]]
	vuln := (wV[m["VC"]] + wV[m["VI"]] + wV[m["VA"]]) / 3
	subsequent := (wS[m["SC"]] + wS[m["SI"]] + wS[m["SA"]]) / 3
	raw := 10 * (0.35*exploitability + 0.5*vuln + 0.15*subsequent)
	return jsRound(math.Min(math.Max(raw, 0), 10)*10) / 10
}

// jsRound mirrors Math.round.
func jsRound(v float64) float64 { return math.Floor(v + 0.5) }

// ScoreCvss mirrors scoreCvss.
func ScoreCvss(vector string) (CvssResult, error) {
	trimmed := strings.TrimSpace(vector)
	switch {
	case strings.HasPrefix(trimmed, "CVSS:3.1/"):
		m, err := parseMetrics(trimmed[len("CVSS:3.1/"):])
		if err == nil {
			err = requireMetrics(m, required31, allowed31)
		}
		if err != nil {
			return CvssResult{}, err
		}
		return CvssResult{Version: "3.1", Score: scoreCvss31(m.values), Vector: trimmed}, nil
	case strings.HasPrefix(trimmed, "CVSS:4.0/"):
		m, err := parseMetrics(trimmed[len("CVSS:4.0/"):])
		if err == nil {
			err = requireMetrics(m, required40, allowed40)
		}
		if err != nil {
			return CvssResult{}, err
		}
		return CvssResult{Version: "4.0", Score: scoreCvss40Approx(m.values), Vector: trimmed}, nil
	}
	return CvssResult{}, errors.New("CVSS vector must start with CVSS:3.1/ or CVSS:4.0/")
}
