// Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause
//
// The tables and the steps of the calculation follow the reference calculator
// for CVSS v4.0, https://github.com/FIRSTdotorg/cvss-v4-calculator. Its licence
// is in the NOTICE file.

package findings

import "math"

// cvss40Scores holds the score of the most severe vector of each of the 270
// groups that the standard calls macrovectors.
var cvss40Scores = map[string]float64{
	"000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
	"000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
	"000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
	"001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
	"001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
	"001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
	"002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
	"002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
	"010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9,
	"010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
	"010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
	"011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8,
	"011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4, "011201": 7, "011210": 7.1,
	"011211": 5.2, "011220": 5, "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2,
	"012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
	"100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
	"100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
	"100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
	"101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
	"101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
	"101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
	"102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
	"102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8,
	"110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5,
	"110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
	"110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8, "111010": 7.6,
	"111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
	"111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
	"111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3,
	"112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
	"200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
	"200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
	"200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
	"201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
	"201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
	"201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
	"202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
	"202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
	"210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
	"210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
	"210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
	"211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
	"211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
	"211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
	"212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

// cvss40Highest lists the most severe vectors of each level of an equivalence
// class. Classes 3 and 6 depend on each other and share a table.
var (
	cvss40Highest1 = [3][]string{
		{"AV:N/PR:N/UI:N"},
		{"AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"},
		{"AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"},
	}
	cvss40Highest2     = [2][]string{{"AC:L/AT:N"}, {"AC:H/AT:N", "AC:L/AT:P"}}
	cvss40Highest3And6 = [3][2][]string{
		{{"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H"}, {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"}},
		{{"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"}, {"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M"}},
		{nil, {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H"}},
	}
	cvss40Highest4 = [3][]string{{"SC:H/SI:S/SA:S"}, {"SC:H/SI:H/SA:H"}, {"SC:L/SI:L/SA:L"}}

	// How many steps a level of a class is deep.
	cvss40Depth1     = [3]float64{1, 4, 5}
	cvss40Depth2     = [2]float64{1, 2}
	cvss40Depth3And6 = [3][2]float64{{7, 6}, {8, 8}, {0, 10}}
	cvss40Depth4     = [3]float64{6, 5, 4}

	// cvss40Levels orders the values of a metric by severity.
	cvss40Levels = map[string]map[string]float64{
		"AV": {"N": 0, "A": 0.1, "L": 0.2, "P": 0.3}, "PR": {"N": 0, "L": 0.1, "H": 0.2}, "UI": {"N": 0, "P": 0.1, "A": 0.2},
		"AC": {"L": 0, "H": 0.1}, "AT": {"N": 0, "P": 0.1},
		"VC": {"H": 0, "L": 0.1, "N": 0.2}, "VI": {"H": 0, "L": 0.1, "N": 0.2}, "VA": {"H": 0, "L": 0.1, "N": 0.2},
		"SC": {"H": 0.1, "L": 0.2, "N": 0.3}, "SI": {"S": 0, "H": 0.1, "L": 0.2, "N": 0.3}, "SA": {"S": 0, "H": 0.1, "L": 0.2, "N": 0.3},
		"CR": {"H": 0, "M": 0.1, "L": 0.2}, "IR": {"H": 0, "M": 0.1, "L": 0.2}, "AR": {"H": 0, "M": 0.1, "L": 0.2},
	}
)

// cvss40Effective is the value that counts: a modified metric replaces the base
// metric, and an undefined threat or requirement counts as the worst case.
func cvss40Effective(m map[string]string, metric string) string {
	value := m[metric]
	switch metric {
	case "E":
		if value == "" || value == "X" {
			return "A"
		}
		return value
	case "CR", "IR", "AR":
		if value == "" || value == "X" {
			return "H"
		}
		return value
	}
	if modified := m["M"+metric]; modified != "" && modified != "X" {
		return modified
	}
	return value
}

// scoreCvss40 calculates the score of a valid CVSS v4.0 vector.
//
// The order of the floating point steps is the reference calculator's, so that
// rounding gives the same result. Products are assigned before they are added,
// which keeps the compiler from fusing both into one differently rounded step.
func scoreCvss40(m map[string]string) float64 {
	v := func(metric string) string { return cvss40Effective(m, metric) }
	if v("VC") == "N" && v("VI") == "N" && v("VA") == "N" && v("SC") == "N" && v("SI") == "N" && v("SA") == "N" {
		return 0
	}

	// 1. The macrovector.
	var eq1, eq2, eq3, eq4, eq5, eq6 int
	switch none := [3]bool{v("AV") == "N", v("PR") == "N", v("UI") == "N"}; {
	case none == [3]bool{true, true, true}:
	case none != [3]bool{} && v("AV") != "P":
		eq1 = 1
	default:
		eq1 = 2
	}
	if v("AC") != "L" || v("AT") != "N" {
		eq2 = 1
	}
	switch {
	case v("VC") == "H" && v("VI") == "H":
	case v("VC") == "H" || v("VI") == "H" || v("VA") == "H":
		eq3 = 1
	default:
		eq3 = 2
	}
	switch {
	case v("SI") == "S" || v("SA") == "S":
	case v("SC") == "H" || v("SI") == "H" || v("SA") == "H":
		eq4 = 1
	default:
		eq4 = 2
	}
	switch v("E") {
	case "P":
		eq5 = 1
	case "U":
		eq5 = 2
	}
	if !(v("CR") == "H" && v("VC") == "H" || v("IR") == "H" && v("VI") == "H" || v("AR") == "H" && v("VA") == "H") {
		eq6 = 1
	}
	lookup := func(levels ...int) (float64, bool) {
		key := make([]byte, len(levels))
		for i, level := range levels {
			key[i] = byte('0' + level)
		}
		score, ok := cvss40Scores[string(key)]
		return score, ok
	}
	value, _ := lookup(eq1, eq2, eq3, eq4, eq5, eq6)

	// 2. The next less severe macrovector of each class, where there is one.
	lower1, has1 := lookup(eq1+1, eq2, eq3, eq4, eq5, eq6)
	lower2, has2 := lookup(eq1, eq2+1, eq3, eq4, eq5, eq6)
	lower4, has4 := lookup(eq1, eq2, eq3, eq4+1, eq5, eq6)
	_, has5 := lookup(eq1, eq2, eq3, eq4, eq5+1, eq6)
	var lower3 float64
	var has3 bool
	switch {
	case eq3 == 0 && eq6 == 0:
		// Two ways lead down; the one with the higher score counts.
		left, _ := lookup(eq1, eq2, eq3, eq4, eq5, eq6+1)
		right, _ := lookup(eq1, eq2, eq3+1, eq4, eq5, eq6)
		lower3, has3 = math.Max(left, right), true
	case eq3 == 1 && eq6 == 0:
		lower3, has3 = lookup(eq1, eq2, eq3, eq4, eq5, eq6+1)
	default:
		lower3, has3 = lookup(eq1, eq2, eq3+1, eq4, eq5, eq6)
	}

	// 3. How far the vector is from the most severe one of each class.
	distance1 := cvss40Distance(v, cvss40Highest1[eq1])
	distance2 := cvss40Distance(v, cvss40Highest2[eq2])
	distance3 := cvss40Distance(v, cvss40Highest3And6[eq3][eq6])
	distance4 := cvss40Distance(v, cvss40Highest4[eq4])

	// 4. The mean of the proportional distances lowers the score.
	const step = 0.1
	var sum float64
	classes := 0
	lowerBy := func(lower, distance, depth float64) {
		classes++
		available := value - lower
		deep := depth * step
		share := distance / deep
		part := available * share
		sum += part
	}
	if has1 {
		lowerBy(lower1, distance1, cvss40Depth1[eq1])
	}
	if has2 {
		lowerBy(lower2, distance2, cvss40Depth2[eq2])
	}
	if has3 {
		lowerBy(lower3, distance3, cvss40Depth3And6[eq3][eq6])
	}
	if has4 {
		lowerBy(lower4, distance4, cvss40Depth4[eq4])
	}
	if has5 {
		classes++ // Threat has one value for each level, so its distance is 0.
	}
	if classes > 0 {
		mean := sum / float64(classes)
		value -= mean
	}
	tenths := math.Min(math.Max(value, 0), 10) * 10
	return jsRound(tenths) / 10
}

// cvss40Distance adds up the steps from the first of the most severe vectors
// that is at least as severe in every metric.
func cvss40Distance(v func(string) string, highest []string) float64 {
	var sum float64
	for _, vector := range highest {
		sum = 0
		reached := true
		for _, part := range cvssParts(vector) {
			levels := cvss40Levels[part.metric]
			step := levels[v(part.metric)] - levels[part.value]
			if step < 0 {
				reached = false
			}
			sum += step
		}
		if reached {
			break
		}
	}
	return sum
}
