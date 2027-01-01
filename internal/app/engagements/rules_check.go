package engagements

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Compares operation log entries with the approved rules of engagement. An
// entry that cannot be compared is "not_checked" with the reason, never
// reported as being within the rules.

const (
	checkNot     = "not_checked"
	checkListed  = "listed"
	checkUnlist  = "unlisted"
	checkWithin  = "within"
	checkOutside = "outside"
)

// RulesCheck is the comparison of one entry with the rules in force.
type RulesCheck struct {
	// Result is outside, not_checked or within, taking both checks together.
	Result       string `json:"result"`
	RulesVersion *int   `json:"rulesVersion"`
	// ApprovedLater: no version had been approved yet, so the first one that
	// was approved afterwards is used.
	ApprovedLater bool   `json:"approvedLater"`
	Source        string `json:"source"`
	SourceReason  string `json:"sourceReason"`
	Time          string `json:"time"`
	TimeReason    string `json:"timeReason"`
}

// checkRules picks the version that was approved when the activity happened.
// Rules approved only afterwards are still compared, and marked.
func checkRules(rules []Rules, e TimelineEvent) RulesCheck {
	var inForce, first *Rules
	for i := range rules {
		r := &rules[i]
		if r.ApprovedAt == nil {
			continue
		}
		if first == nil || r.ApprovedAt.Time.Before(first.ApprovedAt.Time) {
			first = r
		}
		if !r.ApprovedAt.Time.After(e.OccurredAt.Time) && (inForce == nil || r.ApprovedAt.Time.After(inForce.ApprovedAt.Time) ||
			(r.ApprovedAt.Time.Equal(inForce.ApprovedAt.Time) && r.Version > inForce.Version)) {
			inForce = r
		}
	}
	if first == nil {
		const none = "No approved rules of engagement."
		return RulesCheck{Result: checkNot, Source: checkNot, SourceReason: none, Time: checkNot, TimeReason: none}
	}
	later := inForce == nil
	if later {
		inForce = first
	}
	out := RulesCheck{RulesVersion: &inForce.Version, ApprovedLater: later}
	out.Source, out.SourceReason = checkSource(inForce.SourceIPAddresses, deref(e.SourceHost))
	var ended *time.Time
	if e.EndedAt != nil {
		ended = &e.EndedAt.Time
	}
	out.Time, out.TimeReason = checkTimes(deref(inForce.PermittedTestTimes), e.OccurredAt.Time, ended)
	// Rules that changed while the activity ran: a good result counts only if
	// it is the same under both versions.
	for i := range rules {
		r := &rules[i]
		if later || ended == nil || r.ApprovedAt == nil || !r.ApprovedAt.Time.After(e.OccurredAt.Time) || r.ApprovedAt.Time.After(*ended) {
			continue
		}
		note := fmt.Sprintf(" Version %d was approved during this activity and gives a different result.", r.Version)
		if source, _ := checkSource(r.SourceIPAddresses, deref(e.SourceHost)); source != out.Source && out.Source == checkListed {
			out.Source, out.SourceReason = checkNot, out.SourceReason+note
		}
		if t, _ := checkTimes(deref(r.PermittedTestTimes), e.OccurredAt.Time, ended); t != out.Time && out.Time == checkWithin {
			out.Time, out.TimeReason = checkNot, out.TimeReason+note
		}
	}
	switch {
	case out.Source == checkUnlist || out.Time == checkOutside:
		out.Result = checkOutside
	case out.Source == checkNot || out.Time == checkNot:
		out.Result = checkNot
	default:
		out.Result = checkWithin
	}
	return out
}

// ---- source addresses ------------------------------------------------------

var (
	hostName       = regexp.MustCompile(`^[a-z0-9_]([a-z0-9._-]*[a-z0-9_])?$`)
	numericHost    = regexp.MustCompile(`^[0-9./:-]+$`)
	startsLikeIPv4 = regexp.MustCompile(`^\d+\.\d+(\.|$)`)
	shortRange     = regexp.MustCompile(`^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$`)
)

type addrRange struct{ from, to netip.Addr }

func (r addrRange) contains(a netip.Addr) bool {
	return a.BitLen() == r.from.BitLen() && r.from.Compare(a) <= 0 && a.Compare(r.to) <= 0
}

func parseAddr(s string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

func parseAddrRange(s string) (addrRange, bool) {
	if a, ok := parseAddr(s); ok {
		return addrRange{a, a}, true
	}
	if m := shortRange.FindStringSubmatch(s); m != nil {
		s = m[1] + m[2] + "-" + m[1] + m[3]
	}
	if from, to, ok := strings.Cut(s, "-"); ok {
		a, okA := parseAddr(strings.TrimSpace(from))
		b, okB := parseAddr(strings.TrimSpace(to))
		if okA && okB && a.BitLen() == b.BitLen() && a.Compare(b) <= 0 {
			return addrRange{a, b}, true
		}
	}
	return addrRange{}, false
}

func checkSource(listed []string, source string) (string, string) {
	source = strings.ToLower(strings.TrimSpace(source))
	var items []string
	for _, item := range listed {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return checkNot, "The rules list no source addresses."
	}
	all := strings.Join(items, ", ")
	if source == "" {
		return checkNot, "No source host is recorded. Listed: " + all + "."
	}
	for _, item := range items {
		if strings.ToLower(item) == source {
			return checkListed, "Matches " + item + "."
		}
	}
	addr, isAddr := parseAddr(source)
	if prefix, err := netip.ParsePrefix(source); err == nil && prefix.IsSingleIP() {
		addr, isAddr = prefix.Addr().Unmap(), true
	}
	if !isAddr && !isHostName(source) {
		return checkNot, "The recorded source could not be read as an address or a host name. Listed: " + all + "."
	}
	var unreadable []string
	names, addresses := false, false
	for _, item := range items {
		low := strings.ToLower(item)
		if prefix, err := netip.ParsePrefix(low); err == nil {
			addresses = true
			if isAddr && prefix.Contains(addr) {
				return checkListed, "Within " + item + "."
			}
		} else if r, ok := parseAddrRange(low); ok {
			addresses = true
			if isAddr && r.contains(addr) {
				return checkListed, "Matches " + item + "."
			}
		} else if isHostName(low) {
			names = true
		} else {
			unreadable = append(unreadable, item)
		}
	}
	switch {
	case len(unreadable) > 0:
		return checkNot, "Could not read this listed source: " + strings.Join(unreadable, ", ") + "."
	case isAddr && names:
		return checkNot, "The rules also list names, which are not looked up: " + all + "."
	case !isAddr && addresses:
		return checkNot, "The source is recorded as a name and the rules list addresses: " + all + "."
	}
	return checkUnlist, "Not in the listed sources: " + all + "."
}

// isHostName accepts names such as redirector-01 or vpn.example.com. A plain
// word ("any", "VPN", "TBC") and a broken address (203.0.113.x) are not names.
func isHostName(s string) bool {
	return hostName.MatchString(s) && !numericHost.MatchString(s) && !startsLikeIPv4.MatchString(s) && strings.ContainsAny(s, ".0123456789")
}

// ---- permitted times -------------------------------------------------------

type testWindow struct {
	days       [7]bool // by time.Weekday, the day the window starts
	start, end int     // minutes after midnight; end may pass midnight
	loc        *time.Location
	zone       string
}

type testTimes struct {
	always  bool
	windows []testWindow
}

var (
	timeRange = regexp.MustCompile(`\b(\d{1,2})(?::(\d{2})|(\d{2}))?\s*(am|pm)?\s*-\s*(\d{1,2})(?::(\d{2})|(\d{2}))?\s*(am|pm)?\b(?:\s*(?:hrs|hours|h)\b)?`)
	offset    = regexp.MustCompile(`^(?:(?:utc|gmt)([+-])|(\+))(\d{1,2})(?::?(\d{2}))?$`)
	dayColon  = regexp.MustCompile(`:(\s|$)`)
	joiner    = regexp.MustCompile(`\s*[–—-]\s*|\s+(?:to|until|till|through)\s+`)
	alwaysOK  = []string{"24/7", "24x7", "any time", "anytime", "at any time"}
	dayNames  = map[string]time.Weekday{
		"sun": 0, "sunday": 0, "sundays": 0, "mon": 1, "monday": 1, "mondays": 1,
		"tue": 2, "tues": 2, "tuesday": 2, "tuesdays": 2, "wed": 3, "wednesday": 3, "wednesdays": 3,
		"thu": 4, "thur": 4, "thurs": 4, "thursday": 4, "thursdays": 4, "fri": 5, "friday": 5, "fridays": 5,
		"sat": 6, "saturday": 6, "saturdays": 6,
	}
	// Abbreviations with one meaning in this region. Others are not guessed.
	zoneAbbreviations = map[string]int{
		"utc": 0, "gmt": 0, "z": 0, "aest": 600, "aedt": 660, "acst": 570, "acdt": 630, "awst": 480, "nzst": 720, "nzdt": 780,
	}
	zoneByLower = func() map[string]string {
		m := make(map[string]string, len(supportedTimeZones))
		for _, z := range supportedTimeZones {
			m[strings.ToLower(z)] = z
		}
		return m
	}()
)

// parseTestTimes reads permitted times only when every word is understood, so
// that an exception it cannot read is never left out of the comparison.
func parseTestTimes(text string) (testTimes, string) {
	s := strings.ToLower(strings.Join(strings.Fields(strings.NewReplacer("\n", " ; ").Replace(text)), " "))
	s = strings.Trim(s, " .;")
	if s == "" {
		return testTimes{}, "The rules give no permitted times."
	}
	if slices.Contains(alwaysOK, s) {
		return testTimes{always: true}, ""
	}
	unread := "The permitted times could not be read automatically: "
	s = strings.NewReplacer("(", " ", ")", " ", "every day", "daily", "each day", "daily").Replace(s)
	s = joiner.ReplaceAllString(s, "-")
	var ranges [][2]int
	bad := false
	s = timeRange.ReplaceAllStringFunc(s, func(m string) string {
		g := timeRange.FindStringSubmatch(m)
		start, okA := clockMinutes(g[1], g[2], g[3], g[4], g[8] != "")
		end, okB := clockMinutes(g[5], g[6], g[7], g[8], g[4] != "")
		if !okA || !okB || start == end || start == 1440 {
			bad = true
			return m
		}
		if end < start {
			end += 1440
			// 9:00-5:00 is usually five in the afternoon, and a window of more
			// than 16 hours through the night is more often a slip.
			if g[8] == "" && (len(g[5]) == 1 || end-start > 16*60) {
				bad = true
				return m
			}
		}
		ranges = append(ranges, [2]int{start, end})
		return " #" + strconv.Itoa(len(ranges)-1) + " "
	})
	if bad || len(ranges) == 0 {
		return testTimes{}, unread + quoteRule(text)
	}
	s = strings.NewReplacer(",", " ", "&", " ", ";", " ; ").Replace(s)
	s = dayColon.ReplaceAllString(s, " ") // "Mon: 09:00", but not "+10:00"
	refuse := func() (testTimes, string) { return testTimes{}, unread + quoteRule(text) }
	// A clause is days, then times, then a zone. Days count for the times that
	// follow them in the same clause. Without any days, times are for every day.
	everyDay := [7]bool{true, true, true, true, true, true, true}
	var (
		windows          []testWindow
		days             [7]bool
		dayWords         int
		daily, anyDays   bool
		bare, afterRange bool // a window without days; the last word was a window or its zone
		lastZone         *time.Location
		zones            []testWindow // zone and name only
	)
	startClause := func() { days, dayWords, daily, afterRange = [7]bool{}, 0, false, false }
	for _, tok := range strings.Fields(s) {
		if tok == "and" {
			continue
		}
		if tok == ";" {
			if dayWords > 0 && !afterRange {
				return refuse()
			}
			startClause()
			lastZone = nil
			continue
		}
		if n, ok := strings.CutPrefix(tok, "#"); ok {
			i, _ := strconv.Atoi(n)
			w := testWindow{start: ranges[i][0], end: ranges[i][1], days: days}
			if dayWords == 0 {
				w.days, bare = everyDay, true
			}
			windows = append(windows, w)
			afterRange, lastZone = true, nil
			continue
		}
		if set, ok := daySet(tok); ok {
			if afterRange {
				startClause()
			}
			if daily || (tok == "daily" && dayWords > 0) {
				return refuse()
			}
			daily = tok == "daily"
			for i := range set {
				days[i] = days[i] || set[i]
			}
			dayWords++
			anyDays = true
			continue
		}
		loc, name, ok := readZone(tok)
		if !ok {
			return refuse()
		}
		if lastZone != nil {
			// "AEST (UTC+10)" says the same twice. "UTC +10" does not.
			if !sameOffset(lastZone, loc) {
				return refuse()
			}
			continue
		}
		lastZone = loc
		zones = append(zones, testWindow{loc: loc, zone: name})
		for i := range windows {
			if windows[i].loc == nil {
				windows[i].loc, windows[i].zone = loc, name
			}
		}
	}
	if dayWords > 0 && !afterRange {
		// Days at the end belong to a single window: "09:00-17:00 Mon-Fri".
		if len(windows) != 1 || !bare {
			return refuse()
		}
		windows[0].days = days
	} else if bare && anyDays {
		return refuse()
	}
	for i := range windows {
		if windows[i].loc == nil && len(zones) > 0 {
			windows[i].loc, windows[i].zone = zones[0].loc, zones[0].zone
			if len(zones) > 1 {
				return refuse()
			}
		}
		if windows[i].loc == nil {
			return testTimes{}, "The permitted times name no time zone: " + quoteRule(text)
		}
	}
	// Every zone must have been used: one written before the times and another
	// after them contradict each other.
	for _, z := range zones {
		if !slices.ContainsFunc(windows, func(w testWindow) bool { return w.zone == z.zone }) {
			return refuse()
		}
	}
	return testTimes{windows: windows}, ""
}

// sameOffset compares two fixed offsets. A place with daylight saving is never
// the same as an offset.
func sameOffset(a, b *time.Location) bool {
	winter, summer := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, t := range []time.Time{winter, summer} {
		_, x := t.In(a).Zone()
		_, y := t.In(b).Zone()
		if x != y {
			return false
		}
	}
	return true
}

func quoteRule(text string) string {
	return "“" + truncateRunes(strings.Join(strings.Fields(text), " "), 300, true) + "”."
}

// clockMinutes accepts 09:00, 0900 and 9am. A bare "9" could be either half of
// the day and is refused, as is a range with am or pm on one side only.
func clockMinutes(hour, minute, joined, half string, otherHalf bool) (int, bool) {
	h, _ := strconv.Atoi(hour)
	m := 0
	if minute != "" {
		m, _ = strconv.Atoi(minute)
	} else if joined != "" {
		if len(hour) != 2 {
			return 0, false
		}
		m, _ = strconv.Atoi(joined)
	}
	if m > 59 || (half != "") != otherHalf {
		return 0, false
	}
	if half == "" {
		if (minute == "" && joined == "") || h > 24 || (h == 24 && m != 0) {
			return 0, false
		}
		return h*60 + m, true
	}
	if h < 1 || h > 12 {
		return 0, false
	}
	h %= 12
	if half == "pm" {
		h += 12
	}
	return h*60 + m, true
}

func daySet(tok string) ([7]bool, bool) {
	switch tok {
	case "weekdays", "weekday":
		return [7]bool{1: true, 2: true, 3: true, 4: true, 5: true}, true
	case "weekends", "weekend":
		return [7]bool{0: true, 6: true}, true
	case "daily":
		return [7]bool{true, true, true, true, true, true, true}, true
	}
	var out [7]bool
	from, to, isRange := strings.Cut(tok, "-")
	a, ok := dayNames[from]
	if !ok {
		return out, false
	}
	out[a] = true
	if !isRange {
		return out, true
	}
	b, ok := dayNames[to]
	if !ok {
		return out, false
	}
	for d := a; d != b; d = (d + 1) % 7 {
		out[d] = true
	}
	out[b] = true
	return out, true
}

func readZone(tok string) (*time.Location, string, bool) {
	if minutes, ok := zoneAbbreviations[tok]; ok {
		name := strings.ToUpper(tok)
		return time.FixedZone(name, minutes*60), name, true
	}
	if name, ok := zoneByLower[tok]; ok {
		loc, err := time.LoadLocation(name)
		return loc, name, err == nil
	}
	if m := offset.FindStringSubmatch(tok); m != nil {
		sign := m[1] + m[2]
		h, _ := strconv.Atoi(m[3])
		min, _ := strconv.Atoi(m[4])
		if h > 14 || min > 59 {
			return nil, "", false
		}
		seconds := h*3600 + min*60
		if sign == "-" {
			seconds = -seconds
		}
		name := fmt.Sprintf("UTC%s%02d:%02d", sign, h, min)
		return time.FixedZone(name, seconds), name, true
	}
	return nil, "", false
}

const maxCheckedDuration = 366 * 24 * time.Hour

func checkTimes(rule string, start time.Time, ended *time.Time) (string, string) {
	permitted, problem := parseTestTimes(rule)
	if problem != "" {
		return checkNot, problem
	}
	quoted := "Permitted times: " + quoteRule(rule)
	if permitted.always {
		return checkWithin, quoted
	}
	end := start
	if ended != nil {
		end = *ended
	} else {
		quoted += " No end time is recorded, so only the start was compared."
	}
	if end.Sub(start) > maxCheckedDuration {
		return checkNot, "The entry runs for more than a year. " + quoted
	}
	type span struct{ from, to time.Time }
	var spans []span
	for _, w := range permitted.windows {
		first := start.In(w.loc).AddDate(0, 0, -2)
		last := end.In(w.loc).AddDate(0, 0, 2)
		for day := time.Date(first.Year(), first.Month(), first.Day(), 12, 0, 0, 0, w.loc); !day.After(last); day = day.AddDate(0, 0, 1) {
			if !w.days[day.Weekday()] {
				continue
			}
			at := func(minutes int) time.Time {
				return time.Date(day.Year(), day.Month(), day.Day(), 0, minutes, 0, 0, w.loc)
			}
			spans = append(spans, span{at(w.start), at(w.end)})
		}
	}
	slices.SortFunc(spans, func(a, b span) int { return a.from.Compare(b.from) })
	var current *span
	covered := func() bool { return current != nil && !start.Before(current.from) && !end.After(current.to) }
	for i := range spans {
		if current != nil && !spans[i].from.After(current.to) {
			if spans[i].to.After(current.to) {
				current.to = spans[i].to
			}
			continue
		}
		if covered() {
			break
		}
		current = &spans[i]
	}
	if covered() {
		return checkWithin, quoted
	}
	return checkOutside, quoted
}
