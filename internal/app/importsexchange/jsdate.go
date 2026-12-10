package importsexchange

// jsDateParse is `new Date(string).getTime()` as implemented by V8
// (src/date/dateparser*.{h,cc} and ParseDateTimeString in src/date/date.cc):
// ES5 ISO date-time strings first, then the legacy Safari-compatible
// grammar. Zone-less date-times are local time (time.Local, i.e. the
// server's TZ, as for Node); date-only ISO forms are UTC. ok is false for
// an Invalid Date.

import (
	"math"
	"time"
	"unicode/utf16"

	"dingodocs/internal/app/importsexchange/scanner"
)

const dateNone = math.MaxInt32 // kNone

const (
	tokInvalid = -6
	tokUnknown = -5
	tokSpace   = -4
	tokNumber  = -3
	tokSymbol  = -2
	tokEnd     = -1
	// keyword tokens use their KeywordType (>= 0)
	kwInvalid   = 0
	kwMonth     = 1
	kwZone      = 2
	kwSeparator = 3
	kwAMPM      = 4
)

type dateToken struct{ tag, length, value int }

func (t dateToken) isNumber() bool           { return t.tag == tokNumber }
func (t dateToken) isSymbol(c rune) bool     { return t.tag == tokSymbol && t.value == int(c) }
func (t dateToken) isSign() bool             { return t.isSymbol('+') || t.isSymbol('-') }
func (t dateToken) sign() int                { return 44 - t.value }
func (t dateToken) isKeyword() bool          { return t.tag >= 0 }
func (t dateToken) isFixedNumber(n int) bool { return t.isNumber() && t.length == n }
func (t dateToken) isKeywordZ() bool         { return t.tag == kwZone && t.length == 1 && t.value == 0 }

// dateReader is InputReader over UTF-16 code units.
type dateReader struct {
	s   []uint16
	ch  rune
	pos int // index_
}

func (r *dateReader) next() {
	if r.pos < len(r.s) {
		r.ch = rune(r.s[r.pos])
	} else {
		r.ch = 0
	}
	r.pos++
}

func (r *dateReader) isDigit() bool { return r.ch >= '0' && r.ch <= '9' }
func (r *dateReader) isSpace() bool { return isJSSpace(r.ch) }
func (r *dateReader) skip(c rune) bool {
	if r.ch == c {
		r.next()
		return true
	}
	return false
}

func isJSSpace(c rune) bool {
	return c != 0 && scanner.Trim(string(c)) == ""
}

func (r *dateReader) numeral() int {
	n, i := 0, 0
	for r.ch == '0' {
		r.next()
	}
	for r.isDigit() {
		if i < 9 {
			n = n*10 + int(r.ch-'0')
		}
		i++
		r.next()
	}
	return n
}

var dateKeywords = []struct {
	prefix      [3]rune
	kind, value int
}{
	{[3]rune{'j', 'a', 'n'}, kwMonth, 1}, {[3]rune{'f', 'e', 'b'}, kwMonth, 2}, {[3]rune{'m', 'a', 'r'}, kwMonth, 3},
	{[3]rune{'a', 'p', 'r'}, kwMonth, 4}, {[3]rune{'m', 'a', 'y'}, kwMonth, 5}, {[3]rune{'j', 'u', 'n'}, kwMonth, 6},
	{[3]rune{'j', 'u', 'l'}, kwMonth, 7}, {[3]rune{'a', 'u', 'g'}, kwMonth, 8}, {[3]rune{'s', 'e', 'p'}, kwMonth, 9},
	{[3]rune{'o', 'c', 't'}, kwMonth, 10}, {[3]rune{'n', 'o', 'v'}, kwMonth, 11}, {[3]rune{'d', 'e', 'c'}, kwMonth, 12},
	{[3]rune{'a', 'm', 0}, kwAMPM, 0}, {[3]rune{'p', 'm', 0}, kwAMPM, 12},
	{[3]rune{'u', 't', 0}, kwZone, 0}, {[3]rune{'u', 't', 'c'}, kwZone, 0}, {[3]rune{'z', 0, 0}, kwZone, 0},
	{[3]rune{'g', 'm', 't'}, kwZone, 0}, {[3]rune{'c', 'd', 't'}, kwZone, -5}, {[3]rune{'c', 's', 't'}, kwZone, -6},
	{[3]rune{'e', 'd', 't'}, kwZone, -4}, {[3]rune{'e', 's', 't'}, kwZone, -5}, {[3]rune{'m', 'd', 't'}, kwZone, -6},
	{[3]rune{'m', 's', 't'}, kwZone, -7}, {[3]rune{'p', 'd', 't'}, kwZone, -7}, {[3]rune{'p', 's', 't'}, kwZone, -8},
	{[3]rune{'t', 0, 0}, kwSeparator, 0},
}

func (r *dateReader) scan() dateToken {
	pre := r.pos
	switch {
	case r.ch == 0:
		return dateToken{tokEnd, 0, -1}
	case r.isDigit():
		n := r.numeral()
		return dateToken{tokNumber, r.pos - pre, n}
	}
	for _, c := range []rune{':', '-', '+', '.', ')'} {
		if r.skip(c) {
			return dateToken{tokSymbol, 1, int(c)}
		}
	}
	if r.ch >= 'A' && !r.isSpace() {
		var prefix [3]rune
		length := 0
		for ; r.ch >= 'A' && !r.isSpace(); r.next() {
			if length < 3 {
				prefix[length] = r.ch | 0x20
			}
			length++
		}
		for _, k := range dateKeywords {
			if k.prefix == prefix && (length <= 3 || k.kind == kwMonth) {
				return dateToken{k.kind, length, k.value}
			}
		}
		return dateToken{kwInvalid, length, 0}
	}
	if r.isSpace() || r.ch == '\n' || r.ch == '\r' {
		r.next()
		return dateToken{tokSpace, r.pos - pre, -1}
	}
	if r.ch == '(' {
		balance := 0
		for {
			if r.ch == ')' {
				balance--
			} else if r.ch == '(' {
				balance++
			}
			r.next()
			if balance <= 0 || r.ch == 0 {
				break
			}
		}
		return dateToken{tokUnknown, 1, -1}
	}
	r.next()
	return dateToken{tokUnknown, 1, -1}
}

type dateTokenizer struct {
	in   *dateReader
	peek dateToken
}

func (t *dateTokenizer) next() dateToken {
	result := t.peek
	t.peek = t.in.scan()
	return result
}

func (t *dateTokenizer) skipSymbol(c rune) bool {
	if t.peek.isSymbol(c) {
		t.peek = t.in.scan()
		return true
	}
	return false
}

type zoneComposer struct{ sign, hour, minute int }

func (z *zoneComposer) set(hours int) {
	z.sign = 1
	if hours < 0 {
		z.sign = -1
	}
	z.hour, z.minute = hours*z.sign, 0
}
func (z *zoneComposer) setSign(s int) {
	z.sign = 1
	if s < 0 {
		z.sign = -1
	}
}
func (z *zoneComposer) expecting(n int) bool {
	return z.hour != dateNone && z.minute == dateNone && between(n, 0, 59)
}
func (z *zoneComposer) isUTC() bool { return z.hour == 0 && z.minute == 0 }

type timeComposer struct {
	comp       [4]int
	index      int
	hourOffset int
}

func (c *timeComposer) empty() bool { return c.index == 0 }
func (c *timeComposer) expecting(n int) bool {
	return (c.index == 1 && between(n, 0, 59)) || (c.index == 2 && between(n, 0, 59)) || (c.index == 3 && between(n, 0, 999))
}
func (c *timeComposer) add(n int) bool {
	if c.index < 4 {
		c.comp[c.index] = n
		c.index++
		return true
	}
	return false
}
func (c *timeComposer) addFinal(n int) bool {
	if !c.add(n) {
		return false
	}
	for c.index < 4 {
		c.comp[c.index] = 0
		c.index++
	}
	return true
}

type dayComposer struct {
	comp       [3]int
	index      int
	namedMonth int
	iso        bool
}

func (c *dayComposer) add(n int) bool {
	if c.index < 3 {
		c.comp[c.index] = n
		c.index++
		return true
	}
	return false
}

func between(x, lo, hi int) bool { return x >= lo && x <= hi }

// readMilliseconds mirrors DateParser::ReadMilliseconds.
func readMilliseconds(t dateToken) int {
	n, length := t.value, t.length
	switch {
	case length == 1:
		n *= 100
	case length == 2:
		n *= 10
	case length > 3:
		if length > 9 {
			length = 9
		}
		factor := 1
		for ; length > 3; length-- {
			factor *= 10
		}
		n /= factor
	}
	return n
}

// parseES5 mirrors DateParser::ParseES5DateTime.
func parseES5(s *dateTokenizer, day *dayComposer, tm *timeComposer, tz *zoneComposer) dateToken {
	invalid := dateToken{tokInvalid, 0, -1}
	if s.peek.isSign() {
		signToken := s.next()
		if !s.peek.isFixedNumber(6) {
			return signToken
		}
		sign := signToken.sign()
		year := s.next().value
		if sign < 0 && year == 0 {
			return signToken
		}
		day.add(sign * year)
	} else if s.peek.isFixedNumber(4) {
		day.add(s.next().value)
	} else {
		return s.next()
	}
	if s.skipSymbol('-') {
		if !s.peek.isFixedNumber(2) || !between(s.peek.value, 1, 12) {
			return s.next()
		}
		day.add(s.next().value)
		if s.skipSymbol('-') {
			if !s.peek.isFixedNumber(2) || !between(s.peek.value, 1, 31) {
				return s.next()
			}
			day.add(s.next().value)
		}
	}
	if s.peek.tag != kwSeparator {
		if s.peek.tag != tokEnd {
			return s.next()
		}
	} else {
		s.next()
		if !s.peek.isFixedNumber(2) || !between(s.peek.value, 0, 24) {
			return invalid
		}
		hour24 := s.peek.value == 24
		tm.add(s.next().value)
		if !s.skipSymbol(':') {
			return invalid
		}
		if !s.peek.isFixedNumber(2) || !between(s.peek.value, 0, 59) || (hour24 && s.peek.value > 0) {
			return invalid
		}
		tm.add(s.next().value)
		if s.skipSymbol(':') {
			if !s.peek.isFixedNumber(2) || !between(s.peek.value, 0, 59) || (hour24 && s.peek.value > 0) {
				return invalid
			}
			tm.add(s.next().value)
			if s.skipSymbol('.') {
				if !s.peek.isNumber() || (hour24 && s.peek.value > 0) {
					return invalid
				}
				tm.add(readMilliseconds(s.next()))
			}
		}
		if s.peek.isKeywordZ() {
			s.next()
			tz.set(0)
		} else if s.peek.isSign() {
			tz.setSign(s.next().sign())
			if s.peek.isFixedNumber(4) {
				hm := s.next().value
				hour, minute := hm/100, hm%100
				if !between(hour, 0, 23) || !between(minute, 0, 59) {
					return invalid
				}
				tz.hour, tz.minute = hour, minute
			} else {
				if !s.peek.isFixedNumber(2) || !between(s.peek.value, 0, 23) {
					return invalid
				}
				tz.hour = s.next().value
				if !s.skipSymbol(':') {
					return invalid
				}
				if !s.peek.isFixedNumber(2) || !between(s.peek.value, 0, 59) {
					return invalid
				}
				tz.minute = s.next().value
			}
		}
		if s.peek.tag != tokEnd {
			return invalid
		}
	}
	if tz.hour == dateNone && tm.empty() {
		tz.set(0)
	}
	day.iso = true
	return dateToken{tokEnd, 0, -1}
}

// v8DateFields mirrors DateParser::Parse: year, month (0-based), day, hour,
// minute, second, millisecond and the UTC offset in seconds (hasOffset).
func v8DateFields(str string) (fields [7]int, offset int, hasOffset, ok bool) {
	in := &dateReader{s: utf16.Encode([]rune(str))}
	in.next()
	s := &dateTokenizer{in: in}
	s.peek = in.scan()
	tz := zoneComposer{dateNone, dateNone, dateNone}
	tm := timeComposer{hourOffset: dateNone}
	day := dayComposer{namedMonth: dateNone}

	token := parseES5(s, &day, &tm, &tz)
	if token.tag == tokInvalid {
		return fields, 0, false, false
	}
	hasNumber := day.index > 0
	for ; token.tag != tokEnd; token = s.next() {
		switch {
		case token.isNumber():
			hasNumber = true
			n := token.value
			if s.skipSymbol(':') {
				if s.skipSymbol(':') {
					if !tm.empty() {
						return fields, 0, false, false
					}
					tm.add(n)
					tm.add(0)
				} else {
					if !tm.add(n) {
						return fields, 0, false, false
					}
					if s.peek.isSymbol('.') {
						s.next()
					}
				}
			} else if s.skipSymbol('.') && tm.expecting(n) {
				tm.add(n)
				if !s.peek.isNumber() {
					return fields, 0, false, false
				}
				ms := readMilliseconds(s.next())
				if ms < 0 {
					return fields, 0, false, false
				}
				tm.addFinal(ms)
			} else if tz.expecting(n) {
				tz.minute = n
			} else if tm.expecting(n) {
				tm.addFinal(n)
				if p := s.peek; p.tag != tokEnd && p.tag != tokSpace && !p.isKeywordZ() && !p.isSign() {
					return fields, 0, false, false
				}
			} else {
				if !day.add(n) {
					return fields, 0, false, false
				}
				s.skipSymbol('-')
			}
		case token.isKeyword():
			switch {
			case token.tag == kwAMPM && !tm.empty():
				tm.hourOffset = token.value
			case token.tag == kwMonth:
				day.namedMonth = token.value
				s.skipSymbol('-')
			case token.tag == kwZone && hasNumber:
				tz.set(token.value)
			default:
				if hasNumber || s.peek.isNumber() {
					return fields, 0, false, false
				}
			}
		case token.isSign() && (tz.isUTC() || !tm.empty()):
			tz.setSign(token.sign())
			n, length := 0, 0
			if s.peek.isNumber() {
				t := s.next()
				length, n = t.length, t.value
			}
			hasNumber = true
			switch {
			case s.peek.isSymbol(':'):
				tz.hour, tz.minute = n, dateNone
			case length == 1 || length == 2:
				tz.hour, tz.minute = n, 0
			case length == 3 || length == 4:
				tz.hour, tz.minute = n/100, n%100
			default:
				return fields, 0, false, false
			}
		case (token.isSign() || token.isSymbol(')')) && hasNumber:
			return fields, 0, false, false
		}
	}

	// DayComposer::Write
	if day.index < 1 {
		return fields, 0, false, false
	}
	for day.index < 3 {
		day.comp[day.index] = 1
		day.index++
	}
	year, month, dom := 0, dateNone, dateNone
	if day.namedMonth == dateNone {
		if day.iso || !between(day.comp[0], 1, 31) {
			year, month, dom = day.comp[0], day.comp[1], day.comp[2]
		} else {
			month, dom, year = day.comp[0], day.comp[1], day.comp[2]
		}
	} else {
		month = day.namedMonth
		if !between(day.comp[0], 1, 31) {
			year, dom = day.comp[0], day.comp[1]
		} else {
			dom, year = day.comp[0], day.comp[1]
		}
	}
	if !day.iso {
		if between(year, 0, 49) {
			year += 2000
		} else if between(year, 50, 99) {
			year += 1900
		}
	}
	if !between(month, 1, 12) || !between(dom, 1, 31) {
		return fields, 0, false, false
	}

	// TimeComposer::Write
	for tm.index < 4 {
		tm.comp[tm.index] = 0
		tm.index++
	}
	hour, minute, second, milli := tm.comp[0], tm.comp[1], tm.comp[2], tm.comp[3]
	if tm.hourOffset != dateNone {
		if !between(hour, 0, 12) {
			return fields, 0, false, false
		}
		hour = hour%12 + tm.hourOffset
	}
	if !between(hour, 0, 23) || !between(minute, 0, 59) || !between(second, 0, 59) || !between(milli, 0, 999) {
		if hour != 24 || minute != 0 || second != 0 || milli != 0 {
			return fields, 0, false, false
		}
	}

	// TimeZoneComposer::Write
	if tz.sign != dateNone {
		h, m := tz.hour, tz.minute
		if h == dateNone {
			h = 0
		}
		if m == dateNone {
			m = 0
		}
		total := uint64(uint32(h))*3600 + uint64(uint32(m))*60
		if total > 1<<30-1 {
			return fields, 0, false, false
		}
		offset = int(total)
		if tz.sign < 0 {
			offset = -offset
		}
		hasOffset = true
	}
	return [7]int{year, month - 1, dom, hour, minute, second, milli}, offset, hasOffset, true
}

// daysFromCivil is the day number of y-m(0-based)-1 relative to 1970-01-01.
func daysFromCivil(y, m int) int64 {
	y += m / 12
	m %= 12
	if m < 0 {
		m += 12
		y--
	}
	yy := int64(y)
	if m < 2 {
		yy--
	}
	era := yy / 400
	if yy < 0 && yy%400 != 0 {
		era--
	}
	yoe := yy - era*400
	mp := int64((m + 10) % 12)
	doy := (153*mp + 2) / 5
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

const maxTimeMs = 8.64e15

// jsDateParse returns the epoch milliseconds of `new Date(s)`.
func jsDateParse(s string, loc *time.Location) (int64, bool) {
	f, offset, hasOffset, ok := v8DateFields(s)
	if !ok {
		return 0, false
	}
	year, month, dom := f[0], f[1], f[2]
	if year < -1_000_000 || year > 1_000_000 {
		return 0, false
	}
	day := float64(daysFromCivil(year, month)) + float64(dom-1)
	tm := float64(f[3])*3_600_000 + float64(f[4])*60_000 + float64(f[5])*1000 + float64(f[6])
	date := day*86_400_000 + tm
	if !hasOffset {
		if math.Abs(date) > maxTimeMs+864_000_000 {
			return 0, false
		}
		date -= float64(localOffsetMs(int64(date), loc))
	} else {
		date -= float64(offset) * 1000
	}
	if math.Abs(date) > maxTimeMs {
		return 0, false
	}
	return int64(date), true
}

// localOffsetMs is the offset DateCache::ToUTC applies to a local
// wall-clock time: in a DST overlap the earlier instant (the offset before
// the transition), in a gap the offset in effect before the transition.
func localOffsetMs(localMs int64, loc *time.Location) int64 {
	offsetAt := func(utcMs int64) int64 {
		_, seconds := time.UnixMilli(utcMs).In(loc).Zone()
		return int64(seconds) * 1000
	}
	const day = 86_400_000
	before, after := offsetAt(localMs-day), offsetAt(localMs+day)
	best, found := int64(0), false
	for _, o := range []int64{before, after} {
		if offsetAt(localMs-o) == o && (!found || o > best) {
			best, found = o, true
		}
	}
	if !found {
		return before
	}
	return best
}
