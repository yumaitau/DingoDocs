package platform

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	// Embed the IANA database: the runtime image may not ship zoneinfo.
	_ "time/tzdata"
)

// Ports src/lib/time-zone.ts. Formatting reproduces
// Intl.DateTimeFormat("en-AU", {day:"numeric", month:"short", year:"numeric",
// hour:"numeric", minute:"2-digit", timeZoneName:"short"}), e.g.
// "2 Sept 2026, 10:15 am AEST". Zone abbreviations come from the generated
// en-AU table (timezones_gen.go); every other zone uses "GMT±h[:mm]".

// DefaultTimeZone mirrors DEFAULT_TIME_ZONE.
const DefaultTimeZone = "Australia/Sydney"

var supportedTimeZoneSet = func() map[string]bool {
	m := make(map[string]bool, len(supportedTimeZones))
	for _, z := range supportedTimeZones {
		m[z] = true
	}
	return m
}()

// ListSupportedTimeZones mirrors listSupportedTimeZones().
func ListSupportedTimeZones() []string { return supportedTimeZones }

// IsSupportedTimeZone mirrors isSupportedTimeZone(): IANA ids only.
func IsSupportedTimeZone(value string) bool { return supportedTimeZoneSet[value] }

var auMonths = [...]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sept", "Oct", "Nov", "Dec"}

func loadZone(name string) *time.Location {
	if name == "UTC" || name == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// zoneName is the en-AU short time zone name.
func zoneName(zone string, t time.Time) string {
	_, offset := t.Zone()
	if names, ok := zoneNames[zone]; ok {
		if n, ok := names[offset]; ok {
			return n
		}
	}
	if offset == 0 {
		return "GMT"
	}
	sign := "+"
	if offset < 0 {
		sign, offset = "-", -offset
	}
	h, m := offset/3600, (offset%3600)/60
	if m == 0 {
		return fmt.Sprintf("GMT%s%d", sign, h)
	}
	return fmt.Sprintf("GMT%s%d:%02d", sign, h, m)
}

// FormatDateTime mirrors formatDateTime(value, timeZone). A nil time is
// "Not set".
func FormatDateTime(value *time.Time, timeZone string) string {
	if value == nil || value.IsZero() {
		return "Not set"
	}
	t := value.In(loadZone(timeZone))
	hour := t.Hour() % 12
	if hour == 0 {
		hour = 12
	}
	ampm := "am"
	if t.Hour() >= 12 {
		ampm = "pm"
	}
	return fmt.Sprintf("%d %s %d, %d:%02d %s %s", t.Day(), auMonths[t.Month()-1], t.Year(), hour, t.Minute(), ampm, zoneName(timeZone, t))
}

// FormatDate mirrors web formatDate (en-AU calendar date in UTC).
func FormatDate(value *time.Time) string {
	if value == nil || value.IsZero() {
		return "Not set"
	}
	t := value.UTC()
	return fmt.Sprintf("%d %s %d", t.Day(), auMonths[t.Month()-1], t.Year())
}

// Greeting mirrors greeting(timeZone, now).
func Greeting(timeZone string, now time.Time) string {
	hour := now.In(loadZone(timeZone)).Hour()
	switch {
	case hour >= 5 && hour < 12:
		return "Good morning"
	case hour >= 12 && hour < 18:
		return "Good afternoon"
	default:
		return "Good evening"
	}
}

// FormatDateTimeInput mirrors formatDateTimeInput (datetime-local value).
func FormatDateTimeInput(value time.Time, timeZone string) string {
	return value.In(loadZone(timeZone)).Format("2006-01-02T15:04")
}

var dateTimeLocalPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$`)

// ParseDateTimeInTimeZone mirrors parseDateTimeInTimeZone: a wall time in
// the user's zone to an instant; wall times skipped by DST are rejected.
func ParseDateTimeInTimeZone(value, timeZone string) (time.Time, error) {
	if !dateTimeLocalPattern.MatchString(value) {
		return time.Time{}, errors.New("Date and time must use YYYY-MM-DDTHH:mm")
	}
	if !IsSupportedTimeZone(timeZone) {
		return time.Time{}, errors.New("Unsupported time zone")
	}
	loc := loadZone(timeZone)
	instant, err := time.ParseInLocation("2006-01-02T15:04", value, loc)
	if err != nil || FormatDateTimeInput(instant, timeZone) != value {
		return time.Time{}, errors.New("That local time does not exist in the selected time zone")
	}
	return instant, nil
}
