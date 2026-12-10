package engagements

import (
	"regexp"
	"time"
	_ "time/tzdata" // IANA zones for containers without /usr/share/zoneinfo
)

var wallClock = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$`)

var supportedTimeZoneSet = func() map[string]bool {
	m := make(map[string]bool, len(supportedTimeZones))
	for _, z := range supportedTimeZones {
		m[z] = true
	}
	return m
}()

// IsSupportedTimeZone mirrors isSupportedTimeZone (src/lib/time-zone.ts):
// "UTC" plus Intl.supportedValuesOf("timeZone"), so aliases such as
// "US/Pacific", "Etc/UTC" or "Asia/Kolkata" (ICU canonicalises to
// "Asia/Calcutta") are rejected exactly like the TS runtime. The list is
// generated from Node's ICU into timezones_gen.go.
func IsSupportedTimeZone(value string) bool { return supportedTimeZoneSet[value] }

// ParseDateTimeInTimeZone mirrors parseDateTimeInTimeZone
// (src/lib/time-zone.ts): an HTML datetime-local wall time in the user's
// zone to a UTC instant. Errors are plain Errors in TS (userFacingError
// returns their message).
func ParseDateTimeInTimeZone(value, timeZone string) (time.Time, error) {
	if !wallClock.MatchString(value) {
		return time.Time{}, errPlain("Date and time must use YYYY-MM-DDTHH:mm")
	}
	if !IsSupportedTimeZone(timeZone) {
		return time.Time{}, errPlain("Unsupported time zone")
	}
	loc, err := time.LoadLocation(timeZone)
	if err != nil {
		return time.Time{}, errPlain("Unsupported time zone")
	}
	// Same instant as date-fns-tz fromZonedTime on a TZ=UTC host (the
	// container), including DST folds and gaps; pinned against the real TS
	// function by testdata/from-zoned-time.json.
	instant, err := time.ParseInLocation("2006-01-02T15:04", value, loc)
	if err != nil {
		return time.Time{}, errPlain("That local time does not exist in the selected time zone")
	}
	if instant.In(loc).Format("2006-01-02T15:04") != value {
		return time.Time{}, errPlain("That local time does not exist in the selected time zone")
	}
	return instant.UTC(), nil
}
