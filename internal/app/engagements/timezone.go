package engagements

import (
	"regexp"
	"time"
	_ "time/tzdata" // IANA zones for containers without /usr/share/zoneinfo
)

var wallClock = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$`)

// ParseDateTimeInTimeZone mirrors parseDateTimeInTimeZone
// (src/lib/time-zone.ts): an HTML datetime-local wall time in the user's
// zone to a UTC instant. Errors are plain Errors in TS (userFacingError
// returns their message).
func ParseDateTimeInTimeZone(value, timeZone string) (time.Time, error) {
	if !wallClock.MatchString(value) {
		return time.Time{}, errPlain("Date and time must use YYYY-MM-DDTHH:mm")
	}
	if timeZone == "" || timeZone == "Local" {
		return time.Time{}, errPlain("Unsupported time zone")
	}
	loc, err := time.LoadLocation(timeZone)
	if err != nil {
		return time.Time{}, errPlain("Unsupported time zone")
	}
	wall, err := time.ParseInLocation("2006-01-02T15:04", value, loc)
	if err != nil || wall.In(loc).Format("2006-01-02T15:04") != value {
		return time.Time{}, errPlain("That local time does not exist in the selected time zone")
	}
	return wall.UTC(), nil
}
