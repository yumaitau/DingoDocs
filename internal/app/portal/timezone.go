package portal

import (
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/apperr"
)

var dateTimeLocal = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$`)

// ParseDateTimeInTimeZone mirrors parseDateTimeInTimeZone
// (src/lib/time-zone.ts): an HTML datetime-local wall time in the user's
// zone becomes a UTC instant; non-existent local times (DST gaps) fail.
// Note: Go's tz database also accepts legacy aliases that Intl rejects.
func ParseDateTimeInTimeZone(value, timeZone string) (time.Time, error) {
	if !dateTimeLocal.MatchString(value) {
		return time.Time{}, apperr.Domain("Date and time must use YYYY-MM-DDTHH:mm")
	}
	if timeZone == "" || strings.EqualFold(timeZone, "local") {
		return time.Time{}, apperr.Domain("Unsupported time zone")
	}
	loc, err := time.LoadLocation(timeZone)
	if err != nil {
		return time.Time{}, apperr.Domain("Unsupported time zone")
	}
	t, err := time.ParseInLocation("2006-01-02T15:04", value, loc)
	if err != nil || t.In(loc).Format("2006-01-02T15:04") != value {
		return time.Time{}, apperr.Domain("That local time does not exist in the selected time zone")
	}
	return t.UTC(), nil
}
