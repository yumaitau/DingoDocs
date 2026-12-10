package engagements

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// testdata/from-zoned-time.json was generated (TZ=UTC, the container's
// zone) by running date-fns-tz fromZonedTime + the parseDateTimeInTimeZone
// round-trip check over DST gaps, folds, half-hour and 45-minute zones.
// The third column is the ISO instant TS returned, or the message it threw.
func TestParseDateTimeInTimeZoneMatchesDateFnsTz(t *testing.T) {
	raw, err := os.ReadFile("testdata/from-zoned-time.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][3]string
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		value, zone := c[0], c[1]
		got, err := ParseDateTimeInTimeZone(value, zone)
		want, perr := time.Parse(time.RFC3339, c[2])
		if perr != nil {
			if err == nil || err.Error() != c[2] {
				t.Errorf("%s %s: want error %q, got %v %v", value, zone, c[2], got, err)
			}
			continue
		}
		if err != nil || !got.Equal(want) {
			t.Errorf("%s %s: want %s, got %s %v", value, zone, want.Format(time.RFC3339), got.Format(time.RFC3339), err)
		}
	}
}

func TestParseDateTimeInTimeZoneRejectsAliases(t *testing.T) {
	// Intl.supportedValuesOf excludes link names; TS isSupportedTimeZone
	// rejects them even though time.LoadLocation would accept them.
	for _, zone := range []string{"US/Pacific", "Etc/UTC", "Asia/Kolkata", "GMT", "Local", "", "+10:00", "Australia/NSW"} {
		if _, err := ParseDateTimeInTimeZone("2026-07-01T12:00", zone); err == nil || err.Error() != "Unsupported time zone" {
			t.Errorf("%q: %v", zone, err)
		}
	}
	for _, zone := range []string{"UTC", "Australia/Sydney", "Asia/Calcutta", "America/Los_Angeles"} {
		if !IsSupportedTimeZone(zone) {
			t.Errorf("%q should be supported", zone)
		}
	}
	if _, err := ParseDateTimeInTimeZone("2026-07-01 12:00", "UTC"); err == nil || err.Error() != "Date and time must use YYYY-MM-DDTHH:mm" {
		t.Error(err)
	}
}
