package naturalsort

import (
	"slices"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	got := []string{"host-10", "10.0.0.10", "host", "10.0.0.9", "host-9", "host-09b", "10.0.0.9:8443", "", "99999999999999999999999", "100000000000000000000000"}
	slices.SortStableFunc(got, Compare)
	want := "|10.0.0.9|10.0.0.9:8443|10.0.0.10|99999999999999999999999|100000000000000000000000|host|host-9|host-09b|host-10"
	if strings.Join(got, "|") != want {
		t.Fatal(strings.Join(got, "|"))
	}
}
