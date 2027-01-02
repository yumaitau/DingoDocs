package httpx

import "testing"

func TestCleanBytes(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"plain", 5, "plain"},
		{"longer", 5, "lo…"},
		{"ééé", 6, "ééé"},
		{"éééé", 7, "éé…"},
		{"éééé", 6, "é…"},
		{"a\xffb", 5, "a\uFFFDb"},
	} {
		if got := CleanBytes(c.in, c.max); got != c.want || len(got) > c.max {
			t.Errorf("CleanBytes(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestCleanText(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"", 5, ""},
		{"plain", 5, "plain"},
		{"longer", 5, "long…"},
		{"ééééé", 5, "ééééé"},
		{"éééééé", 5, "éééé…"},
		{"a\xffb", 5, "a\uFFFDb"},
		{"a\x00b", 5, "a\uFFFDb"},
		{"\xff\xfe", 5, "\uFFFD"},
	} {
		if got := CleanText(c.in, c.max); got != c.want {
			t.Errorf("CleanText(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}
