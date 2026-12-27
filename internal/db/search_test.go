package db

import "testing"

func TestPrefixQuery(t *testing.T) {
	for query, want := range map[string]string{
		"north":            "'north':*",
		"  north  port ":   "'north':* & 'port':*",
		"ENG-2026":         "'ENG-2026':*",
		"a report":         "'a' & 'report':*",
		`o'brien\`:         `'o''brien\\':*`,
		"needle -draft":    "",
		"needle OR report": "",
		`"exact phrase"`:   "",
		"":                 "",
	} {
		if got := prefixQuery(query); got != want {
			t.Errorf("prefixQuery(%q) = %q, want %q", query, got, want)
		}
	}
	var args Args
	args.Add("first")
	if got := SearchQuery(&args, "north"); got != "(websearch_to_tsquery('simple', $2) || to_tsquery('simple', $3))" {
		t.Error(got)
	}
	if got := SearchQuery(&args, "-north"); got != "websearch_to_tsquery('simple', $4)" {
		t.Error(got)
	}
}
