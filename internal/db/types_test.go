package db

import (
	"encoding/json"
	"testing"
	"time"
)

func TestTimeJSONMatchesJSDate(t *testing.T) {
	v := Time{time.Date(2026, 1, 2, 13, 4, 5, 678_900_000, time.FixedZone("AEST", 10*3600))}
	b, _ := json.Marshal(v)
	if string(b) != `"2026-01-02T03:04:05.678Z"` {
		t.Fatal(string(b))
	}
	d, _ := json.Marshal(Date{time.Date(2026, 3, 4, 0, 0, 0, 0, time.UTC)})
	if string(d) != `"2026-03-04"` {
		t.Fatal(string(d))
	}
	var a Args
	if a.Add(1) != "$1" || a.Add("x") != "$2" || len(a.Values()) != 2 {
		t.Fatal("args")
	}
	if And("a = 1", "", " ", "b = 2") != "(a = 1) and (b = 2)" {
		t.Fatal(And("a = 1", "", "b = 2"))
	}
	if !IsUUID("0193b1a2-7c3d-7e4f-8a9b-0c1d2e3f4a5b") || IsUUID("nope") {
		t.Fatal("uuid")
	}
}
