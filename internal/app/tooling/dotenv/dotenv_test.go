package dotenv

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

// Replays dotenv.parse outputs recorded from the npm package (v18.0.10).
func TestParseMatchesDotenvPackage(t *testing.T) {
	raw, err := os.ReadFile("testdata/dotenv-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input  string            `json:"input"`
		Parsed map[string]string `json:"parsed"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		_, got := Parse(c.Input)
		if !reflect.DeepEqual(got, c.Parsed) {
			t.Errorf("Parse(%q)\n got %q\nwant %q", c.Input, got, c.Parsed)
		}
	}
}

func TestLoadNeverOverridesTheEnvironment(t *testing.T) {
	env := map[string]string{"KEEP": "", "OTHER": "process"}
	var reads []string
	e := Env{
		Lookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		Set:    func(k, v string) error { env[k] = v; return nil },
		Read: func(p string) ([]byte, error) {
			reads = append(reads, p)
			return []byte("KEEP=file\nOTHER=file\nDATABASE_URL=postgres://u@127.0.0.1/x_e2e\n"), nil
		},
	}
	set := Load(e, "")
	if !reflect.DeepEqual(reads, []string{".env"}) {
		t.Fatalf("reads = %v", reads)
	}
	if !reflect.DeepEqual(set, []string{"DATABASE_URL"}) || env["KEEP"] != "" || env["OTHER"] != "process" || env["DATABASE_URL"] != "postgres://u@127.0.0.1/x_e2e" {
		t.Fatalf("set=%v env=%v", set, env)
	}
	missing := Env{Lookup: e.Lookup, Set: e.Set, Read: func(string) ([]byte, error) { return nil, errors.New("ENOENT") }}
	if got := Load(missing, ".env"); got != nil {
		t.Fatalf("missing file must be ignored, got %v", got)
	}
}
