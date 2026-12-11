package findings

import (
	"encoding/json"
	"os"
	"testing"
)

// Fixture produced by testdata/gen-v8-json-errors.mjs from real Node (V8).
type v8Case struct {
	Text    string  `json:"text"`
	Message *string `json:"message"`
}

func loadV8Cases(t *testing.T) (parse, matrix []v8Case) {
	t.Helper()
	raw, err := os.ReadFile("testdata/v8-json-errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var data struct{ Parse, Matrix []v8Case }
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	return data.Parse, data.Matrix
}

func TestJSONParseErrorMatchesV8(t *testing.T) {
	parse, _ := loadV8Cases(t)
	for _, c := range parse {
		err := jsonParseError(c.Text)
		switch {
		case c.Message == nil && err != nil:
			t.Errorf("%q: V8 accepts, Go says %q", c.Text, err)
		case c.Message != nil && (err == nil || err.Error() != *c.Message):
			t.Errorf("%q:\n  V8: %s\n  Go: %v", c.Text, *c.Message, err)
		}
		// Go's validity agrees with encoding/json for every case.
		if (err == nil) != json.Valid([]byte(c.Text)) {
			t.Errorf("%q: validity disagrees with encoding/json", c.Text)
		}
	}
}

func TestValidateRiskMatrixMatchesTS(t *testing.T) {
	_, matrix := loadV8Cases(t)
	for _, c := range matrix {
		var v any
		if err := json.Unmarshal([]byte(c.Text), &v); err != nil {
			t.Fatal(c.Text, err)
		}
		err := validateRiskMatrixJS(v)
		switch {
		case c.Message == nil && err != nil:
			t.Errorf("%s: TS accepts, Go says %q", c.Text, err)
		case c.Message != nil && (err == nil || err.Error() != *c.Message):
			t.Errorf("%s:\n  TS: %s\n  Go: %v", c.Text, *c.Message, err)
		}
	}
}
