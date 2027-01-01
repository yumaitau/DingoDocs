package findings

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"dingodocs/internal/app"
	"dingodocs/internal/config"
)

// A grammar check that did not happen, or not for the whole text, must never
// read as "nothing found".
func TestGrammarCheckSaysWhatItCouldNotCheck(t *testing.T) {
	finding := func(id, text string) EngagementFinding {
		f := EngagementFinding{}
		f.ID, f.Identifier, f.Remediation = "id-of-"+id, id, &text
		return f
	}
	rows := []EngagementFinding{finding("F-1", "Some text."), finding("F-2", "Some text."), finding("F-3", "Some text."), finding("F-EMPTY", " ")}
	long := []EngagementFinding{finding("F-1", strings.Repeat("a", 20_000)), finding("F-2", strings.Repeat("a", 20_001))}
	answer := func(body string) func(int32, http.ResponseWriter) {
		return func(_ int32, w http.ResponseWriter) { _, _ = io.WriteString(w, body) }
	}
	none := "F-1 grammar_not_checked, F-2 grammar_not_checked, F-3 grammar_not_checked"

	for name, c := range map[string]struct {
		env     string
		rows    []EngagementFinding
		answer  func(call int32, w http.ResponseWriter)
		stopped bool // the service is not running
		want    string
		calls   int32
	}{
		"clean":            {rows: rows, answer: answer(`{"warnings":{"incompleteResults":false},"matches":[]}`), calls: 3},
		"server error":     {rows: rows, answer: func(_ int32, w http.ResponseWriter) { w.WriteHeader(503) }, want: none, calls: 3},
		"not LanguageTool": {rows: rows, answer: answer(`{"status":"ok"}`), want: none, calls: 3},
		"web page":         {rows: rows, answer: answer(`<html>`), want: none, calls: 3},
		"not running":      {rows: rows, stopped: true, want: none},
		"address refused":  {rows: rows, env: "production", want: none},
		"one of them fails": {rows: rows, answer: func(call int32, w http.ResponseWriter) {
			if call == 2 {
				w.WriteHeader(429)
				return
			}
			_, _ = io.WriteString(w, `{"matches":[{"message":"Possible typo"}]}`)
		}, want: "F-1 grammar, F-2 grammar_not_checked, F-3 grammar", calls: 3},
		"text too long":  {rows: long, answer: answer(`{"matches":[]}`), want: "F-2 grammar_partly_checked", calls: 2},
		"did not finish": {rows: rows[:1], answer: answer(`{"warnings":{"incompleteResults":true},"matches":[{"message":"Possible typo"}]}`), want: "F-1 grammar, F-1 grammar_partly_checked", calls: 1},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { c.answer(calls.Add(1), w) }))
			defer srv.Close()
			if c.stopped {
				srv.Close()
			}
			env := map[string]string{"LANGUAGE_TOOL_URL": srv.URL, "NODE_ENV": c.env}
			cfg, err := config.FromEnv(func(k string) string { return env[k] })
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, issue := range (&Service{d: &app.Deps{Config: cfg}}).grammarIssues(context.Background(), c.rows) {
				got = append(got, issue.Identifier+" "+issue.Code)
				if issue.FindingID != "id-of-"+issue.Identifier || !strings.HasPrefix(issue.Message, issue.Identifier+": ") || strings.Contains(issue.Message, srv.URL) {
					t.Errorf("%+v", issue)
				}
			}
			if strings.Join(got, ", ") != c.want || calls.Load() != c.calls {
				t.Errorf("got %q after %d calls, want %q after %d", strings.Join(got, ", "), calls.Load(), c.want, c.calls)
			}
		})
	}
}
