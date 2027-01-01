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

// A grammar check that did not happen must never read as "nothing found".
func TestGrammarCheckSaysWhatItCouldNotCheck(t *testing.T) {
	text := "Some text."
	rows := []EngagementFinding{}
	for _, id := range []string{"F-1", "F-2", "F-3", "F-4", "F-5", "F-6", "F-7"} {
		f := EngagementFinding{}
		f.Identifier, f.Remediation = id, &text
		rows = append(rows, f)
	}
	empty := EngagementFinding{}
	empty.Identifier = "F-EMPTY"
	rows = append(rows, empty)

	all := "F-1, F-2, F-3, F-4, F-5 and 2 more."
	for name, c := range map[string]struct {
		env     string
		answer  func(call int32, w http.ResponseWriter)
		stopped bool // the service is not running
		missing string
		calls   int32
		grammar int
	}{
		"clean":            {answer: func(_ int32, w http.ResponseWriter) { _, _ = io.WriteString(w, `{"matches":[]}`) }, calls: 7},
		"server error":     {answer: func(_ int32, w http.ResponseWriter) { w.WriteHeader(503) }, missing: all, calls: 7},
		"not LanguageTool": {answer: func(_ int32, w http.ResponseWriter) { _, _ = io.WriteString(w, `{"status":"ok"}`) }, missing: all, calls: 7},
		"web page":         {answer: func(_ int32, w http.ResponseWriter) { _, _ = io.WriteString(w, `<html>`) }, missing: all, calls: 7},
		"not running":      {stopped: true, missing: all},
		"address refused":  {env: "production", missing: all},
		"one of them fails": {answer: func(call int32, w http.ResponseWriter) {
			if call == 2 {
				w.WriteHeader(429)
				return
			}
			_, _ = io.WriteString(w, `{"matches":[{"message":"Possible typo"}]}`)
		}, missing: "F-2.", calls: 7, grammar: 6},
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
			s := &Service{d: &app.Deps{Config: cfg}}
			grammar, missing := 0, ""
			for _, issue := range s.grammarIssues(context.Background(), rows) {
				switch issue.Code {
				case "grammar":
					grammar++
				case "grammar_not_checked":
					missing += issue.Message
				}
			}
			if grammar != c.grammar || calls.Load() != c.calls {
				t.Errorf("%d grammar issues, %d calls", grammar, calls.Load())
			}
			if c.missing == "" && missing != "" || c.missing != "" && !strings.HasPrefix(missing, "Grammar was not checked for "+c.missing+" The LanguageTool") {
				t.Errorf("says %q", missing)
			}
			if strings.Contains(missing, srv.URL) || strings.Contains(missing, "F-EMPTY") {
				t.Errorf("says too much: %q", missing)
			}
		})
	}
}
