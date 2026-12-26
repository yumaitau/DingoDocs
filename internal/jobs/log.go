package jobs

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"time"
)

// Same key filter as redactSensitive in src/lib/observability/logger.ts.
var sensitiveKey = regexp.MustCompile(`(?i)authorization|cookie|password|passphrase|secret|token|credential|api.?key|private.?key|payload|body`)

// Redact replaces values under sensitive keys, recursively.
func Redact(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if sensitiveKey.MatchString(key) {
				out[key] = "[REDACTED]"
			} else {
				out[key] = Redact(item)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = Redact(item)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(v))
		for i, item := range v {
			if m, ok := Redact(item).(map[string]any); ok {
				out[i] = m
			}
		}
		return out
	}
	return value
}

// Log writes one structured JSON line in the structuredLog format.
func Log(level, event string, attributes map[string]any) {
	entry := map[string]any{}
	if attributes != nil {
		if redacted, ok := Redact(attributes).(map[string]any); ok {
			for key, value := range redacted {
				entry[key] = value
			}
		}
	}
	entry["timestamp"] = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	entry["level"] = level
	entry["event"] = event
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	if level == "error" || level == "warn" {
		fmt.Fprintln(os.Stderr, string(line))
	} else {
		fmt.Fprintln(os.Stdout, string(line))
	}
}
