// Package logx writes structured JSON log lines in the exact format of
// structuredLog in src/lib/observability/logger.ts (timestamp, level, event,
// redacted attributes). It delegates to internal/jobs so both stay identical.
package logx

import "dingodocs/internal/jobs"

// Log writes one line. level is debug|info|warn|error.
func Log(level, event string, attributes map[string]any) {
	if attributes == nil {
		attributes = map[string]any{}
	}
	jobs.Log(level, event, attributes)
}

func Info(event string, attributes map[string]any)  { Log("info", event, attributes) }
func Warn(event string, attributes map[string]any)  { Log("warn", event, attributes) }
func Error(event string, attributes map[string]any) { Log("error", event, attributes) }

// Redact mirrors redactSensitive.
func Redact(value any) any { return jobs.Redact(value) }
