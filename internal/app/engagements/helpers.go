package engagements

import (
	"encoding/json"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
)

type appRouter = app.Router

type auditInput = audit.Event

// jsonObject is a mutable JSON object read from a jsonb column. jsonb
// normalises key order on write, so a map is exact.
type jsonObject map[string]any

func orderedObject(raw *string) jsonObject {
	out := jsonObject{}
	if raw != nil {
		var parsed any
		if json.Unmarshal([]byte(*raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				out = m
			}
		}
	}
	return out
}

func (o jsonObject) set(key string, value any) { o[key] = value }
func (o jsonObject) del(key string)            { delete(o, key) }

func (o jsonObject) json() json.RawMessage {
	b, _ := json.Marshal(map[string]any(o))
	return b
}
