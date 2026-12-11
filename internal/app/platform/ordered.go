package platform

import (
	"bytes"
	"encoding/json"
	"net/http"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
)

// orderedObject is a JSON object that keeps key order (JS object semantics)
// so values copied from jsonb round-trip and error messages iterate in the
// same order as Object.entries.
type orderedObject []kv

type kv struct {
	Key   string
	Value json.RawMessage
}

func parseOrdered(raw []byte) orderedObject {
	out := orderedObject{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return out
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return out
		}
		key, _ := k.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return out
		}
		out.SetRaw(key, v)
	}
	return out
}

func (o orderedObject) index(key string) int {
	for i, e := range o {
		if e.Key == key {
			return i
		}
	}
	return -1
}

func (o *orderedObject) SetRaw(key string, v json.RawMessage) {
	if i := o.index(key); i >= 0 {
		(*o)[i].Value = v
		return
	}
	*o = append(*o, kv{key, v})
}

func (o *orderedObject) Set(key string, v any) { o.SetRaw(key, rawJSON(v)) }

func (o *orderedObject) Delete(key string) {
	if i := o.index(key); i >= 0 {
		*o = append((*o)[:i:i], (*o)[i+1:]...)
	}
}

func (o orderedObject) GetRaw(key string) (json.RawMessage, bool) {
	if i := o.index(key); i >= 0 {
		if string(o[i].Value) == "null" {
			return o[i].Value, true
		}
		return o[i].Value, true
	}
	return nil, false
}

func (o orderedObject) GetString(key string) string {
	raw, ok := o.GetRaw(key)
	if !ok {
		return ""
	}
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// GetOrNil mirrors `value ?? null`.
func (o orderedObject) GetOrNil(key string) any {
	raw, ok := o.GetRaw(key)
	if !ok {
		return nil
	}
	return raw
}

func (o orderedObject) Clone() orderedObject {
	out := make(orderedObject, len(o))
	copy(out, o)
	return out
}

func (o orderedObject) MarshalJSON() ([]byte, error) { return o.JSON(), nil }

func (o orderedObject) JSON() []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, e := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(e.Key)
		b.Write(k)
		b.WriteByte(':')
		if len(e.Value) == 0 {
			b.WriteString("null")
		} else {
			b.Write(e.Value)
		}
	}
	b.WriteByte('}')
	return b.Bytes()
}

// Map decodes the object for audit (Redact works on map[string]any).
func (o orderedObject) Map() map[string]any {
	m := map[string]any{}
	_ = json.Unmarshal(o.JSON(), &m)
	return m
}

// ---- audit helpers ----

type auditEv struct{ audit.Event }

// auditEvent builds an organisation-targeted event for actor (the shape the
// security actions used with recordAudit).
func auditEvent(actor authz.Actor, action string, metadata, previous, next map[string]any) auditEv {
	return auditEv{audit.Event{
		OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: action,
		TargetType: "organisation", TargetID: actor.OrganisationID,
		Metadata: metadata, PreviousValues: previous, NewValues: next,
	}}
}

func (e auditEv) withTarget(targetType, targetID string) auditEv {
	e.TargetType, e.TargetID = targetType, targetID
	return e
}

func audit_meta(r *http.Request) audit.RequestMeta { return audit.MetaFrom(r) }
