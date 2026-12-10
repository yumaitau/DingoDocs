package platform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// form is a decoded server-action body: the SPA posts formObject(form), so
// every value is a string (or a list for repeated fields). get mirrors
// FormData.get: the first value, ok=false when the field is absent.
type form map[string]any

func readForm(r *http.Request) (form, error) {
	f := form{}
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &f); err != nil {
		return nil, err
	}
	return f, nil
}

func (f form) get(name string) (string, bool) {
	v, ok := f[name]
	if !ok || v == nil {
		return "", false
	}
	switch t := v.(type) {
	case string:
		return t, true
	case []any:
		if len(t) == 0 {
			return "", false
		}
		if s, ok := t[0].(string); ok {
			return s, true
		}
		return fmt.Sprint(t[0]), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(t), true
	default:
		return fmt.Sprint(t), true
	}
}

// orEmpty mirrors `formData.get(x) || undefined`: "" counts as absent.
func (f form) orEmpty(name string) (string, bool) {
	v, ok := f.get(name)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

// checkbox mirrors formData.get(name) === "on".
func (f form) checkbox(name string) bool {
	v, _ := f.get(name)
	return v == "on"
}

// ---- zod-equivalent field checks (messages match zod v4 defaults) ----

func fieldErr(field, message string) *apperr.Error {
	e := apperr.ValidationField(field, message)
	// userFacingError() returns the first zod issue message.
	e.Message = message
	return e
}

func requireString(f form, field string) (string, error) {
	v, ok := f.get(field)
	if !ok {
		return "", fieldErr(field, "Invalid input: expected string, received null")
	}
	return v, nil
}

func tooSmall(field string, n int) error {
	return fieldErr(field, fmt.Sprintf("Too small: expected string to have >=%d characters", n))
}

func tooBig(field string, n int) error {
	return fieldErr(field, fmt.Sprintf("Too big: expected string to have <=%d characters", n))
}

// lengthCheck mirrors .min(min).max(max) on a (possibly trimmed) string;
// zod counts UTF-16 code units, which equals runes for the BMP.
func lengthCheck(field, v string, min, max int) error {
	n := utf16Len(v)
	if min > 0 && n < min {
		return tooSmall(field, min)
	}
	if max > 0 && n > max {
		return tooBig(field, max)
	}
	return nil
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	if !utf8.ValidString(s) {
		return len(s)
	}
	return n
}

func uuidField(f form, field string) (string, error) {
	v, ok := f.get(field)
	if !ok {
		return "", fieldErr(field, "Invalid input: expected string, received null")
	}
	if !db.IsUUID(v) {
		return "", fieldErr(field, "Invalid UUID")
	}
	return v, nil
}

func enumField(f form, field string, values []string) (string, error) {
	v, ok := f.get(field)
	if ok {
		for _, allowed := range values {
			if v == allowed {
				return v, nil
			}
		}
	}
	quoted := make([]string, len(values))
	for i, s := range values {
		quoted[i] = strconv.Quote(s)
	}
	return "", fieldErr(field, "Invalid option: expected one of "+strings.Join(quoted, "|"))
}

// isEmail approximates zod's email check (single @, dotted domain, no spaces).
func isEmail(v string) bool {
	if strings.ContainsAny(v, " \t\r\n") || strings.Count(v, "@") != 1 {
		return false
	}
	addr, err := mail.ParseAddress(v)
	if err != nil || addr.Address != v {
		return false
	}
	at := strings.LastIndex(v, "@")
	domain := v[at+1:]
	return strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".") && at > 0
}

func emailField(f form, field string) (string, error) {
	v, err := requireString(f, field)
	if err != nil {
		return "", err
	}
	if !isEmail(v) {
		return "", fieldErr(field, "Invalid email address")
	}
	return v, nil
}

// isURL mirrors z.string().url() (WHATWG URL parse with a scheme and host).
func isURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme != "" && (u.Host != "" || u.Opaque != "")
}

// ok writes the server-action success envelope {"ok":true,"data"?:...}.
type actionResult struct {
	OK       bool   `json:"ok"`
	Redirect string `json:"redirect,omitempty"`
	Data     any    `json:"data,omitempty"`
}

func writeOK(w http.ResponseWriter, data any) {
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Data: data})
}

func writeRedirect(w http.ResponseWriter, to string) {
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Redirect: to})
}

// stateResult mirrors the useActionState objects ({message,error,secret}).
type stateResult struct {
	Secret  string `json:"secret,omitempty"`
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

// userFacing mirrors src/lib/errors.ts#userFacingError for state actions.
func userFacing(err error, fallback string) string {
	if httpx.IsDatabaseError(err) {
		return fallback
	}
	if e, ok := apperr.As(err); ok {
		if e.Code == "validation_error" {
			if issues, ok := e.Details.([]apperr.Issue); ok && len(issues) > 0 {
				return issues[0].Message
			}
		}
		if e.Message != "" {
			return e.Message
		}
		return fallback
	}
	if err == nil || err.Error() == "" {
		return fallback
	}
	return err.Error()
}

func rawJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func privateNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
}

// trimJS mirrors String.prototype.trim (Unicode white space, line
// terminators and the BOM), which zod .trim() uses.
func trimJS(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
}
