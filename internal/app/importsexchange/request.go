package importsexchange

// Request decoding with the semantics of the TS runtime:
//   - JSON bodies: jsonWithLimit (strict UTF-8 TextDecoder, which drops a
//     leading BOM, then JSON.parse).
//   - multipart bodies of the /api/v1 route: Response.formData() (undici).
//   - multipart bodies of server actions: Next's busboy + React decodeReply.
//   - validation failures: zod 4 issues (codes, paths, messages and the
//     extra fields such as expected/values/origin/minimum/maximum).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/httpx"
)

// ---- JavaScript values -----------------------------------------------------

// jsUndefined is a missing property / form entry (`undefined`).
type jsUndefined struct{}

// jsFile is a FormData File entry.
type jsFile struct {
	name string
	data []byte
}

// zodTypeName is zod 4's name for the received type in invalid_type issues.
func zodTypeName(v any) string {
	switch v.(type) {
	case jsUndefined:
		return "undefined"
	case nil:
		return "null"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case *jsFile:
		return "File"
	}
	return "object"
}

// jsTruthy is ToBoolean for the values a form or JSON body can carry.
func jsTruthy(v any) bool {
	switch x := v.(type) {
	case jsUndefined, nil:
		return false
	case string:
		return x != ""
	case *jsFile:
		return true
	}
	return scanner.Truthy(v)
}

// ---- zod 4 issues ----------------------------------------------------------

// zodIssue is one zod 4 issue; fields keep zod's key order.
type zodIssue struct {
	fields []any // key, value pairs (path and message included)
	msg    string
}

func (z zodIssue) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i := 0; i+1 < len(z.fields); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(z.fields[i])
		v, err := json.Marshal(z.fields[i+1])
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func zodPath(path []any) []any {
	if path == nil {
		return []any{}
	}
	return path
}

func zodInvalidType(expected string, received any, path ...any) zodIssue {
	msg := "Invalid input: expected " + expected + ", received " + zodTypeName(received)
	return zodIssue{fields: []any{"expected", expected, "code", "invalid_type", "path", zodPath(path), "message", msg}, msg: msg}
}

// zodNotFile is z.instanceof(File) (a custom check: code comes first).
func zodNotFile(received any) zodIssue {
	msg := "Invalid input: expected File, received " + zodTypeName(received)
	return zodIssue{fields: []any{"code", "invalid_type", "expected", "File", "path", []any{}, "message", msg}, msg: msg}
}

func zodInvalidValue(values []string, path ...any) zodIssue {
	msg := `Invalid option: expected one of "` + strings.Join(values, `"|"`) + `"`
	return zodIssue{fields: []any{"code", "invalid_value", "values", values, "path", zodPath(path), "message", msg}, msg: msg}
}

func zodTooSmall(minimum int, path ...any) zodIssue {
	msg := "Too small: expected string to have >=" + strconv.Itoa(minimum) + " characters"
	return zodIssue{fields: []any{"origin", "string", "code", "too_small", "minimum", minimum, "inclusive", true, "path", zodPath(path), "message", msg}, msg: msg}
}

func zodTooBig(maximum int, path ...any) zodIssue {
	msg := "Too big: expected string to have <=" + strconv.Itoa(maximum) + " characters"
	return zodIssue{fields: []any{"origin", "string", "code", "too_big", "maximum", maximum, "inclusive", true, "path", zodPath(path), "message", msg}, msg: msg}
}

// zodUUIDPattern is the pattern zod 4 reports for z.string().uuid().
const zodUUIDPattern = `/^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/`

func zodInvalidUUID(path ...any) zodIssue {
	return zodIssue{fields: []any{"origin", "string", "code", "invalid_format", "format", "uuid", "pattern", zodUUIDPattern,
		"path", zodPath(path), "message", "Invalid UUID"}, msg: "Invalid UUID"}
}

// zodError is a ZodError (400 validation_error with the issues as details).
func zodError(issues ...zodIssue) *apperr.Error {
	e := apperr.Validation()
	e.Details = issues
	return e
}

// parseUUID is z.string().uuid().parse(v) (issues at path []).
func parseUUID(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", zodError(zodInvalidType("string", v))
	}
	if !isZodUUID(s) {
		return "", zodError(zodInvalidUUID())
	}
	return s, nil
}

// ---- JSON bodies -----------------------------------------------------------

// decodeJSONBody mirrors jsonWithLimit: size cap (413), fatal UTF-8 decode
// that drops a leading BOM, then JSON.parse; failures are invalid_json.
func decodeJSONBody(r *http.Request, limit int64) (any, error) {
	body, err := httpx.ReadBody(r, limit)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(body) {
		return nil, apperr.InvalidJSON()
	}
	v, err := scanner.ParseJSON(string(bytes.TrimPrefix(body, []byte("\ufeff"))))
	if err != nil {
		return nil, apperr.InvalidJSON()
	}
	return v, nil
}

// ---- multipart bodies ------------------------------------------------------

// formFlavour selects whose multipart parser is mirrored.
type formFlavour int

const (
	// undiciForm is Response.formData() (route handlers).
	undiciForm formFlavour = iota
	// busboyForm is Next's server-action decoding (busboy + React).
	busboyForm
)

// errFormData is undici's TypeError (a plain error: a 500 in API routes).
var errFormData = errors.New("Failed to parse body as FormData.")

type formEntry struct {
	name  string
	value any // string or *jsFile
}

type formData struct{ entries []formEntry }

// get is FormData.get: the first entry, or nil (null) when absent.
func (f *formData) get(name string) any {
	for _, e := range f.entries {
		if e.name == name {
			return e.value
		}
	}
	return nil
}

// file returns the first entry when it is a File.
func (f *formData) file(name string) *jsFile {
	file, _ := f.get(name).(*jsFile)
	return file
}

// readFormData reads the body (capped at limit) and parses it as
// multipart/form-data like the given runtime.
func readFormData(r *http.Request, limit int64, flavour formFlavour) (*formData, error) {
	body, err := httpx.ReadBody(r, limit)
	if err != nil {
		return nil, err
	}
	return parseFormData(body, r.Header.Get("Content-Type"), flavour)
}

func parseFormData(body []byte, contentType string, flavour formFlavour) (*formData, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		return nil, errFormData
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	form := &formData{}
	for {
		// NextRawPart: no quoted-printable decoding (neither runtime does it).
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return form, nil
		}
		if err != nil {
			return nil, errFormData
		}
		var name, filename string
		var hasFilename bool
		if flavour == undiciForm {
			var ok bool
			if name, filename, hasFilename, ok = undiciDisposition(part.Header.Get("Content-Disposition")); !ok {
				_ = part.Close()
				return nil, errFormData
			}
		} else {
			disposition, dparams, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
			var hasName bool
			name, hasName = dparams["name"]
			if err != nil || disposition != "form-data" || !hasName {
				_ = part.Close()
				return nil, errFormData
			}
			filename, hasFilename = dparams["filename"] // filename* is decoded into it
		}
		data, err := io.ReadAll(part)
		_ = part.Close()
		if err != nil {
			return nil, errFormData
		}
		encoding := strings.ToLower(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding")))
		var isFile bool
		switch flavour {
		case undiciForm:
			if encoding == "base64" {
				data, _ = base64.StdEncoding.DecodeString(strings.Map(dropBase64Noise, string(data)))
			}
			// A filename parameter (even "") makes a File; names keep paths.
			isFile = hasFilename
		case busboyForm:
			if encoding == "base64" {
				return nil, errors.New("React doesn't accept base64 encoded file uploads")
			}
			// busboy ignores an empty filename and strips directories.
			hasFilename = hasFilename && filename != ""
			if hasFilename {
				filename = busboyBasename(filename)
			}
			isFile = hasFilename || strings.EqualFold(mediaTypeOf(part.Header.Get("Content-Type")), "application/octet-stream")
		}
		if isFile {
			form.entries = append(form.entries, formEntry{name, &jsFile{name: filename, data: data}})
		} else {
			// UTF-8 decoding without BOM stripping, replacing invalid bytes.
			form.entries = append(form.entries, formEntry{name, strings.ToValidUTF8(string(data), "\ufffd")})
		}
	}
}

func dropBase64Noise(r rune) rune {
	if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
		return -1
	}
	return r
}

func mediaTypeOf(contentType string) string {
	mt, _, _ := mime.ParseMediaType(contentType)
	return mt
}

// undiciDisposition mirrors the content-disposition branch of undici's
// parseMultipartFormDataHeaders: token or quoted values (quoted values are
// not unescaped; %0A, %0D and %22 are decoded), filename* (utf-8”) wins
// over filename, and a missing name is a parse failure.
func undiciDisposition(header string) (name, filename string, hasFilename, ok bool) {
	in := []byte(header)
	i := 0
	isToken := func(c byte) bool {
		return c < 0x7f && c > 0x20 && !strings.ContainsRune(`()<>@,;:\"/[]?=`, rune(c))
	}
	collect := func(pred func(byte) bool) []byte {
		start := i
		for i < len(in) && pred(in[i]) {
			i++
		}
		return in[start:i]
	}
	if !strings.EqualFold(string(collect(isToken)), "form-data") {
		return "", "", false, false
	}
	hasName, extended := false, false
	for i < len(in) {
		if in[i] == ';' {
			i++
		}
		collect(func(c byte) bool { return c == ' ' || c == '\t' })
		attr := strings.ToLower(string(collect(func(c byte) bool { return isToken(c) && c != '=' && c != '*' })))
		if attr == "" {
			break
		}
		isExtended := i < len(in) && in[i] == '*'
		if isExtended {
			i++
		}
		if i >= len(in) || in[i] != '=' {
			break
		}
		i++
		collect(func(c byte) bool { return c == ' ' || c == '\t' })
		var value string
		switch {
		case isExtended:
			raw := collect(func(c byte) bool { return c != ' ' && c != '\r' && c != '\n' && c != ';' })
			if len(raw) < 7 || !strings.EqualFold(string(raw[:5]), "utf-8") {
				return "", "", false, false
			}
			decoded, err := url.PathUnescape(strings.ToValidUTF8(string(raw[7:]), "\ufffd"))
			if err != nil {
				return "", "", false, false // decodeURIComponent throws URIError
			}
			value = decoded
		case i < len(in) && in[i] == '"':
			i++
			quoted := collect(func(c byte) bool { return c != '\n' && c != '\r' && c != '"' })
			if i >= len(in) || in[i] != '"' {
				return "", "", false, false
			}
			i++
			value = percentQuote.Replace(strings.ToValidUTF8(string(quoted), "\ufffd"))
		default:
			value = strings.ToValidUTF8(string(collect(func(c byte) bool { return isToken(c) && c != ';' })), "\ufffd")
		}
		switch attr {
		case "name":
			name, hasName = value, true
		case "filename":
			if isExtended {
				filename, hasFilename, extended = value, true, true
			} else if !extended {
				filename, hasFilename = value, true
			}
		}
	}
	return name, filename, hasFilename, hasName
}

// percentQuote is `.replace(/%0A/ig, "\n").replace(/%0D/ig, "\r").replace(/%22/g, '"')`.
var percentQuote = strings.NewReplacer("%0A", "\n", "%0a", "\n", "%0D", "\r", "%0d", "\r", "%22", `"`)

// busboyBasename mirrors busboy's basename() (preservePath: false).
func busboyBasename(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	if name == "." || name == ".." {
		return ""
	}
	return name
}

// fileText is File.text(): UTF-8 with replacement characters, BOM dropped.
func (f *jsFile) text() string { return lossyUTF8(f.data) }
