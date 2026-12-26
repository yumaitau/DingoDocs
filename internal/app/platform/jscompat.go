package platform

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

// Small ports of JavaScript / zod / WHATWG behaviour the TS code relied on
// implicitly. Each one is pinned by unit tests against values produced by
// Node 26 (see unit_test.go).

// formEncode mirrors URLSearchParams serialisation
// (application/x-www-form-urlencoded): alphanumerics and "*-._" stay as-is,
// space becomes "+", every other UTF-8 byte is percent-encoded. Unlike
// url.QueryEscape, "*" is kept and "~" is encoded.
func formEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '*', c == '-', c == '.', c == '_':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// zodEmail is zod v4's default email regex (z.string().email()).
var zodEmail = regexp.MustCompile(`^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$`)

// isEmail mirrors z.string().email() (ASCII local part, dotted domain).
func isEmail(v string) bool { return zodEmail.MatchString(v) }

// whatwgURL is the subset of a WHATWG URL record the TS code read.
type whatwgURL struct {
	Protocol string // "https:"
	Host     string // host[:port], default port omitted, ASCII lower-cased
}

var (
	urlScheme       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+\-.]*:`)
	forbiddenHost   = regexp.MustCompile("[\x00\t\n\r #/:<>?@\\[\\\\\\]^|%]")
	specialDefaults = map[string]string{"http:": "80", "https:": "443", "ws:": "80", "wss:": "443", "ftp:": "21", "file:": ""}
)

// parseWHATWGURL approximates `new URL(value)` for absolute URLs: it accepts
// what Node accepts for the cases DingoDocs validates (zod .url(), SAML entry
// points, Jira base URLs), including "https:host" and backslashes in special
// schemes, which Go's url.Parse rejects. Known gaps: IDNA (non-ASCII hosts are
// lower-cased, not punycoded) and IPv4 shorthand ("0x7f.1") normalisation.
func parseWHATWGURL(value string) (whatwgURL, bool) {
	// Strip leading/trailing C0 controls and space, remove tab/LF/CR.
	s := strings.TrimFunc(value, func(r rune) bool { return r <= 0x20 })
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	scheme := urlScheme.FindString(s)
	if scheme == "" {
		return whatwgURL{}, false
	}
	protocol := strings.ToLower(scheme)
	rest := s[len(scheme):]
	defaultPort, special := specialDefaults[protocol]
	if !special {
		// Opaque or authority-based non-special URLs ("mailto:x", "foo:bar").
		if strings.HasPrefix(rest, "//") {
			authority := rest[2:]
			if i := strings.IndexAny(authority, "/?#"); i >= 0 {
				authority = authority[:i]
			}
			host, ok := parseAuthorityHost(authority, "", false)
			return whatwgURL{Protocol: protocol, Host: host}, ok
		}
		return whatwgURL{Protocol: protocol}, true
	}
	if protocol == "file:" {
		return whatwgURL{Protocol: protocol}, true
	}
	rest = strings.TrimLeft(rest, `/\`)
	authority := rest
	if i := strings.IndexAny(authority, `/\?#`); i >= 0 {
		authority = authority[:i]
	}
	host, ok := parseAuthorityHost(authority, defaultPort, true)
	if !ok || host == "" {
		return whatwgURL{}, false
	}
	return whatwgURL{Protocol: protocol, Host: host}, true
}

func parseAuthorityHost(authority, defaultPort string, special bool) (string, bool) {
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.Index(authority, "]")
		if end < 0 {
			return "", false
		}
		literal := authority[1:end]
		if literal == "" || strings.Trim(strings.ToLower(literal), "0123456789abcdef:.") != "" {
			return "", false
		}
		after := authority[end+1:]
		if after != "" && !strings.HasPrefix(after, ":") {
			return "", false
		}
		host, port = strings.ToLower(authority[:end+1]), strings.TrimPrefix(after, ":")
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		host, port = host[:i], host[i+1:]
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 0 || n > 65535 || strings.ContainsAny(port, "+-") {
			return "", false
		}
		port = strconv.Itoa(n)
		if port == defaultPort {
			port = ""
		}
	}
	if !strings.HasPrefix(host, "[") {
		if special && host == "" {
			return "", false
		}
		if forbiddenHost.MatchString(host) || !utf8.ValidString(host) {
			return "", false
		}
		host = strings.ToLower(host)
	}
	if port != "" {
		return host + ":" + port, true
	}
	return host, true
}

// isURL mirrors z.string().url(): `URL.parse(value.trim())` succeeds.
func isURL(v string) bool {
	_, ok := parseWHATWGURL(trimJS(v))
	return ok
}

// localeCompare mirrors String.prototype.localeCompare with Node's default
// (en-US, ICU root collation). Not safe for concurrent use; create one per
// sort.
func newLocaleCompare() func(a, b string) int {
	c := collate.New(language.AmericanEnglish)
	return func(a, b string) int { return c.CompareString(a, b) }
}

// sliceUTF16 mirrors String.prototype.slice(0, n) on UTF-16 code units. A
// surrogate pair split by the cut is dropped (Go strings cannot hold a lone
// surrogate; JS would keep half of it).
func sliceUTF16(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xFFFF {
			w = 2
		}
		if units+w > n {
			return s[:i]
		}
		units += w
	}
	return s
}

// zodTypeName is the "received" word zod v4 uses in invalid_type messages.
func zodTypeName(raw json.RawMessage) string {
	t := strings.TrimSpace(string(raw))
	switch {
	case t == "null":
		return "null"
	case t == "true" || t == "false":
		return "boolean"
	case strings.HasPrefix(t, `"`):
		return "string"
	case strings.HasPrefix(t, "["):
		return "array"
	case strings.HasPrefix(t, "{"):
		return "object"
	default:
		return "number"
	}
}

// jsonParseError mirrors the V8 SyntaxError message of JSON.parse(body) for
// the failures a misbehaving HTTP peer produces: empty/truncated input,
// an unexpected leading token (HTML or plain text) and trailing data. Other
// syntax errors fall back to the "Unexpected token" form at Go's offset.
// Returns nil when body is valid JSON.
func jsonParseError(body []byte) error {
	if json.Valid(body) {
		return nil
	}
	text := string(body)
	if strings.TrimLeft(text, " \t\r\n") == "" {
		return errors.New("Unexpected end of JSON input")
	}
	dec := json.NewDecoder(strings.NewReader(text))
	var v any
	err := dec.Decode(&v)
	if err == nil {
		// A complete value followed by more data.
		offset := int(dec.InputOffset())
		if offset < 0 || offset > len(text) {
			offset = len(text)
		}
		rest := text[offset:]
		pos := offset + len(rest) - len(strings.TrimLeft(rest, " \t\r\n"))
		return fmt.Errorf("Unexpected non-whitespace character after JSON at position %s", v8Position(text, pos))
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return errors.New("Unexpected end of JSON input")
	}
	pos := 0
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) && syntax.Offset > 0 {
		pos = int(syntax.Offset) - 1
	} else {
		pos = len(text) - len(strings.TrimLeft(text, " \t\r\n"))
	}
	if pos < 0 {
		pos = 0
	}
	if pos >= len(text) {
		return errors.New("Unexpected end of JSON input")
	}
	r, _ := utf8.DecodeRuneInString(text[pos:])
	return fmt.Errorf("Unexpected token '%c', %s is not valid JSON", r, v8Context(text, pos))
}

// v8Context mirrors JsonParser::ReportUnexpectedToken's source excerpt:
// the whole source below 21 UTF-16 units, else 10 units either side.
func v8Context(text string, bytePos int) string {
	units := utf16.Encode([]rune(text))
	pos := len(utf16.Encode([]rune(text[:bytePos])))
	const context = 10
	if len(units) < 2*context+1 {
		return `"` + text + `"`
	}
	start, end := max(0, pos-context), min(len(units), pos+context)
	out := `"` + string(utf16.Decode(units[start:end])) + `"`
	if start > 0 {
		out = "..." + out
	}
	if end < len(units) {
		out += "..."
	}
	return out
}

// v8Position formats "N (line L column C)" with UTF-16 positions.
func v8Position(text string, bytePos int) string {
	before := text[:bytePos]
	pos := len(utf16.Encode([]rune(before)))
	line := strings.Count(before, "\n") + 1
	lastLine := before[strings.LastIndex(before, "\n")+1:]
	column := len(utf16.Encode([]rune(lastLine))) + 1
	return fmt.Sprintf("%d (line %d column %d)", pos, line, column)
}

// parsesWithNegativeSerial reports whether der is a certificate Go refuses
// only because its serial number is negative: the serial is replaced by a
// positive one and the result must parse. Node (OpenSSL) accepts these.
func parsesWithNegativeSerial(der []byte) bool {
	var cert struct {
		TBS    asn1.RawValue
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &cert); err != nil || len(rest) > 0 {
		return false
	}
	var fields []asn1.RawValue
	rest := cert.TBS.Bytes
	for len(rest) > 0 {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return false
		}
		fields = append(fields, v)
	}
	serial := 0
	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == 0 {
		serial = 1
	}
	if serial >= len(fields) || fields[serial].Tag != asn1.TagInteger || len(fields[serial].Bytes) == 0 || fields[serial].Bytes[0]&0x80 == 0 {
		return false
	}
	positive, err := asn1.Marshal(1)
	if err != nil {
		return false
	}
	var body []byte
	for i, f := range fields {
		if i == serial {
			body = append(body, positive...)
		} else {
			body = append(body, f.FullBytes...)
		}
	}
	tbs, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	if err != nil {
		return false
	}
	rebuilt, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, cert.SigAlg, cert.Sig})
	if err != nil {
		return false
	}
	_, err = x509.ParseCertificate(rebuilt)
	return err == nil
}
