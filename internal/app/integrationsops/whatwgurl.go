package integrationsops

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// canParseURL ports the failure conditions of the WHATWG URL parser
// (URL.canParse with no base), which zod 4's z.string().url() calls on the
// trimmed input. Only parseability is decided here; nothing is serialised.
// Verified case by case against Node's URL in testdata/zod-issues.json.
func canParseURL(input string) bool {
	// Strip leading/trailing C0 controls and spaces, then every tab/LF/CR.
	s := strings.TrimFunc(input, func(r rune) bool { return r <= 0x20 })
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)

	colon := strings.IndexByte(s, ':')
	if colon <= 0 || !isASCIIAlpha(s[0]) {
		return false
	}
	for i := 1; i < colon; i++ {
		c := s[i]
		if !isASCIIAlpha(c) && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	scheme := strings.ToLower(s[:colon])
	rest := s[colon+1:]
	switch scheme {
	case "file":
		return parseFileURL(rest)
	case "http", "https", "ws", "wss", "ftp":
		// Special authority: any run of / and \ is skipped.
		rest = strings.TrimLeft(rest, `/\`)
		return parseAuthority(authorityPart(rest, true), true)
	}
	if strings.HasPrefix(rest, "//") {
		return parseAuthority(authorityPart(rest[2:], false), false)
	}
	return true // opaque or path-only URLs never fail
}

func isASCIIAlpha(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }

// authorityPart is the text before the first path/query/fragment delimiter.
func authorityPart(s string, special bool) string {
	stops := "/?#"
	if special {
		stops = `/\?#`
	}
	if i := strings.IndexAny(s, stops); i >= 0 {
		return s[:i]
	}
	return s
}

func parseFileURL(rest string) bool {
	if len(rest) < 2 || !strings.ContainsRune(`/\`, rune(rest[0])) || !strings.ContainsRune(`/\`, rune(rest[1])) {
		return true
	}
	host := authorityPart(rest[2:], true)
	// A Windows drive letter ("C:" / "C|") is a path, not a host.
	if len(host) == 2 && isASCIIAlpha(host[0]) && (host[1] == ':' || host[1] == '|') {
		return true
	}
	if host == "" {
		return true
	}
	_, ok := parseHost(host, true)
	return ok
}

// parseAuthority validates [userinfo@]host[:port].
func parseAuthority(authority string, special bool) bool {
	hostPort := authority
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		hostPort = authority[at+1:]
		if hostPort == "" {
			return false // credentials without a host
		}
	}
	host, port := hostPort, ""
	inBrackets := false
	for i := 0; i < len(hostPort); i++ {
		switch hostPort[i] {
		case '[':
			inBrackets = true
		case ']':
			inBrackets = false
		case ':':
			if !inBrackets {
				host, port = hostPort[:i], hostPort[i+1:]
				i = len(hostPort)
			}
		}
	}
	if host == "" {
		// Special URLs need a host; non-special ones only when a port or
		// credentials were given.
		return !special && port == "" && hostPort == authority
	}
	if port != "" {
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return false
			}
		}
		if n, err := strconv.Atoi(strings.TrimLeft(port, "0") + "0"); err != nil || n/10 > 65535 {
			return false
		}
	}
	_, ok := parseHost(host, special)
	return ok
}

// idnaProfile approximates WHATWG "domain to ASCII" for non-ASCII hosts
// (UTS #46 non-transitional, CheckBidi and CheckJoiners on; CheckHyphens
// and UseSTD3ASCIIRules off).
var idnaProfile = idna.New(
	idna.MapForLookup(), idna.BidiRule(), idna.Transitional(false),
	idna.StrictDomainName(false), idna.CheckHyphens(false),
)

// forbiddenHost are the forbidden host code points; forbidden domain code
// points add C0 controls, % and U+007F.
const forbiddenHost = "\x00\t\n\r #/:<>?@[\\]^|"

// parseHost mirrors the host parser: IPv6 literals, opaque hosts for
// non-special schemes, and percent-decode + UTS #46 + IPv4 for special ones.
func parseHost(host string, special bool) (string, bool) {
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") || strings.Contains(host, "%") {
			return "", false
		}
		a, err := netip.ParseAddr(host[1 : len(host)-1])
		return host, err == nil && a.Is6()
	}
	if !special {
		for _, r := range host {
			if r != '%' && strings.ContainsRune(forbiddenHost, r) {
				return "", false
			}
		}
		return host, true
	}
	decoded, err := url.PathUnescape(strings.ReplaceAll(host, "+", "%2B"))
	if err != nil {
		decoded = percentDecodeLenient(host)
	}
	ascii := strings.ToLower(decoded)
	if !isASCII(decoded) {
		// Only non-ASCII input needs the UTS #46 mapping. Go's idna would
		// also reject xn-- labels that decode to pure ASCII, which Node's
		// URL accepts, so ASCII hosts bypass it.
		mapped, err := idnaProfile.ToASCII(decoded)
		if err != nil || mapped == "" {
			return "", false
		}
		ascii = mapped
	}
	if ascii == "" {
		return "", false
	}
	for _, r := range ascii {
		if r <= 0x1f || r == '%' || r == 0x7f || strings.ContainsRune(forbiddenHost, r) {
			return "", false
		}
	}
	if endsInNumber(ascii) {
		return ascii, parseIPv4(ascii)
	}
	return ascii, true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// percentDecodeLenient keeps malformed % sequences (WHATWG never fails).
func percentDecodeLenient(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b.WriteByte(byte(v))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || ((c|0x20) >= 'a' && (c|0x20) <= 'f')
}

// endsInNumber mirrors "ends in a number checker".
func endsInNumber(host string) bool {
	parts := strings.Split(host, ".")
	if parts[len(parts)-1] == "" {
		if len(parts) == 1 {
			return false
		}
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if last != "" && strings.IndexFunc(last, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
		return true
	}
	_, ok := ipv4Number(last)
	return ok
}

func ipv4Number(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	switch {
	case len(part) >= 2 && part[0] == '0' && (part[1]|0x20) == 'x':
		part, base = part[2:], 16
	case len(part) >= 2 && part[0] == '0':
		part, base = part[1:], 8
	}
	if part == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(part, base, 64)
	return n, err == nil
}

// parseIPv4 mirrors the IPv4 parser's failure rules.
func parseIPv4(host string) bool {
	parts := strings.Split(host, ".")
	if parts[len(parts)-1] == "" && len(parts) > 1 {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return false
	}
	numbers := make([]uint64, len(parts))
	for i, p := range parts {
		n, ok := ipv4Number(p)
		if !ok {
			return false
		}
		numbers[i] = n
	}
	for _, n := range numbers[:len(numbers)-1] {
		if n > 255 {
			return false
		}
	}
	limit := uint64(1) << (8 * (5 - len(numbers)))
	return numbers[len(numbers)-1] < limit
}

// jsTrim mirrors String.prototype.trim (WhiteSpace + LineTerminator).
func jsTrim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return (unicode.IsSpace(r) && r != 0x85) || r == 0xfeff })
}
