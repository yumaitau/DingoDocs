package mcp

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// CanParseURL approximates WHATWG URL.canParse(input) (no base), which is
// what zod's z.string().url() calls. It covers the rules that decide
// acceptance: scheme syntax, special-scheme hosts (forbidden code points,
// IPv4 "ends in a number" parsing, IPv6 brackets), ports and opaque hosts.
// IDNA mapping of non-ASCII domains is not modelled (non-ASCII labels are
// accepted, as Node accepts typical internationalised hostnames).
func CanParseURL(input string) bool {
	input = strings.TrimFunc(input, func(r rune) bool { return r <= 0x20 })
	input = stripTabAndNewline(input)
	colon := strings.IndexByte(input, ':')
	if colon <= 0 || !isSchemeStart(input[0]) {
		return false
	}
	scheme := strings.ToLower(input[:colon])
	for i := 1; i < len(scheme); i++ {
		c := scheme[i]
		if !(isAlpha(c) || isDigit(c) || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	rest := input[colon+1:]
	switch scheme {
	case "http", "https", "ws", "wss", "ftp":
		rest = strings.TrimLeft(rest, `/\`)
		return parseAuthority(rest, true, false)
	case "file":
		if strings.HasPrefix(rest, "//") || strings.HasPrefix(rest, `\\`) {
			return parseAuthority(rest[2:], true, true)
		}
		return true
	default:
		if strings.HasPrefix(rest, "//") {
			return parseAuthority(rest[2:], false, true)
		}
		return true // opaque path
	}
}

func isSchemeStart(c byte) bool { return isAlpha(c) }
func isAlpha(c byte) bool       { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isDigit(c byte) bool       { return c >= '0' && c <= '9' }

func parseAuthority(rest string, special, allowEmptyHost bool) bool {
	end := len(rest)
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '/' || c == '?' || c == '#' || (special && c == '\\') {
			end = i
			break
		}
	}
	authority := rest[:end]
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
		if authority == "" {
			return false // credentials without a host
		}
	}
	host, port := authority, ""
	if strings.HasPrefix(host, "[") {
		closeIdx := strings.IndexByte(host, ']')
		if closeIdx < 0 {
			return false
		}
		if _, err := netip.ParseAddr(host[1:closeIdx]); err != nil || strings.Contains(host[1:closeIdx], "%") {
			return false
		}
		after := host[closeIdx+1:]
		if after != "" {
			if after[0] != ':' {
				return false
			}
			port = after[1:]
		}
		host = "ipv6"
	} else if i := strings.IndexByte(host, ':'); i >= 0 {
		host, port = host[:i], host[i+1:]
	}
	if port != "" {
		for i := 0; i < len(port); i++ {
			if !isDigit(port[i]) {
				return false
			}
		}
		trimmedPort := strings.TrimLeft(port, "0")
		if len(trimmedPort) > 5 {
			return false
		}
		if trimmedPort != "" {
			n, err := strconv.ParseUint(trimmedPort, 10, 64)
			if err != nil || n > 65535 {
				return false
			}
		}
	}
	if host == "" {
		if strings.Contains(authority, ":") && port != "" {
			return false // "http://:80"
		}
		return allowEmptyHost
	}
	if host == "ipv6" {
		return true
	}
	if !special {
		for _, r := range host {
			if isForbiddenHost(r) {
				return false
			}
		}
		return true
	}
	decoded, err := url.PathUnescape(host)
	if err != nil {
		decoded = host
	}
	if decoded == "" {
		return false
	}
	for _, r := range decoded {
		if isForbiddenHost(r) || r < 0x20 || r == '%' || r == 0x7f {
			return false
		}
	}
	if endsInNumber(decoded) {
		return validIPv4(decoded)
	}
	return true
}

func isForbiddenHost(r rune) bool {
	switch r {
	case 0, '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|':
		return true
	}
	return false
}

func ipv4Parts(host string) []string {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

func endsInNumber(host string) bool {
	parts := ipv4Parts(host)
	last := parts[len(parts)-1]
	if last == "" {
		return false
	}
	allDigits := true
	for i := 0; i < len(last); i++ {
		if !isDigit(last[i]) {
			allDigits = false
		}
	}
	if allDigits {
		return true
	}
	_, ok := ipv4Number(last)
	return ok
}

// ipv4Overflow is strictly >= 256^4 so validIPv4 rejects any overflowing
// label immediately in O(N) time without big.Int allocation or quadratic parsing.
const ipv4Overflow uint64 = 1 << 32

func ipv4Number(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	switch {
	case len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X"):
		s, base = s[2:], 16
	case len(s) >= 2 && s[0] == '0':
		s, base = s[1:], 8
	}
	if s == "" {
		return 0, true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch base {
		case 8:
			if c < '0' || c > '7' {
				return 0, false
			}
		case 10:
			if c < '0' || c > '9' {
				return 0, false
			}
		case 16:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return 0, false
			}
		}
	}
	digits := strings.TrimLeft(s, "0")
	if digits == "" {
		return 0, true
	}
	// Max digits that can represent a value < 2^32 (0xffffffff / 4294967295 / 037777777777).
	maxDigits := 10
	if base == 16 {
		maxDigits = 8
	} else if base == 8 {
		maxDigits = 11
	}
	if len(digits) > maxDigits {
		return ipv4Overflow, true
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil || n >= ipv4Overflow {
		return ipv4Overflow, true
	}
	return n, true
}

func validIPv4(host string) bool {
	parts := ipv4Parts(host)
	if len(parts) > 4 {
		return false
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		n, ok := ipv4Number(p)
		if !ok {
			return false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return false
		}
	}
	limit := uint64(1) << (8 * uint(5-len(nums)))
	return nums[len(nums)-1] < limit
}
