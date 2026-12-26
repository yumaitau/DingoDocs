package mcp

import (
	"math/big"
	"net/netip"
	"net/url"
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
		n := new(big.Int)
		n.SetString(port, 10)
		if n.Cmp(big.NewInt(65535)) > 0 {
			return false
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

func ipv4Number(s string) (*big.Int, bool) {
	if s == "" {
		return nil, false
	}
	base := 10
	switch {
	case len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X"):
		s, base = s[2:], 16
	case len(s) >= 2 && s[0] == '0':
		s, base = s[1:], 8
	}
	if s == "" {
		return big.NewInt(0), true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch base {
		case 8:
			if c < '0' || c > '7' {
				return nil, false
			}
		case 10:
			if c < '0' || c > '9' {
				return nil, false
			}
		case 16:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return nil, false
			}
		}
	}
	n, ok := new(big.Int).SetString(s, base)
	return n, ok
}

func validIPv4(host string) bool {
	parts := ipv4Parts(host)
	if len(parts) > 4 {
		return false
	}
	nums := make([]*big.Int, len(parts))
	for i, p := range parts {
		n, ok := ipv4Number(p)
		if !ok {
			return false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n.Cmp(big.NewInt(255)) > 0 {
			return false
		}
	}
	limit := new(big.Int).Exp(big.NewInt(256), big.NewInt(int64(5-len(nums))), nil)
	return nums[len(nums)-1].Cmp(limit) < 0
}
