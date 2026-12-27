package authcore

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// Ports better-auth 1.7.25 src/auth/trusted-origins.ts matchesOriginPattern
// and src/utils/wildcard.ts wildcardMatch (default separator "/"), so
// wildcard TRUSTED_ORIGINS entries ("https://*.example.com",
// "*.example.com", "http://192.168.*.*:3000") behave as in Better Auth.

var controlChars = regexp.MustCompile("[\u0000-\u001f\u007f-\u009f]")

// parseSpecialURL validates an authority-bearing URL for origin checks,
// rejecting control characters, userinfo (@), and backslashes in the
// authority (where WHATWG browsers and Go's RFC 3986 net/url diverge).
func parseSpecialURL(raw string, allowExtraSchemes bool) (*url.URL, bool) {
	if controlChars.MatchString(raw) {
		return nil, false
	}
	_, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return nil, false
	}
	authority := rest
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if authority == "" || strings.Contains(authority, `\`) {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		return u, true
	case "ws", "wss", "ftp":
		if allowExtraSchemes {
			return u, true
		}
	}
	return nil, false
}

// jsOrigin mirrors getOrigin(url): new URL(url).origin, null (ok=false)
// when unparsable or opaque. Host is lower-cased, default ports dropped.
func jsOrigin(raw string) (string, bool) {
	u, ok := parseSpecialURL(raw, true)
	if !ok {
		return "", false
	}
	return strings.ToLower(u.Scheme) + "://" + jsHost(u), true
}

// jsHost mirrors new URL(url).host (hostname[:port], default port omitted).
func jsHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "http" || scheme == "ws") && port == "80" || (scheme == "https" || scheme == "wss") && port == "443" || (scheme == "ftp" && port == "21") {
		port = ""
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

func jsProtocol(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "", false
	}
	return strings.ToLower(u.Scheme) + ":", true
}

// matchesOriginPattern mirrors matchesOriginPattern(url, pattern, {allowRelativePaths}).
func matchesOriginPattern(raw, pattern string, allowRelative bool) bool {
	if controlChars.MatchString(raw) {
		return false
	}
	if strings.HasPrefix(raw, "/") {
		return allowRelative && isSafeRelativeURL(raw)
	}
	hasWildcard := strings.ContainsAny(pattern, "*?")
	if hasWildcard && !strings.Contains(pattern, "://") {
		u, ok := parseSpecialURL(raw, false)
		if !ok {
			return false
		}
		host := jsHost(u)
		return wildcardMatch(pattern, host) && isAllowedIPv4Host(pattern, host)
	}
	protocol, ok := jsProtocol(raw)
	if protocol == "http:" || protocol == "https:" || !ok {
		origin, ok := jsOrigin(raw)
		if !hasWildcard {
			return ok && pattern == origin
		}
		if !ok || !wildcardMatch(pattern, origin) {
			return false
		}
		return isAllowedIPv4Host(pattern[strings.Index(pattern, "://")+3:], origin[strings.Index(origin, "://")+3:])
	}
	parsed, ok1 := parseCustomSchemeOrigin(raw, false)
	parsedPattern, ok2 := parseCustomSchemeOrigin(pattern, hasWildcard)
	if !ok1 || !ok2 || parsed.scheme != parsedPattern.scheme {
		return false
	}
	if hasWildcard {
		if strings.Contains(parsed.authority, "@") {
			return false
		}
		if parsedPattern.authority != "" && !(wildcardMatch(parsedPattern.authority, parsed.authority) && isAllowedIPv4Host(parsedPattern.authority, parsed.authority)) {
			return false
		}
		p := parsed.path
		if p == "" {
			p = "/"
		}
		return parsedPattern.path == "" || wildcardMatch(parsedPattern.path, p)
	}
	if parsedPattern.authority != "" && parsed.authority != parsedPattern.authority {
		return false
	}
	if parsedPattern.path == "" {
		return true
	}
	return parsed.path == parsedPattern.path || strings.HasPrefix(parsed.path, parsedPattern.path+"/")
}

// isAllowedIPv4Host mirrors isAllowedIPv4Host: a wildcard host made only of
// digits, dots and wildcards admits only an IPv4 address.
func isAllowedIPv4Host(patternAuthority, authority string) bool {
	patternHost := strings.SplitN(patternAuthority, ":", 2)[0]
	if patternHost == "" || !strings.ContainsAny(patternHost, "0123456789") || strings.Trim(patternHost, "0123456789*?.") != "" {
		return true
	}
	host := strings.SplitN(authority, ":", 2)[0]
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil && strings.Count(host, ".") == 3 && !strings.Contains(host, ":")
}

type customOrigin struct{ scheme, authority, path string }

func normalizeOriginPath(p string) string {
	decoded := p
	if d, err := url.PathUnescape(p); err == nil {
		decoded = d
	}
	var segs []string
	for _, s := range strings.Split(decoded, "/") {
		switch s {
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		case ".", "":
		default:
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return ""
	}
	return "/" + strings.Join(segs, "/")
}

func parseCustomSchemeOrigin(value string, wildcardPattern bool) (customOrigin, bool) {
	if controlChars.MatchString(value) {
		return customOrigin{}, false
	}
	end := strings.Index(value, ":")
	if end <= 0 {
		return customOrigin{}, false
	}
	scheme := strings.ToLower(value[:end])
	rest := value[end+1:]
	authority := ""
	if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
		stops := "/?#"
		if wildcardPattern {
			stops = "/#"
		}
		if i := strings.IndexAny(rest, stops); i == -1 {
			authority, rest = rest, ""
		} else {
			authority, rest = rest[:i], rest[i:]
		}
	}
	stops := "?#"
	if wildcardPattern {
		stops = "#"
	}
	if i := strings.IndexAny(rest, stops); i >= 0 {
		rest = rest[:i]
	}
	return customOrigin{scheme: scheme, authority: strings.ToLower(authority), path: normalizeOriginPath(rest)}, true
}

var wildcardCache sync.Map

// wildcardMatch mirrors wildcardMatch(pattern)(sample) with the default
// separator ("/": wildcards never cross a slash or backslash).
func wildcardMatch(pattern, sample string) bool {
	if v, ok := wildcardCache.Load(pattern); ok {
		return v.(*regexp.Regexp).MatchString(sample)
	}
	re, err := regexp.Compile("^" + wildcardTransform(pattern) + "$")
	if err != nil {
		return false
	}
	wildcardCache.Store(pattern, re)
	return re.MatchString(sample)
}

func wildcardTransform(pattern string) string {
	const sepMatcher = `[/\\]`
	const wildcard = `[^/\\]`
	required := sepMatcher + "+?"
	optional := sepMatcher + "*?"
	segments := strings.Split(pattern, "/")
	var b strings.Builder
	for s, segment := range segments {
		if segment == "" && s > 0 {
			continue
		}
		var current string
		if s == len(segments)-1 {
			current = optional
		} else if segments[s+1] != "**" {
			current = required
		}
		if segment == "**" {
			if current != "" {
				if s != 0 {
					b.WriteString(current)
				}
				b.WriteString("(?:" + wildcard + "*?" + current + ")*?")
			}
			continue
		}
		runes := []rune(segment)
		for c := 0; c < len(runes); c++ {
			ch := runes[c]
			switch {
			case ch == '\\':
				if c < len(runes)-1 {
					b.WriteString(regexp.QuoteMeta(string(runes[c+1])))
					c++
				}
			case ch == '?':
				b.WriteString(wildcard)
			case ch == '*':
				b.WriteString(wildcard + "*?")
			default:
				b.WriteString(regexp.QuoteMeta(string(ch)))
			}
		}
		b.WriteString(current)
	}
	return b.String()
}
