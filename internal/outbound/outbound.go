// Package outbound is the Go counterpart of src/lib/security/outbound-url.ts:
// tenant-supplied URLs may only reach public HTTP(S) destinations. Addresses
// are re-checked at connect time and the socket is pinned to a validated
// address, so DNS rebinding cannot swap in a private target after the check.
package outbound

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// URLError is a refused destination (the TS OutboundUrlError).
type URLError struct{ Message string }

func (e *URLError) Error() string { return e.Message }

// HTTPError is a non-2xx reply, keeping only the status.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string { return e.Message }

// Options mirrors OutboundUrlOptions.
type Options struct {
	AllowHTTP     bool
	AllowLoopback bool
	// Lookup overrides DNS resolution (tests).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

var blockedHosts = map[string]bool{
	"localhost":                true,
	"localhost.localdomain":    true,
	"localdomain":              true,
	"home.arpa":                true,
	"metadata.google.internal": true,
	"metadata.internal":        true,
	"instance-data":            true,
	"kubernetes.default":       true,
	"kubernetes.default.svc":   true,
}

func blocked() error { return &URLError{"URL cannot target a private network"} }

// AssertPublicHTTPURL validates the URL and every address its host resolves
// to, returning the parsed URL.
func AssertPublicHTTPURL(ctx context.Context, value string, options Options) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" {
		return nil, &URLError{"URL is invalid"}
	}
	if u.User != nil {
		return nil, &URLError{"URL must not include credentials"}
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !options.AllowHTTP {
			return nil, &URLError{"URL must use HTTPS"}
		}
	default:
		return nil, &URLError{"URL must use HTTP or HTTPS"}
	}
	host := normaliseHost(u.Hostname())
	if host == "" {
		return nil, &URLError{"URL is invalid"}
	}
	if err := checkBlockedHost(host, options.AllowLoopback); err != nil {
		return nil, err
	}
	addresses, err := resolve(ctx, host, options)
	if err != nil {
		return nil, err
	}
	for _, address := range addresses {
		if isBlockedAddress(address, options.AllowLoopback) {
			return nil, blocked()
		}
	}
	return u, nil
}

func resolve(ctx context.Context, host string, options Options) ([]netip.Addr, error) {
	if literal, ok := literalIP(host); ok {
		return []netip.Addr{literal}, nil
	}
	lookup := options.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	addresses, err := lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, &URLError{"URL host could not be resolved"}
	}
	return addresses, nil
}

// Client returns an HTTP client that re-validates resolved addresses when it
// dials, pins the connection to them and refuses redirects.
func Client(options Options, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			rawHost, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			host := normaliseHost(rawHost)
			if host == "" {
				return nil, blocked()
			}
			if err := checkBlockedHost(host, options.AllowLoopback); err != nil {
				return nil, err
			}
			addresses, err := resolve(ctx, host, options)
			if err != nil {
				return nil, err
			}
			// Refuse the host outright if any record is private, so a mixed
			// answer cannot be raced onto the private address.
			for _, a := range addresses {
				if isBlockedAddress(a, options.AllowLoopback) {
					return nil, blocked()
				}
			}
			var lastErr error
			for _, a := range addresses {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.WithZone("").Unmap().String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Transport: &safeTransport{base: transport, allowHTTP: options.AllowHTTP},
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return &URLError{"Redirects are not permitted"}
		},
	}
}

// AssertOperatorHTTPURL validates an operator-configured HTTP(S) endpoint such
// as SIEM_WEBHOOK_URL. Unlike AssertPublicHTTPURL (for tenant-supplied URLs),
// private, internal and loopback addresses set by the deployment operator are
// permitted. Production deployments require HTTPS (allowHTTP=false); embedded
// credentials and non-HTTP(S) schemes are always refused.
func AssertOperatorHTTPURL(raw string, allowHTTP bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, &URLError{"URL is invalid"}
	}
	if u.User != nil {
		return nil, &URLError{"URL must not include credentials"}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, &URLError{"URL must use HTTPS"}
		}
	default:
		return nil, &URLError{"URL must use HTTP or HTTPS"}
	}
	if normaliseHost(u.Hostname()) == "" {
		return nil, &URLError{"URL is invalid"}
	}
	return u, nil
}

// OperatorClient returns an HTTP client for operator-configured internal or
// external endpoints (such as SIEM_WEBHOOK_URL). It permits private/internal
// destinations, honours the process proxy and CA bundle, enforces TLS 1.2+,
// and refuses redirects and non-HTTPS URLs when allowHTTP is false.
func OperatorClient(allowHTTP bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.TLSHandshakeTimeout = timeout
	tr.ResponseHeaderTimeout = timeout
	return &http.Client{
		Transport: &safeTransport{base: tr, allowHTTP: allowHTTP},
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return &URLError{"Redirects are not permitted"}
		},
	}
}

type safeTransport struct {
	base      *http.Transport
	allowHTTP bool
}

func (t *safeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, &URLError{"URL is invalid"}
	}
	if req.URL.User != nil {
		return nil, &URLError{"URL must not include credentials"}
	}
	switch strings.ToLower(req.URL.Scheme) {
	case "https":
	case "http":
		if !t.allowHTTP {
			return nil, &URLError{"URL must use HTTPS"}
		}
	default:
		return nil, &URLError{"URL must use HTTP or HTTPS"}
	}
	return t.base.RoundTrip(req)
}

func (t *safeTransport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
}

// ErrorCategory is a stable, generic description of an outbound failure that
// is safe to store and show to tenants (outboundErrorCategory in TS).
func ErrorCategory(err error) string {
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		return fmt.Sprintf("HTTP %d", httpErr.Status)
	}
	var urlErr *URLError
	if errors.As(err, &urlErr) {
		return "Destination blocked"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) {
		return "Request timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "Request timed out"
	}
	return "Connection failed"
}

func normaliseHost(host string) string {
	return strings.TrimRight(strings.ToLower(strings.Trim(host, "[]")), ".")
}

func checkBlockedHost(host string, allowLoopback bool) error {
	if isLoopbackHost(host) {
		if !allowLoopback {
			return blocked()
		}
		return nil
	}
	if blockedHosts[host] || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".home.arpa") || strings.HasSuffix(host, ".localdomain") {
		return blocked()
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || host == "localhost.localdomain" || strings.HasSuffix(host, ".localhost") || host == "::1" {
		return true
	}
	a, ok := literalIP(host)
	return ok && a.Unmap().IsLoopback()
}

// literalIP accepts dotted, IPv6, decimal, octal, hex and shorthand IPv4 host
// forms, matching WHATWG URL parsing.
func literalIP(host string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.WithZone(""), true
	}
	return parseLegacyIPv4(host)
}

func parseLegacyIPv4(host string) (netip.Addr, bool) {
	if host == "" {
		return netip.Addr{}, false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	var nums [4]uint64
	for i, part := range parts {
		v, ok := parseIPv4Number(part)
		if !ok {
			return netip.Addr{}, false
		}
		nums[i] = v
	}
	last := len(parts) - 1
	for i := 0; i < last; i++ {
		if nums[i] > 0xff {
			return netip.Addr{}, false
		}
	}
	maxLast := uint64(1)<<uint(8*(4-last)) - 1
	if nums[last] > maxLast {
		return netip.Addr{}, false
	}
	val := nums[last]
	for i := 0; i < last; i++ {
		val += nums[i] << uint(8*(3-i))
	}
	return netip.AddrFrom4([4]byte{byte(val >> 24), byte(val >> 16), byte(val >> 8), byte(val)}), true
}

func parseIPv4Number(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	switch {
	case len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base = 16
		digits = part[2:]
		if digits == "" {
			return 0, true
		}
	case len(part) >= 2 && part[0] == '0':
		base = 8
		digits = part[1:]
	}
	for i := 0; i < len(digits); i++ {
		c := digits[i]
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
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil || v > 0xffffffff {
		return 0, false
	}
	return v, true
}

func isBlockedAddress(a netip.Addr, allowLoopback bool) bool {
	a = a.WithZone("")
	if a.Is4() {
		b := a.As4()
		if b[0] == 127 {
			return !allowLoopback
		}
		return isPrivateIPv4(b)
	}
	if !a.Is6() {
		return true
	}
	g := groups(a)
	// Unspecified (::) is always blocked (like 0.0.0.0); loopback (::1) is allowed only with AllowLoopback.
	if g[0]|g[1]|g[2]|g[3]|g[4]|g[5]|g[6] == 0 {
		if g[7] == 0 {
			return true
		}
		if g[7] == 1 {
			return !allowLoopback
		}
	}
	if embedded, ok := embeddedIPv4(g); ok {
		return isBlockedAddress(embedded, allowLoopback)
	}
	return isPrivateIPv6(g)
}

func isPrivateIPv4(b [4]byte) bool {
	a0, a1, a2 := b[0], b[1], b[2]
	switch {
	case a0 == 0 || a0 == 10 || a0 == 127:
		return true
	case a0 == 169 && a1 == 254:
		return true
	case a0 == 172 && a1 >= 16 && a1 <= 31:
		return true
	case a0 == 192 && a1 == 168:
		return true
	case a0 == 192 && a1 == 0 && (a2 == 0 || a2 == 2):
		return true
	case a0 == 100 && a1 >= 64 && a1 <= 127:
		return true
	case a0 == 198 && (a1 == 18 || a1 == 19):
		return true
	case a0 == 198 && a1 == 51 && a2 == 100:
		return true
	case a0 == 203 && a1 == 0 && a2 == 113:
		return true
	}
	return a0 >= 224
}

func groups(a netip.Addr) [8]uint16 {
	b := a.As16()
	var g [8]uint16
	for i := range g {
		g[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return g
}

func embeddedIPv4(g [8]uint16) (netip.Addr, bool) {
	zeros := func(from, to int) bool {
		for _, v := range g[from:to] {
			if v != 0 {
				return false
			}
		}
		return true
	}
	v4 := func(high, low uint16) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(high >> 8), byte(high), byte(low >> 8), byte(low)})
	}
	switch {
	case zeros(0, 5) && (g[5] == 0xffff || g[5] == 0):
		return v4(g[6], g[7]), true
	case zeros(0, 4) && g[4] == 0xffff && g[5] == 0:
		return v4(g[6], g[7]), true
	case g[0] == 0x64 && g[1] == 0xff9b && zeros(2, 6):
		return v4(g[6], g[7]), true
	case g[0] == 0x2002:
		return v4(g[1], g[2]), true
	}
	return netip.Addr{}, false
}

func isPrivateIPv6(g [8]uint16) bool {
	first, second, third, fourth := g[0], g[1], g[2], g[3]
	switch {
	case first&0xfe00 == 0xfc00:
		return true
	case first&0xffc0 == 0xfe80 || first&0xffc0 == 0xfec0:
		return true
	case first&0xff00 == 0xff00:
		return true
	case first == 0x2001 && (second == 0x0db8 || second == 0):
		return true
	case first == 0x2001 && second == 0x0002 && third == 0:
		return true
	case first == 0x3fff && second&0xf000 == 0:
		return true
	case first == 0x0100 && second == 0 && third == 0 && fourth == 0:
		return true
	case first == 0x64 && second == 0xff9b && third == 1:
		return true
	}
	return first == 0
}
