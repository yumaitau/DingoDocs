// Package outbound is the Go counterpart of src/lib/security/outbound-url.ts:
// tenant-supplied URLs may only reach public HTTP(S) destinations. Addresses
// are re-checked at connect time and the socket is pinned to a validated
// address, so DNS rebinding cannot swap in a private target after the check.
package outbound

import (
	"context"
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
	host := strings.ToLower(u.Hostname())
	if isLoopbackHost(host) {
		if !options.AllowLoopback {
			return nil, blocked()
		}
	} else if blockedHosts[host] || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return nil, blocked()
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
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addresses, err := resolve(ctx, strings.ToLower(strings.Trim(host, "[]")), options)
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
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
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
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return &URLError{"Redirects are not permitted"}
		},
	}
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

func isLoopbackHost(host string) bool {
	if host == "localhost" || host == "localhost.localdomain" || strings.HasSuffix(host, ".localhost") || host == "::1" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4() && a.As4()[0] == 127
}

// literalIP accepts dotted, IPv6, decimal and hex host forms, as WHATWG URL
// parsing does in the TS guard.
func literalIP(host string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.WithZone(""), true
	}
	var value uint64
	var err error
	switch {
	case len(host) > 2 && (strings.HasPrefix(host, "0x") || strings.HasPrefix(host, "0X")):
		value, err = strconv.ParseUint(host[2:], 16, 64)
	case host != "" && strings.Trim(host, "0123456789") == "":
		value, err = strconv.ParseUint(host, 10, 64)
	default:
		return netip.Addr{}, false
	}
	if err != nil || value > 0xffffffff {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}), true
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
	// Unspecified (::) and loopback (::1) both reach the local host.
	if g[0]|g[1]|g[2]|g[3]|g[4]|g[5]|g[6] == 0 && g[7] <= 1 {
		return !allowLoopback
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
	case first == 0x0100 && second == 0 && third == 0 && fourth == 0:
		return true
	case first == 0x64 && second == 0xff9b && third == 1:
		return true
	}
	return first == 0
}
