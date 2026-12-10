package integrationsops

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"dingodocs/internal/outbound"
)

// assertPublicURL mirrors assertPublicHttpUrl: it validates value and
// returns the WHATWG serialisation (lower-case scheme/host, default port
// dropped, "/" path for a bare origin), which is what TS stored.
func assertPublicURL(ctx context.Context, value string, o outbound.Options) (string, error) {
	u, err := outbound.AssertPublicHTTPURL(ctx, value, o)
	if err != nil {
		return "", err
	}
	return whatwgString(u), nil
}

func whatwgString(u *url.URL) string {
	c := *u
	c.Scheme = strings.ToLower(c.Scheme)
	host := strings.ToLower(c.Hostname())
	port := c.Port()
	if (c.Scheme == "https" && port == "443") || (c.Scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	c.Host = host
	if c.Path == "" && c.RawPath == "" && c.Opaque == "" {
		c.Path = "/"
	}
	return c.String()
}

// outboundOptions is the TS default per environment: HTTP allowed outside
// production; loopback never (unless the caller opts in).
func (s *Service) outboundOptions() outbound.Options {
	o := outbound.Options{AllowHTTP: !s.production()}
	if s.Lookup != nil {
		o.Lookup = s.Lookup
	}
	return o
}

// strictOutbound is assertPublicHttpUrl(url) with no options (HTTPS only),
// used by Jira/ServiceNow saves and outboundFetch calls without options.
func (s *Service) strictOutbound() outbound.Options {
	o := outbound.Options{}
	if s.Lookup != nil {
		o.Lookup = s.Lookup
	}
	return o
}

// fetch is outboundFetch: validate, then send through the DNS-pinned,
// no-redirect client. The response body is read fully (bounded).
type fetchResult struct {
	Status int
	Body   []byte
}

func (s *Service) fetch(ctx context.Context, method, target string, headers map[string]string, body io.Reader, timeout time.Duration, o outbound.Options) (fetchResult, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	normalised, err := assertPublicURL(ctx, target, o)
	if err != nil {
		return fetchResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, method, normalised, body)
	if err != nil {
		return fetchResult{}, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := s.HTTPClient
	if client == nil {
		client = outbound.Client(o, timeout)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fetchResult{}, err
	}
	return fetchResult{Status: resp.StatusCode, Body: data}, nil
}

func ok2xx(status int) bool { return status >= 200 && status < 300 }

// encodeURIComponent mirrors JavaScript's encodeURIComponent (UTF-8, every
// byte escaped except A-Z a-z 0-9 - _ . ! ~ * ' ( )). url.PathEscape is not
// equivalent: it keeps : @ + $ & = and escapes ! * ( ) '. A lone surrogate
// cannot occur in a Go string, so the URIError case does not arise.
func encodeURIComponent(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}
