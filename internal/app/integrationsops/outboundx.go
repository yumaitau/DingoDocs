package integrationsops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"dingodocs/internal/apperr"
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
	return s.relax(o)
}

// relax applies AllowLoopbackHTTPForTests.
func (s *Service) relax(o outbound.Options) outbound.Options {
	if s.AllowLoopbackHTTPForTests {
		o.AllowHTTP, o.AllowLoopback = true, true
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
	return s.relax(o)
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
		defer client.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		return fetchResult{}, fetchError(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fetchResult{}, fetchError(err)
	}
	return fetchResult{Status: resp.StatusCode, Body: data}, nil
}

// fetchError maps a transport failure to the message the TS fetch threw,
// which userFacingError showed verbatim: a refused destination keeps its
// OutboundUrlError message, AbortSignal.timeout gives the DOMException
// "The operation was aborted due to timeout", and everything else is
// undici's generic TypeError "fetch failed" (never the dial detail).
func fetchError(err error) error {
	var blocked *outbound.URLError
	switch {
	case errors.As(err, &blocked):
		return blocked
	case errors.Is(err, context.DeadlineExceeded):
		return apperr.Domain("The operation was aborted due to timeout").WithCause(err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return apperr.Domain("The operation was aborted due to timeout").WithCause(err)
	}
	return apperr.Domain("fetch failed").WithCause(err)
}

// jsonParseError mirrors V8's JSON.parse SyntaxError message for the common
// shapes a misbehaving provider returns (empty body, HTML/text, trailing
// garbage), so the action shows what TS showed. Other malformed JSON maps
// to the generic "Unexpected token" form.
func jsonParseError(body []byte) error {
	text := string(body)
	trimmed := strings.TrimLeft(text, " \t\n\r")
	if trimmed == "" || trimmed == "nul" || trimmed == "tru" || trimmed == "fals" || trimmed == "n" || trimmed == "t" || trimmed == "f" {
		return apperr.Domain("Unexpected end of JSON input")
	}
	var probe any
	dec := json.NewDecoder(strings.NewReader(text))
	if dec.Decode(&probe) == nil {
		offset := int(dec.InputOffset())
		if offset < 0 || offset > len(text) {
			offset = len(text)
		}
		rest := text[offset:]
		if pos := offset + len(rest) - len(strings.TrimLeft(rest, " \t\n\r")); pos < len(text) {
			units := utf16Len(text[:pos])
			return apperr.Domain(fmt.Sprintf("Unexpected non-whitespace character after JSON at position %d (line 1 column %d)", units, units+1))
		}
	}
	r, _ := utf8.DecodeRuneInString(trimmed)
	snippet := `"` + text + `"`
	if utf16Len(text) > 20 {
		snippet = `"` + truncateRunes(text, 10) + `"...`
	}
	return apperr.Domain(fmt.Sprintf("Unexpected token '%c', %s is not valid JSON", r, snippet))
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

// responseJSON mirrors `await response.json()` on a 2xx reply: a body that
// is not JSON throws the SyntaxError whose message the action showed.
// Like Response.json(), a leading UTF-8 BOM is stripped first.
func responseJSON(body []byte, into any) error {
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	if err := json.Unmarshal(body, into); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return nil // valid JSON of an unexpected shape: TS read undefined
		}
		return jsonParseError(body)
	}
	return nil
}
