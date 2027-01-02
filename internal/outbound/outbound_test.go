package outbound

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func lookupTo(addresses ...string) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		out := make([]netip.Addr, 0, len(addresses))
		for _, a := range addresses {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func TestAcceptsPublicHostAfterResolution(t *testing.T) {
	u, err := AssertPublicHTTPURL(context.Background(), "https://hooks.example.test/dingodocs", Options{Lookup: lookupTo("93.184.216.34")})
	if err != nil || u.String() != "https://hooks.example.test/dingodocs" {
		t.Fatalf("got %v %v", u, err)
	}
}

func TestRejectsUnsafeURLs(t *testing.T) {
	for _, value := range []string{
		"https://127.0.0.1/", "https://169.254.169.254/latest/meta-data/", "https://10.1.2.3/hook",
		"https://2130706433/", "https://0x7f000001/", "https://user:pass@example.com/",
		"https://metadata.google.internal/", "http://example.com/", "ftp://example.com/",
		"https://printer.local/", "https://app.localhost/",
	} {
		if _, err := AssertPublicHTTPURL(context.Background(), value, Options{Lookup: lookupTo("93.184.216.34")}); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
}

func TestLoopbackOnlyWhenAllowed(t *testing.T) {
	options := Options{AllowHTTP: true, AllowLoopback: true}
	if _, err := AssertPublicHTTPURL(context.Background(), "http://127.0.0.1:11434", options); err != nil {
		t.Fatal(err)
	}
	if _, err := AssertPublicHTTPURL(context.Background(), "http://127.0.0.1:11434", Options{AllowHTTP: true}); err == nil {
		t.Fatal("loopback accepted without opt-in")
	}
}

// Same blocklist table as outbound-url.test.ts.
func TestAddressBlocklist(t *testing.T) {
	blockedHosts := []string{
		"[64:ff9b::a9fe:a9fe]", "[64:ff9b::7f00:1]", "[::a9fe:a9fe]", "[::169.254.169.254]",
		"[::ffff:169.254.169.254]", "[::ffff:a9fe:a9fe]", "[::ffff:0:a9fe:a9fe]", "[2002:a9fe:a9fe::1]",
		"[2002:0a00:0001::]", "[fec0::1]", "[fe80::1]", "[fd00::1]", "[ff02::1]", "[2001:db8::1]",
		"[100::1]", "[::]", "[::1]", "[0:0:0:0:0:0:0:1]", "[2001:2::1]", "[3fff::1]", "192.0.0.170", "192.0.2.10",
		"198.51.100.7", "203.0.113.9", "240.0.0.1", "255.255.255.255", "100.64.0.1",
	}
	for _, host := range blockedHosts {
		if _, err := AssertPublicHTTPURL(context.Background(), "https://"+host+"/", Options{}); err == nil {
			t.Errorf("accepted %s", host)
		}
	}
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "[2606:4700::1111]", "[2001:4860:4860::8888]", "[64:ff9b::808:808]",
		"[2002:808:808::1]", "192.0.1.1", "203.0.114.1",
	}
	for _, host := range allowed {
		if _, err := AssertPublicHTTPURL(context.Background(), "https://"+host+"/", Options{}); err != nil {
			t.Errorf("rejected %s: %v", host, err)
		}
	}
}

func TestRejectsHostnameResolvingPrivate(t *testing.T) {
	for _, address := range []string{"169.254.169.254", "64:ff9b::a9fe:a9fe", "::ffff:127.0.0.1"} {
		if _, err := AssertPublicHTTPURL(context.Background(), "https://evil.example/", Options{Lookup: lookupTo(address)}); err == nil {
			t.Errorf("accepted host resolving to %s", address)
		}
	}
	if _, err := AssertPublicHTTPURL(context.Background(), "https://evil.example/", Options{Lookup: lookupTo("93.184.216.34", "10.0.0.5")}); err == nil {
		t.Error("accepted mixed public/private answer")
	}
}

// Connect-time re-check: the dialer resolves again and refuses a rebind.
func TestClientRefusesRebindAtConnect(t *testing.T) {
	calls := 0
	options := Options{AllowHTTP: true, Lookup: func(context.Context, string) ([]netip.Addr, error) {
		calls++
		if calls == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	u, err := AssertPublicHTTPURL(context.Background(), "http://rebind.example/", options)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Client(options, time.Second).Get(u.String())
	var urlErr *URLError
	if !errors.As(err, &urlErr) {
		t.Fatalf("expected URLError, got %v", err)
	}
	if ErrorCategory(err) != "Destination blocked" {
		t.Fatalf("category %q", ErrorCategory(err))
	}
}

func TestClientPinsValidatedAddressAndKeepsHost(t *testing.T) {
	var gotHost string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		io.WriteString(w, "ok")
	}))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	options := Options{AllowHTTP: true, AllowLoopback: true, Lookup: lookupTo("127.0.0.1")}
	response, err := Client(options, time.Second).Post(fmt.Sprintf("http://hooks.example:%s/x", port), "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if !strings.HasPrefix(gotHost, "hooks.example:") {
		t.Fatalf("host header %q", gotHost)
	}
}

func TestClientRefusesRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
	}))
	defer server.Close()
	options := Options{AllowHTTP: true, AllowLoopback: true}
	_, err := Client(options, time.Second).Get(server.URL)
	if err == nil || ErrorCategory(err) != "Destination blocked" {
		t.Fatalf("redirect not refused: %v", err)
	}
}

func TestErrorCategoryNeverEchoesDetail(t *testing.T) {
	cases := map[string]error{
		"Connection failed":   errors.New("connect ECONNREFUSED 10.0.0.1"),
		"Request timed out":   context.DeadlineExceeded,
		"Destination blocked": fmt.Errorf("wrap: %w", &URLError{"URL cannot target a private network"}),
		"HTTP 503":            &HTTPError{Status: 503, Message: "x"},
	}
	for want, err := range cases {
		if got := ErrorCategory(err); got != want {
			t.Errorf("%v: got %q want %q", err, got, want)
		}
	}
}

func TestRejectsTrailingDotAndLegacyIPv4BypassForms(t *testing.T) {
	for _, value := range []string{
		"https://metadata.google.internal./latest/meta-data/",
		"https://localhost./",
		"https://app.localhost./",
		"https://printer.local./",
		"https://kubernetes.default.svc./",
		"https://169.254.169.254./",
		"https://017700000001/",
		"https://0177.0.0.1/",
		"https://0x7f.0.0.1/",
		"https://127.1/",
		"https://10.1/",
		"https://169.254.43518/",
		"https://0/",
		"https://./",
	} {
		if _, err := AssertPublicHTTPURL(context.Background(), value, Options{Lookup: lookupTo("93.184.216.34")}); err == nil {
			t.Errorf("accepted bypass URL %s", value)
		}
	}
}

func TestUnspecifiedAddressBlockedEvenWithAllowLoopback(t *testing.T) {
	opts := Options{AllowHTTP: true, AllowLoopback: true}
	for _, value := range []string{"http://0.0.0.0/", "http://[::]/"} {
		if _, err := AssertPublicHTTPURL(context.Background(), value, opts); err == nil {
			t.Errorf("accepted unspecified address %s with AllowLoopback", value)
		}
	}
	for _, value := range []string{"http://[::1]:11434/", "http://[0:0:0:0:0:0:0:1]:11434/", "http://[::ffff:127.0.0.1]:11434/", "http://127.1:11434/"} {
		if _, err := AssertPublicHTTPURL(context.Background(), value, opts); err != nil {
			t.Errorf("rejected loopback %s with AllowLoopback: %v", value, err)
		}
	}
}

func TestClientRefusesBlockedHostDirectlyAtConnect(t *testing.T) {
	options := Options{AllowHTTP: true, Lookup: lookupTo("93.184.216.34")}
	for _, target := range []string{
		"http://metadata.google.internal./",
		"http://service.local./",
		"http://localhost./",
	} {
		_, err := Client(options, time.Second).Get(target)
		var urlErr *URLError
		if !errors.As(err, &urlErr) {
			t.Errorf("%s: expected URLError, got %v", target, err)
		}
	}
}

func TestClientDefaultsNonPositiveTimeout(t *testing.T) {
	if c := Client(Options{}, 0); c.Timeout != 15*time.Second {
		t.Fatalf("zero timeout = %v, want 15s", c.Timeout)
	}
	c := Client(Options{}, -time.Second)
	if c.Timeout != 15*time.Second {
		t.Fatalf("negative timeout = %v, want 15s", c.Timeout)
	}
	st, ok := c.Transport.(*safeTransport)
	if !ok || st.base.TLSClientConfig == nil || st.base.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("outbound client must enforce TLS 1.2 minimum")
	}
}

func TestClientRefusesDisallowedSchemeAndCredentialsAtRoundTrip(t *testing.T) {
	client := Client(Options{AllowHTTP: false, Lookup: lookupTo("93.184.216.34")}, time.Second)
	defer client.CloseIdleConnections()
	for _, target := range []string{
		"http://93.184.216.34/",
		"https://user:pass@93.184.216.34/",
		"ftp://93.184.216.34/file",
	} {
		_, err := client.Get(target)
		var urlErr *URLError
		if !errors.As(err, &urlErr) {
			t.Errorf("%s: expected URLError, got %v", target, err)
		}
	}
}

func TestRejectsHomeArpaAndLocaldomain(t *testing.T) {
	for _, value := range []string{
		"https://home.arpa/",
		"https://router.home.arpa/",
		"https://router.home.arpa./",
		"https://localdomain/",
		"https://printer.localdomain/",
		"https://printer.localdomain./",
	} {
		if _, err := AssertPublicHTTPURL(context.Background(), value, Options{Lookup: lookupTo("93.184.216.34")}); err == nil {
			t.Errorf("accepted private-use domain %s", value)
		}
	}
	// localhost.localdomain still works when AllowLoopback is explicitly opted in.
	if _, err := AssertPublicHTTPURL(context.Background(), "http://localhost.localdomain:11434/", Options{
		AllowHTTP:     true,
		AllowLoopback: true,
		Lookup:        lookupTo("127.0.0.1"),
	}); err != nil {
		t.Errorf("localhost.localdomain rejected despite AllowLoopback: %v", err)
	}
}

func TestClientStripsZoneWhenDialingPinnedAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	options := Options{
		AllowHTTP:     true,
		AllowLoopback: true,
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1").WithZone("nonexistent-iface0")}, nil
		},
	}
	resp, err := Client(options, time.Second).Get(fmt.Sprintf("http://hooks.example:%s/z", port))
	if err != nil {
		t.Fatalf("expected zone-stripped dial to succeed, got %v", err)
	}
	resp.Body.Close()
}

func TestAssertOperatorHTTPURL(t *testing.T) {
	allowedProd := []string{
		"https://siem.example.com/ingest",
		"https://siem.corp.internal/ingest",
		"https://collector.local:8443/events",
		"https://10.0.0.15:8443/ingest",
		"https://192.168.1.50/hook",
		"https://127.0.0.1:8443/hook",
		"https://[::1]:8443/hook",
	}
	for _, raw := range allowedProd {
		if _, err := AssertOperatorHTTPURL(raw, false); err != nil {
			t.Errorf("production should accept operator HTTPS URL %q: %v", raw, err)
		}
		if _, err := AssertOperatorHTTPURL(raw, true); err != nil {
			t.Errorf("dev should accept operator HTTPS URL %q: %v", raw, err)
		}
	}

	httpURLs := []string{
		"http://127.0.0.1:9000/ingest",
		"http://siem.corp.internal:8080/ingest",
		"http://10.20.30.40/ingest",
	}
	for _, raw := range httpURLs {
		if _, err := AssertOperatorHTTPURL(raw, false); err == nil {
			t.Errorf("production must refuse plain HTTP operator URL %q", raw)
		}
		if _, err := AssertOperatorHTTPURL(raw, true); err != nil {
			t.Errorf("dev should accept plain HTTP operator URL %q: %v", raw, err)
		}
	}

	alwaysRefused := []string{
		"",
		"not-a-url",
		"ftp://siem.corp.internal/ingest",
		"file:///etc/passwd",
		"https://user:pass@siem.corp.internal/ingest",
		"http://user@127.0.0.1:9000/ingest",
		"https:///no-host",
	}
	for _, raw := range alwaysRefused {
		if _, err := AssertOperatorHTTPURL(raw, true); err == nil {
			t.Errorf("expected operator URL %q to be refused", raw)
		}
	}
}

func TestOperatorClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	// Dev client reaches loopback HTTP and refuses redirects.
	devClient := OperatorClient(true, 2*time.Second)
	resp, err := devClient.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatalf("dev operator client should reach loopback: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}
	if _, err := devClient.Get(srv.URL + "/redirect"); err == nil {
		t.Fatal("operator client must refuse redirects")
	}

	// Production client refuses plain HTTP and enforces TLS 1.2+.
	prodClient := OperatorClient(false, 2*time.Second)
	if _, err := prodClient.Get(srv.URL + "/ok"); err == nil {
		t.Fatal("production operator client must refuse plain HTTP")
	}
	st, ok := prodClient.Transport.(*safeTransport)
	if !ok || st.base == nil || st.base.TLSClientConfig == nil || st.base.TLSClientConfig.MinVersion != 0x0303 {
		t.Fatalf("expected TLS 1.2 min version on OperatorClient transport")
	}
}
