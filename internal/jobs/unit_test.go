package jobs

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func startMockSMTP(t *testing.T) (host, port string, captured func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var data strings.Builder
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				_, _ = c.Write([]byte("220 mock.local ESMTP\r\n"))
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if line == ".\r\n" {
							inData = false
							_, _ = c.Write([]byte("250 OK\r\n"))
							continue
						}
						mu.Lock()
						data.WriteString(line)
						mu.Unlock()
						continue
					}
					upper := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						_, _ = c.Write([]byte("250-mock.local\r\n250 8BITMIME\r\n"))
					case strings.HasPrefix(upper, "MAIL FROM:"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case strings.HasPrefix(upper, "RCPT TO:"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case upper == "DATA":
						inData = true
						_, _ = c.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
					case upper == "QUIT":
						_, _ = c.Write([]byte("221 Bye\r\n"))
						return
					default:
						_, _ = c.Write([]byte("500 Unknown command\r\n"))
					}
				}
			}(conn)
		}
	}()

	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p, func() string {
		mu.Lock()
		defer mu.Unlock()
		return data.String()
	}
}

func TestSendSMTPRequiresSTARTTLSByDefault(t *testing.T) {
	host, port, captured := startMockSMTP(t)
	t.Setenv("SMTP_HOST", host)
	t.Setenv("SMTP_PORT", port)
	t.Setenv("SMTP_SECURE", "false")
	t.Setenv("SMTP_REQUIRE_TLS", "")
	t.Setenv("SMTP_FROM", "DingoDocs <notify@dingodocs.test>")

	err := sendSMTP(context.Background(), "ops@example.test", "Finding published", "Body")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS refusal by default, got %v", err)
	}
	if captured() != "" {
		t.Fatalf("unexpected data sent without STARTTLS: %q", captured())
	}

	t.Setenv("SMTP_REQUIRE_TLS", "false")
	if err := sendSMTP(context.Background(), "ops@example.test", "Finding published", "Line 1\rLine 2\nLine 3"); err != nil {
		t.Fatalf("expected send with SMTP_REQUIRE_TLS=false, got %v", err)
	}
	got := captured()
	if !strings.Contains(got, "Line 1\r\nLine 2\r\nLine 3") {
		t.Fatalf("expected normalised CRLF body, got %q", got)
	}
	if strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\r") {
		t.Fatalf("bare CR remained in SMTP payload: %q", got)
	}
}

func TestSendSMTPRejectsHeaderInjection(t *testing.T) {
	t.Setenv("SMTP_HOST", "127.0.0.1")
	t.Setenv("SMTP_PORT", "1")
	t.Setenv("SMTP_FROM", "DingoDocs <notify@dingodocs.test>")

	if err := sendSMTP(context.Background(), "ops@example.test", "Subject\r\nBcc: evil@example.test", "Body"); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("subject injection accepted: %v", err)
	}
	if err := sendSMTP(context.Background(), "\"Ops\r\nBcc: evil@example.test\" <ops@example.test>", "Subject", "Body"); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("recipient injection accepted: %v", err)
	}
	t.Setenv("SMTP_FROM", "\"Dingo\r\nBcc: evil@example.test\" <notify@dingodocs.test>")
	if err := sendSMTP(context.Background(), "ops@example.test", "Subject", "Body"); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("sender injection accepted: %v", err)
	}
	t.Setenv("SMTP_FROM", "DingoDocs <notify@dingodocs.test>")
	for _, badHost := range []string{"127.0.0.1\r\nEHLO", "127.0.0.1\r\n", "127.0.0.1 evil", "127.0.0.1\tevil"} {
		t.Setenv("SMTP_HOST", badHost)
		if err := sendSMTP(context.Background(), "ops@example.test", "Subject", "Body"); err == nil || !strings.Contains(err.Error(), "SMTP_HOST") {
			t.Fatalf("bad SMTP_HOST %q accepted: %v", badHost, err)
		}
	}
	t.Setenv("SMTP_HOST", "127.0.0.1")
	if err := sendSMTP(context.Background(), "ops@example.test", "Sub\x00ject", "Body"); err == nil || !strings.Contains(err.Error(), "null byte") {
		t.Fatalf("subject NUL accepted: %v", err)
	}
	if err := sendSMTP(context.Background(), "ops\x00@example.test", "Subject", "Body"); err == nil || !strings.Contains(err.Error(), "null byte") {
		t.Fatalf("recipient NUL accepted: %v", err)
	}
}

func TestQueueAndDeliveryHelpers(t *testing.T) {
	// SignWebhookPayload matches expected prefix and length.
	sig := SignWebhookPayload("whsec_test", 1700000000, []byte(`{"id":"1"}`))
	if !strings.HasPrefix(sig, "v1=") || len(sig) != 67 {
		t.Fatalf("unexpected signature: %q", sig)
	}
	if sig != SignWebhookPayload("whsec_test", 1700000000, []byte(`{"id":"1"}`)) || sig == SignWebhookPayload("whsec_other", 1700000000, []byte(`{"id":"1"}`)) {
		t.Fatal("signature determinism/key binding failed")
	}

	// RetryDelay grows exponentially and caps at 3600s.
	if RetryDelay(1) != 30*time.Second || RetryDelay(2) != 60*time.Second || RetryDelay(20) != 3600*time.Second {
		t.Fatalf("unexpected retry delays: %v %v %v", RetryDelay(1), RetryDelay(2), RetryDelay(20))
	}

	// truncate preserves valid UTF-8 boundaries.
	multi := "ab" + strings.Repeat("é", 10)
	for limit := 1; limit <= len(multi); limit++ {
		cut := truncate(multi, limit)
		if len(cut) > limit || !utf8.ValidString(cut) {
			t.Fatalf("truncate(%d) = %q invalid", limit, cut)
		}
	}

	// LeaseSeconds enforces 60s minimum and 1800s default.
	t.Setenv("JOB_LEASE_SECONDS", "")
	if LeaseSeconds() != 1800 {
		t.Fatalf("default lease = %d", LeaseSeconds())
	}
	t.Setenv("JOB_LEASE_SECONDS", "15")
	if LeaseSeconds() != 60 {
		t.Fatalf("clamped lease = %d", LeaseSeconds())
	}
	t.Setenv("JOB_LEASE_SECONDS", "120")
	if LeaseSeconds() != 120 {
		t.Fatalf("custom lease = %d", LeaseSeconds())
	}
	t.Setenv("JOB_LEASE_SECONDS", "999999999999")
	if LeaseSeconds() != 24*60*60 {
		t.Fatalf("upper-clamped lease = %d, want 86400", LeaseSeconds())
	}

	// sendSMTP rejects invalid SMTP_PORT values before dialing.
	t.Setenv("SMTP_HOST", "127.0.0.1")
	t.Setenv("SMTP_FROM", "DingoDocs <notify@dingodocs.test>")
	for _, badPort := range []string{"0", "-1", "65536", "not-a-port"} {
		t.Setenv("SMTP_PORT", badPort)
		if err := sendSMTP(context.Background(), "ops@example.test", "Subject", "Body"); err == nil || !strings.Contains(err.Error(), "SMTP_PORT") {
			t.Fatalf("port %q accepted: %v", badPort, err)
		}
	}

	// InternalJobToken is deterministic 64-hex SHA-256 HMAC.
	tok := InternalJobToken("secret-key")
	if len(tok) != 64 || tok != InternalJobToken("secret-key") || tok == InternalJobToken("other-key") {
		t.Fatalf("unexpected internal token: %q", tok)
	}
}

func TestOptionsFromEnvAndAuthSecret(t *testing.T) {
	opts := OptionsFromEnv(func(k string) string {
		return map[string]string{
			"JOB_DELIVERY_CONCURRENCY": "12abc",
			"JOB_NODE_CONCURRENCY":     "0",
			"JOB_POLL_MS":              " 500 ",
			"CRON_TIMEZONE":            "Not/A_Zone",
		}[k]
	})
	if opts.DeliveryConcurrency != 16 {
		t.Fatalf("DeliveryConcurrency = %d, want fallback 16 for trailing garbage", opts.DeliveryConcurrency)
	}
	if opts.WorkConcurrency != 2 {
		t.Fatalf("WorkConcurrency = %d, want fallback 2 for non-positive", opts.WorkConcurrency)
	}
	if opts.Poll != 500*time.Millisecond {
		t.Fatalf("Poll = %v, want 500ms", opts.Poll)
	}
	if opts.Location != time.UTC {
		t.Fatalf("Location = %v, want UTC fallback", opts.Location)
	}

	t.Setenv("NODE_ENV", "development")
	t.Setenv("BETTER_AUTH_SECRET", "")
	if secret, err := AuthSecret(); err != nil || secret != developmentAuthSecret {
		t.Fatalf("dev secret = %q, err = %v", secret, err)
	}
	t.Setenv("NODE_ENV", "production")
	if _, err := AuthSecret(); err == nil {
		t.Fatal("production must reject empty BETTER_AUTH_SECRET")
	}
	t.Setenv("BETTER_AUTH_SECRET", developmentAuthSecret)
	if _, err := AuthSecret(); err == nil {
		t.Fatal("production must reject placeholder BETTER_AUTH_SECRET")
	}
	t.Setenv("BETTER_AUTH_SECRET", "a-real-random-production-secret-value")
	if secret, err := AuthSecret(); err != nil || secret != "a-real-random-production-secret-value" {
		t.Fatalf("prod secret = %q, err = %v", secret, err)
	}
}

func TestRedactNestedSlicesAndNilLog(t *testing.T) {
	in := map[string]any{
		"ok":         "value",
		"apiKey":     "dd_pat_secret",
		"api_key":    "dd_svc_secret",
		"passphrase": "horse battery staple",
		"nested": []map[string]any{
			{"authorization": "Bearer secret", "token": "abc", "count": 2},
		},
		"mixed": []any{
			map[string]any{"password": "pw", "name": "demo"},
		},
	}
	got, ok := Redact(in).(map[string]any)
	if !ok {
		t.Fatalf("unexpected type %T", got)
	}
	if got["apiKey"] != "[REDACTED]" || got["api_key"] != "[REDACTED]" || got["passphrase"] != "[REDACTED]" {
		t.Fatalf("api keys/passphrase not redacted: %#v", got)
	}
	nested := got["nested"].([]map[string]any)
	if nested[0]["authorization"] != "[REDACTED]" || nested[0]["token"] != "[REDACTED]" || nested[0]["count"] != 2 {
		t.Fatalf("nested slice not redacted: %#v", nested)
	}
	mixed := got["mixed"].([]any)[0].(map[string]any)
	if mixed["password"] != "[REDACTED]" || mixed["name"] != "demo" {
		t.Fatalf("mixed slice not redacted: %#v", mixed)
	}
	// Must not panic when attributes is nil.
	Log("info", "test.nil_attributes", nil)
}

func TestProviderSendSMTPBlankRecipientFallsBackToChannel(t *testing.T) {
	var sentTo string
	d := &Delivery{
		SendMail: func(_ context.Context, to, _, _ string) error {
			sentTo = to
			return nil
		},
	}
	blank := "   "
	err := d.providerSend(context.Background(), "smtp", channelConfiguration{To: "alerts@example.test"}, notificationMessage{
		title:     "New finding",
		recipient: &blank,
	})
	if err != nil {
		t.Fatalf("providerSend: %v", err)
	}
	if sentTo != "alerts@example.test" {
		t.Fatalf("expected fallback to channel recipient, got %q", sentTo)
	}
}

func TestDeliveryInstallRejectsInvalidUUIDs(t *testing.T) {
	reg := NewRegistry()
	d := &Delivery{}
	d.Install(reg)
	validUUID := "00000000-0000-4000-8000-000000000001"
	for _, jobType := range []string{"webhook.deliver", "notification.deliver"} {
		for _, job := range []Job{
			{Type: jobType, Payload: nil},
			{Type: jobType, Payload: map[string]any{}},
			{Type: jobType, Payload: map[string]any{"deliveryId": "   "}},
			{Type: jobType, Payload: map[string]any{"deliveryId": "not-a-uuid"}},
			{Type: jobType, OrganisationID: "not-a-uuid", Payload: map[string]any{"deliveryId": validUUID}},
		} {
			if err := reg.Handle(context.Background(), job); err == nil {
				t.Fatalf("%s with job %#v should fail", jobType, job)
			}
		}
	}
	if err := d.providerSend(context.Background(), "in_app", channelConfiguration{UserID: "not-a-uuid"}, notificationMessage{
		organisationID: validUUID,
		title:          "Alert",
	}); err == nil || !strings.Contains(err.Error(), "require a member") {
		t.Fatalf("in_app non-UUID user should fail cleanly, got %v", err)
	}
}
