package mail

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/email"
)

// Opt-in delivery test against a real SMTP server (Mailpit). Set
// DINGODOCS_TEST_SMTP=host:port and DINGODOCS_TEST_MAILPIT_API=http://host:port.
// Mailpit does not offer STARTTLS by default, so SMTP_REQUIRE_TLS=false
// (as smtpTransportOptions allows); the required-TLS refusal is checked too.
func TestSMTPDeliveryLive(t *testing.T) {
	addr, api := os.Getenv("DINGODOCS_TEST_SMTP"), os.Getenv("DINGODOCS_TEST_MAILPIT_API")
	if addr == "" || api == "" {
		t.Skip("DINGODOCS_TEST_SMTP / DINGODOCS_TEST_MAILPIT_API are not set")
	}
	host, port, _ := strings.Cut(addr, ":")
	to := "user-" + uuid.NewString()[:8] + "@example.com"
	env := map[string]string{
		"EMAIL_PROVIDER": "smtp", "SMTP_HOST": host, "SMTP_PORT": port, "SMTP_REQUIRE_TLS": "false",
		"EMAIL_FROM": "DingoDocs <no-reply@dingodocs.test>",
	}
	sender := NewSender(func(k string) string { return env[k] })
	link := "https://dingodocs.test/reset-password?token=" + uuid.NewString()
	if err := sender.SendAuthentication(context.Background(), to, link, email.PurposeResetPassword); err != nil {
		t.Fatalf("send: %v", err)
	}
	var found struct {
		Messages []struct {
			ID      string `json:"ID"`
			Subject string `json:"Subject"`
			From    struct{ Address string }
			To      []struct{ Address string }
		} `json:"messages"`
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(found.Messages) == 0 {
		resp, err := http.Get(api + "/api/v1/search?query=" + url.QueryEscape("to:"+to))
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewDecoder(resp.Body).Decode(&found)
		resp.Body.Close()
		if len(found.Messages) == 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if len(found.Messages) != 1 {
		t.Fatalf("messages %+v", found.Messages)
	}
	m := found.Messages[0]
	if m.From.Address != "no-reply@dingodocs.test" || m.To[0].Address != to || m.Subject == "" {
		t.Fatalf("message %+v", m)
	}
	resp, err := http.Get(api + "/api/v1/message/" + m.ID)
	if err != nil {
		t.Fatal(err)
	}
	var full struct{ Text string }
	_ = json.NewDecoder(resp.Body).Decode(&full)
	resp.Body.Close()
	if !strings.Contains(full.Text, link) {
		t.Fatalf("body lacks link: %q", full.Text)
	}

	// Default (SMTP_REQUIRE_TLS unset, not secure) refuses a server without
	// STARTTLS instead of sending in clear text.
	delete(env, "SMTP_REQUIRE_TLS")
	err = sender.SendAuthentication(context.Background(), to, link, email.PurposeResetPassword)
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("require TLS: %v", err)
	}
}
