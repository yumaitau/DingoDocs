package jobs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Opt-in: notification e-mail (smtp channel) against a real SMTP server.
// DINGODOCS_TEST_SMTP=host:port, DINGODOCS_TEST_MAILPIT_API=http://host:port.
func TestNotificationSMTPLive(t *testing.T) {
	addr, api := os.Getenv("DINGODOCS_TEST_SMTP"), os.Getenv("DINGODOCS_TEST_MAILPIT_API")
	if addr == "" || api == "" {
		t.Skip("DINGODOCS_TEST_SMTP / DINGODOCS_TEST_MAILPIT_API are not set")
	}
	host, port, _ := strings.Cut(addr, ":")
	t.Setenv("SMTP_HOST", host)
	t.Setenv("SMTP_PORT", port)
	t.Setenv("SMTP_REQUIRE_TLS", "false")
	t.Setenv("SMTP_FROM", "DingoDocs <notify@dingodocs.test>")
	to := "ops-" + time.Now().Format("150405.000000") + "@example.com"
	if err := sendSMTP(context.Background(), to, "Finding published: Ünicode", "Line one\nLine two"); err != nil {
		t.Fatal(err)
	}
	var found struct {
		Messages []struct {
			Subject string
			From    struct{ Address string }
		} `json:"messages"`
	}
	for i := 0; i < 50 && len(found.Messages) == 0; i++ {
		resp, err := http.Get(api + "/api/v1/search?query=" + url.QueryEscape("to:"+to))
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewDecoder(resp.Body).Decode(&found)
		resp.Body.Close()
		time.Sleep(50 * time.Millisecond)
	}
	if len(found.Messages) != 1 || found.Messages[0].Subject != "Finding published: Ünicode" || found.Messages[0].From.Address != "notify@dingodocs.test" {
		t.Fatalf("%+v", found.Messages)
	}
}
