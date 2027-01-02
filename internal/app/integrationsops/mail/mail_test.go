package mail

import (
	"context"
	"strings"
	"testing"

	"dingodocs/internal/email"
)

func envOf(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestUsesNativeSESWithoutSMTPCredentials(t *testing.T) {
	var got []Message
	s := &Sender{Getenv: envOf(map[string]string{
		"NODE_ENV": "production", "EMAIL_PROVIDER": "ses", "EMAIL_FROM": "DingoDocs <security@example.com>",
	})}
	s.SendSES = func(_ context.Context, m Message) error { got = append(got, m); return nil }
	s.SendSMTP = func(context.Context, Message) error { t.Fatal("smtp used"); return nil }
	if err := s.SendAuthentication(context.Background(), "person@example.net", "https://dingodocs.example.com/verify/token", email.PurposeVerifyEmail); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].From != "DingoDocs <security@example.com>" || got[0].To != "person@example.net" || got[0].Subject != "Verify your DingoDocs email" {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got[0].Text, "https://dingodocs.example.com/verify/token") {
		t.Fatal("link missing")
	}
}

func TestRejectsDisabledDeliveryWhileVerificationRequired(t *testing.T) {
	s := &Sender{Getenv: envOf(map[string]string{"EMAIL_PROVIDER": "none", "REQUIRE_EMAIL_VERIFICATION": "true"})}
	err := s.SendAuthentication(context.Background(), "person@example.net", "https://x/verify", "")
	if err == nil || err.Error() != "EMAIL_PROVIDER=none requires REQUIRE_EMAIL_VERIFICATION=false" {
		t.Fatalf("got %v", err)
	}
	s = &Sender{Getenv: envOf(map[string]string{"EMAIL_PROVIDER": "none", "REQUIRE_EMAIL_VERIFICATION": "false"})}
	if err := s.SendAuthentication(context.Background(), "person@example.net", "https://x/verify", ""); err != nil {
		t.Fatal(err)
	}
}

func TestPreservesSMTPDelivery(t *testing.T) {
	var subject string
	s := &Sender{Getenv: envOf(map[string]string{"NODE_ENV": "production", "EMAIL_PROVIDER": "smtp"})}
	s.SendSMTP = func(_ context.Context, m Message) error { subject = m.Subject; return nil }
	if err := s.SendAuthentication(context.Background(), "person@example.net", "https://x/reset", email.PurposeResetPassword); err != nil {
		t.Fatal(err)
	}
	if subject != "Reset your DingoDocs password" {
		t.Fatalf("subject %q", subject)
	}
}

func TestProviderDefaultsAndPreview(t *testing.T) {
	// No provider, no SMTP host, development -> preview (no send).
	s := &Sender{Getenv: envOf(nil)}
	s.SendSMTP = func(context.Context, Message) error { t.Fatal("sent"); return nil }
	if err := s.SendAuthentication(context.Background(), "a@b.c", "https://x", ""); err != nil {
		t.Fatal(err)
	}
	s = &Sender{Getenv: envOf(map[string]string{"EMAIL_PROVIDER": "preview", "NODE_ENV": "production"})}
	if err := s.SendAuthentication(context.Background(), "a@b.c", "https://x", ""); err == nil || err.Error() != "Preview email delivery is disabled in production" {
		t.Fatalf("got %v", err)
	}
	s = &Sender{Getenv: envOf(map[string]string{"EMAIL_PROVIDER": "pigeon"})}
	if err := s.SendAuthentication(context.Background(), "a@b.c", "https://x", ""); err == nil || err.Error() != "Unsupported EMAIL_PROVIDER: pigeon" {
		t.Fatalf("got %v", err)
	}
	if (&Sender{Getenv: envOf(map[string]string{"SMTP_FROM": "S <s@x.y>"})}).From() != "S <s@x.y>" {
		t.Fatal("SMTP_FROM fallback")
	}
}

func TestRequiresSTARTTLSWhenSMTPDoesNotUseImplicitTLS(t *testing.T) {
	o, _ := SMTPTransportOptions(envOf(map[string]string{"SMTP_HOST": "smtp.example.com", "SMTP_PORT": "587", "SMTP_SECURE": "false"}))
	if o.Secure || !o.RequireTLS || o.Port != 587 {
		t.Fatalf("%+v", o)
	}
	o, _ = SMTPTransportOptions(envOf(map[string]string{"SMTP_HOST": "smtp.example.com", "SMTP_PORT": "465", "SMTP_SECURE": "true"}))
	if !o.Secure || o.RequireTLS {
		t.Fatalf("%+v", o)
	}
	o, _ = SMTPTransportOptions(envOf(map[string]string{"SMTP_HOST": "relay.corp.internal", "SMTP_PORT": "25", "SMTP_SECURE": "false", "SMTP_REQUIRE_TLS": "false"}))
	if o.Secure || o.RequireTLS {
		t.Fatalf("%+v", o)
	}
	if _, err := SMTPTransportOptions(envOf(nil)); err == nil || err.Error() != "SMTP_HOST is required for SMTP email delivery" {
		t.Fatalf("got %v", err)
	}
	for _, bad := range []string{"0", "-1", "65536", "abc"} {
		if _, err := SMTPTransportOptions(envOf(map[string]string{"SMTP_HOST": "smtp.example.com", "SMTP_PORT": bad})); err == nil {
			t.Fatalf("accepted invalid SMTP_PORT %q", bad)
		}
	}
	for _, badHost := range []string{"   ", "smtp.example.com\r\n", "smtp.example.com bad", "smtp.example.com\x00"} {
		if _, err := SMTPTransportOptions(envOf(map[string]string{"SMTP_HOST": badHost})); err == nil {
			t.Fatalf("accepted invalid SMTP_HOST %q", badHost)
		}
	}
	if o, err := SMTPTransportOptions(envOf(map[string]string{"SMTP_HOST": " smtp.example.com "})); err != nil || o.Host != "smtp.example.com" {
		t.Fatalf("trimmed host = (%+v, %v)", o, err)
	}
	if got := recipientDomain("Alice <alice@example.test>"); got != "example.test" {
		t.Fatalf("recipientDomain = %q, want example.test", got)
	}
}

func TestSendSMTPRejectsHeaderInjection(t *testing.T) {
	opts := SMTPOptions{Host: "127.0.0.1", Port: 1}
	cases := []struct {
		name string
		msg  Message
	}{
		{"sender crlf", Message{From: "\"Dingo\r\nBcc: x@y.z\" <a@b.c>", To: "user@example.test", Subject: "Hi", Text: "Body"}},
		{"recipient crlf", Message{From: "a@b.c", To: "\"User\r\nBcc: x@y.z\" <u@e.test>", Subject: "Hi", Text: "Body"}},
		{"subject crlf", Message{From: "a@b.c", To: "u@e.test", Subject: "Hi\r\nBcc: x@y.z", Text: "Body"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := SendSMTP(context.Background(), opts, tc.msg)
			if err == nil || !strings.Contains(err.Error(), "line break") {
				t.Fatalf("expected header injection rejection, got %v", err)
			}
		})
	}
}

func TestSendAuthenticationFallbackSubjectAndRejectsLineBreakURL(t *testing.T) {
	var got Message
	s := &Sender{Getenv: envOf(map[string]string{"NODE_ENV": "production", "EMAIL_PROVIDER": "smtp"})}
	s.SendSMTP = func(_ context.Context, m Message) error { got = m; return nil }
	if err := s.SendAuthentication(context.Background(), "person@example.net", "https://app.example/verify", email.Purpose("custom")); err != nil {
		t.Fatal(err)
	}
	if got.Subject != email.Subjects[email.PurposeSignIn] {
		t.Fatalf("unknown purpose subject = %q, want %q", got.Subject, email.Subjects[email.PurposeSignIn])
	}
	if err := s.SendAuthentication(context.Background(), "person@example.net", "https://app.example/verify\r\nEvil", email.PurposeSignIn); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("expected line-break URL rejection, got %v", err)
	}
	if err := s.SendAuthentication(context.Background(), "person@example.net\r\nBcc: evil@example.net", "https://app.example/verify", email.PurposeSignIn); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("expected line-break recipient rejection, got %v", err)
	}
	// SES transport must enforce the same header-injection and address validation as SMTP before dialing AWS.
	if err := s.sendWithSES(context.Background(), Message{From: "a@b.c", To: "u@e.test", Subject: "Hi\r\nBcc: x@y.z", Text: "Body"}); err == nil || !strings.Contains(err.Error(), "line break") {
		t.Fatalf("expected SES header-injection rejection, got %v", err)
	}
	if err := s.sendWithSES(context.Background(), Message{From: "a@b.c", To: "u@e.test", Subject: "Hi\x00Evil", Text: "Body"}); err == nil || !strings.Contains(err.Error(), "null byte") {
		t.Fatalf("expected SES null-byte rejection, got %v", err)
	}
	if err := s.SendAuthentication(context.Background(), "person@example.net\x00", "https://app.example/verify", email.PurposeSignIn); err == nil || !strings.Contains(err.Error(), "null byte") {
		t.Fatalf("expected null-byte recipient rejection, got %v", err)
	}
	if err := s.SendAuthentication(context.Background(), "person@example.net", "https://app.example/verify\x00", email.PurposeSignIn); err == nil || !strings.Contains(err.Error(), "null byte") {
		t.Fatalf("expected null-byte URL rejection, got %v", err)
	}
	if err := s.sendWithSES(context.Background(), Message{From: "not-an-address", To: "u@e.test", Subject: "Hi", Text: "Body"}); err == nil || !strings.Contains(err.Error(), "sender address") {
		t.Fatalf("expected SES invalid sender rejection, got %v", err)
	}
}

func TestSendInvitationIncludesOrganisationNameAndRejectsHeaderInjection(t *testing.T) {
	var got Message
	s := &Sender{Getenv: envOf(map[string]string{"NODE_ENV": "production", "EMAIL_PROVIDER": "smtp"})}
	s.SendSMTP = func(_ context.Context, m Message) error { got = m; return nil }

	if err := s.SendInvitation(context.Background(), "tester@example.net", "https://app.example/invite/tok123", "Harbour Security"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Subject, "Harbour Security") {
		t.Fatalf("subject missing organisation name: %q", got.Subject)
	}
	if !strings.Contains(got.Text, "Harbour Security") || !strings.Contains(got.Text, "https://app.example/invite/tok123") {
		t.Fatalf("body missing organisation name or link: %q", got.Text)
	}

	// Blank organisation falls back cleanly to the generic invitation subject.
	if err := s.SendInvitation(context.Background(), "tester@example.net", "https://app.example/invite/tok123", "   "); err != nil {
		t.Fatal(err)
	}
	if got.Subject != email.Subjects[email.PurposeInvitation] {
		t.Fatalf("blank org subject = %q, want %q", got.Subject, email.Subjects[email.PurposeInvitation])
	}

	// Control characters in valid organisation names are normalised to spaces so
	// delivery succeeds without allowing email header injection.
	if err := s.SendInvitation(context.Background(), "tester@example.net", "https://app.example/invite/tok123", "Harbour\r\nSecurity"); err != nil {
		t.Fatalf("expected sanitised line-break org name to send, got %v", err)
	}
	if strings.ContainsAny(got.Subject, "\r\n\x00") || !strings.Contains(got.Subject, "Harbour  Security") {
		t.Fatalf("unexpected sanitised subject: %q", got.Subject)
	}
	if err := s.SendInvitation(context.Background(), "tester@example.net", "https://app.example/invite/tok123", "Harbour\x00Security"); err != nil {
		t.Fatalf("expected sanitised null-byte org name to send, got %v", err)
	}
	if strings.ContainsAny(got.Subject, "\r\n\x00") || !strings.Contains(got.Subject, "Harbour Security") {
		t.Fatalf("unexpected sanitised null-byte subject: %q", got.Subject)
	}
	if err := s.SendInvitation(context.Background(), "tester@example.net", "https://app.example/invite/tok123", "\r\n\x00  "); err != nil {
		t.Fatalf("expected control-only org name to fall back, got %v", err)
	}
	if got.Subject != email.Subjects[email.PurposeInvitation] {
		t.Fatalf("control-only org subject = %q, want %q", got.Subject, email.Subjects[email.PurposeInvitation])
	}
}

func TestSendAlertSanitisesSubjectAndRejectsBadRecipient(t *testing.T) {
	var got Message
	s := &Sender{Getenv: envOf(map[string]string{"NODE_ENV": "production", "EMAIL_PROVIDER": "smtp"})}
	s.SendSMTP = func(_ context.Context, m Message) error { got = m; return nil }

	if err := s.SendAlert(context.Background(), "admin2@example.net", "Admin alert\r\nInjected", "Details\x00here"); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(got.Subject, "\r\n\x00") || !strings.Contains(got.Subject, "Admin alert") {
		t.Fatalf("unexpected alert subject: %q", got.Subject)
	}
	if strings.ContainsRune(got.Text, 0) {
		t.Fatalf("null byte remained in alert body: %q", got.Text)
	}
	if err := s.SendAlert(context.Background(), "admin2@example.net", "\r\n\x00 ", "Body"); err != nil {
		t.Fatal(err)
	}
	if got.Subject != "DingoDocs security alert" {
		t.Fatalf("fallback subject = %q, want DingoDocs security alert", got.Subject)
	}
	if err := s.SendAlert(context.Background(), "bad@example.net\r\nBcc: evil@example.net", "Alert", "Body"); err == nil {
		t.Fatal("expected line-break recipient rejection")
	}
}
