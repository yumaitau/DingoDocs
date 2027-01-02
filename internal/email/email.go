// Package email defines the outbound email contract (ports
// src/lib/email/send.ts). integrations-ops implements smtp/ses/preview/none
// selection from EMAIL_PROVIDER, SMTP_*, SES_REGION, EMAIL_FROM exactly like
// sendAuthenticationEmail; auth-core calls SendAuthentication.
package email

import "context"

// Purpose mirrors the AuthenticationEmail purpose union.
type Purpose string

const (
	PurposeSignIn        Purpose = "sign-in"
	PurposeVerifyEmail   Purpose = "verify-email"
	PurposeResetPassword Purpose = "reset-password"
	PurposeInvitation    Purpose = "invitation"
)

// Subjects mirrors the subject table in sendAuthenticationEmail.
var Subjects = map[Purpose]string{
	PurposeSignIn:        "Your DingoDocs sign-in link",
	PurposeVerifyEmail:   "Verify your DingoDocs email",
	PurposeResetPassword: "Reset your DingoDocs password",
	PurposeInvitation:    "You have been invited to DingoDocs",
}

// Message is a plain-text email.
type Message struct {
	From, To, Subject, Text string
}

// Sender delivers authentication email.
type Sender interface {
	SendAuthentication(ctx context.Context, to, url string, purpose Purpose) error
}

// InvitationSender is optionally implemented by Sender implementations that
// include the organisation name in invitation emails.
type InvitationSender interface {
	SendInvitation(ctx context.Context, to, url, organisationName string) error
}

// SendInvitation delivers an organisation invitation email, including
// organisationName when the sender supports it.
func SendInvitation(ctx context.Context, s Sender, to, url, organisationName string) error {
	if is, ok := s.(InvitationSender); ok {
		return is.SendInvitation(ctx, to, url, organisationName)
	}
	return s.SendAuthentication(ctx, to, url, PurposeInvitation)
}

// AlertSender is optionally implemented by Sender implementations to send
// plain-text operational or security notifications (for example, alerting
// other platform administrators of administrative actions).
type AlertSender interface {
	SendAlert(ctx context.Context, to, subject, text string) error
}

// SendAlert delivers a plain-text security/operational alert when the sender
// supports AlertSender. Senders that only implement SendAuthentication are a
// no-op here so existing stubs keep working.
func SendAlert(ctx context.Context, s Sender, to, subject, text string) error {
	if as, ok := s.(AlertSender); ok {
		return as.SendAlert(ctx, to, subject, text)
	}
	return nil
}

// Noop drops mail (until integrations-ops wires the real sender).
type Noop struct{}

func (Noop) SendAuthentication(context.Context, string, string, Purpose) error { return nil }
func (Noop) SendInvitation(context.Context, string, string, string) error      { return nil }
func (Noop) SendAlert(context.Context, string, string, string) error           { return nil }
