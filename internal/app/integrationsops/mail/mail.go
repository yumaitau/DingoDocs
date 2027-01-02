// Package mail ports src/lib/email/send.ts (authentication email over SMTP,
// Amazon SES v2, preview or none) and provides the SMTP transport the
// notification.deliver job uses.
package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	sestypes "github.com/aws/aws-sdk-go-v2/service/sesv2/types"

	"dingodocs/internal/email"
	"dingodocs/internal/logx"
)

// Message is a plain-text message (EmailMessage).
type Message = email.Message

// SMTPOptions mirrors the nodemailer options smtpTransportOptions built.
type SMTPOptions struct {
	Host       string
	Port       int
	Secure     bool // implicit TLS
	RequireTLS bool // STARTTLS mandatory
	User, Pass string
}

// SMTPTransportOptions mirrors smtpTransportOptions(env).
func SMTPTransportOptions(getenv func(string) string) (SMTPOptions, error) {
	rawHost := getenv("SMTP_HOST")
	if strings.ContainsAny(rawHost, "\r\n\x00") {
		return SMTPOptions{}, errors.New("SMTP_HOST is invalid")
	}
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return SMTPOptions{}, errors.New("SMTP_HOST is required for SMTP email delivery")
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f {
			return SMTPOptions{}, errors.New("SMTP_HOST is invalid")
		}
	}
	secure := getenv("SMTP_SECURE") == "true"
	requireTLS := !secure
	switch getenv("SMTP_REQUIRE_TLS") {
	case "false":
		requireTLS = false
	case "true":
		requireTLS = true
	}
	port := 587
	if raw := getenv("SMTP_PORT"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 65535 {
			return SMTPOptions{}, fmt.Errorf("SMTP_PORT is invalid")
		}
		port = n
	}
	o := SMTPOptions{Host: host, Port: port, Secure: secure, RequireTLS: requireTLS}
	if user, pass := getenv("SMTP_USER"), getenv("SMTP_PASSWORD"); user != "" && pass != "" {
		o.User, o.Pass = user, pass
	}
	return o, nil
}

func validateMessage(m Message) (*mail.Address, *mail.Address, error) {
	if strings.ContainsAny(m.From, "\r\n") {
		return nil, nil, errors.New("sender address contains a line break")
	}
	if strings.ContainsRune(m.From, 0) {
		return nil, nil, errors.New("sender address contains a null byte")
	}
	if strings.ContainsAny(m.To, "\r\n") {
		return nil, nil, errors.New("recipient address contains a line break")
	}
	if strings.ContainsRune(m.To, 0) {
		return nil, nil, errors.New("recipient address contains a null byte")
	}
	sender, err := mail.ParseAddress(m.From)
	if err != nil {
		return nil, nil, fmt.Errorf("sender address is invalid: %w", err)
	}
	recipient, err := mail.ParseAddress(m.To)
	if err != nil {
		return nil, nil, fmt.Errorf("recipient address is invalid: %w", err)
	}
	if strings.ContainsAny(m.Subject, "\r\n") {
		return nil, nil, errors.New("subject contains a line break")
	}
	if strings.ContainsRune(m.Subject, 0) {
		return nil, nil, errors.New("subject contains a null byte")
	}
	return sender, recipient, nil
}

// SendSMTP delivers one plain-text message.
func SendSMTP(ctx context.Context, o SMTPOptions, m Message) error {
	sender, recipient, err := validateMessage(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	address := net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	tlsConfig := &tls.Config{ServerName: o.Host, MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{}
	var conn net.Conn
	if o.Secure {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", address)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	client, err := smtp.NewClient(conn, o.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()
	if !o.Secure {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsConfig); err != nil {
				return err
			}
		} else if o.RequireTLS {
			return errors.New("SMTP server does not support STARTTLS")
		}
	}
	if o.User != "" {
		if err := client.Auth(smtp.PlainAuth("", o.User, o.Pass, o.Host)); err != nil {
			return err
		}
	}
	if err := client.Mail(sender.Address); err != nil {
		return err
	}
	if err := client.Rcpt(recipient.Address); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	body := strings.Join([]string{
		"From: " + sender.String(),
		"To: " + recipient.String(),
		"Subject: " + mime.QEncoding.Encode("utf-8", m.Subject),
		"Date: " + time.Now().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: 8bit",
		"",
		strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(m.Text, "\r\n", "\n"), "\r", "\n"), "\n", "\r\n"),
	}, "\r\n")
	if _, err := writer.Write([]byte(body)); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// Sender implements email.Sender like sendAuthenticationEmail.
type Sender struct {
	Getenv func(string) string
	// Overridable transports (EmailDependencies).
	SendSES  func(ctx context.Context, m Message) error
	SendSMTP func(ctx context.Context, m Message) error
}

// NewSender wires the production transports.
func NewSender(getenv func(string) string) *Sender {
	s := &Sender{Getenv: getenv}
	s.SendSES = s.sendWithSES
	s.SendSMTP = func(ctx context.Context, m Message) error {
		o, err := SMTPTransportOptions(getenv)
		if err != nil {
			return err
		}
		return SendSMTP(ctx, o, m)
	}
	return s
}

func recipientDomain(to string) string {
	addr := to
	if parsed, err := mail.ParseAddress(to); err == nil {
		addr = parsed.Address
	}
	if _, domain, ok := strings.Cut(addr, "@"); ok {
		domain, _, _ = strings.Cut(domain, "@")
		if domain != "" {
			return domain
		}
	}
	return "invalid"
}

func (s *Sender) env(name string) string { return s.Getenv(name) }

// From mirrors EMAIL_FROM ?? SMTP_FROM ?? default. TS used `??`, so an
// empty-but-set variable was kept; Go env cannot distinguish unset from
// empty, so empty falls through.
func (s *Sender) From() string {
	for _, name := range []string{"EMAIL_FROM", "SMTP_FROM"} {
		if v := s.env(name); v != "" {
			return v
		}
	}
	return "DingoDocs <noreply@localhost>"
}

// SendAuthentication mirrors sendAuthenticationEmail.
func (s *Sender) SendAuthentication(ctx context.Context, to, url string, purpose email.Purpose) error {
	if purpose == "" {
		purpose = email.PurposeSignIn
	}
	subject := email.Subjects[purpose]
	if subject == "" {
		subject = email.Subjects[email.PurposeSignIn]
	}
	text := subject + "\n\nOpen this short-lived, single-use link:\n" + url + "\n\nIf you did not request this, ignore this message."
	return s.sendAuthMessage(ctx, to, url, purpose, subject, text)
}

// SendInvitation sends an organisation invitation email that names the
// organisation in both the subject and message body. Control characters
// (CR, LF, NUL) are normalised to spaces so valid organisation names never
// break invitation delivery or inject email headers.
func (s *Sender) SendInvitation(ctx context.Context, to, url, organisationName string) error {
	org := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(organisationName))
	if org == "" {
		return s.SendAuthentication(ctx, to, url, email.PurposeInvitation)
	}
	subject := "You have been invited to join " + org + " on DingoDocs"
	text := subject + ".\n\nOpen this short-lived, single-use link to accept your invitation:\n" + url + "\n\nIf you did not expect this invitation, ignore this message."
	return s.sendAuthMessage(ctx, to, url, email.PurposeInvitation, subject, text)
}

// SendAlert delivers a plain-text operational or security alert email (such as
// notifying other platform administrators of administrative actions). Control
// characters in the subject are normalised to spaces to prevent header
// injection.
func (s *Sender) SendAlert(ctx context.Context, to, subject, text string) error {
	cleanSubject := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(subject))
	if cleanSubject == "" {
		cleanSubject = "DingoDocs security alert"
	}
	cleanText := strings.ReplaceAll(text, "\x00", " ")
	return s.sendAuthMessage(ctx, to, "", email.Purpose("alert"), cleanSubject, cleanText)
}

func (s *Sender) sendAuthMessage(ctx context.Context, to, url string, purpose email.Purpose, subject, text string) error {
	if strings.ContainsAny(to, "\r\n") {
		return errors.New("recipient address contains a line break")
	}
	if strings.ContainsRune(to, 0) {
		return errors.New("recipient address contains a null byte")
	}
	if strings.ContainsAny(url, "\r\n") {
		return errors.New("authentication link contains a line break")
	}
	if strings.ContainsRune(url, 0) {
		return errors.New("authentication link contains a null byte")
	}
	message := Message{
		From:    s.From(),
		To:      to,
		Subject: subject,
		Text:    text,
	}
	provider := s.env("EMAIL_PROVIDER")
	if provider == "" {
		switch {
		case s.env("SMTP_HOST") != "":
			provider = "smtp"
		case s.env("NODE_ENV") == "production":
			provider = "smtp"
		default:
			provider = "preview"
		}
	}
	attributes := map[string]any{"purpose": string(purpose), "recipientDomain": recipientDomain(to)}
	switch provider {
	case "none":
		if s.env("REQUIRE_EMAIL_VERIFICATION") != "false" {
			return errors.New("EMAIL_PROVIDER=none requires REQUIRE_EMAIL_VERIFICATION=false")
		}
		logx.Warn("email.authentication.disabled", attributes)
		return nil
	case "preview":
		if s.env("NODE_ENV") == "production" {
			return errors.New("Preview email delivery is disabled in production")
		}
		logx.Info("email.authentication.preview", attributes)
		return nil
	case "ses":
		if err := s.SendSES(ctx, message); err != nil {
			return err
		}
	case "smtp":
		if err := s.SendSMTP(ctx, message); err != nil {
			return err
		}
	default:
		return fmt.Errorf("Unsupported EMAIL_PROVIDER: %s", provider)
	}
	logx.Info("email.authentication.sent", attributes)
	return nil
}

func (s *Sender) sendWithSES(ctx context.Context, m Message) error {
	sender, recipient, err := validateMessage(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	region := s.env("SES_REGION")
	if region == "" {
		region = s.env("AWS_REGION")
	}
	var options []func(*awsconfig.LoadOptions) error
	if region != "" {
		options = append(options, awsconfig.WithRegion(region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return err
	}
	_, err = sesv2.NewFromConfig(cfg).SendEmail(ctx, &sesv2.SendEmailInput{
		FromEmailAddress: aws.String(sender.String()),
		Destination:      &sestypes.Destination{ToAddresses: []string{recipient.Address}},
		Content: &sestypes.EmailContent{Simple: &sestypes.Message{
			Subject: &sestypes.Content{Data: aws.String(m.Subject), Charset: aws.String("UTF-8")},
			Body:    &sestypes.Body{Text: &sestypes.Content{Data: aws.String(m.Text), Charset: aws.String("UTF-8")}},
		}},
	})
	return err
}
