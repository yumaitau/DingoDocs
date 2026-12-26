package jobs

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// sendSMTP mirrors the nodemailer transport the Node worker used: SMTP_HOST,
// SMTP_PORT (587), SMTP_SECURE ("true" = implicit TLS, otherwise STARTTLS),
// SMTP_REQUIRE_TLS (defaults to true when SMTP_SECURE != "true"), optional
// SMTP_USER/SMTP_PASSWORD, and SMTP_FROM (falling back to EMAIL_FROM).
func sendSMTP(ctx context.Context, to, subject, text string) error {
	rawHost := os.Getenv("SMTP_HOST")
	if strings.ContainsAny(rawHost, "\r\n\x00") {
		return errors.New("SMTP_HOST is invalid")
	}
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return errors.New("SMTP is not configured")
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f {
			return errors.New("SMTP_HOST is invalid")
		}
	}
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	if port == "" {
		port = "587"
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("SMTP_PORT is invalid: %q", port)
	}
	from := os.Getenv("SMTP_FROM")
	if from == "" {
		from = os.Getenv("EMAIL_FROM")
	}
	if from == "" {
		from = "DingoDocs <noreply@localhost>"
	}
	if strings.ContainsAny(from, "\r\n\x00") {
		return errors.New("SMTP_FROM contains a line break or null byte")
	}
	if strings.ContainsAny(to, "\r\n\x00") {
		return errors.New("notification recipient contains a line break or null byte")
	}
	sender, err := mail.ParseAddress(from)
	if err != nil {
		return fmt.Errorf("SMTP_FROM is invalid: %w", err)
	}
	recipient, err := mail.ParseAddress(to)
	if err != nil {
		return fmt.Errorf("notification recipient is invalid: %w", err)
	}
	if strings.ContainsAny(subject, "\r\n\x00") {
		return errors.New("notification subject contains a line break or null byte")
	}

	secure := os.Getenv("SMTP_SECURE") == "true"
	requireTLS := !secure
	switch os.Getenv("SMTP_REQUIRE_TLS") {
	case "false":
		requireTLS = false
	case "true":
		requireTLS = true
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	address := net.JoinHostPort(host, port)
	dialer := &net.Dialer{}
	var conn net.Conn
	if secure {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", address)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()
	if !secure {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return err
			}
		} else if requireTLS {
			return errors.New("SMTP server does not support STARTTLS")
		}
	}
	if user, password := os.Getenv("SMTP_USER"), os.Getenv("SMTP_PASSWORD"); user != "" && password != "" {
		if err := client.Auth(smtp.PlainAuth("", user, password, host)); err != nil {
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
	message := strings.Join([]string{
		"From: " + sender.String(),
		"To: " + recipient.String(),
		"Subject: " + mime.QEncoding.Encode("utf-8", subject),
		"Date: " + time.Now().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: 8bit",
		"",
		strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n", "\r\n"),
	}, "\r\n")
	if _, err := writer.Write([]byte(message)); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}
