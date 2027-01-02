// Package config loads process configuration from the same environment
// variables the Next.js app reads (see .env.example). Domain packages read
// their own optional settings through Config.Get so every env lookup stays
// testable; nothing else in internal/ should call os.Getenv directly for
// request-time behaviour.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"dingodocs/internal/outbound"
)

// DevelopmentAuthSecret mirrors DEVELOPMENT_AUTH_SECRET in
// src/lib/auth/secret.ts (the non-production fallback).
const DevelopmentAuthSecret = "development-secret-change-before-production"

// MinProductionSecretLen is the minimum byte length required for production
// cryptographic secrets (BETTER_AUTH_SECRET and INTEGRATION_ENCRYPTION_KEY).
const MinProductionSecretLen = 32

var placeholderAuthSecrets = map[string]bool{
	DevelopmentAuthSecret:                   true,
	"replace-with-at-least-32-random-bytes": true,
	"replace-with-random-password":          true,
	"replace-with-random-minio-password":    true,
	"development-integration-key":           true,
	"dingodocs-local-only":                  true,
	"changeme":                              true,
}

// IsPlaceholderAuthSecret mirrors isPlaceholderAuthSecret.
func IsPlaceholderAuthSecret(value string) bool {
	return placeholderAuthSecrets[strings.ToLower(strings.TrimSpace(value))]
}

// Warning is an operational hardening notice emitted at server startup.
type Warning struct {
	Event  string
	Fields map[string]any
}

// Config is the resolved process configuration.
type Config struct {
	Env        string // NODE_ENV (kept for parity: "production" enables prod rules)
	Production bool
	Port       string // PORT, default 3000
	Host       string // HOSTNAME, default 0.0.0.0

	DatabaseURL string // DATABASE_URL

	// AuthSecret is resolveAuthSecret(): BETTER_AUTH_SECRET, or the
	// development fallback outside production. Empty in production when
	// unset/placeholder (serve refuses to start).
	AuthSecret string
	// PreviousAuthSecret is BETTER_AUTH_PREVIOUS_SECRET: optional secondary
	// secret accepted during zero-lockout secret rotation for verifying
	// cookies/tokens and decrypting stored 2FA/OAuth secrets. Never used to
	// sign or encrypt new values.
	PreviousAuthSecret string
	AuthURL            string   // BETTER_AUTH_URL, default http://localhost:3000
	TrustedOrigins     []string // TRUSTED_ORIGINS, comma separated

	// Optional operator overrides for session timeouts (0 = unset, use
	// installation_settings).
	SessionIdleMinutes   int
	SessionAbsoluteHours int

	// SecureCookies is Better Auth's secureCookiePrefix decision: true when
	// BETTER_AUTH_URL starts with https://. Cookie names get __Secure-.
	SecureCookies bool

	// MigrateOnServe runs embedded migrations before serving
	// (DINGODOCS_MIGRATE_ON_SERVE=true). Default false: deployments run
	// `dingodocs migrate` as a separate step, like dist/migrate.cjs today.
	MigrateOnServe bool

	getenv func(string) string
}

// Load reads the process environment.
func Load() (*Config, error) { return FromEnv(os.Getenv) }

// FromEnv builds a Config from an arbitrary lookup (tests).
func FromEnv(getenv func(string) string) (*Config, error) {
	c := &Config{getenv: getenv}
	c.Env = getenv("NODE_ENV")
	c.Production = c.Env == "production"
	c.Port = orDefault(getenv("PORT"), "3000")
	c.Host = orDefault(getenv("HOSTNAME"), "0.0.0.0")
	c.DatabaseURL = getenv("DATABASE_URL")
	c.AuthURL = orDefault(getenv("BETTER_AUTH_URL"), "http://localhost:3000")
	parsedAuthURL, err := url.Parse(c.AuthURL)
	if err != nil {
		return nil, fmt.Errorf("BETTER_AUTH_URL is invalid: %w", err)
	}
	c.SecureCookies = parsedAuthURL.Scheme == "https"
	c.TrustedOrigins = splitList(orDefault(getenv("TRUSTED_ORIGINS"), "http://localhost:3000"))
	c.AuthSecret = ResolveAuthSecret(getenv)
	c.PreviousAuthSecret = strings.TrimSpace(getenv("BETTER_AUTH_PREVIOUS_SECRET"))
	if raw := strings.TrimSpace(getenv("SESSION_IDLE_MINUTES")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			c.SessionIdleMinutes = n
		}
	}
	if raw := strings.TrimSpace(getenv("SESSION_ABSOLUTE_HOURS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			c.SessionAbsoluteHours = n
		}
	}
	c.MigrateOnServe = getenv("DINGODOCS_MIGRATE_ON_SERVE") == "true"
	return c, nil
}

// AuthSecrets returns the ordered verification/decryption secret list:
// primary BETTER_AUTH_SECRET first, followed by BETTER_AUTH_PREVIOUS_SECRET
// when configured and distinct.
func (c *Config) AuthSecrets() []string {
	var out []string
	if c.AuthSecret != "" {
		out = append(out, c.AuthSecret)
	}
	if c.PreviousAuthSecret != "" && c.PreviousAuthSecret != c.AuthSecret {
		out = append(out, c.PreviousAuthSecret)
	}
	return out
}

// ResolveAuthSecret mirrors resolveAuthSecret in src/lib/auth/secret.ts.
func ResolveAuthSecret(getenv func(string) string) string {
	configured := strings.TrimSpace(getenv("BETTER_AUTH_SECRET"))
	production := getenv("NODE_ENV") == "production"
	if configured != "" {
		if production && IsPlaceholderAuthSecret(configured) {
			return ""
		}
		return configured
	}
	if production {
		return ""
	}
	return DevelopmentAuthSecret
}

// ValidateForServe reports configuration that must stop `serve`.
func (c *Config) ValidateForServe() error {
	if c.DatabaseURL == "" {
		return errors.New("DATABASE_URL is not set")
	}
	if mode := strings.ToLower(strings.TrimSpace(c.getenv("SIGN_UP_MODE"))); mode != "" && mode != "open" && mode != "invite" && mode != "closed" {
		return errors.New("SIGN_UP_MODE must be open, invite or closed")
	}
	if siemURL := strings.TrimSpace(c.getenv("SIEM_WEBHOOK_URL")); siemURL != "" {
		if _, err := outbound.AssertOperatorHTTPURL(siemURL, !c.Production); err != nil {
			return fmt.Errorf("SIEM_WEBHOOK_URL is invalid: %w", err)
		}
	}
	if err := c.validateSessionLimits(); err != nil {
		return err
	}
	if c.AuthSecret == "" {
		return errors.New("BETTER_AUTH_SECRET must be set to a unique high-entropy value in production")
	}
	if c.PreviousAuthSecret != "" && c.PreviousAuthSecret == c.AuthSecret {
		return errors.New("BETTER_AUTH_PREVIOUS_SECRET must differ from BETTER_AUTH_SECRET")
	}
	if c.Production {
		if len(c.AuthSecret) < MinProductionSecretLen {
			return fmt.Errorf("BETTER_AUTH_SECRET must be at least %d characters in production", MinProductionSecretLen)
		}
		if c.PreviousAuthSecret != "" {
			if IsPlaceholderAuthSecret(c.PreviousAuthSecret) {
				return errors.New("BETTER_AUTH_PREVIOUS_SECRET must not use a placeholder value in production")
			}
			if len(c.PreviousAuthSecret) < MinProductionSecretLen {
				return fmt.Errorf("BETTER_AUTH_PREVIOUS_SECRET must be at least %d characters in production", MinProductionSecretLen)
			}
		}
		encKey := strings.TrimSpace(c.getenv("INTEGRATION_ENCRYPTION_KEY"))
		if encKey == "" || IsPlaceholderAuthSecret(encKey) {
			return errors.New("INTEGRATION_ENCRYPTION_KEY must be set to a unique high-entropy value in production")
		}
		if len(encKey) < MinProductionSecretLen {
			return fmt.Errorf("INTEGRATION_ENCRYPTION_KEY must be at least %d characters in production", MinProductionSecretLen)
		}
		if encKey == c.AuthSecret {
			return errors.New("INTEGRATION_ENCRYPTION_KEY must differ from BETTER_AUTH_SECRET in production")
		}
		if encKey == c.PreviousAuthSecret {
			// Would otherwise only be refused after the swap of the two secrets.
			return errors.New("INTEGRATION_ENCRYPTION_KEY must differ from BETTER_AUTH_PREVIOUS_SECRET in production")
		}
		if u, err := url.Parse(c.DatabaseURL); err == nil && u.User != nil {
			if pw, hasPw := u.User.Password(); hasPw && strings.EqualFold(strings.TrimSpace(pw), "replace-with-random-password") {
				return errors.New("DATABASE_URL must not use the placeholder password in production")
			}
		}
		storageProvider := strings.ToLower(strings.TrimSpace(c.getenv("STORAGE_PROVIDER")))
		if storageProvider == "s3" || storageProvider == "minio" || storageProvider == "r2" {
			s3Secret := strings.TrimSpace(c.getenv("S3_SECRET_ACCESS_KEY"))
			if strings.EqualFold(s3Secret, "dingodocs-local-only") {
				if !isLocalEndpoint(c.getenv("S3_ENDPOINT")) {
					return errors.New("S3_SECRET_ACCESS_KEY must not use the example local secret in production")
				}
			} else if s3Secret != "" && IsPlaceholderAuthSecret(s3Secret) {
				return errors.New("S3_SECRET_ACCESS_KEY must not use a placeholder secret in production")
			}
		}
	}
	return nil
}

// ProductionWarnings returns non-fatal hardening warnings for production
// deployments (such as plain HTTP auth URLs, example DB credentials, or
// disabled TLS to a remote PostgreSQL host).
func (c *Config) ProductionWarnings() []Warning {
	if !c.Production {
		return nil
	}
	var out []Warning
	if !c.SecureCookies {
		out = append(out, Warning{
			Event: "config.insecure_auth_url",
			Fields: map[string]any{
				"detail": "BETTER_AUTH_URL is not https://; production cookies carry Secure (browsers reject them on non-localhost HTTP) and omit the __Secure- prefix",
			},
		})
	}
	if u, err := url.Parse(c.DatabaseURL); err == nil {
		if u.User != nil {
			pw, _ := u.User.Password()
			if u.User.Username() == "dingodocs" && pw == "dingodocs" {
				out = append(out, Warning{
					Event: "config.example_database_credential",
					Fields: map[string]any{
						"detail": "DATABASE_URL uses the example dingodocs:dingodocs credentials; replace before exposing to users",
					},
				})
			}
		}
		host := strings.ToLower(u.Hostname())
		if strings.EqualFold(u.Query().Get("sslmode"), "disable") && host != "" && !isLocalHost(host) && host != "postgres" {
			out = append(out, Warning{
				Event: "config.database_tls_disabled",
				Fields: map[string]any{
					"detail": "DATABASE_URL sets sslmode=disable for a remote PostgreSQL host",
				},
			})
		}
	}
	storageProvider := strings.ToLower(strings.TrimSpace(c.getenv("STORAGE_PROVIDER")))
	if (storageProvider == "s3" || storageProvider == "minio" || storageProvider == "r2") &&
		strings.EqualFold(strings.TrimSpace(c.getenv("S3_SECRET_ACCESS_KEY")), "dingodocs-local-only") {
		out = append(out, Warning{
			Event: "config.example_storage_credential",
			Fields: map[string]any{
				"detail": "S3_SECRET_ACCESS_KEY uses the example local credential; rotate before production use",
			},
		})
	}
	if strings.EqualFold(strings.TrimSpace(c.getenv("REQUIRE_EMAIL_VERIFICATION")), "false") {
		out = append(out, Warning{
			Event: "config.email_verification_disabled",
			Fields: map[string]any{
				"detail": "REQUIRE_EMAIL_VERIFICATION is false in production",
			},
		})
	}
	if strings.EqualFold(strings.TrimSpace(c.getenv("PASSWORD_BREACH_CHECK")), "false") {
		out = append(out, Warning{
			Event: "config.password_breach_check_disabled",
			Fields: map[string]any{
				"detail": "PASSWORD_BREACH_CHECK is false; external Pwned Passwords breach checks are skipped (intended for air-gapped deployments)",
			},
		})
	}
	if c.PreviousAuthSecret != "" {
		out = append(out, Warning{
			Event: "config.previous_auth_secret_configured",
			Fields: map[string]any{
				"detail": "BETTER_AUTH_PREVIOUS_SECRET is set for secret rotation; remove it once re-encryption is complete and old sessions have expired",
			},
		})
	}
	return out
}

func (c *Config) validateSessionLimits() error {
	var idleMins, absHours int
	hasIdle, hasAbs := false, false
	if raw := strings.TrimSpace(c.getenv("SESSION_IDLE_MINUTES")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1440 {
			return errors.New("SESSION_IDLE_MINUTES must be an integer between 1 and 1440")
		}
		idleMins, hasIdle = n, true
	}
	if raw := strings.TrimSpace(c.getenv("SESSION_ABSOLUTE_HOURS")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 24 {
			return errors.New("SESSION_ABSOLUTE_HOURS must be an integer between 1 and 24")
		}
		absHours, hasAbs = n, true
	}
	if hasIdle && hasAbs && idleMins*60 > absHours*3600 {
		return errors.New("SESSION_IDLE_MINUTES must not exceed SESSION_ABSOLUTE_HOURS")
	}
	return nil
}

func isLocalEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return isLocalHost(h) || h == "minio"
}

func isLocalHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Get returns a raw environment value (for domain-specific settings such as
// STORAGE_PROVIDER, SMTP_HOST, AI_ENABLED). Use the exact .env.example name.
func (c *Config) Get(name string) string { return c.getenv(name) }

// GetDefault returns the value or fallback when empty.
func (c *Config) GetDefault(name, fallback string) string {
	return orDefault(c.getenv(name), fallback)
}

// Bool is true only for the exact string "true" (the TS convention).
func (c *Config) Bool(name string) bool { return c.getenv(name) == "true" }

// Int parses a non-negative integer or returns fallback.
func (c *Config) Int(name string, fallback int) int {
	raw := c.getenv(name)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

// AuthOrigin is the canonical origin of BETTER_AUTH_URL (lowercase scheme and
// host, default port omitted), matching WHATWG `new URL(BETTER_AUTH_URL).origin`.
func (c *Config) AuthOrigin() string {
	u, err := url.Parse(strings.TrimSpace(c.AuthURL))
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func splitList(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
