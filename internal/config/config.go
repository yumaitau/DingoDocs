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
)

// DevelopmentAuthSecret mirrors DEVELOPMENT_AUTH_SECRET in
// src/lib/auth/secret.ts (the non-production fallback).
const DevelopmentAuthSecret = "development-secret-change-before-production"

var placeholderAuthSecrets = map[string]bool{
	DevelopmentAuthSecret:                   true,
	"replace-with-at-least-32-random-bytes": true,
}

// IsPlaceholderAuthSecret mirrors isPlaceholderAuthSecret.
func IsPlaceholderAuthSecret(value string) bool {
	return placeholderAuthSecrets[strings.ToLower(strings.TrimSpace(value))]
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
	AuthSecret     string
	AuthURL        string   // BETTER_AUTH_URL, default http://localhost:3000
	TrustedOrigins []string // TRUSTED_ORIGINS, comma separated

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
	c.MigrateOnServe = getenv("DINGODOCS_MIGRATE_ON_SERVE") == "true"
	return c, nil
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
	if c.AuthSecret == "" {
		return errors.New("BETTER_AUTH_SECRET must be set to a unique high-entropy value in production")
	}
	return nil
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
