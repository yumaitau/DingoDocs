package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// Mirrors src/lib/auth/secret.ts resolveAuthSecret cases.
func TestResolveAuthSecret(t *testing.T) {
	if ResolveAuthSecret(env(nil)) != DevelopmentAuthSecret {
		t.Fatal("dev fallback")
	}
	if ResolveAuthSecret(env(map[string]string{"NODE_ENV": "production"})) != "" {
		t.Fatal("production requires a secret")
	}
	if ResolveAuthSecret(env(map[string]string{"NODE_ENV": "production", "BETTER_AUTH_SECRET": "replace-with-at-least-32-random-bytes"})) != "" {
		t.Fatal("placeholder refused in production")
	}
	if ResolveAuthSecret(env(map[string]string{"BETTER_AUTH_SECRET": "  s3cret  "})) != "s3cret" {
		t.Fatal("trimmed")
	}
}

func TestFromEnv(t *testing.T) {
	c, err := FromEnv(env(map[string]string{"BETTER_AUTH_URL": "https://dd.example.com/x", "TRUSTED_ORIGINS": "https://a.example, ,https://b.example"}))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SecureCookies || c.AuthOrigin() != "https://dd.example.com" || len(c.TrustedOrigins) != 2 || c.Port != "3000" {
		t.Fatalf("%+v", c)
	}
	if c.ValidateForServe() == nil {
		t.Fatal("DATABASE_URL required")
	}
}

func TestConfigValidationAndAccessors(t *testing.T) {
	if _, err := FromEnv(env(map[string]string{"BETTER_AUTH_URL": "://bad"})); err == nil {
		t.Fatal("expected invalid BETTER_AUTH_URL error")
	}
	prodNoSecret, err := FromEnv(env(map[string]string{
		"NODE_ENV":     "production",
		"DATABASE_URL": "postgres://u:p@localhost:5432/d",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := prodNoSecret.ValidateForServe(); err == nil {
		t.Fatal("expected missing production secret error")
	}

	authSecret := strings.Repeat("a", 40)
	integrationKey := strings.Repeat("b", 40)
	valid, err := FromEnv(env(map[string]string{
		"NODE_ENV":                   "production",
		"DATABASE_URL":               "postgres://u:p@localhost:5432/d",
		"BETTER_AUTH_SECRET":         authSecret,
		"INTEGRATION_ENCRYPTION_KEY": integrationKey,
		"AI_ENABLED":                 "true",
		"OTHER_FLAG":                 "1",
		"WORKERS":                    "8",
		"BAD_INT":                    "abc",
		"NEG_INT":                    "-4",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := valid.ValidateForServe(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	// ValidateForServe rejects weak, placeholder, or duplicate values in production.
	badProdCases := map[string]map[string]string{
		"short auth secret": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": "too-short", "INTEGRATION_ENCRYPTION_KEY": integrationKey,
		},
		"missing integration key": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret,
		},
		"placeholder integration key": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "INTEGRATION_ENCRYPTION_KEY": "replace-with-at-least-32-random-bytes",
		},
		"duplicate auth and integration secret": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "INTEGRATION_ENCRYPTION_KEY": authSecret,
		},
		"example s3 secret on remote endpoint": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "INTEGRATION_ENCRYPTION_KEY": integrationKey,
			"STORAGE_PROVIDER": "s3", "S3_ENDPOINT": "https://s3.ap-southeast-2.amazonaws.com", "S3_SECRET_ACCESS_KEY": "dingodocs-local-only",
		},
		"on-prem placeholder minio secret even on local minio": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "INTEGRATION_ENCRYPTION_KEY": integrationKey,
			"STORAGE_PROVIDER": "minio", "S3_ENDPOINT": "http://minio:9000", "S3_SECRET_ACCESS_KEY": "replace-with-random-minio-password",
		},
		"on-prem placeholder postgres password": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://dingodocs:replace-with-random-password@postgres:5432/dingodocs",
			"BETTER_AUTH_SECRET": authSecret, "INTEGRATION_ENCRYPTION_KEY": integrationKey,
		},
		"invalid sign up mode": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "INTEGRATION_ENCRYPTION_KEY": integrationKey,
			"SIGN_UP_MODE": "everyone",
		},
	}
	for name, vars := range badProdCases {
		cfg, err := FromEnv(env(vars))
		if err != nil {
			t.Fatalf("%s FromEnv: %v", name, err)
		}
		if err := cfg.ValidateForServe(); err == nil {
			t.Fatalf("%s: expected ValidateForServe to reject config", name)
		}
	}

	// Production warnings surface insecure HTTP auth URL, example DB password, remote sslmode=disable, disabled email verification, and disabled password breach check.
	warnCfg, err := FromEnv(env(map[string]string{
		"NODE_ENV":                   "production",
		"DATABASE_URL":               "postgres://dingodocs:dingodocs@db.corp.internal:5432/dingodocs?sslmode=disable",
		"BETTER_AUTH_URL":            "http://dingodocs.corp.internal",
		"BETTER_AUTH_SECRET":         authSecret,
		"INTEGRATION_ENCRYPTION_KEY": integrationKey,
		"REQUIRE_EMAIL_VERIFICATION": "false",
		"PASSWORD_BREACH_CHECK":      "false",
	}))
	if err != nil {
		t.Fatal(err)
	}
	warns := warnCfg.ProductionWarnings()
	if len(warns) != 5 {
		t.Fatalf("expected 5 production warnings, got %d: %+v", len(warns), warns)
	}
	if !valid.Bool("AI_ENABLED") || valid.Bool("OTHER_FLAG") {
		t.Fatal("Bool must require exact string true")
	}
	if valid.Int("WORKERS", 2) != 8 || valid.Int("BAD_INT", 2) != 2 || valid.Int("NEG_INT", 2) != 2 || valid.Int("MISSING", 5) != 5 {
		t.Fatal("Int accessor mismatch")
	}
	if valid.GetDefault("MISSING", "fallback") != "fallback" || valid.GetDefault("WORKERS", "fallback") != "8" {
		t.Fatal("GetDefault mismatch")
	}
	if !IsPlaceholderAuthSecret("  REPLACE-WITH-AT-LEAST-32-RANDOM-BYTES ") || IsPlaceholderAuthSecret("real-random-secret") {
		t.Fatal("placeholder check mismatch")
	}

	upperHTTPS, err := FromEnv(env(map[string]string{"BETTER_AUTH_URL": "HTTPS://DD.Example.COM:443/path"}))
	if err != nil {
		t.Fatal(err)
	}
	if !upperHTTPS.SecureCookies || upperHTTPS.AuthOrigin() != "https://dd.example.com" {
		t.Fatalf("uppercase HTTPS/host/default-port not canonicalised: %+v origin=%q", upperHTTPS, upperHTTPS.AuthOrigin())
	}

	httpDefaultPort, err := FromEnv(env(map[string]string{"BETTER_AUTH_URL": "http://LOCALHOST:80/api"}))
	if err != nil {
		t.Fatal(err)
	}
	if httpDefaultPort.AuthOrigin() != "http://localhost" {
		t.Fatalf("expected http://localhost, got %q", httpDefaultPort.AuthOrigin())
	}

	nonHTTP, err := FromEnv(env(map[string]string{"BETTER_AUTH_URL": "javascript://evil.test/x"}))
	if err != nil {
		t.Fatal(err)
	}
	if nonHTTP.AuthOrigin() != "" {
		t.Fatalf("expected empty origin for non-HTTP scheme, got %q", nonHTTP.AuthOrigin())
	}

	noScheme, err := FromEnv(env(map[string]string{"BETTER_AUTH_URL": "not-a-url"}))
	if err != nil {
		t.Fatal(err)
	}
	if noScheme.SecureCookies || noScheme.AuthOrigin() != "" {
		t.Fatalf("expected empty origin for schemeless URL, got %q", noScheme.AuthOrigin())
	}
}

func TestValidateForServeSIEMWebhookURL(t *testing.T) {
	baseProd := map[string]string{
		"NODE_ENV":                   "production",
		"DATABASE_URL":               "postgres://dingodocs_app:strong-secret@db.internal:5432/dingodocs?sslmode=require",
		"BETTER_AUTH_SECRET":         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"INTEGRATION_ENCRYPTION_KEY": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	with := func(extra map[string]string) *Config {
		m := map[string]string{}
		for k, v := range baseProd {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		c, err := FromEnv(env(m))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Production permits internal/private HTTPS SIEM URLs.
	for _, valid := range []string{
		"https://siem.corp.internal/ingest",
		"https://10.0.0.25:8443/events",
		"https://127.0.0.1:8443/ingest",
	} {
		if err := with(map[string]string{"SIEM_WEBHOOK_URL": valid}).ValidateForServe(); err != nil {
			t.Errorf("production should accept SIEM_WEBHOOK_URL=%q: %v", valid, err)
		}
	}
	// Production rejects plain HTTP, non-HTTP schemes, and embedded credentials.
	for _, bad := range []string{
		"http://siem.corp.internal/ingest",
		"http://127.0.0.1:9000/ingest",
		"ftp://siem.corp.internal/ingest",
		"https://user:pass@siem.corp.internal/ingest",
	} {
		if err := with(map[string]string{"SIEM_WEBHOOK_URL": bad}).ValidateForServe(); err == nil {
			t.Errorf("production must reject SIEM_WEBHOOK_URL=%q", bad)
		}
	}
	// Development allows loopback/private HTTP SIEM URLs.
	devCfg, err := FromEnv(env(map[string]string{
		"NODE_ENV":         "development",
		"DATABASE_URL":     "postgres://postgres@127.0.0.1:5432/dingodocs",
		"SIEM_WEBHOOK_URL": "http://127.0.0.1:9000/ingest",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := devCfg.ValidateForServe(); err != nil {
		t.Fatalf("dev should accept HTTP SIEM_WEBHOOK_URL: %v", err)
	}
}

func TestSessionLimitsAndPreviousAuthSecretValidation(t *testing.T) {
	authSecret := strings.Repeat("a", 40)
	prevSecret := strings.Repeat("c", 40)
	integrationKey := strings.Repeat("b", 40)

	// Valid dual-secret rotation + session overrides.
	cfg, err := FromEnv(env(map[string]string{
		"NODE_ENV":                    "production",
		"DATABASE_URL":                "postgres://u:p@localhost:5432/d",
		"BETTER_AUTH_SECRET":          authSecret,
		"BETTER_AUTH_PREVIOUS_SECRET": prevSecret,
		"INTEGRATION_ENCRYPTION_KEY":  integrationKey,
		"SESSION_IDLE_MINUTES":        "15",
		"SESSION_ABSOLUTE_HOURS":      "12",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ValidateForServe(); err != nil {
		t.Fatalf("valid dual-secret + session overrides rejected: %v", err)
	}
	if cfg.SessionIdleMinutes != 15 || cfg.SessionAbsoluteHours != 12 {
		t.Fatalf("session limits = (%d, %d)", cfg.SessionIdleMinutes, cfg.SessionAbsoluteHours)
	}
	secrets := cfg.AuthSecrets()
	if len(secrets) != 2 || secrets[0] != authSecret || secrets[1] != prevSecret {
		t.Fatalf("AuthSecrets = %v", secrets)
	}
	hasPrevWarn := false
	for _, w := range cfg.ProductionWarnings() {
		if w.Event == "config.previous_auth_secret_configured" {
			hasPrevWarn = true
		}
	}
	if !hasPrevWarn {
		t.Fatal("expected config.previous_auth_secret_configured warning")
	}

	// Invalid cases.
	badCases := map[string]map[string]string{
		"idle zero": {
			"DATABASE_URL": "postgres://u:p@localhost:5432/d", "SESSION_IDLE_MINUTES": "0",
		},
		"idle over 1440": {
			"DATABASE_URL": "postgres://u:p@localhost:5432/d", "SESSION_IDLE_MINUTES": "1441",
		},
		"idle non-integer": {
			"DATABASE_URL": "postgres://u:p@localhost:5432/d", "SESSION_IDLE_MINUTES": "15m",
		},
		"absolute zero": {
			"DATABASE_URL": "postgres://u:p@localhost:5432/d", "SESSION_ABSOLUTE_HOURS": "0",
		},
		"absolute over 24": {
			"DATABASE_URL": "postgres://u:p@localhost:5432/d", "SESSION_ABSOLUTE_HOURS": "25",
		},
		"idle exceeds absolute": {
			"DATABASE_URL": "postgres://u:p@localhost:5432/d", "SESSION_IDLE_MINUTES": "180", "SESSION_ABSOLUTE_HOURS": "2",
		},
		"prod short previous secret": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "BETTER_AUTH_PREVIOUS_SECRET": "too-short",
			"INTEGRATION_ENCRYPTION_KEY": integrationKey,
		},
		"prod placeholder previous secret": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "BETTER_AUTH_PREVIOUS_SECRET": "replace-with-at-least-32-random-bytes",
			"INTEGRATION_ENCRYPTION_KEY": integrationKey,
		},
		"prod previous secret equals the encryption key": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "BETTER_AUTH_PREVIOUS_SECRET": integrationKey,
			"INTEGRATION_ENCRYPTION_KEY": integrationKey,
		},
		"prod duplicate previous secret": {
			"NODE_ENV": "production", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "BETTER_AUTH_PREVIOUS_SECRET": authSecret,
			"INTEGRATION_ENCRYPTION_KEY": integrationKey,
		},
		"dev duplicate previous secret": {
			"NODE_ENV": "development", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_SECRET": authSecret, "BETTER_AUTH_PREVIOUS_SECRET": authSecret,
		},
		"dev previous secret equals default fallback": {
			"NODE_ENV": "test", "DATABASE_URL": "postgres://u:p@localhost:5432/d",
			"BETTER_AUTH_PREVIOUS_SECRET": DevelopmentAuthSecret,
		},
	}
	for name, vars := range badCases {
		c, err := FromEnv(env(vars))
		if err != nil {
			t.Fatalf("%s FromEnv: %v", name, err)
		}
		if err := c.ValidateForServe(); err == nil {
			t.Fatalf("%s: expected ValidateForServe error", name)
		}
	}
}
