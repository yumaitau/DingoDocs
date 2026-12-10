package config

import "testing"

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
