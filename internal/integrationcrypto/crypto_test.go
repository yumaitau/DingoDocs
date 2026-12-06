package integrationcrypto

import (
	"crypto/sha256"
	"strings"
	"testing"
)

// Vector produced by encryptIntegrationSecret in crypto.ts (fixed IV).
const tsCiphertext = "v1.BwcHBwcHBwcHBwcH._caXIg2ox8SdzoV08WWIwQ.eUdmHl6nKn556NCWCimpbZT8Ag"

func TestDecryptMatchesTypeScript(t *testing.T) {
	sum := sha256.Sum256([]byte("integration-test-key"))
	got, err := DecryptWithKey(sum[:], tsCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	if got != "whsec_vector-secret" {
		t.Fatalf("got %q", got)
	}
}

func TestDecryptRejectsTampering(t *testing.T) {
	sum := sha256.Sum256([]byte("integration-test-key"))
	// Flip a ciphertext character that carries real bits (the final one only
	// carries padding bits, which base64 decoders ignore).
	tampered := strings.Replace(tsCiphertext, ".eUdm", ".fUdm", 1)
	for _, value := range []string{tampered, "v2.a.b.c", "v1.a.b", ""} {
		if _, err := DecryptWithKey(sum[:], value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	other := sha256.Sum256([]byte("other-key"))
	if _, err := DecryptWithKey(other[:], tsCiphertext); err == nil {
		t.Fatal("decrypted with the wrong key")
	}
}

func TestKeyMaterial(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	if _, err := KeyMaterial(env(map[string]string{"NODE_ENV": "production", "BETTER_AUTH_SECRET": "x"})); err == nil {
		t.Fatal("production without a key must fail")
	}
	if _, err := KeyMaterial(env(map[string]string{"NODE_ENV": "production", "INTEGRATION_ENCRYPTION_KEY": "Replace-With-At-Least-32-Random-Bytes"})); err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatal("production placeholder must fail")
	}
	if got, _ := KeyMaterial(env(map[string]string{"NODE_ENV": "production", "INTEGRATION_ENCRYPTION_KEY": " key ", "BETTER_AUTH_SECRET": "auth"})); got != "key" {
		t.Fatalf("got %q", got)
	}
	if got, _ := KeyMaterial(env(map[string]string{"BETTER_AUTH_SECRET": "auth"})); got != "auth" {
		t.Fatalf("got %q", got)
	}
	if got, _ := KeyMaterial(env(nil)); got != "development-integration-key" {
		t.Fatalf("got %q", got)
	}
}
