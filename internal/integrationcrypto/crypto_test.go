package integrationcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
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
	// Non-12-byte GCM nonces must be rejected even if cryptographically sealed with that IV size.
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	shortGCM, err := cipher.NewGCMWithNonceSize(block, 8)
	if err != nil {
		t.Fatal(err)
	}
	shortIV := []byte("12345678")
	sealed := shortGCM.Seal(nil, shortIV, []byte("secret"), nil)
	body, tag := sealed[:len(sealed)-shortGCM.Overhead()], sealed[len(sealed)-shortGCM.Overhead():]
	enc := base64.RawURLEncoding.EncodeToString
	shortNoncePayload := strings.Join([]string{"v1", enc(shortIV), enc(tag), enc(body)}, ".")
	if _, err := DecryptWithKey(sum[:], shortNoncePayload); err == nil {
		t.Fatal("accepted non-12-byte GCM nonce")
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

func TestEncryptRoundTripsAndUsesFreshIV(t *testing.T) {
	k := KeyFromMaterial("integration-test-key")
	a, err := EncryptWithKey(k, "whsec_vector-secret")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := EncryptWithKey(k, "whsec_vector-secret")
	if a == b || !strings.HasPrefix(a, "v1.") || len(strings.Split(a, ".")) != 4 {
		t.Fatalf("ciphertexts %q %q", a, b)
	}
	if got, err := DecryptWithKey(k, a); err != nil || got != "whsec_vector-secret" {
		t.Fatalf("round trip %q %v", got, err)
	}
	if strings.Contains(a, "whsec") {
		t.Fatal("plaintext leaked")
	}
	emptyEnc, err := EncryptWithKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptWithKey(k, emptyEnc); err != nil || got != "" {
		t.Fatalf("empty plaintext round trip: %q %v", got, err)
	}
	if _, err := DecryptWithKey(k, "v1.a.b."); err == nil {
		t.Fatal("accepted invalid empty-ciphertext envelope")
	}
}

// crypto.test.ts "uses development fallbacks and warns once" / "prefers
// INTEGRATION_ENCRYPTION_KEY outside production".
func TestKeyMaterialWarnsOnce(t *testing.T) {
	warnedMissingKey.Store(false)
	var warnings []string
	previous := Warn
	Warn = func(m string) { warnings = append(warnings, m) }
	t.Cleanup(func() { Warn = previous })
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	if got, _ := KeyMaterial(env(map[string]string{"NODE_ENV": "development", "INTEGRATION_ENCRYPTION_KEY": "integration-key", "BETTER_AUTH_SECRET": "auth"})); got != "integration-key" || len(warnings) != 0 {
		t.Fatalf("got %q warnings %v", got, warnings)
	}
	if got, _ := KeyMaterial(env(map[string]string{"NODE_ENV": "development", "BETTER_AUTH_SECRET": "auth-secret"})); got != "auth-secret" {
		t.Fatalf("got %q", got)
	}
	if got, _ := KeyMaterial(env(map[string]string{"NODE_ENV": "development"})); got != "development-integration-key" {
		t.Fatalf("got %q", got)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "INTEGRATION_ENCRYPTION_KEY") {
		t.Fatalf("warnings %v", warnings)
	}
}
