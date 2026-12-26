// Package integrationcrypto decrypts integration secrets written by
// src/lib/integrations/crypto.ts. The two must stay byte-compatible:
// "v1.<iv>.<tag>.<ciphertext>" with base64url parts, AES-256-GCM keyed by
// SHA-256 of the key material.
package integrationcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// warnedMissingKey mirrors warnedMissingIntegrationEncryptionKey: the
// non-production fallback warning is written once per process.
var warnedMissingKey atomic.Bool

// Warn receives the one-time fallback warning (console.warn in TS).
var Warn = func(message string) { fmt.Fprintln(os.Stderr, message) }

var placeholderSecrets = map[string]bool{
	"replace-with-at-least-32-random-bytes": true,
	"development-integration-key":           true,
}

// KeyMaterial mirrors integrationEncryptionKeyMaterial in crypto.ts.
func KeyMaterial(getenv func(string) string) (string, error) {
	production := getenv("NODE_ENV") == "production"
	if configured := strings.TrimSpace(getenv("INTEGRATION_ENCRYPTION_KEY")); configured != "" {
		if production && placeholderSecrets[strings.ToLower(configured)] {
			return "", errors.New("INTEGRATION_ENCRYPTION_KEY must not use a placeholder value in production")
		}
		return configured, nil
	}
	if production {
		return "", errors.New("INTEGRATION_ENCRYPTION_KEY is required in production")
	}
	if warnedMissingKey.CompareAndSwap(false, true) {
		Warn("INTEGRATION_ENCRYPTION_KEY is missing; using a non-production fallback")
	}
	if secret := getenv("BETTER_AUTH_SECRET"); secret != "" {
		return secret, nil
	}
	return "development-integration-key", nil
}

var (
	keyOnce sync.Once
	key     []byte
	keyErr  error
)

func processKey() ([]byte, error) {
	keyOnce.Do(func() {
		material, err := KeyMaterial(os.Getenv)
		if err != nil {
			keyErr = err
			return
		}
		sum := sha256.Sum256([]byte(material))
		key = sum[:]
	})
	return key, keyErr
}

// Encrypt encrypts with the process environment's key
// (encryptIntegrationSecret).
func Encrypt(plaintext string) (string, error) {
	k, err := processKey()
	if err != nil {
		return "", err
	}
	return EncryptWithKey(k, plaintext)
}

// EncryptWithKey produces "v1.<iv>.<tag>.<ciphertext>" (base64url, no
// padding) with a random 12-byte IV, byte-compatible with crypto.ts.
func EncryptWithKey(k []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	body, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	enc := base64.RawURLEncoding.EncodeToString
	return strings.Join([]string{"v1", enc(iv), enc(tag), enc(body)}, "."), nil
}

// KeyFromMaterial is SHA-256 of the key material (encryptionKey()).
func KeyFromMaterial(material string) []byte {
	sum := sha256.Sum256([]byte(material))
	return sum[:]
}

// Decrypt decrypts a value using the process environment's key.
func Decrypt(value string) (string, error) {
	k, err := processKey()
	if err != nil {
		return "", err
	}
	return DecryptWithKey(k, value)
}

// DecryptWithKey decrypts a value with an explicit 32-byte key.
func DecryptWithKey(k []byte, value string) (string, error) {
	invalid := errors.New("encrypted integration value is invalid")
	parts := strings.Split(value, ".")
	if len(parts) != 4 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", invalid
	}
	decode := base64.RawURLEncoding.DecodeString
	iv, err := decode(parts[1])
	if err != nil {
		return "", invalid
	}
	tag, err := decode(parts[2])
	if err != nil {
		return "", invalid
	}
	ciphertext, err := decode(parts[3])
	if err != nil {
		return "", invalid
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(iv) != gcm.NonceSize() || len(tag) != gcm.Overhead() {
		return "", invalid
	}
	plaintext, err := gcm.Open(nil, iv, append(ciphertext, tag...), nil)
	if err != nil {
		return "", invalid
	}
	return string(plaintext), nil
}
