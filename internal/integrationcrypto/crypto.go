// Package integrationcrypto decrypts integration secrets written by
// src/lib/integrations/crypto.ts. The two must stay byte-compatible:
// "v1.<iv>.<tag>.<ciphertext>" with base64url parts, AES-256-GCM keyed by
// SHA-256 of the key material.
package integrationcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"sync"
)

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
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil || len(tag) != gcm.Overhead() {
		return "", invalid
	}
	plaintext, err := gcm.Open(nil, iv, append(ciphertext, tag...), nil)
	if err != nil {
		return "", invalid
	}
	return string(plaintext), nil
}
