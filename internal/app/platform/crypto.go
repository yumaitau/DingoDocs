package platform

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"dingodocs/internal/integrationcrypto"
)

// encryptIntegrationSecret is a copy of encryptIntegrationSecret in
// src/lib/integrations/crypto.ts ("v1.<iv>.<tag>.<ciphertext>", base64url,
// AES-256-GCM keyed by SHA-256 of the key material). internal/integrationcrypto
// (integrations-ops) only decrypts today; this stays byte-compatible with it.
func (h *handler) encryptIntegrationSecret(plaintext string) (string, error) {
	material, err := integrationcrypto.KeyMaterial(h.d.Config.Get)
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(material))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	ciphertext, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	enc := base64.RawURLEncoding.EncodeToString
	return strings.Join([]string{"v1", enc(iv), enc(tag), enc(ciphertext)}, "."), nil
}

func (h *handler) decryptIntegrationSecret(value string) (string, error) {
	material, err := integrationcrypto.KeyMaterial(h.d.Config.Get)
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(material))
	return integrationcrypto.DecryptWithKey(key[:], value)
}
