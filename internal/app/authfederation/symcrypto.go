package authfederation

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"regexp"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// SymmetricEncrypt mirrors better-auth/crypto symmetricEncrypt with a string
// key (DingoDocs never sets BETTER_AUTH_SECRETS): XChaCha20-Poly1305 with
// key = SHA-256(secret) and @noble/ciphers managedNonce, i.e. the 24-byte
// random nonce is prepended to ciphertext||tag, all hex encoded.
func SymmetricEncrypt(secret, data string) (string, error) {
	key := sha256.Sum256([]byte(secret))
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := aead.Seal(nonce, nonce, []byte(data), nil)
	return hex.EncodeToString(out), nil
}

var errDecrypt = errors.New("invalid ciphertext")

// SymmetricDecrypt mirrors symmetricDecrypt with a string key.
func SymmetricDecrypt(secret, data string) (string, error) {
	raw, err := hex.DecodeString(data)
	if err != nil {
		return "", errDecrypt
	}
	if len(raw) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return "", errDecrypt
	}
	key := sha256.Sum256([]byte(secret))
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return "", err
	}
	plain, err := aead.Open(nil, raw[:chacha20poly1305.NonceSizeX], raw[chacha20poly1305.NonceSizeX:], nil)
	if err != nil {
		return "", errDecrypt
	}
	return string(plain), nil
}

// DerivePurposeKey mirrors better-auth/crypto/purpose derivePurposeKey for a
// string secret: hex(HKDF-SHA256(secret, salt "better-auth:oauth-encryption:v1",
// info "better-auth:<purpose>:v1", 32)).
func DerivePurposeKey(secret, purpose string) string {
	r := hkdf.New(sha256.New, []byte(secret), []byte("better-auth:oauth-encryption:v1"), []byte("better-auth:"+purpose+":v1"))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err)
	}
	return hex.EncodeToString(out)
}

// HashedIdentifier mirrors verification.storeIdentifier "hashed":
// base64url(SHA-256(identifier)) without padding.
func HashedIdentifier(identifier string) string {
	sum := sha256.Sum256([]byte(identifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var likelyEncrypted = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// encryptToken mirrors setTokenUtil with account.encryptOAuthTokens = true.
// An empty token stays empty (stored as null by callers).
func encryptToken(secret, token string) (string, error) {
	if token == "" {
		return "", nil
	}
	return SymmetricEncrypt(secret, token)
}

// decryptToken mirrors decryptOAuthToken: values that don't look encrypted
// (legacy plaintext rows) are returned unchanged.
func decryptToken(secret, token string) (string, error) {
	if token == "" {
		return token, nil
	}
	if !(len(token) >= 4 && token[:4] == "$ba$") && !(len(token)%2 == 0 && likelyEncrypted.MatchString(token)) {
		return token, nil
	}
	return SymmetricDecrypt(secret, token)
}
