package authfederation

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strings"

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

const minEncryptedHexLen = (chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead) * 2

func unwrapVersionedCiphertext(data string) (string, bool) {
	if !strings.HasPrefix(data, "$ba$") {
		return data, true
	}
	ver, rest, found := strings.Cut(data[4:], "$")
	if !found || ver == "" || rest == "" {
		return "", false
	}
	for i := 0; i < len(ver); i++ {
		c := ver[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
			return "", false
		}
	}
	return rest, true
}

// SymmetricDecrypt mirrors symmetricDecrypt with a string key (supporting bare
// hex ciphertexts and Better Auth "$ba$<version>$<hex>" envelopes).
func SymmetricDecrypt(secret, data string) (string, error) {
	hexPayload, ok := unwrapVersionedCiphertext(data)
	if !ok {
		return "", errDecrypt
	}
	raw, err := hex.DecodeString(hexPayload)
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

// SymmetricDecryptAny tries each non-empty secret in order and returns the
// plaintext and 0-based index of the matching secret.
func SymmetricDecryptAny(secrets []string, data string) (string, int, error) {
	var lastErr error
	for idx, secret := range secrets {
		if secret == "" {
			continue
		}
		plain, err := SymmetricDecrypt(secret, data)
		if err == nil {
			return plain, idx, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errDecrypt
	}
	return "", -1, lastErr
}

// decryptPurposeAny decrypts data encrypted with DerivePurposeKey(secret, purpose)
// across all configured auth secrets.
func decryptPurposeAny(secrets []string, purpose, data string) (string, int, error) {
	var lastErr error
	for idx, secret := range secrets {
		if secret == "" {
			continue
		}
		plain, err := SymmetricDecrypt(DerivePurposeKey(secret, purpose), data)
		if err == nil {
			return plain, idx, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errDecrypt
	}
	return "", -1, lastErr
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
	plain, _, _, err := decryptTokenAny([]string{secret}, token)
	return plain, err
}

// decryptTokenAny decrypts an OAuth token using an ordered secret list.
// Legacy plaintext tokens return (token, 0, false, nil).
func decryptTokenAny(secrets []string, token string) (string, int, bool, error) {
	if token == "" {
		return token, 0, false, nil
	}
	if !strings.HasPrefix(token, "$ba$") && !(len(token) >= minEncryptedHexLen && len(token)%2 == 0 && likelyEncrypted.MatchString(token)) {
		return token, 0, false, nil
	}
	plain, idx, err := SymmetricDecryptAny(secrets, token)
	if err != nil {
		return "", -1, true, err
	}
	return plain, idx, true, nil
}
