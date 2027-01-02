package authcore

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// symmetricEncrypt mirrors better-auth/crypto symmetricEncrypt with a plain
// string key: XChaCha20-Poly1305, key = SHA-256(secret), output =
// hex(nonce(24) || ciphertext||tag) (noble managedNonce).
func symmetricEncrypt(secret, data string) (string, error) {
	key := sha256.Sum256([]byte(secret))
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := aead.Seal(nonce, nonce, []byte(data), nil)
	return hex.EncodeToString(out), nil
}

// unwrapVersionedCiphertext accepts either a canonical bare-hex ciphertext or a
// Better Auth versioned envelope ("$ba$<version>$<hex>") and returns the inner
// hex payload along with whether the versioned envelope was present.
func unwrapVersionedCiphertext(payload string) (hexPayload string, versioned bool, ok bool) {
	if !strings.HasPrefix(payload, "$ba$") {
		return payload, false, true
	}
	ver, rest, found := strings.Cut(payload[4:], "$")
	if !found || ver == "" || rest == "" {
		return "", true, false
	}
	for i := 0; i < len(ver); i++ {
		c := ver[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
			return "", true, false
		}
	}
	return rest, true, true
}

// symmetricDecrypt mirrors symmetricDecrypt (string key, bare hex payload or
// Better Auth "$ba$<version>$<hex>" versioned envelope).
func symmetricDecrypt(secret, payload string) (string, error) {
	hexPayload, _, ok := unwrapVersionedCiphertext(payload)
	if !ok {
		return "", errors.New("invalid ciphertext envelope")
	}
	raw, err := hex.DecodeString(hexPayload)
	if err != nil {
		return "", err
	}
	if len(raw) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return "", errors.New("ciphertext too short")
	}
	key := sha256.Sum256([]byte(secret))
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return "", err
	}
	plain, err := aead.Open(nil, raw[:chacha20poly1305.NonceSizeX], raw[chacha20poly1305.NonceSizeX:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// symmetricDecryptAny tries each non-empty secret in order and returns the
// decrypted plaintext along with the 0-based index of the secret that succeeded.
func symmetricDecryptAny(secrets []string, payload string) (string, int, error) {
	plain, idx, _, err := symmetricDecryptAnyWithMeta(secrets, payload)
	return plain, idx, err
}

// symmetricDecryptAnyWithMeta behaves like symmetricDecryptAny and also reports
// whether payload used a legacy "$ba$<version>$<hex>" envelope.
func symmetricDecryptAnyWithMeta(secrets []string, payload string) (string, int, bool, error) {
	hexPayload, versioned, ok := unwrapVersionedCiphertext(payload)
	if !ok {
		return "", -1, versioned, errors.New("invalid ciphertext envelope")
	}
	var lastErr error
	for idx, secret := range secrets {
		if secret == "" {
			continue
		}
		plain, err := symmetricDecrypt(secret, hexPayload)
		if err == nil {
			return plain, idx, versioned, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no secrets configured")
	}
	return "", -1, versioned, lastErr
}

// hashIdentifier mirrors verification storeIdentifier "hashed":
// base64url(SHA-256(identifier)) without padding.
func hashIdentifier(identifier string) string {
	sum := sha256.Sum256([]byte(identifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// hmacBase64URL mirrors createHMAC("SHA-256", "base64urlnopad").sign.
func hmacBase64URL(secret, value string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// randomFrom returns a random string over the given alphabet (rejection
// sampled like @better-auth/utils createRandomStringGenerator).
func randomFrom(size int, alphabet string) string {
	if size <= 0 || len(alphabet) == 0 {
		return ""
	}
	n := len(alphabet)
	maxValid := (256 / n) * n
	out := make([]byte, 0, size)
	buf := make([]byte, size*2)
	for len(out) < size {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		for _, b := range buf {
			if int(b) < maxValid {
				out = append(out, alphabet[int(b)%n])
				if len(out) == size {
					break
				}
			}
		}
	}
	return string(out)
}

const (
	alphaLower   = "abcdefghijklmnopqrstuvwxyz"
	alphaUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	alphaDigits  = "0123456789"
	alphaDefault = alphaLower + alphaDigits + alphaUpper + "-_" // generateRandomString()
)

// --- HS256 JWT (jose SignJWT/jwtVerify subset used by email verification) ---

type verifyEmailClaims struct {
	Email       string `json:"email"`
	UpdateTo    string `json:"updateTo,omitempty"`
	RequestType string `json:"requestType,omitempty"`
	UserID      string `json:"userId,omitempty"`
	Iat         int64  `json:"iat"`
	Exp         int64  `json:"exp"`
}

var errJWTExpired = errors.New("jwt expired")

func signJWT(secret string, claims any) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := header + "." + base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// createEmailVerificationToken mirrors the better-auth helper.
func createEmailVerificationToken(secret, email, userID string, expiresIn time.Duration, now time.Time) (string, error) {
	return signJWT(secret, verifyEmailClaims{
		Email: strings.ToLower(email), UserID: userID,
		Iat: now.Unix(), Exp: now.Add(expiresIn).Unix(),
	})
}

// verifyJWT checks an HS256 token and decodes the payload.
func verifyJWT(secret, token string, now time.Time, into any) error {
	return verifyJWTAny([]string{secret}, token, now, into)
}

// verifyJWTAny checks an HS256 token against an ordered list of secrets. Once a
// signature matches, expiry is enforced directly (preserving errJWTExpired
// instead of falling through to the next secret).
func verifyJWTAny(secrets []string, token string, now time.Time, into any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("invalid jwt")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(headerRaw, &header) != nil || header.Alg != "HS256" {
		return errors.New("invalid jwt header")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	matched := false
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(signingInput)
		if hmac.Equal(sig, mac.Sum(nil)) {
			matched = true
			break
		}
	}
	if !matched {
		return errors.New("invalid signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var exp struct {
		Exp *float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &exp); err != nil {
		return err
	}
	if exp.Exp != nil && (math.IsNaN(*exp.Exp) || math.IsInf(*exp.Exp, 0) || *exp.Exp <= float64(now.Unix())) {
		return errJWTExpired
	}
	return json.Unmarshal(payload, into)
}

// --- TOTP (@better-auth/utils/otp) ---

func hotp(key []byte, counter uint64, digits int) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	code := (uint32(sum[offset]&127)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3]))
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

func totpAt(key []byte, now time.Time, period int, digits int) string {
	return hotp(key, uint64(now.UnixMilli()/int64(period*1000)), digits)
}

// verifyTOTP mirrors verifyTOTP with window 1.
func verifyTOTP(key []byte, otp string, now time.Time) bool {
	counter := now.UnixMilli() / 30000
	matched := false
	for i := int64(-1); i <= 1; i++ {
		code := hotp(key, uint64(counter+i), 6)
		if hmac.Equal([]byte(code), []byte(otp)) {
			matched = true
		}
	}
	return matched
}

// totpURI mirrors createOTP(secret).url(issuer, account).
func totpURI(secret []byte, issuer, account string) string {
	params := url.Values{}
	params.Set("secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret))
	params.Set("issuer", issuer)
	params.Set("digits", "6")
	params.Set("period", "30")
	// URLSearchParams keeps insertion order: secret, issuer, digits, period.
	q := "secret=" + formEncode(params.Get("secret")) + "&issuer=" + formEncode(issuer) + "&digits=6&period=30"
	return "otpauth://totp/" + encodeURIComponent(issuer) + ":" + encodeURIComponent(account) + "?" + q
}

// formEncode mirrors URLSearchParams serialisation (application/x-www-form-urlencoded).
func formEncode(s string) string {
	const safe = "*-._"
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte(safe, c) >= 0:
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func encodeURIComponent(s string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
	var b strings.Builder
	for _, c := range []byte(s) {
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// decryptTOTPSecret mirrors decryptTOTPSecret (base32: prefix support).
func decryptTOTPSecret(secret, stored string) ([]byte, error) {
	key, _, _, err := decryptTOTPSecretAny([]string{secret}, stored)
	return key, err
}

// decryptTOTPSecretAny tries each secret in order and returns the decoded TOTP
// key bytes, the exact raw plaintext (preserving any "base32:" prefix for
// lossless re-encryption), and the index of the matching secret.
func decryptTOTPSecretAny(secrets []string, stored string) ([]byte, string, int, error) {
	plain, idx, err := symmetricDecryptAny(secrets, stored)
	if err != nil {
		return nil, "", -1, err
	}
	if strings.HasPrefix(plain, "base32:") {
		key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(plain[7:], "=")))
		if err != nil {
			return nil, "", -1, err
		}
		return key, plain, idx, nil
	}
	return []byte(plain), plain, idx, nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
