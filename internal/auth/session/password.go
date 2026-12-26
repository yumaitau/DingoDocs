package session

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

// scrypt parameters from @better-auth/utils/password.node (N=16384, r=16,
// p=1, dkLen=64). The salt is the 32-char hex STRING (its ASCII bytes are the
// scrypt salt, not the decoded bytes) and the password is NFKC-normalised.
// Stored format: "<saltHex>:<keyHex>" in accounts.password.
const (
	scryptN     = 16384
	scryptR     = 16
	scryptP     = 1
	scryptKeyLn = 64
)

// ErrInvalidHash mirrors "Invalid password hash".
var ErrInvalidHash = errors.New("Invalid password hash")

func deriveKey(password, salt string) ([]byte, error) {
	return scrypt.Key([]byte(norm.NFKC.String(password)), []byte(salt), scryptN, scryptR, scryptP, scryptKeyLn)
}

// HashPassword mirrors hashPassword().
func HashPassword(password string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	salt := hex.EncodeToString(raw[:])
	key, err := deriveKey(password, salt)
	if err != nil {
		return "", err
	}
	return salt + ":" + hex.EncodeToString(key), nil
}

// VerifyPassword mirrors verifyPassword(hash, password).
func VerifyPassword(hash, password string) (bool, error) {
	salt, key, found := strings.Cut(hash, ":")
	if !found || salt == "" || key == "" {
		return false, ErrInvalidHash
	}
	// JS split(":") takes only the first two parts.
	if i := strings.IndexByte(key, ':'); i >= 0 {
		key = key[:i]
	}
	derived, err := deriveKey(password, salt)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(derived)), []byte(key)) == 1, nil
}

const alphaNumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// GenerateID mirrors @better-auth/core generateId(size): rejection-sampled
// characters from a-z A-Z 0-9 (session tokens use size 32).
func GenerateID(size int) string {
	return randomString(size, alphaNumeric)
}

// GenerateRandomString mirrors better-auth/crypto generateRandomString
// (a-z 0-9 A-Z - _), used for verification identifiers and OTP secrets.
func GenerateRandomString(size int) string {
	return randomString(size, "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_")
}

func randomString(size int, charset string) string {
	if size <= 0 || len(charset) == 0 {
		return ""
	}
	n := len(charset)
	maxValid := (256 / n) * n
	out := make([]byte, 0, size)
	buf := make([]byte, size*2)
	for len(out) < size {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		for _, b := range buf {
			if int(b) < maxValid {
				out = append(out, charset[int(b)%n])
				if len(out) == size {
					break
				}
			}
		}
	}
	return string(out)
}
