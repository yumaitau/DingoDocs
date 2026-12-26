package authcore_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"
)

// softAuthenticator is a minimal ES256 WebAuthn authenticator ("none"
// attestation, UP+UV, backup eligible) standing in for the browser's
// navigator.credentials in the SPA's auth-client.ts JSON conversion
// (attestationToJSON / assertionToJSON: base64url without padding).
type softAuthenticator struct {
	key     *ecdsa.PrivateKey
	credID  []byte
	rpID    string
	counter uint32
}

func newSoftAuthenticator(t *testing.T, rpID string) *softAuthenticator {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &softAuthenticator{key: k, credID: id, rpID: rpID}
}

var b64 = base64.RawURLEncoding

func pad32(b *big.Int) []byte {
	out := make([]byte, 32)
	b.FillBytes(out)
	return out
}

func (a *softAuthenticator) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	flags := byte(0x01 | 0x04 | 0x08) // UP, UV, BE
	if attested {
		flags |= 0x40
	}
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	cnt := make([]byte, 4)
	binary.BigEndian.PutUint32(cnt, a.counter)
	out = append(out, cnt...)
	if attested {
		cose, _ := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
			Curve:         1, XCoord: pad32(a.key.X), YCoord: pad32(a.key.Y),
		})
		out = append(out, make([]byte, 16)...) // AAGUID
		l := make([]byte, 2)
		binary.BigEndian.PutUint16(l, uint16(len(a.credID)))
		out = append(out, l...)
		out = append(out, a.credID...)
		out = append(out, cose...)
	}
	return out
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

func (a *softAuthenticator) register(challenge, origin string) map[string]any {
	a.counter = 0
	att, _ := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(true)})
	return map[string]any{
		"id": b64.EncodeToString(a.credID), "rawId": b64.EncodeToString(a.credID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", challenge, origin)),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal", "hybrid"},
		},
		"clientExtensionResults": map[string]any{"credProps": map[string]any{"rk": true}},
	}
}

func (a *softAuthenticator) assert(t *testing.T, challenge, origin string, counter uint32) map[string]any {
	a.counter = counter
	ad := a.authData(false)
	cd := clientData("webauthn.get", challenge, origin)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.credID), "rawId": b64.EncodeToString(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad),
			"signature":         b64.EncodeToString(sig),
		},
		"clientExtensionResults": map[string]any{},
	}
}

func TestPasskeyCeremonies(t *testing.T) {
	h := newHarness(t, nil)
	u, _ := url.Parse(h.base)
	rpID := u.Hostname()
	email := unique("passkey")
	id := h.createUser(email, pw, true, false)
	c := h.signIn(email, pw, nil)
	auth := newSoftAuthenticator(t, rpID)

	// Registration.
	opts := c.do("GET", "/api/auth/passkey/generate-register-options?name=Laptop", nil, nil)
	if opts.status != 200 || opts.body["rp"].(map[string]any)["id"] != rpID || opts.body["attestation"] != "none" {
		t.Fatal(opts.status, opts.raw)
	}
	challenge := opts.body["challenge"].(string)
	// A wrong origin fails verification (and consumes the challenge).
	bad := c.do("POST", "/api/auth/passkey/verify-registration", map[string]any{"response": auth.register(challenge, "https://evil.invalid")}, nil)
	if bad.status != 400 || bad.body["code"] != "FAILED_TO_VERIFY_REGISTRATION" {
		t.Fatal(bad.status, bad.raw)
	}
	if r := c.do("POST", "/api/auth/passkey/verify-registration", map[string]any{"response": auth.register(challenge, h.base)}, nil); r.status != 400 || r.body["code"] != "CHALLENGE_NOT_FOUND" {
		t.Fatal("challenge is single use", r.status, r.raw)
	}
	opts = c.do("GET", "/api/auth/passkey/generate-register-options", nil, nil)
	reg := c.do("POST", "/api/auth/passkey/verify-registration", map[string]any{"response": auth.register(opts.body["challenge"].(string), h.base), "name": "Laptop"}, nil)
	if reg.status != 200 || reg.body["credentialID"] != b64.EncodeToString(auth.credID) || reg.body["name"] != "Laptop" ||
		reg.body["deviceType"] != "multiDevice" || reg.body["transports"] != "internal,hybrid" || reg.body["userId"] != id {
		t.Fatal(reg.status, reg.raw)
	}
	if !strings.HasPrefix(reg.raw, `{"name":"Laptop","publicKey":`) || !strings.HasSuffix(strings.TrimSpace(reg.raw), `"id":"`+reg.body["id"].(string)+`"}`) {
		t.Fatal("passkey JSON key order", reg.raw)
	}
	// Stored like @better-auth/passkey: base64url id, base64 (padded) COSE key.
	var storedKey string
	_ = h.pool.QueryRow(context.Background(), `select public_key from passkeys where user_id = $1`, id).Scan(&storedKey)
	if _, err := base64.StdEncoding.DecodeString(storedKey); err != nil || storedKey != reg.body["publicKey"] {
		t.Fatal("public key encoding", storedKey, err)
	}
	// The excludeCredentials list now carries the credential.
	again := c.do("GET", "/api/auth/passkey/generate-register-options", nil, nil)
	if ex := again.body["excludeCredentials"].([]any); len(ex) != 1 || ex[0].(map[string]any)["id"] != b64.EncodeToString(auth.credID) {
		t.Fatal(again.raw)
	}

	// Authentication from a signed-out browser.
	anon := h.client()
	ao := anon.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, nil)
	if ao.status != 200 || ao.body["rpId"] != rpID || ao.body["allowCredentials"] != nil {
		t.Fatal(ao.status, ao.raw)
	}
	va := anon.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": auth.assert(t, ao.body["challenge"].(string), h.base, 1)}, nil)
	if va.status != 200 || va.body["user"].(map[string]any)["id"] != id || !setsSessionCookie(va) {
		t.Fatal(va.status, va.raw)
	}
	if h.auditCount(`actor_id = $1 and action = 'authentication.session.created'`, id) < 2 {
		t.Fatal("session.created audit for passkey sign-in")
	}
	// Counter regression (cloned authenticator) is refused.
	replay := h.client()
	ao = replay.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, nil)
	if r := replay.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": auth.assert(t, ao.body["challenge"].(string), h.base, 1)}, nil); r.status != 400 || r.body["code"] != "AUTHENTICATION_FAILED" {
		t.Fatal("counter", r.status, r.raw)
	}
	// Bad signature.
	ao = replay.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, nil)
	forged := auth.assert(t, ao.body["challenge"].(string), h.base, 5)
	forged["response"].(map[string]any)["signature"] = b64.EncodeToString([]byte("not a signature"))
	if r := replay.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": forged}, nil); r.status != 400 || r.body["code"] != "AUTHENTICATION_FAILED" {
		t.Fatal("signature", r.status, r.raw)
	}
	// Unknown credential.
	other := newSoftAuthenticator(t, rpID)
	ao = replay.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, nil)
	if r := replay.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": other.assert(t, ao.body["challenge"].(string), h.base, 1)}, nil); r.status != 401 || r.body["code"] != "PASSKEY_NOT_FOUND" {
		t.Fatal(r.status, r.raw)
	}

	// An existing row as the Node app stored it (credential_id base64url,
	// public_key base64 COSE, counter 0) signs in through the Go server.
	legacy := newSoftAuthenticator(t, rpID)
	legacyEmail := unique("legacy")
	legacyID := h.createUser(legacyEmail, "", true, false)
	cose, _ := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: 2, Algorithm: -7}, Curve: 1, XCoord: pad32(legacy.key.X), YCoord: pad32(legacy.key.Y)})
	if _, err := h.pool.Exec(context.Background(), `insert into passkeys (user_id, name, public_key, credential_id, counter, device_type, backed_up, transports, created_at)
values ($1, 'Node', $2, $3, 0, 'singleDevice', false, '', now())`, legacyID, base64.StdEncoding.EncodeToString(cose), b64.EncodeToString(legacy.credID)); err != nil {
		t.Fatal(err)
	}
	lc := h.client()
	ao = lc.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, nil)
	if r := lc.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": legacy.assert(t, ao.body["challenge"].(string), h.base, 0)}, nil); r.status != 200 || r.body["user"].(map[string]any)["id"] != legacyID {
		t.Fatal("legacy passkey row", r.status, r.raw)
	}

	// A TOTP-enrolled user may still sign in with a passkey (allow-listed).
	_, _ = h.pool.Exec(context.Background(), `update users set two_factor_enabled = true where id = $1`, id)
	tc := h.client()
	ao = tc.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, nil)
	if r := tc.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": auth.assert(t, ao.body["challenge"].(string), h.base, 7)}, nil); r.status != 200 {
		t.Fatal("passkey with TOTP", r.status, r.raw)
	}
	_, _ = h.pool.Exec(context.Background(), `update users set two_factor_enabled = false where id = $1`, id)

	// A disabled user is rejected with 403 USER_DISABLED without advancing the passkey counter.
	_, _ = h.pool.Exec(context.Background(), `update users set disabled_at = now() where id = $1`, id)
	dc := h.client()
	ao = dc.do("GET", "/api/auth/passkey/generate-authenticate-options", nil, nil)
	if r := dc.do("POST", "/api/auth/passkey/verify-authentication", map[string]any{"response": auth.assert(t, ao.body["challenge"].(string), h.base, 9)}, nil); r.status != 403 || r.body["code"] != "USER_DISABLED" {
		t.Fatalf("disabled passkey auth: %d %s", r.status, r.raw)
	}
	var counterAfterDisabled int64
	_ = h.pool.QueryRow(context.Background(), `select counter from passkeys where user_id = $1`, id).Scan(&counterAfterDisabled)
	if counterAfterDisabled != 7 {
		t.Fatalf("disabled passkey auth must not advance counter, got %d want 7", counterAfterDisabled)
	}
	_, _ = h.pool.Exec(context.Background(), `update users set disabled_at = null where id = $1`, id)

	// list / update / delete with ownership checks.
	list := c.do("GET", "/api/auth/passkey/list-user-passkeys", nil, nil)
	var keys []map[string]any
	_ = json.Unmarshal([]byte(list.raw), &keys)
	if list.status != 200 || len(keys) != 1 || keys[0]["counter"] != float64(7) {
		t.Fatal(list.status, list.raw)
	}
	pkID := keys[0]["id"].(string)
	intruderEmail := unique("intruder")
	h.createUser(intruderEmail, pw, true, false)
	intruder := h.signIn(intruderEmail, pw, ip(91))
	if r := intruder.do("POST", "/api/auth/passkey/update-passkey", map[string]any{"id": pkID, "name": "Mine"}, nil); r.status != 401 || r.body["code"] != "YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY" {
		t.Fatal("update ownership", r.status, r.raw)
	}
	if r := intruder.do("POST", "/api/auth/passkey/delete-passkey", map[string]any{"id": pkID}, nil); r.status != 401 {
		t.Fatal("delete ownership", r.status, r.raw)
	}
	if r := c.do("POST", "/api/auth/passkey/update-passkey", map[string]any{"id": uuid.NewString(), "name": "x"}, nil); r.status != 404 || r.body["code"] != "PASSKEY_NOT_FOUND" {
		t.Fatal(r.status, r.raw)
	}
	up := c.do("POST", "/api/auth/passkey/update-passkey", map[string]any{"id": pkID, "name": "Work laptop"}, nil)
	if up.status != 200 || up.body["passkey"].(map[string]any)["name"] != "Work laptop" {
		t.Fatal(up.status, up.raw)
	}
	if r := c.do("POST", "/api/auth/passkey/delete-passkey", map[string]any{"id": pkID}, nil); r.status != 200 || strings.TrimSpace(r.raw) != `{"status":true}` {
		t.Fatal(r.status, r.raw)
	}
	if l := c.do("GET", "/api/auth/passkey/list-user-passkeys", nil, nil); strings.TrimSpace(l.raw) != "[]" {
		t.Fatal(l.raw)
	}
}
