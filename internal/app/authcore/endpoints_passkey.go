package authcore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
	"dingodocs/internal/logx"
)

// Ports @better-auth/passkey 1.7.25 (simplewebauthn on the server) with
// go-webauthn's protocol package for attestation/assertion verification.
// Stored values stay compatible: credential_id = base64url(rawId),
// public_key = base64(COSE key), aaguid = UUID string.

const passkeyChallengeMaxAge = 300

func (e *Engine) passkeyCookieName() string { return e.cookieName("better-auth-passkey") }

type passkeyRow struct {
	ID           string  `json:"-"`
	Name         *string `json:"name"`
	PublicKey    string  `json:"publicKey"`
	UserID       string  `json:"userId"`
	CredentialID string  `json:"credentialID"`
	Counter      int64   `json:"counter"`
	DeviceType   *string `json:"deviceType"`
	BackedUp     bool    `json:"backedUp"`
	Transports   *string `json:"transports"`
	CreatedAt    db.Time `json:"createdAt"`
	AAGUID       *string `json:"aaguid"`
}

// passkeyOut appends id last (adapter transformOutput order).
type passkeyOut struct {
	passkeyRow
	IDOut string `json:"id"`
}

func (p passkeyRow) out() passkeyOut { return passkeyOut{p, p.ID} }

const passkeyColumns = `id, name, public_key, user_id, credential_id, counter, device_type, backed_up, transports, created_at, aaguid`

func scanPasskeys(rows pgx.Rows) ([]passkeyRow, error) {
	defer rows.Close()
	out := []passkeyRow{}
	for rows.Next() {
		var p passkeyRow
		if err := rows.Scan(&p.ID, &p.Name, &p.PublicKey, &p.UserID, &p.CredentialID, &p.Counter, &p.DeviceType, &p.BackedUp, &p.Transports, &p.CreatedAt.Time, &p.AAGUID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (e *Engine) userPasskeys(ctx context.Context, userID string) ([]passkeyRow, error) {
	rows, err := e.q(ctx).Query(ctx, `select `+passkeyColumns+` from passkeys where user_id = $1`, userID)
	if err != nil {
		return nil, err
	}
	return scanPasskeys(rows)
}

type credDescriptor struct {
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
	Type       string   `json:"type"`
}

func descriptors(list []passkeyRow) []credDescriptor {
	out := []credDescriptor{}
	for _, p := range list {
		d := credDescriptor{ID: strings.TrimRight(p.CredentialID, "="), Type: "public-key"}
		if p.Transports != nil {
			d.Transports = strings.Split(*p.Transports, ",")
		}
		out = append(out, d)
	}
	return out
}

func newChallenge() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (c *rc) setPasskeyChallenge(value string) (string, error) {
	token := randomFrom(32, alphaDefault)
	max := passkeyChallengeMaxAge
	c.setSignedCookie(c.e.passkeyCookieName(), token, c.e.authCookieOptions(&max))
	return token, c.e.createVerification(c.ctx, token, value, c.e.now().Add(passkeyChallengeMaxAge*time.Second))
}

func (e *Engine) passkeyRegisterOptions(c *rc) (any, error) {
	if _, err := c.requireSession(); err != nil {
		return nil, err
	}
	s, err := c.requireFreshSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("register a passkey")
	}
	if err := e.requireFactorChange(c, s, false); err != nil {
		return nil, err
	}
	name := s.User.Email
	if name == "" {
		name = s.User.ID
	}
	existing, err := e.userPasskeys(c.ctx, s.User.ID)
	if err != nil {
		return nil, err
	}
	userName := name
	if q := c.query.Get("name"); q != "" {
		userName = q
	}
	type sel struct {
		ResidentKey             string `json:"residentKey"`
		UserVerification        string `json:"userVerification"`
		AuthenticatorAttachment string `json:"authenticatorAttachment,omitempty"`
		RequireResidentKey      bool   `json:"requireResidentKey"`
	}
	att := c.query.Get("authenticatorAttachment")
	if att != "" && att != "platform" && att != "cross-platform" {
		return nil, apiErr(400, "VALIDATION_ERROR", `[query.authenticatorAttachment] Invalid option: expected one of "platform"|"cross-platform"`)
	}
	challenge := newChallenge()
	userID := base64.RawURLEncoding.EncodeToString([]byte(randomFrom(32, alphaLower+alphaDigits)))
	options := struct {
		Challenge string `json:"challenge"`
		RP        struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		} `json:"rp"`
		User struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		} `json:"user"`
		PubKeyCredParams []struct {
			Alg  int    `json:"alg"`
			Type string `json:"type"`
		} `json:"pubKeyCredParams"`
		Timeout                int              `json:"timeout"`
		Attestation            string           `json:"attestation"`
		ExcludeCredentials     []credDescriptor `json:"excludeCredentials"`
		AuthenticatorSelection sel              `json:"authenticatorSelection"`
		Extensions             struct {
			CredProps bool `json:"credProps"`
		} `json:"extensions"`
		Hints []string `json:"hints"`
	}{Challenge: challenge, Timeout: 60000, Attestation: "none", ExcludeCredentials: descriptors(existing), Hints: []string{}}
	options.RP.Name, options.RP.ID = "DingoDocs", e.rpID
	options.User.ID, options.User.Name, options.User.DisplayName = userID, userName, name
	for _, alg := range []int{-8, -7, -257} {
		options.PubKeyCredParams = append(options.PubKeyCredParams, struct {
			Alg  int    `json:"alg"`
			Type string `json:"type"`
		}{alg, "public-key"})
	}
	options.AuthenticatorSelection = sel{ResidentKey: "preferred", UserVerification: "preferred", AuthenticatorAttachment: att}
	options.Extensions.CredProps = true
	var ctxValue any
	if v := c.query.Get("context"); v != "" {
		ctxValue = v
	}
	value, _ := json.Marshal(struct {
		Type              string `json:"type"`
		ExpectedChallenge string `json:"expectedChallenge"`
		UserData          struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		} `json:"userData"`
		Context any `json:"context"`
	}{Type: "registration", ExpectedChallenge: challenge, UserData: struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	}{s.User.ID, name, name}, Context: ctxValue})
	if _, err := c.setPasskeyChallenge(string(value)); err != nil {
		return nil, err
	}
	return options, nil
}

func (e *Engine) passkeyAuthenticateOptions(c *rc) (any, error) {
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	var allow []credDescriptor
	userID := ""
	if s != nil {
		userID = s.User.ID
		list, err := e.userPasskeys(c.ctx, s.User.ID)
		if err != nil {
			return nil, err
		}
		if len(list) > 0 {
			allow = descriptors(list)
		}
	}
	challenge := newChallenge()
	options := struct {
		RPID             string           `json:"rpId"`
		Challenge        string           `json:"challenge"`
		AllowCredentials []credDescriptor `json:"allowCredentials,omitempty"`
		Timeout          int              `json:"timeout"`
		UserVerification string           `json:"userVerification"`
	}{e.rpID, challenge, allow, 60000, "preferred"}
	value, _ := json.Marshal(map[string]any{"type": "authentication", "expectedChallenge": challenge, "userData": map[string]string{"id": userID}})
	if _, err := c.setPasskeyChallenge(string(value)); err != nil {
		return nil, err
	}
	return options, nil
}

func (e *Engine) consumePasskeyChallenge(c *rc) (map[string]any, error) {
	token, ok := c.signedCookie(e.passkeyCookieName())
	if !ok {
		return nil, errPasskeyChallenge()
	}
	v, err := e.consumeVerification(c.ctx, token)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, errPasskeyChallenge()
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(v.Value), &data); err != nil {
		return nil, errPasskeyChallenge()
	}
	return data, nil
}

// expectedOrigins mirrors getExpectedOrigins(options, ctx, clientDataJSON).
// auth.ts configures passkey({ origin: new URL(baseURL).origin }), so
// better-auth returns [options.origin] from its first branch and never
// consults trustedOrigins or the reported clientData origin: a ceremony
// from another trusted origin is rejected by the Node app as well.
func (e *Engine) expectedOrigins() []string { return []string{e.origin} }

var credParams = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

var attestationPolicy = protocol.AttestationPolicy{
	AndroidKey: protocol.AndroidKeyPolicy{AuthorizationScope: protocol.AndroidKeyAuthorizationScopeTEEEnforced},
	Compound:   protocol.CompoundPolicy{SubStatementScope: protocol.CompoundSubStatementScopeAll},
}
var signaturePolicy = protocol.SignaturePolicy{ECDSAEncoding: protocol.ECDSASignatureEncodingDER}

func (e *Engine) passkeyVerifyRegistration(c *rc) (any, error) {
	if _, err := c.requireSession(); err != nil {
		return nil, err
	}
	s, err := c.requireFreshSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("register a passkey")
	}
	if err := e.requireFactorChange(c, s, false); err != nil {
		return nil, err
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	resp, ok := c.body["response"]
	if !ok {
		return nil, validationError("response", "Invalid input")
	}
	name, _, err := c.str("name", false)
	if err != nil {
		return nil, err
	}
	data, err := e.consumePasskeyChallenge(c)
	if err != nil {
		return nil, err
	}
	if data["type"] != "registration" {
		return nil, errPasskeyChallenge()
	}
	userData, _ := data["userData"].(map[string]any)
	if uid, _ := userData["id"].(string); uid != s.User.ID {
		return nil, errPasskeyNotAllowed()
	}
	challenge, _ := data["expectedChallenge"].(string)
	raw, _ := json.Marshal(resp)
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		logx.Warn("passkey.registration.parse_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		return nil, errPasskeyRegFailed()
	}
	if _, err := parsed.Verify(challenge, e.rpID, e.expectedOrigins(), nil, nil, protocol.TopOriginDefaultVerificationMode, false, false, true, nil, credParams, attestationPolicy, signaturePolicy); err != nil {
		logx.Warn("passkey.registration.verify_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		return nil, errPasskeyRegFailed()
	}
	authData := parsed.Response.AttestationObject.AuthData
	flags := authData.Flags
	if !flags.HasBackupEligible() && flags.HasBackupState() {
		return nil, errPasskeyRegFailed()
	}
	deviceType := "singleDevice"
	if flags.HasBackupEligible() {
		deviceType = "multiDevice"
	}
	transports := make([]string, 0, len(parsed.Response.Transports))
	for _, t := range parsed.Response.Transports {
		transports = append(transports, string(t))
	}
	joined := strings.Join(transports, ",")
	var aaguid *string
	if id, err := uuid.FromBytes(authData.AttData.AAGUID); err == nil {
		v := id.String()
		aaguid = &v
	}
	p := passkeyRow{
		UserID: s.User.ID, CredentialID: base64.RawURLEncoding.EncodeToString(authData.AttData.CredentialID),
		PublicKey: base64.StdEncoding.EncodeToString(authData.AttData.CredentialPublicKey),
		Counter:   int64(authData.Counter), DeviceType: &deviceType, BackedUp: flags.HasBackupState(),
		Transports: &joined, AAGUID: aaguid, CreatedAt: db.Time{Time: e.now()},
	}
	if name != "" {
		p.Name = &name
	}
	userVerified := flags.HasUserVerified()
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if err := e.lockSession(ctx, p.UserID, s.Session.Token); err != nil {
			return err
		}
		// Again under the row lock: a factor may have been added meanwhile.
		if err := e.mayChangeFactors(ctx, s, false); err != nil {
			return err
		}
		err := e.q(ctx).QueryRow(ctx, `insert into passkeys (user_id, name, public_key, credential_id, counter, device_type, backed_up, transports, aaguid, created_at, user_verified)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) returning id`, p.UserID, p.Name, p.PublicKey, p.CredentialID, p.Counter, p.DeviceType, p.BackedUp, p.Transports, p.AAGUID, p.CreatedAt.Time, userVerified).Scan(&p.ID)
		if err != nil {
			return err
		}
		return e.auditPasskey(ctx, c, "authentication.passkey.added", p, map[string]any{"userVerified": userVerified})
	})
	if err != nil {
		if db.IsUniqueViolation(err) {
			return nil, apiErr(500, "FAILED_TO_VERIFY_REGISTRATION", "Failed to verify registration")
		}
		return nil, err
	}
	if !userVerified {
		// Without a PIN or biometrics the passkey signs the person in but is no
		// second factor, so the session stays what it was.
		return p.out(), nil
	}
	// Rotate and upgrade the registering session to live passkey provenance so
	// an MFA-blocked user who enrols a passkey is unblocked immediately while
	// preserving dontRemember and absolute expiry bounds and clearing IdP columns.
	_, dontRemember := c.signedCookie(e.names.DontRemember)
	opts := replaceSessionOpts(s.Session, dontRemember, nil)
	opts.authMethod = session.MethodPasskey
	if opts.override != nil {
		opts.override.AuthProviderID = nil
		opts.override.AuthIssuer = nil
		opts.override.AuthClientID = nil
	}
	ns, err := e.replaceSession(c.ctx, c.r, s.Session, c.path, opts)
	if err != nil {
		return nil, err
	}
	c.setSessionCookieFor(ns.Token, ns.ExpiresAt, &dontRemember)
	return p.out(), nil
}

func (e *Engine) passkeyVerifyAuthentication(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	resp, ok := c.body["response"].(map[string]any)
	if !ok {
		return nil, validationError("response", "Invalid input: expected record, received "+describe(c.body["response"]))
	}
	data, err := e.consumePasskeyChallenge(c)
	if err != nil {
		return nil, err
	}
	if data["type"] != "authentication" {
		return nil, errPasskeyChallenge()
	}
	challenge, _ := data["expectedChallenge"].(string)
	credID, _ := resp["id"].(string)
	rows, err := e.q(c.ctx).Query(c.ctx, `select `+passkeyColumns+` from passkeys where credential_id = $1 limit 1`, credID)
	if err != nil {
		return nil, err
	}
	list, err := scanPasskeys(rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errPasskeyNotFound()
	}
	pk := list[0]
	raw, _ := json.Marshal(resp)
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return nil, errPasskeyAuthFailed()
	}
	key, err := base64.StdEncoding.DecodeString(pk.PublicKey)
	if err != nil {
		return nil, errPasskeyAuthFailed()
	}
	if err := parsed.Verify(challenge, e.rpID, "", e.expectedOrigins(), nil, nil, protocol.TopOriginDefaultVerificationMode, false, false, true, key, signaturePolicy); err != nil {
		logx.Warn("passkey.authentication.verify_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		return nil, errPasskeyAuthFailed()
	}
	user, err := e.findUserByID(c.ctx, pk.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, messageOnly(500, "User not found")
	}
	if user.DisabledAt != nil {
		return nil, apiErr(403, "USER_DISABLED", "This account has been disabled.")
	}
	if user.Banned && (user.BanExpires == nil || !user.BanExpires.Before(e.now())) {
		return nil, apiErr(403, "BANNED_USER", BannedUserMessage)
	}
	newCounter := int64(parsed.Response.AuthenticatorData.Counter)
	if (newCounter > 0 || pk.Counter > 0) && newCounter <= pk.Counter {
		return nil, errPasskeyAuthFailed()
	}
	userVerified := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
	tag, err := e.q(c.ctx).Exec(c.ctx, `update passkeys set counter = $3, user_verified = case when $4 then true else coalesce(user_verified, false) end where id = $1 and user_id = $2 and (counter < $3 or (counter = 0 and $3 = 0))`, pk.ID, pk.UserID, newCounter, userVerified)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, errPasskeyAuthFailed()
	}
	method := session.MethodPasskeyUnverified
	if userVerified {
		method = session.MethodPasskey
	}
	s, err := e.createSession(c, pk.UserID, createSessionOpts{authMethod: method})
	if err != nil {
		return nil, err
	}
	if user.Banned && user.BanExpires != nil && user.BanExpires.Before(e.now()) {
		if refreshed, err := e.findUserByID(c.ctx, pk.UserID); err == nil && refreshed != nil {
			user = refreshed
		}
	}
	c.setSessionCookie(s.Token, nil)
	return struct {
		Session sessionOut `json:"session"`
		User    userOut    `json:"user"`
	}{s.out(), user.out()}, nil
}

func (e *Engine) passkeyList(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	list, err := e.userPasskeys(c.ctx, s.User.ID)
	if err != nil {
		return nil, err
	}
	out := make([]passkeyOut, 0, len(list))
	for _, p := range list {
		out = append(out, p.out())
	}
	return out, nil
}

func (e *Engine) ownedPasskey(c *rc, forbidden func() *baError) (*passkeyRow, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("manage passkeys")
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	id, _, err := c.str("id", true)
	if err != nil {
		return nil, err
	}
	if id == "" {
		return nil, messageOnly(400, "Missing required parameter: id")
	}
	if !db.IsUUID(id) {
		return nil, apiErr(404, "PASSKEY_NOT_FOUND", "Passkey not found")
	}
	rows, err := e.q(c.ctx).Query(c.ctx, `select `+passkeyColumns+` from passkeys where id = $1`, id)
	if err != nil {
		return nil, err
	}
	list, err := scanPasskeys(rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, apiErr(404, "PASSKEY_NOT_FOUND", "Passkey not found")
	}
	if list[0].UserID != s.User.ID {
		if forbidden != nil {
			return nil, forbidden()
		}
		return nil, statusOnly(401)
	}
	return &list[0], nil
}

// auditPasskey records a change of the person's passkeys in the same step, in
// every organisation they belong to.
func (e *Engine) auditPasskey(ctx context.Context, c *rc, action string, p passkeyRow, meta map[string]any) error {
	if meta == nil {
		meta = map[string]any{}
	}
	if p.Name != nil {
		meta["name"] = *p.Name
	}
	if p.DeviceType != nil {
		meta["deviceType"] = *p.DeviceType
	}
	return e.d.Audit.RecordAuthentication(ctx, audit.MetaFrom(c.r), p.UserID, audit.Event{
		ActorID: p.UserID, Action: action, TargetType: "passkey", TargetID: p.ID, Metadata: meta,
	})
}

func (e *Engine) passkeyDelete(c *rc) (any, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("manage passkeys")
	}
	p, err := e.ownedPasskey(c, nil)
	if err != nil {
		return nil, err
	}
	if err := e.requireFactorChange(c, s, false); err != nil {
		return nil, err
	}
	var otherDeleted []sessionRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if err := e.lockSession(ctx, p.UserID, s.Session.Token); err != nil {
			return err
		}
		if err := e.mayChangeFactors(ctx, s, false); err != nil {
			return err
		}
		tag, err := e.q(ctx).Exec(ctx, `delete from passkeys where id = $1 and user_id = $2`, p.ID, p.UserID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			if err := e.auditPasskey(ctx, c, "authentication.passkey.removed", *p, nil); err != nil {
				return err
			}
		}
		rows, err := e.q(ctx).Query(ctx, `delete from sessions where (user_id = $1 or lower(impersonated_by) = lower($1::text)) and token <> $2 returning `+sessionColumns, p.UserID, s.Session.Token)
		if err != nil {
			return err
		}
		otherDeleted, err = scanSessions(rows)
		return err
	}); err != nil {
		return nil, err
	}
	for _, ds := range otherDeleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", ds)
	}
	return statusResponse{true}, nil
}

func (e *Engine) passkeyUpdate(c *rc) (any, error) {
	p, err := e.ownedPasskey(c, errPasskeyNotAllowed)
	if err != nil {
		return nil, err
	}
	name, _, err := c.str("name", true)
	if err != nil {
		return nil, err
	}
	if _, err := e.q(c.ctx).Exec(c.ctx, `update passkeys set name = $2 where id = $1 and user_id = $3`, p.ID, name, p.UserID); err != nil {
		return nil, apiErr(500, "FAILED_TO_UPDATE_PASSKEY", "Failed to update passkey")
	}
	p.Name = &name
	return struct {
		Passkey passkeyOut `json:"passkey"`
	}{p.out()}, nil
}
