package authfederation

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// Ports src/lib/auth/saml-config.ts.

const (
	SAMLClockSkew          = 60 * time.Second
	SAMLMaxAssertionAge    = 5 * time.Minute
	relayStateTTL          = 15 * time.Minute
	maxRelayCallbackLength = 512
	SAMLRequestCookie      = "dingodocs_saml_request"
	SAMLRequestTTL         = 10 * time.Minute
)

// SAMLPolicy mirrors samlPolicy(): the sso policy when it is a complete
// SAML configuration, else nil.
func SAMLPolicy(policy SecurityPolicy) *SSOPolicy {
	sso := policy.SSO
	if sso == nil || sso.Protocol != "saml" || strings.TrimSpace(sso.EntryPoint) == "" ||
		strings.TrimSpace(sso.Certificate) == "" || strings.TrimSpace(sso.Issuer) == "" {
		return nil
	}
	return sso
}

var pemBlockPattern = regexp.MustCompile(`-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----`)
var whitespace = regexp.MustCompile(`\s+`)

// IdpCertificates mirrors idpCertificates: PEM blocks (rotation) or one bare
// base64 body wrapped at 64 columns.
func IdpCertificates(value string) []string {
	if blocks := pemBlockPattern.FindAllString(value, -1); len(blocks) > 0 {
		out := make([]string, len(blocks))
		for i, b := range blocks {
			out[i] = strings.TrimSpace(b)
		}
		return out
	}
	body := whitespace.ReplaceAllString(value, "")
	var lines []string
	for len(body) > 64 {
		lines = append(lines, body[:64])
		body = body[64:]
	}
	if body != "" {
		lines = append(lines, body)
	}
	return []string{"-----BEGIN CERTIFICATE-----\n" + strings.Join(lines, "\n") + "\n-----END CERTIFICATE-----"}
}

// NewSAMLRequestID mirrors newSamlRequestId: "_" + 40 hex chars.
func NewSAMLRequestID() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "_" + hex.EncodeToString(b)
}

func relaySignature(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("dingodocs-saml-relay:" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))[:32]
}

// SignRelayState mirrors signRelayState.
func SignRelayState(secret, organisationID, callbackURL string, now time.Time) string {
	callback := safeInternalPath(callbackURL)
	if len([]rune(utf16Units(callback))) > maxRelayCallbackLength {
		callback = "/dashboard"
	}
	expires := strconv.FormatInt(int64(math.Floor(float64(now.Add(relayStateTTL).UnixMilli())/1000)), 36)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(callback))
	payload := encoded + "." + expires
	return payload + "." + relaySignature(secret, organisationID+":"+payload)
}

// utf16Units approximates JS string length for the length cap (callbacks
// are ASCII after safeInternalPath, so this is byte length in practice).
func utf16Units(s string) string { return s }

// VerifyRelayState mirrors verifyRelayState: the post-login path or
// "/dashboard"; never an external URL.
func VerifyRelayState(secret, organisationID, relayState string, now time.Time) string {
	return VerifyRelayStateAny([]string{secret}, organisationID, relayState, now)
}

// VerifyRelayStateAny verifies a signed SAML RelayState against an ordered
// list of auth secrets (supporting zero-lockout secret rotation).
func VerifyRelayStateAny(secrets []string, organisationID, relayState string, now time.Time) string {
	parts := strings.Split(relayState, ".")
	if relayState == "" || len(parts) != 3 {
		return safeInternalPath("")
	}
	encoded, expires, signature := parts[0], parts[1], parts[2]
	matched := false
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		expected := relaySignature(secret, organisationID+":"+encoded+"."+expires)
		if len(signature) == len(expected) && subtle.ConstantTimeCompare([]byte(signature), []byte(expected)) == 1 {
			matched = true
			break
		}
	}
	if !matched {
		return safeInternalPath("")
	}
	exp, ok := parseIntBase36Prefix(expires)
	if !ok || exp < 0 || exp > math.MaxInt64/1000 || exp*1000 < now.UnixMilli() {
		return safeInternalPath("")
	}
	decoded, err := decodeBase64URLLenient(encoded)
	if err != nil {
		return safeInternalPath("")
	}
	return safeInternalPath(string(decoded))
}

// parseIntBase36Prefix mirrors parseInt(s, 36) (leading valid digits).
func parseIntBase36Prefix(s string) (int64, bool) {
	end := 0
	for end < len(s) {
		c := s[end] | 0x20
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
			break
		}
		end++
	}
	if end == 0 {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.ToLower(s[:end]), 36, 64)
	return v, err == nil
}

// decodeBase64URLLenient mirrors Buffer.from(s, "base64url").
func decodeBase64URLLenient(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// SAMLProfile is the validated identity node-saml returned.
type SAMLProfile struct {
	Issuer       string
	NameID       string
	NameIDFormat string
	SessionIndex string
	InResponseTo string
	// Attributes is profile.attributes: name -> string | []any | map (complex).
	Attributes map[string]any
	// Fields are profile's own keys after attribute merge (profile[name]).
	Fields       map[string]any
	AssertionXML string
}

func (p *SAMLProfile) field(name string) any {
	switch name {
	case "issuer":
		return nilIfEmpty(p.Issuer)
	case "nameID":
		return nilIfEmpty(p.NameID)
	case "nameIDFormat":
		return nilIfEmpty(p.NameIDFormat)
	case "sessionIndex":
		return nilIfEmpty(p.SessionIndex)
	case "inResponseTo":
		return nilIfEmpty(p.InResponseTo)
	}
	return p.Fields[name]
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func firstString(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case []any:
		for _, item := range v {
			if found := firstString(item); found != "" {
				return found
			}
		}
	}
	return ""
}

func allStrings(value any) []string {
	switch v := value.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
	case []any:
		out := []string{}
		for _, item := range v {
			out = append(out, allStrings(item)...)
		}
		return out
	}
	return []string{}
}

var emailPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

func (p *SAMLProfile) attribute(name string) any {
	if v, ok := p.Attributes[name]; ok {
		return v
	}
	return p.field(name)
}

// SAMLIdentity mirrors SamlIdentity.
type SAMLIdentity struct {
	NameID string
	Email  string // "" = undefined
	Name   string // "" = undefined
	Groups []string
}

// IdentityFromProfile mirrors samlIdentity(profile, sso).
func IdentityFromProfile(p *SAMLProfile, sso *SSOPolicy) SAMLIdentity {
	emailAttribute := strings.TrimSpace(sso.EmailAttribute)
	if emailAttribute == "" {
		emailAttribute = "email"
	}
	candidate := firstString(p.attribute(emailAttribute))
	if candidate == "" && emailAttribute == "email" {
		candidate = firstString(p.field("email"))
	}
	if candidate == "" && emailPattern.MatchString(p.NameID) {
		candidate = p.NameID
	}
	email := strings.ToLower(strings.TrimSpace(candidate))
	if !emailPattern.MatchString(email) {
		email = ""
	}
	name := firstString(p.attribute("displayName"))
	if name == "" {
		name = firstString(p.attribute("http://schemas.microsoft.com/identity/claims/displayname"))
	}
	if name == "" {
		name = firstString(p.attribute("name"))
	}
	groups := []string{}
	if g := strings.TrimSpace(sso.GroupsAttribute); g != "" {
		groups = allStrings(p.attribute(g))
	}
	return SAMLIdentity{NameID: strings.TrimSpace(p.NameID), Email: email, Name: name, Groups: groups}
}

const (
	samlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	bearerMethod    = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
)

func samlChildren(parent *etree.Element, local string) []*etree.Element {
	var out []*etree.Element
	for _, c := range parent.ChildElements() {
		if c.Tag == local && c.NamespaceURI() == samlAssertionNS {
			out = append(out, c)
		}
	}
	return out
}

// instant mirrors the TS helper: ok=false when absent/empty; NaN when
// malformed.
func instant(el *etree.Element, name string) (ms float64, present bool) {
	attr := el.SelectAttr(name)
	if attr == nil || attr.Value == "" {
		return 0, false
	}
	return jsDateParse(attr.Value), true
}

// jsDateParse approximates Date.parse for ISO-8601 timestamps (NaN when
// unparseable).
func jsDateParse(value string) float64 {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02T15:04Z07:00", "2006-01-02"} {
		if t, err := time.Parse(layout, value); err == nil {
			return float64(t.UnixMilli())
		}
	}
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(layout, value, time.Local); err == nil {
			return float64(t.UnixMilli())
		}
	}
	return math.NaN()
}

// SignedAssertionCheck mirrors SignedAssertionCheck.
type SignedAssertionCheck struct {
	OK          bool
	ID          string
	ReplayUntil time.Time
	Reason      string
}

func reject(reason string) SignedAssertionCheck { return SignedAssertionCheck{Reason: reason} }

// CheckSignedAssertion mirrors checkSignedAssertion on the signed assertion
// XML only.
func CheckSignedAssertion(assertionXML, acsURL, inResponseTo string, now time.Time) SignedAssertionCheck {
	nowMs := float64(now.UnixMilli())
	skew := float64(SAMLClockSkew.Milliseconds())
	if assertionXML == "" {
		return reject("missing_assertion")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(assertionXML); err != nil || doc.Root() == nil {
		return reject("unparseable_assertion")
	}
	assertion := doc.Root()
	if assertion.Tag != "Assertion" || assertion.NamespaceURI() != samlAssertionNS {
		return reject("missing_assertion")
	}
	id := assertion.SelectAttrValue("ID", "")
	if id == "" {
		return reject("missing_assertion_id")
	}
	issued, present := instant(assertion, "IssueInstant")
	if !present || math.IsNaN(issued) {
		return reject("missing_issue_instant")
	}
	if issued > nowMs+skew {
		return reject("issue_instant_in_future")
	}
	maxAgeDeadline := issued + float64(SAMLMaxAssertionAge.Milliseconds())
	if nowMs-skew >= maxAgeDeadline {
		return reject("assertion_too_old")
	}
	deadlines := []float64{maxAgeDeadline}

	conditions := samlChildren(assertion, "Conditions")
	if len(conditions) > 1 {
		return reject("multiple_conditions")
	}
	if len(conditions) == 1 {
		nb, hasNB := instant(conditions[0], "NotBefore")
		noa, hasNOA := instant(conditions[0], "NotOnOrAfter")
		if (hasNB && math.IsNaN(nb)) || (hasNOA && math.IsNaN(noa)) {
			return reject("malformed_conditions")
		}
		if hasNB && nowMs+skew < nb {
			return reject("conditions_not_yet_valid")
		}
		if hasNOA {
			if nowMs-skew >= noa {
				return reject("conditions_expired")
			}
			deadlines = append(deadlines, noa)
		}
	}

	bearerDeadline := math.NaN()
	rejection := "missing_bearer_confirmation"
	for _, subject := range samlChildren(assertion, "Subject") {
		for _, confirmation := range samlChildren(subject, "SubjectConfirmation") {
			if confirmation.SelectAttrValue("Method", "") != bearerMethod {
				continue
			}
			for _, data := range samlChildren(confirmation, "SubjectConfirmationData") {
				nb, hasNB := instant(data, "NotBefore")
				noa, hasNOA := instant(data, "NotOnOrAfter")
				if !hasNOA || math.IsNaN(noa) {
					rejection = "bearer_without_expiry"
					continue
				}
				if nowMs-skew >= noa {
					rejection = "bearer_expired"
					continue
				}
				// TS: Number.isNaN(notBefore) || (notBefore && now + skew < notBefore)
				if hasNB && (math.IsNaN(nb) || (nb != 0 && nowMs+skew < nb)) {
					rejection = "bearer_not_yet_valid"
					continue
				}
				recipient := data.SelectAttr("Recipient")
				if recipient == nil || recipient.Value != acsURL {
					rejection = "recipient_mismatch"
					continue
				}
				answers := data.SelectAttrValue("InResponseTo", "")
				if inResponseTo != "" && answers != inResponseTo {
					rejection = "in_response_to_mismatch"
					continue
				}
				if inResponseTo == "" && answers != "" {
					rejection = "in_response_to_unexpected"
					continue
				}
				if math.IsNaN(bearerDeadline) {
					bearerDeadline = 0
				}
				bearerDeadline = math.Max(bearerDeadline, noa)
			}
		}
	}
	if math.IsNaN(bearerDeadline) {
		return reject(rejection)
	}
	deadlines = append(deadlines, bearerDeadline)
	latest := deadlines[0]
	for _, d := range deadlines[1:] {
		latest = math.Max(latest, d)
	}
	replayUntil := latest + skew
	if replayUntil <= nowMs {
		return reject("assertion_expired")
	}
	return SignedAssertionCheck{OK: true, ID: id, ReplayUntil: time.UnixMilli(int64(replayUntil))}
}
