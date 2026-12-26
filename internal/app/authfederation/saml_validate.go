package authfederation

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/jonboulle/clockwork"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// This file ports the parts of @node-saml/node-saml 5.2.0 that
// createSamlClient(...).validatePostResponseAsync used, with the options
// DingoDocs set: wantAssertionsSigned true, wantAuthnResponseSigned false,
// validateInResponseTo always|ifPresent, requestIdExpirationPeriodMs 10m,
// acceptedClockSkewMs 60s, maxAssertionAgeMs 5m, audience = SP entity ID,
// rejectReplayedAssertions false (DingoDocs reserves assertion IDs itself),
// no idpIssuer (the plugin compares profile.issuer afterwards), no
// decryption key. Error messages are node-saml's, because the ACS records
// them in the sso.saml.rejected audit reason ("invalid_response: <msg>").

// RequestCache is node-saml's CacheProvider as DingoDocs implemented it
// (createSamlRequestCache): Get consumes (first caller wins, memoised).
type RequestCache interface {
	Save(ctx context.Context, key, value string) error
	Get(ctx context.Context, key string) (string, bool, error)
	Remove(ctx context.Context, key string) error
}

// SAMLClientOptions mirror createSamlClient's node-saml options.
type SAMLClientOptions struct {
	IdpCerts          []string // PEM blocks
	Audience          string
	CallbackURL       string
	AllowIdpInitiated bool // validateInResponseTo ifPresent instead of always
	Cache             RequestCache
	Now               func() time.Time
}

const (
	requestIDExpiration = 10 * time.Minute
	dsigNS              = "http://www.w3.org/2000/09/xmldsig#"
)

func (o *SAMLClientOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// mustValidateInResponseTo mirrors the node-saml method.
func (o *SAMLClientOptions) mustValidateInResponseTo(has bool) bool {
	return !o.AllowIdpInitiated || has
}

func samlErr(msg string) error { return errors.New(msg) }

// ValidatePostResponse mirrors validatePostResponseAsync for a login
// response. It returns the profile or node-saml's error.
func ValidatePostResponse(ctx context.Context, o *SAMLClientOptions, samlResponse string) (profile *SAMLProfile, err error) {
	var inResponseTo string
	hasInResponseTo := false
	verifiedInResponseTo := ""
	verifiedAssertionXML := ""
	defer func() {
		if err == nil {
			return
		}
		// A failed validation retires the requests it answered (node-saml's catch).
		if o.mustValidateInResponseTo(hasInResponseTo) {
			ids := map[string]bool{}
			if verifiedAssertionXML != "" {
				for _, id := range subjectInResponseTos(verifiedAssertionXML) {
					ids[id] = true
				}
			}
			if verifiedInResponseTo != "" {
				ids[verifiedInResponseTo] = true
			}
			for id := range ids {
				_ = o.Cache.Remove(ctx, id)
			}
		}
	}()

	raw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(stripBase64Whitespace(samlResponse)))
	if decErr != nil {
		// Buffer.from(x, "base64") never throws; garbage decodes to garbage
		// and fails XML parsing.
		raw = lenientBase64(samlResponse)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil || doc.Root() == nil {
		return nil, samlErr("Not a valid XML document")
	}
	root := doc.Root()
	if root.Tag == "Response" || root.Tag == "LogoutResponse" {
		if a := root.SelectAttr("InResponseTo"); a != nil {
			inResponseTo, hasInResponseTo = a.Value, a.Value != ""
		}
	}
	// validateInResponseTo(inResponseTo)
	if o.mustValidateInResponseTo(hasInResponseTo) {
		if hasInResponseTo {
			if _, ok, err := o.Cache.Get(ctx, inResponseTo); err != nil {
				return nil, err
			} else if !ok {
				return nil, samlErr("InResponseTo is not valid")
			}
		} else {
			return nil, samlErr("InResponseTo is missing from response")
		}
	}
	certs, err := parseCerts(o.IdpCerts)
	if err != nil {
		return nil, err
	}
	responseVerified, err := verifiedXML(doc, root, certs, o.now())
	if err != nil {
		return nil, err
	}
	validSignature := responseVerified != nil
	if validSignature {
		verifiedInResponseTo = responseVerified.SelectAttrValue("InResponseTo", "")
		var issuers []string
		for _, c := range responseVerified.ChildElements() {
			if c.Tag == "Issuer" {
				issuers = append(issuers, c.Text())
			}
		}
		if len(issuers) > 1 {
			return nil, fmt.Errorf("Expected one SAML issuer, received %d: %s", len(issuers), strings.Join(issuers, ", "))
		}
	}
	var assertions, encrypted []*etree.Element
	if root.Tag == "Response" {
		for _, c := range root.ChildElements() {
			switch c.Tag {
			case "Assertion":
				assertions = append(assertions, c)
			case "EncryptedAssertion":
				encrypted = append(encrypted, c)
			}
		}
	}
	if len(assertions)+len(encrypted) > 1 {
		return nil, samlErr("Invalid signature: multiple assertions")
	}
	var assertionVerified *etree.Element
	if len(assertions) == 1 {
		assertionVerified, err = verifiedXML(doc, assertions[0], certs, o.now())
		if err != nil {
			return nil, err
		}
		if assertionVerified == nil {
			return nil, samlErr("Invalid signature")
		}
	}
	if len(encrypted) == 1 {
		return nil, samlErr("No decryption key for encrypted SAML response")
	}
	var signedAssertion *etree.Element
	if responseVerified != nil && len(assertions) == 1 {
		for _, c := range responseVerified.ChildElements() {
			if c.Tag == "Assertion" {
				signedAssertion = c
			}
		}
	} else if assertionVerified != nil {
		signedAssertion = assertionVerified
	}
	if (responseVerified != nil || assertionVerified != nil) && len(assertions) == 1 {
		if signedAssertion == nil {
			return nil, samlErr("Cannot obtain assertion from signed data")
		}
		verifiedAssertionXML = elementXML(signedAssertion)
		irt := inResponseTo
		if responseVerified != nil {
			irt = verifiedInResponseTo
		}
		profile, err := processAssertion(ctx, o, signedAssertion, verifiedAssertionXML, irt, responseVerified != nil)
		if err != nil {
			return nil, err
		}
		if o.mustValidateInResponseTo(hasInResponseTo) {
			answered := ""
			if responseVerified != nil {
				answered = verifiedInResponseTo
			} else {
				for _, id := range subjectInResponseTos(verifiedAssertionXML) {
					if id == inResponseTo {
						answered = id
						break
					}
				}
			}
			if answered == "" {
				// consumeInResponseToAsync(cache, null) is a no-op.
			} else if _, ok, err := o.Cache.Get(ctx, answered); err != nil {
				return nil, err
			} else if !ok {
				return nil, samlErr("InResponseTo is not valid")
			} else {
				_ = o.Cache.Remove(ctx, answered)
			}
		}
		return profile, nil
	}
	// No (signed) assertion: status handling, then "Missing SAML assertion".
	src := root
	if responseVerified != nil {
		src = responseVerified
	}
	if src.Tag == "Response" {
		if status := firstChild(src, "Status"); status != nil {
			if code := firstChild(status, "StatusCode"); code != nil {
				value := code.SelectAttrValue("Value", "")
				msgType := value[strings.LastIndex(value, ":")+1:]
				if value != "" && msgType != "Success" {
					msg := "unspecified"
					if sm := firstChild(status, "StatusMessage"); sm != nil && sm.Text() != "" {
						msg = sm.Text()
					} else if nested := firstChild(code, "StatusCode"); nested != nil {
						nv := nested.SelectAttrValue("Value", "")
						msg = nv[strings.LastIndex(nv, ":")+1:]
					}
					return nil, fmt.Errorf("SAML provider returned %s error: %s", msgType, msg)
				}
			}
		}
		return nil, samlErr("Missing SAML assertion")
	}
	if !validSignature {
		return nil, samlErr("Invalid signature: No response found")
	}
	return nil, samlErr("Unknown SAML response message")
}

func stripBase64Whitespace(s string) string {
	return whitespace.ReplaceAllString(s, "")
}

func lenientBase64(s string) []byte {
	var clean strings.Builder
	for _, c := range s {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
			clean.WriteRune(c)
		} else if c == '-' {
			clean.WriteRune('+')
		} else if c == '_' {
			clean.WriteRune('/')
		} else if c == '=' {
			break
		}
	}
	str := clean.String()
	if len(str)%4 == 1 {
		str = str[:len(str)-1]
	}
	b, _ := base64.RawStdEncoding.DecodeString(str)
	return b
}

func firstChild(el *etree.Element, tag string) *etree.Element {
	for _, c := range el.ChildElements() {
		if c.Tag == tag {
			return c
		}
	}
	return nil
}

func parseCerts(pems []string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, p := range pems {
		block, _ := pem.Decode([]byte(p))
		if block == nil {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		out = append(out, cert)
	}
	if len(out) == 0 {
		return nil, samlErr("Invalid idpCert: no certificate could be read")
	}
	return out, nil
}

// elementXML serialises el with the namespace declarations it inherits, as
// xmldom's toString does for a detached node.
func elementXML(el *etree.Element) string {
	d := etree.NewDocument()
	copyEl := el.Copy()
	if ctx, err := etreeutils.NSBuildParentContext(el); err == nil {
		if detached, err := etreeutils.NSDetatch(ctx, el); err == nil {
			copyEl = detached
		}
	}
	d.SetRoot(copyEl)
	s, _ := d.WriteToString()
	return s
}

// verifiedXML mirrors node-saml getVerifiedXml(fullXml, currentNode, pems):
// nil when the element carries no usable signature, an error for the cases
// node-saml throws, else the element as covered by the signature.
func verifiedXML(doc *etree.Document, el *etree.Element, certs []*x509.Certificate, now time.Time) (*etree.Element, error) {
	var signatures []*etree.Element
	for _, c := range el.ChildElements() {
		if c.Tag == "Signature" && c.NamespaceURI() == dsigNS {
			signatures = append(signatures, c)
		}
	}
	if len(signatures) < 1 {
		return nil, nil
	}
	if len(signatures) > 1 {
		return nil, samlErr("Too many signatures found for this element")
	}
	signature := signatures[0]
	transforms := 0
	var refs []*etree.Element
	var walk func(*etree.Element)
	walk = func(e *etree.Element) {
		for _, c := range e.ChildElements() {
			if c.NamespaceURI() == dsigNS {
				if c.Tag == "Transform" {
					transforms++
				}
				if c.Tag == "Reference" && c.Parent() != nil && c.Parent().Tag == "SignedInfo" {
					refs = append(refs, c)
				}
			}
			walk(c)
		}
	}
	walk(signature)
	if transforms > 2 {
		return nil, samlErr("Invalid signature, too many transforms")
	}
	if len(refs) != 1 {
		return nil, nil
	}
	uriAttr := refs[0].SelectAttr("URI")
	if uriAttr == nil || uriAttr.Value == "" {
		return nil, samlErr("signature reference uri not found")
	}
	if !strings.HasPrefix(uriAttr.Value, "#") {
		return nil, samlErr("Invalid signature: reference URI is not a same-document reference")
	}
	refID := uriAttr.Value[1:]
	if refID == "" {
		return nil, samlErr("signature reference uri not found")
	}
	if strings.ContainsAny(refID, `'"`) {
		return nil, samlErr(`ref URI included quote character ' or ". Not a valid ID, and not allowed`)
	}
	count := 0
	var target *etree.Element
	var find func(*etree.Element)
	find = func(e *etree.Element) {
		if a := e.SelectAttr("ID"); a != nil && a.Value == refID {
			count++
			target = e
		}
		for _, c := range e.ChildElements() {
			find(c)
		}
	}
	find(doc.Root())
	if count != 1 {
		return nil, samlErr("Invalid signature: ID cannot refer to more than one element")
	}
	if target != el {
		return nil, samlErr("Invalid signature: Referenced node does not refer to its parent element")
	}
	nsCtx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, nil
	}
	detached, err := etreeutils.NSDetatch(nsCtx, el)
	if err != nil {
		return nil, nil
	}
	// xml-crypto with a configured publicCert ignores KeyInfo; drop it so
	// goxmldsig uses the trusted certificate too.
	for _, c := range detached.ChildElements() {
		if c.Tag == "Signature" {
			for _, k := range c.ChildElements() {
				if k.Tag == "KeyInfo" {
					c.RemoveChild(k)
				}
			}
		}
	}
	for _, cert := range certs {
		store := &dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}}
		vc := dsig.NewDefaultValidationContext(store)
		// node-saml does not check the IdP certificate's validity period.
		vc.Clock = dsig.NewFakeClock(clockwork.NewFakeClockAt(cert.NotBefore.Add(time.Second)))
		verified, err := vc.Validate(detached.Copy())
		if err == nil && verified != nil {
			_ = now
			return verified, nil
		}
	}
	return nil, nil
}

func subjectInResponseTos(assertionXML string) []string {
	d := etree.NewDocument()
	if err := d.ReadFromString(assertionXML); err != nil || d.Root() == nil || d.Root().Tag != "Assertion" {
		return nil
	}
	var out []string
	for _, s := range d.Root().ChildElements() {
		if s.Tag != "Subject" {
			continue
		}
		for _, sc := range s.ChildElements() {
			if sc.Tag != "SubjectConfirmation" {
				continue
			}
			for _, data := range sc.ChildElements() {
				if data.Tag == "SubjectConfirmationData" {
					if a := data.SelectAttr("InResponseTo"); a != nil {
						out = append(out, a.Value)
					}
				}
			}
		}
	}
	return out
}

// dateStringToTimestamp mirrors node-saml's helper (throws on NaN).
func dateStringToTimestamp(value *string, label string) (float64, error) {
	v := "undefined"
	if value != nil {
		v = *value
	}
	ms := math.NaN()
	if value != nil {
		ms = jsDateParse(*value)
	}
	if math.IsNaN(ms) {
		return 0, fmt.Errorf("Error parsing %s: '%s' is not a valid date", label, v)
	}
	return ms, nil
}

func attrPtr(el *etree.Element, name string) *string {
	if a := el.SelectAttr(name); a != nil {
		v := a.Value
		return &v
	}
	return nil
}

func calcMaxAge(maxAgeMs float64, notOnOrAfter, issueInstant *string) (float64, error) {
	noa, err := dateStringToTimestamp(notOnOrAfter, "NotOnOrAfter")
	if err != nil {
		return 0, err
	}
	ii, err := dateStringToTimestamp(issueInstant, "IssueInstant")
	if err != nil {
		return 0, err
	}
	if maxAgeMs == 0 {
		return noa, nil
	}
	if ii+maxAgeMs < noa {
		return ii + maxAgeMs, nil
	}
	return noa, nil
}

func checkTimestamps(nowMs float64, notBefore, notOnOrAfter *string, maxTime *float64) error {
	skew := float64(SAMLClockSkew.Milliseconds())
	if notBefore != nil && *notBefore != "" {
		nb, err := dateStringToTimestamp(notBefore, "NotBefore")
		if err != nil {
			return err
		}
		if nowMs+skew < nb {
			return samlErr("SAML assertion not yet valid")
		}
	}
	if notOnOrAfter != nil && *notOnOrAfter != "" {
		noa, err := dateStringToTimestamp(notOnOrAfter, "NotOnOrAfter")
		if err != nil {
			return err
		}
		if nowMs-skew >= noa {
			return samlErr("SAML assertion expired: clocks skewed too much")
		}
	}
	if maxTime != nil && nowMs-skew >= *maxTime {
		return samlErr("SAML assertion expired: assertion too old")
	}
	return nil
}

func hasAttributes(el *etree.Element) bool {
	for _, a := range el.Attr {
		if a.Space != "xmlns" && !(a.Space == "" && a.Key == "xmlns") {
			return true
		}
	}
	// xml2js puts xmlns declarations in `$` too.
	return len(el.Attr) > 0
}

// processAssertion mirrors processValidlySignedAssertionAsync.
func processAssertion(ctx context.Context, o *SAMLClientOptions, assertion *etree.Element, assertionXML, inResponseTo string, inResponseToIsVerified bool) (*SAMLProfile, error) {
	nowMs := float64(o.now().UnixMilli())
	maxAge := float64(SAMLMaxAssertionAge.Milliseconds())
	p := &SAMLProfile{Attributes: map[string]any{}, Fields: map[string]any{}, AssertionXML: assertionXML}
	var issuers []*etree.Element
	for _, c := range assertion.ChildElements() {
		if c.Tag == "Issuer" {
			issuers = append(issuers, c)
		}
	}
	if len(issuers) > 1 {
		names := make([]string, len(issuers))
		for i, is := range issuers {
			names[i] = is.Text()
		}
		return nil, fmt.Errorf("Expected one SAML issuer, received %d: %s", len(issuers), strings.Join(names, ", "))
	}
	if len(issuers) == 1 && issuers[0].Text() != "" {
		p.Issuer = issuers[0].Text()
	}
	if as := firstChild(assertion, "AuthnStatement"); as != nil {
		p.SessionIndex = as.SelectAttrValue("SessionIndex", "")
	}
	issueInstant := attrPtr(assertion, "IssueInstant")
	subject := firstChild(assertion, "Subject")
	var confirmData *etree.Element
	var subjectConfirmations []*etree.Element
	hasConfirmations := false
	var chosen *etree.Element
	if subject != nil {
		if nameID := firstChild(subject, "NameID"); nameID != nil && nameID.Text() != "" {
			p.NameID = nameID.Text()
			p.NameIDFormat = nameID.SelectAttrValue("Format", "")
		}
		for _, c := range subject.ChildElements() {
			if c.Tag == "SubjectConfirmation" {
				subjectConfirmations = append(subjectConfirmations, c)
			}
		}
		hasConfirmations = len(subjectConfirmations) > 0
		isTimely := func(sc *etree.Element) (bool, error) {
			data := firstChild(sc, "SubjectConfirmationData")
			if data == nil || !hasAttributes(data) {
				return false, nil
			}
			noa := attrPtr(data, "NotOnOrAfter")
			maxTime, err := calcMaxAge(maxAge, noa, issueInstant)
			if err != nil {
				return false, err
			}
			return checkTimestamps(nowMs, attrPtr(data, "NotBefore"), noa, &maxTime) == nil, nil
		}
		if !inResponseToIsVerified {
			for _, sc := range subjectConfirmations {
				data := firstChild(sc, "SubjectConfirmationData")
				if data == nil || data.SelectAttr("InResponseTo") == nil {
					continue
				}
				ok, err := isTimely(sc)
				if err != nil {
					return nil, err
				}
				if ok {
					chosen = sc
					break
				}
			}
		}
		if chosen == nil {
			for _, sc := range subjectConfirmations {
				ok, err := isTimely(sc)
				if err != nil {
					return nil, err
				}
				if ok {
					chosen = sc
					break
				}
			}
		}
		if chosen != nil {
			confirmData = firstChild(chosen, "SubjectConfirmationData")
		}
	}
	if hasConfirmations && chosen == nil {
		return nil, samlErr("No valid subject confirmation found among those available in the SAML assertion")
	}
	if inResponseToIsVerified {
		p.InResponseTo = inResponseTo
	} else if confirmData != nil {
		p.InResponseTo = confirmData.SelectAttrValue("InResponseTo", "")
	}
	if o.mustValidateInResponseTo(inResponseTo != "") {
		canAnswer := func() error {
			if !inResponseToIsVerified && !o.AllowIdpInitiated {
				return samlErr("SubjectInResponseTo is missing and the Response's InResponseTo is not signed")
			}
			return nil
		}
		handled := false
		if chosen != nil && confirmData != nil && hasAttributes(confirmData) {
			subjectIRT := confirmData.SelectAttrValue("InResponseTo", "")
			if inResponseTo != "" && subjectIRT != "" && subjectIRT != inResponseTo {
				return nil, samlErr("InResponseTo does not match subjectInResponseTo")
			} else if subjectIRT != "" {
				value, ok, err := o.Cache.Get(ctx, subjectIRT)
				if err != nil {
					return nil, err
				}
				valid := false
				if ok {
					created := jsDateParse(value)
					if !math.IsNaN(created) && nowMs < created+float64(requestIDExpiration.Milliseconds()) {
						valid = true
					}
				}
				if !valid {
					return nil, samlErr("SubjectInResponseTo is not valid")
				}
				handled = true
			}
		}
		if !handled {
			if err := canAnswer(); err != nil {
				return nil, err
			}
		}
	}
	var conditionsList []*etree.Element
	for _, c := range assertion.ChildElements() {
		if c.Tag == "Conditions" {
			conditionsList = append(conditionsList, c)
		}
	}
	if len(conditionsList) > 1 {
		return nil, samlErr("Unable to process multiple conditions in SAML assertion")
	}
	var conditions *etree.Element
	if len(conditionsList) == 1 {
		conditions = conditionsList[0]
	}
	if conditions != nil && hasAttributes(conditions) {
		noa := attrPtr(conditions, "NotOnOrAfter")
		maxTime, err := calcMaxAge(maxAge, noa, issueInstant)
		if err != nil {
			return nil, err
		}
		if err := checkTimestamps(nowMs, attrPtr(conditions, "NotBefore"), noa, &maxTime); err != nil {
			return nil, err
		}
	}
	if conditions == nil {
		return nil, samlErr("Cannot read properties of null (reading 'AudienceRestriction')")
	}
	var restrictions []*etree.Element
	for _, c := range conditions.ChildElements() {
		if c.Tag == "AudienceRestriction" {
			restrictions = append(restrictions, c)
		}
	}
	if len(restrictions) < 1 {
		return nil, samlErr("SAML assertion has no AudienceRestriction")
	}
	for _, r := range restrictions {
		var audiences []string
		for _, a := range r.ChildElements() {
			if a.Tag == "Audience" {
				audiences = append(audiences, a.Text())
			}
		}
		if len(audiences) == 0 || audiences[0] == "" {
			return nil, samlErr("SAML assertion AudienceRestriction has no Audience value")
		}
		match := false
		for _, a := range audiences {
			if a == o.Audience {
				match = true
			}
		}
		if !match {
			return nil, samlErr("SAML assertion audience mismatch. Expected: " + o.Audience + " Received: " + strings.Join(audiences, ", "))
		}
	}
	for _, statement := range assertion.ChildElements() {
		if statement.Tag != "AttributeStatement" {
			continue
		}
		for _, attr := range statement.ChildElements() {
			if attr.Tag != "Attribute" {
				continue
			}
			var values []*etree.Element
			for _, v := range attr.ChildElements() {
				if v.Tag == "AttributeValue" {
					values = append(values, v)
				}
			}
			if len(values) == 0 {
				continue
			}
			name := attr.SelectAttrValue("Name", "undefined")
			mapper := func(v *etree.Element) any {
				if len(v.ChildElements()) > 0 {
					return map[string]any{"complex": true}
				}
				if t := v.Text(); t != "" {
					return t
				}
				return nil
			}
			var value any
			if len(values) == 1 {
				value = mapper(values[0])
			} else {
				list := make([]any, len(values))
				for i, v := range values {
					list[i] = mapper(v)
				}
				value = list
			}
			p.Attributes[name] = value
			if p.field(name) != nil {
				continue
			}
			if _, exists := p.Fields[name]; exists {
				continue
			}
			p.Fields[name] = value
		}
	}
	if p.Fields["mail"] == nil && p.Fields["urn:oid:0.9.2342.19200300.100.1.3"] != nil {
		p.Fields["mail"] = p.Fields["urn:oid:0.9.2342.19200300.100.1.3"]
	}
	if p.Fields["email"] == nil && p.Fields["mail"] != nil {
		p.Fields["email"] = p.Fields["mail"]
	}
	return p, nil
}
