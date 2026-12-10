package authfederation

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// Port of src/test/saml-idp.ts: a throwaway IdP with a self-signed cert
// that signs the assertion (enveloped, exclusive c14n, rsa-sha256, the
// Signature placed after the assertion Issuer, as xml-crypto did).

type testIdp struct {
	EntityID    string
	EntryPoint  string
	Certificate string
	key         *rsa.PrivateKey
	der         []byte
}

func newTestIdp(t testing.TB) *testIdp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial := make([]byte, 8)
	_, _ = rand.Read(serial)
	serial[0] = 1 + serial[0]%0x7f
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      pkix.Name{CommonName: "DingoDocs Test IdP"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return &testIdp{EntityID: "https://idp.test.invalid/metadata", EntryPoint: "https://idp.test.invalid/sso", Certificate: cert, key: key, der: der}
}

type testAssertion struct {
	Audience               string
	ACSURL                 string
	NameID                 string
	InResponseTo           string
	Attributes             map[string][]string
	Issuer                 string
	AssertionID            string
	NotOnOrAfter           *time.Time
	BearerNotOnOrAfter     *time.Time
	ConditionsWithoutTimes bool
	IssuedAt               *time.Time
	Recipient              string
	SigningKey             *rsa.PrivateKey
}

func escapeXML(v string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(v)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// buildResponseXML mirrors buildSamlResponse's XML (before signing).
func (idp *testIdp) buildResponseXML(in testAssertion) string {
	now := time.Now()
	if in.IssuedAt != nil {
		now = *in.IssuedAt
	}
	iso := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	instant := iso(now)
	notBefore := iso(now.Add(-30 * time.Second))
	noa := now.Add(5 * time.Minute)
	if in.NotOnOrAfter != nil {
		noa = *in.NotOnOrAfter
	}
	bearer := noa
	if in.BearerNotOnOrAfter != nil {
		bearer = *in.BearerNotOnOrAfter
	}
	conditionTimes := ` NotBefore="` + notBefore + `" NotOnOrAfter="` + iso(noa) + `"`
	if in.ConditionsWithoutTimes {
		conditionTimes = ""
	}
	issuer := in.Issuer
	if issuer == "" {
		issuer = idp.EntityID
	}
	irt := ""
	if in.InResponseTo != "" {
		irt = ` InResponseTo="` + escapeXML(in.InResponseTo) + `"`
	}
	aid := in.AssertionID
	if aid == "" {
		aid = "_a" + randHex(16)
	}
	recipient := in.Recipient
	if recipient == "" {
		recipient = in.ACSURL
	}
	names := make([]string, 0, len(in.Attributes))
	for k := range in.Attributes {
		names = append(names, k)
	}
	sort.Strings(names)
	var attrs strings.Builder
	for _, name := range names {
		attrs.WriteString(`<saml:Attribute Name="` + escapeXML(name) + `">`)
		for _, v := range in.Attributes[name] {
			attrs.WriteString(`<saml:AttributeValue>` + escapeXML(v) + `</saml:AttributeValue>`)
		}
		attrs.WriteString(`</saml:Attribute>`)
	}
	attrStmt := ""
	if attrs.Len() > 0 {
		attrStmt = `<saml:AttributeStatement>` + attrs.String() + `</saml:AttributeStatement>`
	}
	return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r` + randHex(16) + `" Version="2.0" IssueInstant="` + instant + `" Destination="` + escapeXML(in.ACSURL) + `"` + irt + `>` +
		`<saml:Issuer>` + escapeXML(issuer) + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
		`<saml:Assertion ID="` + aid + `" Version="2.0" IssueInstant="` + instant + `">` +
		`<saml:Issuer>` + escapeXML(issuer) + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">` + escapeXML(in.NameID) + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="` + iso(bearer) + `" Recipient="` + escapeXML(recipient) + `"` + irt + `/></saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions` + conditionTimes + `><saml:AudienceRestriction><saml:Audience>` + escapeXML(in.Audience) + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
		`<saml:AuthnStatement AuthnInstant="` + instant + `" SessionIndex="_s` + randHex(8) + `"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
		attrStmt + `</saml:Assertion></samlp:Response>`
}

// signedResponse returns the base64 SAMLResponse.
func (idp *testIdp) signedResponse(t testing.TB, in testAssertion) string {
	t.Helper()
	xml := idp.buildResponseXML(in)
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	var assertion *etree.Element
	for _, c := range doc.Root().ChildElements() {
		if c.Tag == "Assertion" {
			assertion = c
		}
	}
	key := idp.key
	if in.SigningKey != nil {
		key = in.SigningKey
	}
	ctx, err := dsig.NewSigningContext(key, [][]byte{idp.der})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	ctx.Prefix = "ds"
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		t.Fatal(err)
	}
	nsCtx, err := etreeutils.NSBuildParentContext(assertion)
	if err != nil {
		t.Fatal(err)
	}
	detached, err := etreeutils.NSDetatch(nsCtx, assertion)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ctx.ConstructSignature(detached, true)
	if err != nil {
		t.Fatal(err)
	}
	// Insert after the assertion's Issuer.
	assertion.InsertChildAt(1, sig)
	out, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString([]byte(out))
}
