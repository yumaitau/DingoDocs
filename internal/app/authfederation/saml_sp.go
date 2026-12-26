package authfederation

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"

	"dingodocs/internal/db"
)

// AuthorizeURL mirrors createSamlClient(...).getAuthorizeUrlAsync(relayState)
// for the DingoDocs options (HTTP-Redirect binding, unsigned, deflated, no
// NameID format, no RequestedAuthnContext). It saves the request ID in the
// cache (validateInResponseTo is always/ifPresent, so it is always saved).
func AuthorizeURL(ctx context.Context, cache RequestCache, entryPoint string, urls SPURLs, requestID, relayState string, now time.Time) (string, error) {
	target, err := url.Parse(entryPoint)
	if err != nil || target.Host == "" || !(strings.EqualFold(target.Scheme, "http") || strings.EqualFold(target.Scheme, "https")) {
		return "", errors.New("Invalid URL")
	}
	instant := db.JSTime(now)
	if err := cache.Save(ctx, requestID, instant); err != nil {
		return "", err
	}
	xml := `<?xml version="1.0"?><samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="` + xmlAttr(requestID) +
		`" Version="2.0" IssueInstant="` + instant +
		`" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Destination="` + xmlAttr(entryPoint) +
		`" AssertionConsumerServiceURL="` + xmlAttr(urls.ACSURL) +
		`"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` + xmlText(urls.EntityID) +
		`</saml:Issuer><samlp:NameIDPolicy xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" AllowCreate="true"/></samlp:AuthnRequest>`
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	_, _ = w.Write([]byte(xml))
	_ = w.Close()
	sp := parseSearchParams(target.RawQuery)
	sp.Set("SAMLRequest", base64.StdEncoding.EncodeToString(buf.Bytes()))
	relay := relayState
	if relay == "" {
		relay, _ = sp.Get("RelayState")
	}
	if relay != "" {
		sp.Set("RelayState", relay)
	} else {
		sp.Delete("RelayState")
	}
	return withSearchParams(target, sp), nil
}

// ServiceProviderMetadata mirrors serviceProviderMetadata(authBaseURL, slug)
// (node-saml generateServiceProviderMetadata(null, null) with
// identifierFormat null and wantAssertionsSigned true, pretty printed).
func ServiceProviderMetadata(authBaseURL, slug string) string {
	urls := SAMLServiceProviderURLs(authBaseURL, slug)
	id := make([]byte, 20)
	_, _ = rand.Read(id)
	return `<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + xmlAttr(urls.EntityID) + `" ID="_` + hex.EncodeToString(id) + `">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" AuthnRequestsSigned="false" WantAssertionsSigned="true">
    <AssertionConsumerService index="1" isDefault="true" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + xmlAttr(urls.ACSURL) + `"/>
  </SPSSODescriptor>
</EntityDescriptor>`
}

// xmlbuilder escaping: attributes escape & < " (and \t \n \r); text escapes & < > \r.
func xmlAttr(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;").Replace(s)
}

func xmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;").Replace(s)
}
