package authfederation

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Port of src/lib/auth/saml-sso.integration.test.ts: end to end through the
// HTTP handlers with real signature validation.
func TestSAMLSSOIntegration(t *testing.T) {
	e := newTestEnv(t, nil)
	idp := newTestIdp(t)
	id := func() string { return uuid.NewString() }
	ids := map[string]string{"org": id(), "jitOrg": id(), "idpInitOrg": id(), "mfaOrg": id(), "otherOrg": id(),
		"member": id(), "outsider": id(), "totp": id(), "existing": id(), "linked": id()}
	domain := "saml-" + ids["org"] + ".test.invalid"
	jitDomain := "jit-" + ids["jitOrg"] + ".test.invalid"
	unverifiedDomain := "nope-" + ids["jitOrg"] + ".test.invalid"
	slugs := map[string]string{"org": "saml-" + ids["org"], "jitOrg": "saml-jit-" + ids["jitOrg"], "idpInitOrg": "saml-idp-" + ids["idpInitOrg"], "mfaOrg": "saml-mfa-" + ids["mfaOrg"]}
	emails := map[string]string{"member": "member@" + domain, "outsider": "outsider@" + domain, "totp": "totp@" + domain, "existing": "existing@" + jitDomain,
		"linked": "linked@" + domain, "jitNew": "newbie@" + jitDomain, "unverified": "someone@" + unverifiedDomain}
	verified := func(d string) map[string]any {
		return map[string]any{"domain": d, "token": "fixture", "verifiedAt": time.Now().UTC().Format(time.RFC3339Nano)}
	}
	sso := func(extra map[string]any) map[string]any {
		m := map[string]any{"protocol": "saml", "issuer": idp.EntityID, "clientId": "saml", "entryPoint": idp.EntryPoint, "certificate": idp.Certificate}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	policy := func(p map[string]any) string { b, _ := json.Marshal(p); return string(b) }
	e.exec(`insert into organisations (id, slug, name, security_policy) values
($1, $2, 'SAML Org', $3), ($4, $5, 'SAML JIT Org', $6), ($7, $8, 'SAML IdP-initiated Org', $9), ($10, $11, 'SAML MFA Org', $12), ($13, $14, 'Other', '{}')`,
		ids["org"], slugs["org"], policy(map[string]any{"scimDomains": []any{verified(domain)}, "sso": sso(nil)}),
		ids["jitOrg"], slugs["jitOrg"], policy(map[string]any{"scimDomains": []any{verified(jitDomain), map[string]any{"domain": unverifiedDomain, "token": "pending"}},
			"sso": sso(map[string]any{"jitProvisioning": true, "groupsAttribute": "groups", "emailAttribute": "mail", "groupRoles": map[string]any{"Engineers": "consultant", "Owners": "organisation_owner"}})}),
		ids["idpInitOrg"], slugs["idpInitOrg"], policy(map[string]any{"scimDomains": []any{verified(domain)}, "sso": sso(map[string]any{"allowIdpInitiated": true})}),
		ids["mfaOrg"], slugs["mfaOrg"], policy(map[string]any{"scimDomains": []any{verified(domain)}, "sso": sso(map[string]any{"idpEnforcesMfa": true})}),
		ids["otherOrg"], "saml-other-"+ids["otherOrg"])
	e.exec(`insert into users (id, email, name, email_verified, two_factor_enabled) values
($1, $2, 'Member', true, false), ($3, $4, 'Outsider', true, false), ($5, $6, 'TOTP', true, true), ($7, $8, 'Existing', true, false), ($9, $10, 'Linked', true, false)`,
		ids["member"], emails["member"], ids["outsider"], emails["outsider"], ids["totp"], emails["totp"], ids["existing"], emails["existing"], ids["linked"], emails["linked"])
	e.exec(`insert into organisation_members (organisation_id, user_id, role) values
($1, $2, 'consultant'), ($1, $3, 'consultant'), ($1, $4, 'consultant'), ($5, $6, 'consultant'), ($7, $3, 'consultant'), ($8, $2, 'consultant')`,
		ids["org"], ids["member"], ids["totp"], ids["linked"], ids["otherOrg"], ids["outsider"], ids["mfaOrg"], ids["idpInitOrg"])
	t.Cleanup(func() {
		var jit []string
		rows, _ := e.pool.Query(e.ctx, `select id::text from users where email = any($1)`, []string{emails["jitNew"], emails["unverified"]})
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			jit = append(jit, s)
		}
		rows.Close()
		e.cleanup([]string{ids["org"], ids["jitOrg"], ids["idpInitOrg"], ids["mfaOrg"], ids["otherOrg"]},
			append([]string{ids["member"], ids["outsider"], ids["totp"], ids["existing"], ids["linked"]}, jit...))
	})

	spURLs := func(slug string) (entity, acs, login string) {
		a := e.Base + "/api/auth/sso/saml/" + slug
		return a + "/metadata", a + "/acs", a + "/login"
	}
	startLogin := func(slug, callback string) (requestID, cookie, relay, request string) {
		_, _, login := spURLs(slug)
		res := e.do("GET", login+"?callbackURL="+url.QueryEscape(callback), "", nil)
		if res.Code != 302 {
			t.Fatalf("login status %d %s", res.Code, res.Body.String())
		}
		loc, _ := url.Parse(res.location())
		if loc.Scheme+"://"+loc.Host+loc.Path != idp.EntryPoint {
			t.Fatalf("login location %s", loc)
		}
		raw, _ := base64.StdEncoding.DecodeString(loc.Query().Get("SAMLRequest"))
		inflated, _ := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
		request = string(inflated)
		requestID = regexp.MustCompile(`\sID="([^"]+)"`).FindStringSubmatch(request)[1]
		cookie = cookiePair(res.cookie("dingodocs_saml_request"))
		return requestID, cookie, loc.Query().Get("RelayState"), request
	}
	postAcs := func(slug, samlResponse, cookie, relay string) resp {
		_, acs, _ := spURLs(slug)
		f := map[string]string{"SAMLResponse": samlResponse}
		if relay != "" {
			f["RelayState"] = relay
		}
		h := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Origin": "https://idp.test.invalid"}
		if cookie != "" {
			h["Cookie"] = cookie
		}
		return e.do("POST", acs, form(f), h)
	}
	sessionCount := func(userID string) int {
		return e.count(`select count(*)::int from sessions where user_id = $1`, userID)
	}
	reasons := func(orgID string) []string {
		rows, err := e.pool.Query(e.ctx, `select metadata->>'reason' from audit_events where organisation_id = $1 and action = 'sso.saml.rejected' order by created_at asc`, orgID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			out = append(out, s)
		}
		return out
	}
	contains := func(list []string, v string) bool {
		for _, s := range list {
			if s == v {
				return true
			}
		}
		return false
	}
	expectFailure := func(r resp, code string) {
		t.Helper()
		if r.Code != 302 {
			t.Fatalf("status %d", r.Code)
		}
		loc, _ := url.Parse(r.location())
		if loc.Path != "/sign-in" || loc.Query().Get("error") != code {
			t.Fatalf("location %s", r.location())
		}
		if r.sessionCookie() != "" {
			t.Fatal("unexpected session cookie")
		}
	}
	resp4 := func(slug string, a testAssertion) testAssertion {
		entity, acs, _ := spURLs(slug)
		if a.Audience == "" {
			a.Audience = entity
		}
		if a.ACSURL == "" {
			a.ACSURL = acs
		}
		return a
	}

	t.Run("serves SP metadata with the per-organisation entity ID and ACS", func(t *testing.T) {
		entity, acs, _ := spURLs(slugs["org"])
		r := e.do("GET", entity, "", nil)
		xml := r.Body.String()
		if r.Code != 200 || !strings.Contains(xml, `entityID="`+entity+`"`) || !strings.Contains(xml, `Location="`+acs+`"`) || !strings.Contains(xml, `WantAssertionsSigned="true"`) {
			t.Fatalf("%d %s", r.Code, xml)
		}
		if r.Header().Get("Content-Type") != "application/samlmetadata+xml; charset=utf-8" || r.Header().Get("Cache-Control") != "public, max-age=300" {
			t.Fatal(r.Header())
		}
	})

	t.Run("valid SP-initiated login creates a session for the member", func(t *testing.T) {
		before := sessionCount(ids["member"])
		reqID, cookie, relay, request := startLogin(slugs["org"], "/engagements?tab=open")
		_, acs, _ := spURLs(slugs["org"])
		if !strings.Contains(request, `AssertionConsumerServiceURL="`+acs+`"`) {
			t.Fatal(request)
		}
		r := postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "member-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {strings.ToUpper(emails["member"])}}})), cookie, relay)
		if r.Code != 302 || r.location() != e.Base+"/engagements?tab=open" {
			t.Fatalf("%d %s reasons=%v", r.Code, r.location(), reasons(ids["org"]))
		}
		if r.sessionCookie() == "" || !strings.HasPrefix(r.cookie("dingodocs_active_organisation"), "dingodocs_active_organisation="+ids["org"]) {
			t.Fatal(r.Header().Values("Set-Cookie"))
		}
		if sessionCount(ids["member"]) != before+1 {
			t.Fatal("session not created")
		}
		if e.count(`select count(*)::int from accounts where provider_id = $1 and account_id = 'member-subject' and user_id = $2`, "saml:"+ids["org"], ids["member"]) != 1 {
			t.Fatal("account link")
		}
		if e.count(`select count(*)::int from audit_events where organisation_id = $1 and action = 'sso.saml.signed_in' and actor_id = $2`, ids["org"], ids["member"]) != 1 {
			t.Fatal("signed_in audit")
		}
		if e.count(`select count(*)::int from audit_events where action = 'authentication.session.created' and actor_id = $1`, ids["member"]) < 1 {
			t.Fatal("session.created audit")
		}
	})

	t.Run("rejects a response for the wrong audience", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		entityJit, _, _ := spURLs(slugs["jitOrg"])
		r := postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{Audience: entityJit, NameID: "member-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["member"]}}})), cookie, "")
		expectFailure(r, "sso_failed")
		if !strings.Contains(strings.Join(reasons(ids["org"]), ","), "audience mismatch") {
			t.Fatal(reasons(ids["org"]))
		}
	})

	t.Run("rejects an assertion signed by an untrusted key", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		r := postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "member-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["member"]}}, SigningKey: newTestIdp(t).key})), cookie, "")
		expectFailure(r, "sso_failed")
	})

	t.Run("rejects a replayed SP-initiated response", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		sr := idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "member-subject", InResponseTo: reqID, Attributes: map[string][]string{"email": {emails["member"]}}}))
		if postAcs(slugs["org"], sr, cookie, "").sessionCookie() == "" {
			t.Fatal("first post")
		}
		before := sessionCount(ids["member"])
		expectFailure(postAcs(slugs["org"], sr, cookie, ""), "sso_failed")
		if sessionCount(ids["member"]) != before {
			t.Fatal("replay created a session")
		}
	})

	t.Run("rejects a replayed assertion even when IdP-initiated sign-in is allowed", func(t *testing.T) {
		sr := idp.signedResponse(t, resp4(slugs["idpInitOrg"], testAssertion{NameID: "member-idp-init", Attributes: map[string][]string{"email": {emails["member"]}}}))
		first := postAcs(slugs["idpInitOrg"], sr, "", "")
		if first.sessionCookie() == "" || first.location() != e.Base+"/dashboard" {
			t.Fatalf("%s %v", first.location(), reasons(ids["idpInitOrg"]))
		}
		expectFailure(postAcs(slugs["idpInitOrg"], sr, "", ""), "sso_failed")
		if !contains(reasons(ids["idpInitOrg"]), "replayed_assertion") {
			t.Fatal(reasons(ids["idpInitOrg"]))
		}
	})

	hasExpiry := func(list []string, own string) bool {
		for _, r := range list {
			if r == own || strings.HasPrefix(r, "invalid_response: No valid subject confirmation found") {
				return true
			}
		}
		return false
	}

	t.Run("rejects an expired bearer assertion even with IdP-initiated sign-in allowed", func(t *testing.T) {
		before := sessionCount(ids["member"])
		seen := len(reasons(ids["idpInitOrg"]))
		hourAgo := time.Now().Add(-time.Hour)
		issued := hourAgo.Add(-time.Hour)
		expectFailure(postAcs(slugs["idpInitOrg"], idp.signedResponse(t, resp4(slugs["idpInitOrg"], testAssertion{NameID: "member-idp-init",
			Attributes: map[string][]string{"email": {emails["member"]}}, IssuedAt: &issued, BearerNotOnOrAfter: &hourAgo, ConditionsWithoutTimes: true})), "", ""), "sso_failed")
		after := reasons(ids["idpInitOrg"])
		if !hasExpiry(after[seen:], "assertion_too_old") {
			t.Fatal(after[seen:])
		}
		issued2, bearer2 := time.Now().Add(-3*time.Minute), time.Now().Add(-2*time.Minute)
		expectFailure(postAcs(slugs["idpInitOrg"], idp.signedResponse(t, resp4(slugs["idpInitOrg"], testAssertion{NameID: "member-idp-init",
			Attributes: map[string][]string{"email": {emails["member"]}}, IssuedAt: &issued2, BearerNotOnOrAfter: &bearer2, ConditionsWithoutTimes: true})), "", ""), "sso_failed")
		if sessionCount(ids["member"]) != before {
			t.Fatal("session created")
		}
		all := reasons(ids["idpInitOrg"])
		if !hasExpiry(all[len(after):], "bearer_expired") {
			t.Fatal(all[len(after):])
		}
	})

	t.Run("rejects an assertion whose bearer Recipient is another ACS", func(t *testing.T) {
		_, otherACS, _ := spURLs(slugs["org"])
		expectFailure(postAcs(slugs["idpInitOrg"], idp.signedResponse(t, resp4(slugs["idpInitOrg"], testAssertion{Recipient: otherACS, NameID: "member-idp-init",
			Attributes: map[string][]string{"email": {emails["member"]}}})), "", ""), "sso_failed")
		if !contains(reasons(ids["idpInitOrg"]), "recipient_mismatch") {
			t.Fatal(reasons(ids["idpInitOrg"]))
		}
	})

	t.Run("rejects an assertion issued more than five minutes ago", func(t *testing.T) {
		before := sessionCount(ids["member"])
		seen := len(reasons(ids["idpInitOrg"]))
		issued, noa := time.Now().Add(-10*time.Minute), time.Now().Add(10*time.Minute)
		expectFailure(postAcs(slugs["idpInitOrg"], idp.signedResponse(t, resp4(slugs["idpInitOrg"], testAssertion{NameID: "member-idp-init",
			Attributes: map[string][]string{"email": {emails["member"]}}, IssuedAt: &issued, NotOnOrAfter: &noa})), "", ""), "sso_failed")
		if sessionCount(ids["member"]) != before {
			t.Fatal("session created")
		}
		if all := reasons(ids["idpInitOrg"]); !hasExpiry(all[seen:], "assertion_too_old") {
			t.Fatal(all[seen:])
		}
	})

	t.Run("rejects a resubmitted assertion even after its tombstone has expired", func(t *testing.T) {
		assertionID := "_replay" + strings.ReplaceAll(ids["idpInitOrg"], "-", "")
		sr := idp.signedResponse(t, resp4(slugs["idpInitOrg"], testAssertion{NameID: "member-idp-init", Attributes: map[string][]string{"email": {emails["member"]}}, AssertionID: assertionID}))
		if postAcs(slugs["idpInitOrg"], sr, "", "").sessionCookie() == "" {
			t.Fatal(reasons(ids["idpInitOrg"]))
		}
		identifier := "saml-assertion:" + ids["idpInitOrg"] + ":" + assertionID
		e.exec(`update verification_tokens set expires_at = now() - interval '1 hour' where identifier = $1`, identifier)
		before := sessionCount(ids["member"])
		expectFailure(postAcs(slugs["idpInitOrg"], sr, "", ""), "sso_failed")
		if sessionCount(ids["member"]) != before {
			t.Fatal("session created")
		}
		if e.count(`select count(*)::int from verification_tokens where identifier = $1 and expires_at < now()`, identifier) != 1 ||
			e.count(`select count(*)::int from verification_tokens where identifier = $1`, identifier) != 1 {
			t.Fatal("tombstone must be kept")
		}
		n := 0
		for _, r := range reasons(ids["idpInitOrg"]) {
			if r == "replayed_assertion" {
				n++
			}
		}
		if n != 2 {
			t.Fatalf("replayed_assertion count %d", n)
		}
	})

	t.Run("rejects an unsolicited response (no InResponseTo) by default", func(t *testing.T) {
		expectFailure(postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "member-subject",
			Attributes: map[string][]string{"email": {emails["member"]}}})), "", ""), "sso_failed")
		if !regexp.MustCompile(`InResponseTo is missing`).MatchString(strings.Join(reasons(ids["org"]), ",")) {
			t.Fatal(reasons(ids["org"]))
		}
	})

	t.Run("rejects a response delivered to a browser that did not start the login", func(t *testing.T) {
		reqID, _, _, _ := startLogin(slugs["org"], "/dashboard")
		expectFailure(postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "member-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["member"]}}})), "", ""), "sso_failed")
		if !contains(reasons(ids["org"]), "request_not_bound_to_browser") {
			t.Fatal(reasons(ids["org"]))
		}
	})

	t.Run("rejects a user who belongs only to another organisation", func(t *testing.T) {
		before := sessionCount(ids["outsider"])
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		expectFailure(postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "outsider-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["outsider"]}}})), cookie, ""), "sso_failed")
		if sessionCount(ids["outsider"]) != before || !contains(reasons(ids["org"]), "not_a_member") {
			t.Fatal(reasons(ids["org"]))
		}
	})

	t.Run("rejects a NameID already linked to a different user", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		expectFailure(postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "member-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["linked"]}}})), cookie, ""), "sso_failed")
		if sessionCount(ids["linked"]) != 0 || !contains(reasons(ids["org"]), "subject_conflict") {
			t.Fatal(reasons(ids["org"]))
		}
	})

	t.Run("JIT creates a member with the mapped role, never owner", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["jitOrg"], "/dashboard")
		r := postAcs(slugs["jitOrg"], idp.signedResponse(t, resp4(slugs["jitOrg"], testAssertion{NameID: "newbie-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"mail": {emails["jitNew"]}, "groups": {"Owners", "Engineers", "Unmapped"}, "displayName": {"New Person"}}})), cookie, "")
		if r.Code != 302 || r.sessionCookie() == "" {
			t.Fatalf("%s %v", r.location(), reasons(ids["jitOrg"]))
		}
		var userID, name, role string
		var verifiedEmail bool
		if err := e.pool.QueryRow(e.ctx, `select id::text, name, email_verified, coalesce(role, '') from users where email = $1`, emails["jitNew"]).Scan(&userID, &name, &verifiedEmail, &role); err != nil {
			t.Fatal(err)
		}
		if !verifiedEmail || name != "New Person" || role != "user" {
			t.Fatal(name, verifiedEmail, role)
		}
		var mrole string
		_ = e.pool.QueryRow(e.ctx, `select role from organisation_members where organisation_id = $1 and user_id = $2`, ids["jitOrg"], userID).Scan(&mrole)
		if mrole != "consultant" {
			t.Fatal(mrole)
		}
	})

	t.Run("JIT adds a membership for an existing verified user with read_only by default", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["jitOrg"], "/dashboard")
		r := postAcs(slugs["jitOrg"], idp.signedResponse(t, resp4(slugs["jitOrg"], testAssertion{NameID: "existing-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"mail": {emails["existing"]}}})), cookie, "")
		if r.sessionCookie() == "" {
			t.Fatal(reasons(ids["jitOrg"]))
		}
		var mrole string
		_ = e.pool.QueryRow(e.ctx, `select role from organisation_members where organisation_id = $1 and user_id = $2`, ids["jitOrg"], ids["existing"]).Scan(&mrole)
		if mrole != "read_only" {
			t.Fatal(mrole)
		}
	})

	t.Run("JIT is denied for an email on an unverified domain", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["jitOrg"], "/dashboard")
		expectFailure(postAcs(slugs["jitOrg"], idp.signedResponse(t, resp4(slugs["jitOrg"], testAssertion{NameID: "unverified-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"mail": {emails["unverified"]}}})), cookie, ""), "sso_failed")
		if e.count(`select count(*)::int from users where email = $1`, emails["unverified"]) != 0 || !contains(reasons(ids["jitOrg"]), "domain_not_verified") {
			t.Fatal(reasons(ids["jitOrg"]))
		}
	})

	t.Run("blocks a TOTP-enrolled user unless the organisation trusts IdP MFA", func(t *testing.T) {
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		blocked := postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "totp-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["totp"]}}})), cookie, "")
		expectFailure(blocked, "two_factor_required")
		loc, _ := url.Parse(blocked.location())
		if loc.Query().Get("method") != "sso" || sessionCount(ids["totp"]) != 0 {
			t.Fatal(blocked.location())
		}
		reqID, cookie, _, _ = startLogin(slugs["mfaOrg"], "/dashboard")
		allowed := postAcs(slugs["mfaOrg"], idp.signedResponse(t, resp4(slugs["mfaOrg"], testAssertion{NameID: "totp-subject-mfa", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["totp"]}}})), cookie, "")
		if allowed.sessionCookie() == "" || sessionCount(ids["totp"]) != 1 {
			t.Fatal(allowed.location(), reasons(ids["mfaOrg"]))
		}
	})

	t.Run("refuses SAML for a user who owns any organisation", func(t *testing.T) {
		e.exec(`update organisation_members set role = 'organisation_owner' where organisation_id = $1 and user_id = $2`, ids["otherOrg"], ids["outsider"])
		e.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, ids["org"], ids["outsider"])
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		expectFailure(postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "outsider-owner-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["outsider"]}}})), cookie, ""), "sso_failed")
		if sessionCount(ids["outsider"]) != 0 || !contains(reasons(ids["org"]), "protected_role") {
			t.Fatal(reasons(ids["org"]))
		}
	})

	t.Run("does not sign in a member whose sessions are revoked into the future", func(t *testing.T) {
		e.exec(`update organisation_members set sessions_revoked_at = now() + interval '1 minute' where organisation_id = $1 and user_id = $2`, ids["org"], ids["linked"])
		reqID, cookie, _, _ := startLogin(slugs["org"], "/dashboard")
		expectFailure(postAcs(slugs["org"], idp.signedResponse(t, resp4(slugs["org"], testAssertion{NameID: "linked-subject", InResponseTo: reqID,
			Attributes: map[string][]string{"email": {emails["linked"]}}})), cookie, ""), "sso_failed")
		if !contains(reasons(ids["org"]), "membership_revoked") {
			t.Fatal(reasons(ids["org"]))
		}
	})

	t.Run("discovery returns the same shape for known and unknown domains", func(t *testing.T) {
		discover := func(email string) resp {
			return e.do("POST", e.Base+"/api/auth/sso/discover", `{"email":"`+email+`","callbackURL":"/findings"}`,
				map[string]string{"Content-Type": "application/json", "Origin": e.Base, "X-Forwarded-For": "10.9.8.7"})
		}
		known, unknown := discover(emails["member"]), discover("someone@unknown.test.invalid")
		if known.Code != 200 || unknown.Code != 200 {
			t.Fatal(known.Code, unknown.Code, known.Body.String())
		}
		var k, u struct{ URL string }
		_ = json.Unmarshal(known.Body.Bytes(), &k)
		_ = json.Unmarshal(unknown.Body.Bytes(), &u)
		if len(k.URL) != len(u.URL) || strings.Contains(k.URL, slugs["org"]) {
			t.Fatal(k.URL, u.URL)
		}
		toIdp := e.do("GET", k.URL, "", nil)
		if toIdp.Code != 302 || !strings.Contains(toIdp.location(), idp.EntryPoint) {
			t.Fatal(toIdp.Code, toIdp.location())
		}
		toSignIn := e.do("GET", u.URL, "", nil)
		loc, _ := url.Parse(toSignIn.location())
		if loc.Query().Get("error") != "sso_failed" {
			t.Fatal(toSignIn.location())
		}
	})

	t.Run("unknown organisation slugs fail the same way as unconfigured ones", func(t *testing.T) {
		for _, p := range []string{"/api/auth/sso/saml/no-such-org-" + ids["org"] + "/login", "/api/auth/sso/saml/saml-other-" + ids["otherOrg"] + "/login"} {
			r := e.do("GET", e.Base+p, "", nil)
			if r.Code != 302 || r.location() != e.Base+"/sign-in?error=sso_failed" {
				t.Fatal(p, r.Code, r.location())
			}
		}
	})
}

// Port of src/lib/auth/saml-plugin.integration.test.ts (production origin
// checks are on: NODE_ENV=production in the harness).
func TestSAMLOriginCheckExemption(t *testing.T) {
	e := newTestEnv(t, nil)
	crossSite := map[string]string{"Cookie": "better-auth.session_token=stale", "Origin": "https://idp.test.invalid", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"}
	t.Run("lets a cross-site IdP POST with cookies reach the ACS", func(t *testing.T) {
		h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		for k, v := range crossSite {
			h[k] = v
		}
		r := e.do("POST", e.Base+"/api/auth/sso/saml/no-such-org/acs", form(map[string]string{"SAMLResponse": "x"}), h)
		if r.Code != 302 || r.location() != e.Base+"/sign-in?error=sso_failed" {
			t.Fatal(r.Code, r.location(), r.Body.String())
		}
	})
	t.Run("still origin-checks the other SSO endpoints", func(t *testing.T) {
		h := map[string]string{"Content-Type": "application/json"}
		for k, v := range crossSite {
			h[k] = v
		}
		r := e.do("POST", e.Base+"/api/auth/sso/discover", `{"email":"a@example.com"}`, h)
		if r.Code != 403 {
			t.Fatal(r.Code, r.Body.String())
		}
		if !strings.Contains(r.Body.String(), `"code":"INVALID_ORIGIN"`) {
			t.Fatal(r.Body.String())
		}
	})
	t.Run("retired shared ACS answers 410", func(t *testing.T) {
		for _, m := range []string{"GET", "POST"} {
			r := e.do(m, e.Base+"/api/auth/saml/acs", "", nil)
			if r.Code != 410 || r.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.HasPrefix(r.Body.String(), "This SAML endpoint has moved.") {
				t.Fatal(m, r.Code, r.Body.String())
			}
		}
	})
	t.Run("metadata for an invalid slug is a plain 404", func(t *testing.T) {
		r := e.do("GET", e.Base+"/api/auth/sso/saml/Not_Valid/metadata", "", nil)
		if r.Code != 404 || r.Body.String() != "Not found" {
			t.Fatal(r.Code, r.Body.String())
		}
	})
}

func TestSoftDeletedOrgOwnerDoesNotBlockSAMLProtectedRole(t *testing.T) {
	e := newTestEnv(t, nil)
	delOrg := uuid.NewString()
	activeOrg := uuid.NewString()
	userID := uuid.NewString()
	e.exec(`insert into organisations (id, slug, name, deleted_at) values ($1, $2, 'Deleted Owner Org', now()), ($3, $4, 'Active SAML Org', null)`,
		delOrg, "del-org-"+delOrg, activeOrg, "act-org-"+activeOrg)
	e.exec(`insert into users (id, email, name, email_verified) values ($1, $2, 'SAML User', true)`,
		userID, "saml-del-owner-"+userID+"@test.invalid")
	e.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner'), ($3, $2, 'consultant')`,
		delOrg, userID, activeOrg)
	t.Cleanup(func() {
		e.exec(`delete from organisation_members where user_id = $1`, userID)
		e.exec(`delete from users where id = $1`, userID)
		e.exec(`delete from organisations where id in ($1, $2)`, delOrg, activeOrg)
	})

	svc := &SAMLService{DB: e.DB}
	protected, err := svc.holdsProtectedRole(e.ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if protected {
		t.Fatal("owner membership in soft-deleted organisation must not trigger holdsProtectedRole")
	}

	// Restoring the organisation makes holdsProtectedRole return true again.
	e.exec(`update organisations set deleted_at = null where id = $1`, delOrg)
	protected, err = svc.holdsProtectedRole(e.ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if !protected {
		t.Fatal("active organisation_owner membership must trigger holdsProtectedRole")
	}
}

type raceSAMLAdapter struct {
	createUser  func(ctx context.Context, email, name string) (string, error)
	linkAccount func(ctx context.Context, userID, providerID, accountID string) error
}

func (a raceSAMLAdapter) CreateUser(ctx context.Context, email, name string) (string, error) {
	return a.createUser(ctx, email, name)
}

func (a raceSAMLAdapter) LinkAccount(ctx context.Context, userID, providerID, accountID string) error {
	if a.linkAccount != nil {
		return a.linkAccount(ctx, userID, providerID, accountID)
	}
	return nil
}

func TestResolveSAMLSignInJITConflictChecksRevocationAndProtectedRole(t *testing.T) {
	e := newTestEnv(t, nil)
	orgID := uuid.NewString()
	domain := "jit-conflict-" + orgID + ".test.invalid"
	now := time.Now().UTC().Truncate(time.Second)
	e.exec(`insert into organisations (id, slug, name) values ($1, $2, 'JIT Conflict Org')`, orgID, "jit-conflict-"+orgID)
	var createdUsers []string
	t.Cleanup(func() {
		e.cleanup([]string{orgID}, createdUsers)
	})

	verifiedAt := now.Format(time.RFC3339Nano)
	org := &SAMLOrganisation{
		ID:   orgID,
		Slug: "jit-conflict-" + orgID,
		SecurityPolicy: SecurityPolicy{
			ScimDomains: []ScimDomain{{Domain: domain, Token: "tok", VerifiedAt: &verifiedAt}},
		},
	}
	sso := &SSOPolicy{Protocol: "saml", JITProvisioning: true}
	svc := &SAMLService{DB: e.DB, Now: func() time.Time { return now }}

	// Case 1: concurrent insert creates a membership with sessions_revoked_at >= now.
	revokedUser := uuid.NewString()
	createdUsers = append(createdUsers, revokedUser)
	revokedAdapter := raceSAMLAdapter{
		createUser: func(_ context.Context, email, name string) (string, error) {
			e.exec(`insert into users (id, email, name, email_verified) values ($1, $2, $3, true)`, revokedUser, email, name)
			e.exec(`insert into organisation_members (organisation_id, user_id, role, sessions_revoked_at) values ($1, $2, 'read_only', $3)`,
				orgID, revokedUser, now.Add(time.Minute))
			return revokedUser, nil
		},
	}
	res, err := svc.ResolveSAMLSignIn(e.ctx, org, sso, SAMLIdentity{NameID: "revoked-sub", Email: "revoked@" + domain}, revokedAdapter, SAMLRequestMeta{})
	if err != nil {
		t.Fatalf("revoked conflict err = %v", err)
	}
	if res.OK || res.Reason != "membership_revoked" {
		t.Fatalf("revoked conflict = %+v, want Reason=membership_revoked", res)
	}

	// Case 2: concurrent insert creates a protected organisation_owner membership.
	ownerUser := uuid.NewString()
	createdUsers = append(createdUsers, ownerUser)
	ownerAdapter := raceSAMLAdapter{
		createUser: func(_ context.Context, email, name string) (string, error) {
			e.exec(`insert into users (id, email, name, email_verified) values ($1, $2, $3, true)`, ownerUser, email, name)
			e.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner')`,
				orgID, ownerUser)
			return ownerUser, nil
		},
	}
	res, err = svc.ResolveSAMLSignIn(e.ctx, org, sso, SAMLIdentity{NameID: "owner-sub", Email: "owner@" + domain}, ownerAdapter, SAMLRequestMeta{})
	if err != nil {
		t.Fatalf("protected role conflict err = %v", err)
	}
	if res.OK || res.Reason != "protected_role" {
		t.Fatalf("protected role conflict = %+v, want Reason=protected_role", res)
	}
}
