package authcore_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// A page opened by one account must not save as whoever has since signed in.
func TestChangesFromAPageOpenedBySomeoneElseAreRefused(t *testing.T) {
	h := newHarness(t, nil)
	org := h.createOrg("Page identity org")
	email := unique("second")
	first, second := h.createUser(unique("first"), pw, true, false), h.createUser(email, pw, true, false)
	h.addMember(org, first, "consultant")
	h.addMember(org, second, "consultant")
	c := h.signIn(email, pw, ip(221))
	// Any change will do: a made-up invitation is refused either way, unless
	// the page's identity is refused first.
	accept := func(headers map[string]string) (int, string) {
		r := c.do("POST", "/api/app/authcore/invite/"+uuid.NewString()+uuid.NewString()+"/accept", map[string]any{}, headers)
		return r.status, r.raw
	}
	for name, headers := range map[string]map[string]string{
		"no headers":   nil,
		"same account": {"X-DingoDocs-User": second, "X-DingoDocs-Organisation": org},
	} {
		if status, raw := accept(headers); status != 422 {
			t.Fatal(name, status, raw)
		}
	}
	for name, headers := range map[string]map[string]string{
		"another account":      {"X-DingoDocs-User": first, "X-DingoDocs-Organisation": org},
		"another organisation": {"X-DingoDocs-User": second, "X-DingoDocs-Organisation": uuid.NewString()},
	} {
		if status, raw := accept(headers); status != 409 || !strings.Contains(raw, "account_changed") {
			t.Fatal(name, status, raw)
		}
	}
	// Reading is never refused.
	if r := c.do("GET", "/api/app/session", nil, map[string]string{"X-DingoDocs-User": first}); r.status != 200 {
		t.Fatal(r.status, r.raw)
	}
}
