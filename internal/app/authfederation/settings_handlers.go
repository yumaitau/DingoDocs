package authfederation

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

// JSON endpoints replacing the federation parts of the settings page and
// src/server/actions/security.ts (createScimTokenAction, add/verify/remove
// ScimDomainAction) plus the provider list the sign-in page renders.
// The settings page itself is platform's; it calls these endpoints.

// settingsState mirrors SettingsSecretState ({ error?, secret?, message? }).
type settingsState struct {
	Error   string `json:"error,omitempty"`
	Secret  string `json:"secret,omitempty"`
	Message string `json:"message,omitempty"`
}

func writeState(w http.ResponseWriter, s settingsState) {
	httpx.WriteJSON(w, 200, struct {
		OK   bool          `json:"ok"`
		Data settingsState `json:"data"`
	}{true, s})
}

// userFacing mirrors userFacingError(error, fallback).
func userFacing(err error, fallback string) string {
	var de *ScimDomainError
	if errors.As(err, &de) {
		return de.Message
	}
	if e, ok := apperr.As(err); ok && e.Code == "validation_error" {
		if issues, ok := e.Details.([]apperr.Issue); ok && len(issues) > 0 {
			return issues[0].Message
		}
		return fallback
	}
	if httpx.IsDatabaseError(err) || err == nil || err.Error() == "" {
		return fallback
	}
	return err.Error()
}

// providers mirrors publicAuthProviders() for the sign-in page.
func (h *handler) publicProviders(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, h.providerConfig.Public)
}

type scimDomainView struct {
	Domain   string `json:"domain"`
	Verified bool   `json:"verified"`
	TxtName  string `json:"txtName"`
	TxtValue string `json:"txtValue"`
}

type federationSettings struct {
	ScimDomains        []scimDomainView `json:"scimDomains"`
	ServiceProviderURL SPURLs           `json:"samlServiceProvider"`
}

// settings returns what the settings page rendered for SCIM and SAML
// (requirePermission("user:manage"), like the page).
func (h *handler) settings(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.auth.RequirePermission(w, r, authz.UserManage, "")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	domains, err := h.domains.ListScimDomains(r.Context(), actor.OrganisationID)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	views := []scimDomainView{}
	for _, d := range domains {
		views = append(views, scimDomainView{Domain: d.Domain, Verified: d.VerifiedAt != nil && *d.VerifiedAt != "", TxtName: ScimDomainTxtName(d.Domain), TxtValue: ScimDomainTxtValue(d.Token)})
	}
	httpx.WriteJSON(w, 200, federationSettings{ScimDomains: views, ServiceProviderURL: SAMLServiceProviderURLs(DeploymentAuthBaseURL(h.cfgAuthURL), actor.OrganisationSlug)})
}

func (h *handler) requireConfigure(w http.ResponseWriter, r *http.Request) (authz.Actor, bool) {
	actor, _, err := h.auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		if e, ok := apperr.As(err); ok && (e.Status == 401 || e.Code == "mfa_required") {
			httpx.WriteError(w, r, err)
			return actor, false
		}
		// The TS actions caught everything into { error }.
		writeState(w, settingsState{Error: userFacing(err, "")})
		return actor, false
	}
	return actor, true
}

func (h *handler) createScimToken(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requireConfigure(w, r)
	if !ok {
		return
	}
	var token string
	err := h.db.Tx(r.Context(), func(ctx context.Context) error {
		var err error
		_, token, _, err = h.scim.CreateScimToken(ctx, actor.OrganisationID, actor.UserID)
		return err
	})
	if err != nil {
		writeState(w, settingsState{Error: userFacing(err, "Could not create SCIM token")})
		return
	}
	writeState(w, settingsState{Secret: token, Message: "Copy this SCIM bearer token now. It cannot be shown again."})
}

// domainInput mirrors z.string().trim().min(1, "Enter a domain").max(253).
func domainInput(r *http.Request) (string, error) {
	var body map[string]any
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		return "", err
	}
	raw, ok := body["domain"].(string)
	if !ok {
		return "", apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected string, received null"})
	}
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", apperr.Validation(apperr.Issue{Code: "too_small", Path: []any{}, Message: "Enter a domain"})
	}
	if utf8.RuneCountInString(v) > 253 {
		return "", apperr.Validation(apperr.Issue{Code: "too_big", Path: []any{}, Message: "Too big: expected string to have <=253 characters"})
	}
	return v, nil
}

func (h *handler) addScimDomain(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requireConfigure(w, r)
	if !ok {
		return
	}
	domain, err := domainInput(r)
	if err != nil {
		writeState(w, settingsState{Error: userFacing(err, "Could not add SCIM domain")})
		return
	}
	entry, err := h.domains.AddScimDomain(r.Context(), DomainActor{actor.OrganisationID, actor.UserID}, domain)
	if err != nil {
		writeState(w, settingsState{Error: userFacing(err, "Could not add SCIM domain")})
		return
	}
	writeState(w, settingsState{Message: "Create a TXT record " + ScimDomainTxtName(entry.Domain) + " with value " + ScimDomainTxtValue(entry.Token) + ", then select Verify."})
}

func (h *handler) verifyScimDomain(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requireConfigure(w, r)
	if !ok {
		return
	}
	domain, err := domainInput(r)
	if err != nil {
		writeState(w, settingsState{Error: userFacing(err, "Could not verify SCIM domain")})
		return
	}
	entry, err := h.domains.VerifyScimDomain(r.Context(), DomainActor{actor.OrganisationID, actor.UserID}, domain)
	if err != nil {
		writeState(w, settingsState{Error: userFacing(err, "Could not verify SCIM domain")})
		return
	}
	writeState(w, settingsState{Message: entry.Domain + " is verified for SCIM provisioning."})
}

func (h *handler) removeScimDomain(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requireConfigure(w, r)
	if !ok {
		return
	}
	domain, err := domainInput(r)
	if err != nil {
		writeState(w, settingsState{Error: userFacing(err, "Could not remove SCIM domain")})
		return
	}
	if err := h.domains.RemoveScimDomain(r.Context(), DomainActor{actor.OrganisationID, actor.UserID}, domain); err != nil {
		writeState(w, settingsState{Error: userFacing(err, "Could not remove SCIM domain")})
		return
	}
	writeState(w, settingsState{Message: "SCIM domain removed."})
}
