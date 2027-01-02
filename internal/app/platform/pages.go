package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Page-data endpoints for /, /team, /settings and /account/preferences, and
// the time-zone action (src/server/actions/preferences.ts).

// landing mirrors the SIGN_UP_MODE read in src/app/page.tsx (public).
func (h *handler) landing(w http.ResponseWriter, r *http.Request) {
	mode := strings.ToLower(strings.TrimSpace(h.d.Config.GetDefault("SIGN_UP_MODE", "open")))
	if mode == "" {
		mode = "open"
	}
	if mode != "open" && mode != "invite" && mode != "closed" {
		httpx.WriteError(w, r, apperr.Domain("SIGN_UP_MODE must be open, invite or closed"))
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		SignUpOpen bool `json:"signUpOpen"`
	}{mode == "open"})
}

type teamMember struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Email    string   `json:"email"`
	Role     string   `json:"role"`
	JoinedAt *db.Time `json:"joinedAt"`
}

// team mirrors src/app/(app)/team/page.tsx (requireInternalOrganisationContext).
func (h *handler) team(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	// organisation_members/users: no RLS (system path).
	rows, err := h.d.DB.System().Query(r.Context(), `select u.id, u.name, u.email, m.role::text, m.joined_at
from organisation_members m inner join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
  and u.disabled_at is null
  and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by u.name asc, u.id asc`, actor.OrganisationID)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	defer rows.Close()
	members := []teamMember{}
	for rows.Next() {
		var m teamMember
		var joined *time.Time
		if err := rows.Scan(&m.ID, &m.Name, &m.Email, &m.Role, &joined); err != nil {
			httpx.WriteError(w, r, err)
			return
		}
		if joined != nil {
			m.JoinedAt = &db.Time{Time: *joined}
		}
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Members        []teamMember `json:"members"`
		CanManageUsers bool         `json:"canManageUsers"`
	}{members, authz.HasPermission(authz.Role(actor.Role), authz.UserManage)})
}

type legalHoldView struct {
	ID         string `json:"id"`
	EvidenceID string `json:"evidenceId"`
	Reason     string `json:"reason"`
	Filename   string `json:"filename"`
}

type jiraDefaults struct {
	Configured        bool    `json:"configured"`
	DefaultEnabled    *bool   `json:"defaultEnabled,omitempty"`
	DefaultBaseURL    *string `json:"defaultBaseUrl,omitempty"`
	DefaultEmail      *string `json:"defaultEmail,omitempty"`
	DefaultProjectKey *string `json:"defaultProjectKey,omitempty"`
	DefaultIssueType  *string `json:"defaultIssueType,omitempty"`
}

type scimDomainView struct {
	Domain   string `json:"domain"`
	Verified bool   `json:"verified"`
	TxtName  string `json:"txtName"`
	TxtValue string `json:"txtValue"`
}

type samlURLs struct {
	EntityID    string `json:"entityId"`
	ACSURL      string `json:"acsUrl"`
	MetadataURL string `json:"metadataUrl"`
	LoginURL    string `json:"loginUrl"`
}

type ssoView struct {
	Protocol           *string `json:"protocol"`
	Issuer             *string `json:"issuer"`
	ClientID           *string `json:"clientId"`
	EntryPoint         *string `json:"entryPoint"`
	HasCertificate     bool    `json:"hasCertificate"`
	ScimGroupRolesJSON *string `json:"scimGroupRolesJson"`
	GroupRolesJSON     *string `json:"groupRolesJson"`
	EmailAttribute     *string `json:"emailAttribute"`
	GroupsAttribute    *string `json:"groupsAttribute"`
	JITProvisioning    bool    `json:"jitProvisioning"`
	AllowIDPInitiated  bool    `json:"allowIdpInitiated"`
	IDPEnforcesMFA     bool    `json:"idpEnforcesMfa"`
	// IDPMFANeedsSaving: the option was stored by an earlier version, where it
	// did nothing for OIDC. It has no effect until somebody saves it again.
	IDPMFANeedsSaving bool `json:"idpMfaNeedsSaving"`
}

type sessionPolicyView struct {
	IdleSeconds            int    `json:"idleSeconds"`
	AbsoluteSeconds        int    `json:"absoluteSeconds"`
	Source                 string `json:"source"`
	EnvOverride            bool   `json:"envOverride"`
	DefaultIdleSeconds     int    `json:"defaultIdleSeconds"`
	DefaultAbsoluteSeconds int    `json:"defaultAbsoluteSeconds"`
	CanAdoptDefaults       bool   `json:"canAdoptDefaults"`
}

type settingsData struct {
	OrganisationName      string               `json:"organisationName"`
	OrganisationUpdatedAt *db.Time             `json:"organisationUpdatedAt,omitempty"`
	UserID                string               `json:"userId"`
	GrantableRoles        []string             `json:"grantableRoles"`
	Members               []orgUser            `json:"members"`
	PendingInvitations    []pendingInvitation  `json:"pendingInvitations"`
	RetentionPreview      []retentionCandidate `json:"retentionPreview"`
	RetentionBytes        int64                `json:"retentionBytes"`
	// RetentionBytesLabel is bytes.toLocaleString() (en-US grouping).
	RetentionBytesLabel string            `json:"retentionBytesLabel"`
	ActiveHolds         []legalHoldView   `json:"activeHolds"`
	DataRegion          string            `json:"dataRegion"`
	MFAMode             *string           `json:"mfaMode"`
	MFAGracePeriodDays  *int              `json:"mfaGracePeriodDays"`
	SessionPolicy       sessionPolicyView `json:"sessionPolicy"`
	Jira                jiraDefaults      `json:"jira"`
	ScimDomains         []scimDomainView  `json:"scimDomains"`
	SAML                samlURLs          `json:"saml"`
	SSO                 ssoView           `json:"sso"`
}

// deploymentAuthBaseURL mirrors deploymentAuthBaseURL (saml-config.ts).
func deploymentAuthBaseURL(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		value = "http://localhost:3000"
	}
	u, err := url.Parse(value)
	if err != nil {
		return strings.TrimRight(value, "/") + "/api/auth"
	}
	if u.Path != "/" && u.Path != "" {
		return strings.TrimRight(value, "/")
	}
	return u.Scheme + "://" + u.Host + "/api/auth"
}

// samlServiceProviderURLs mirrors samlServiceProviderUrls (saml-paths.ts).
func samlServiceProviderURLs(authBaseURL, slug string) samlURLs {
	base := strings.TrimRight(authBaseURL, "/") + "/sso/saml/" + encodeURIComponent(slug)
	return samlURLs{EntityID: base + "/metadata", MetadataURL: base + "/metadata", ACSURL: base + "/acs", LoginURL: base + "/login"}
}

func encodeURIComponent(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// groupDigits mirrors Number.prototype.toLocaleString() in en-US.
func groupDigits(n int64) string {
	s := strings.TrimPrefix(itoa(n), "-")
	var out []string
	for len(s) > 3 {
		out = append([]string{s[len(s)-3:]}, out...)
		s = s[:len(s)-3]
	}
	out = append([]string{s}, out...)
	if n < 0 {
		return "-" + strings.Join(out, ",")
	}
	return strings.Join(out, ",")
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func jsonUnmarshal(raw []byte, v any) error { return json.Unmarshal(raw, v) }

// prettyJSON mirrors JSON.stringify(value, null, 2).
func prettyJSON(raw []byte) string {
	var b bytes.Buffer
	if err := json.Indent(&b, raw, "", "  "); err != nil {
		return string(raw)
	}
	return b.String()
}

func (h *handler) settings(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.UserManage, "")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	data := settingsData{OrganisationName: actor.OrganisationName, UserID: actor.UserID, ScimDomains: []scimDomainView{}, ActiveHolds: []legalHoldView{}}
	for _, role := range authz.GrantableRoles(authz.Role(actor.Role)) {
		data.GrantableRoles = append(data.GrantableRoles, string(role))
	}
	if data.GrantableRoles == nil {
		data.GrantableRoles = []string{}
	}
	var policyRaw []byte
	var connection *struct {
		encrypted string
		enabled   bool
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var err error
		if data.Members, err = h.ListOrganisationUsers(ctx, actor.OrganisationID); err != nil {
			return err
		}
		if data.PendingInvitations, err = h.ListPendingInvitations(ctx, actor.OrganisationID, actor.TimeZone); err != nil {
			return err
		}
		if data.RetentionPreview, err = h.PreviewRetention(ctx, actor.OrganisationID, time.Now(), actor.TimeZone); err != nil {
			return err
		}
		q := h.d.DB.Q(ctx)
		rows, err := q.Query(ctx, `select h.id, h.evidence_id, h.reason, e.original_filename
from evidence_legal_holds h inner join evidence e on e.id = h.evidence_id and e.organisation_id = h.organisation_id
where h.organisation_id = $1 and h.released_at is null
order by h.created_at desc, h.id desc`, actor.OrganisationID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v legalHoldView
			if err := rows.Scan(&v.ID, &v.EvidenceID, &v.Reason, &v.Filename); err != nil {
				rows.Close()
				return err
			}
			data.ActiveHolds = append(data.ActiveHolds, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var region *string
		var orgUpdatedAt time.Time
		err = q.QueryRow(ctx, `select data_region, security_policy, updated_at from organisations where id = $1 and deleted_at is null limit 1`, actor.OrganisationID).Scan(&region, &policyRaw, &orgUpdatedAt)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if err == nil && !orgUpdatedAt.IsZero() {
			t := db.Time{Time: orgUpdatedAt}
			data.OrganisationUpdatedAt = &t
		}
		data.DataRegion = "ap-southeast-2"
		if region != nil {
			data.DataRegion = *region
		}
		var c struct {
			encrypted string
			enabled   bool
		}
		err = q.QueryRow(ctx, `select configuration_encrypted, enabled from integration_connections
where organisation_id = $1 and provider = 'jira' limit 1`, actor.OrganisationID).Scan(&c.encrypted, &c.enabled)
		if err == nil {
			connection = &c
		} else if !db.IsNoRows(err) {
			return err
		}
		return nil
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	for _, c := range data.RetentionPreview {
		data.RetentionBytes += c.SizeBytes
	}
	data.RetentionBytesLabel = groupDigits(data.RetentionBytes)

	policy := parseOrdered(policyRaw)
	if v := policy.GetString("mfaMode"); v != "" {
		data.MFAMode = &v
	}
	if raw, ok := policy.GetRaw("mfaGracePeriodDays"); ok {
		var n float64
		if err := jsonUnmarshal(raw, &n); err == nil && n >= 0 && n <= 3650 {
			i := int(n)
			data.MFAGracePeriodDays = &i
		}
	}
	for _, d := range scimDomains(policy) {
		_, verified := d.GetRaw("verifiedAt")
		raw, _ := d.GetRaw("verifiedAt")
		if string(raw) == "null" || string(raw) == `""` {
			verified = false
		}
		domain := d.GetString("domain")
		data.ScimDomains = append(data.ScimDomains, scimDomainView{
			Domain: domain, Verified: verified,
			TxtName: scimTxtPrefix + "." + domain, TxtValue: scimTxtValuePrefix + d.GetString("token"),
		})
	}
	data.SAML = samlServiceProviderURLs(deploymentAuthBaseURL(h.d.Config.AuthURL), actor.OrganisationSlug)
	sso := orderedObject{}
	if raw, ok := policy.GetRaw("sso"); ok {
		sso = parseOrdered(raw)
	}
	str := func(o orderedObject, key string) *string {
		if v := o.GetString(key); v != "" {
			return &v
		}
		return nil
	}
	pretty := func(raw []byte, ok bool) *string {
		if !ok || len(raw) == 0 || string(raw) == "null" {
			return nil
		}
		s := prettyJSON(raw)
		return &s
	}
	isTrue := func(key string) bool { raw, ok := sso.GetRaw(key); return ok && string(raw) == "true" }
	scimRaw, scimOK := policy.GetRaw("scimGroupRoles")
	groupsRaw, groupsOK := sso.GetRaw("groupRoles")
	data.SSO = ssoView{
		Protocol: str(sso, "protocol"), Issuer: str(sso, "issuer"), ClientID: str(sso, "clientId"),
		EntryPoint: str(sso, "entryPoint"), HasCertificate: sso.GetString("certificate") != "",
		ScimGroupRolesJSON: pretty(scimRaw, scimOK), GroupRolesJSON: pretty(groupsRaw, groupsOK),
		EmailAttribute: str(sso, "emailAttribute"), GroupsAttribute: str(sso, "groupsAttribute"),
		JITProvisioning: isTrue("jitProvisioning"), AllowIDPInitiated: isTrue("allowIdpInitiated"), IDPEnforcesMFA: isTrue("idpEnforcesMfa"),
		IDPMFANeedsSaving: sso.GetString("protocol") == "oidc" && isTrue("idpEnforcesMfa") && !isTrue(authz.OIDCMFAConfirmedKey),
	}

	// loadJiraFormDefaults: the API token is never sent to the client.
	if connection != nil {
		enabled := connection.enabled
		data.Jira = jiraDefaults{Configured: true, DefaultEnabled: &enabled}
		if plain, err := h.decryptIntegrationSecret(connection.encrypted); err == nil {
			config := parseOrdered([]byte(plain))
			data.Jira.DefaultBaseURL = str(config, "baseUrl")
			data.Jira.DefaultEmail = str(config, "email")
			data.Jira.DefaultProjectKey = str(config, "projectKey")
			data.Jira.DefaultIssueType = str(config, "issueType")
		}
	}
	limits := h.d.Sessions.Limits()
	envOverride := h.d.Sessions.HasEnvOverride()
	canAdopt := actor.ImpersonatedBy == "" && !envOverride && limits.Source == session.SourceLegacy && h.canManageInstallationSessionLimits(r.Context(), actor)
	data.SessionPolicy = sessionPolicyView{
		IdleSeconds:            limits.IdleSeconds,
		AbsoluteSeconds:        limits.AbsoluteSeconds,
		Source:                 limits.Source,
		EnvOverride:            envOverride,
		DefaultIdleSeconds:     int(session.DefaultIdleTimeout / time.Second),
		DefaultAbsoluteSeconds: int(session.DefaultAbsoluteTTL / time.Second),
		CanAdoptDefaults:       canAdopt,
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, data)
}

type preferencesData struct {
	TimeZone       string   `json:"timeZone"`
	TimeZones      []string `json:"timeZones"`
	CurrentDisplay string   `json:"currentDisplay"`
	IsClient       bool     `json:"isClient"`
}

// preferences mirrors src/app/account/preferences/page.tsx
// (requireOrganisationContext; client roles get the portal shell).
func (h *handler) preferences(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	now := time.Now()
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, preferencesData{
		TimeZone: actor.TimeZone, TimeZones: ListSupportedTimeZones(),
		CurrentDisplay: FormatDateTime(&now, actor.TimeZone), IsClient: actor.IsClient(),
	})
}

// updateTimeZone mirrors updateTimeZoneAction (useActionState state).
func (h *handler) updateTimeZone(w http.ResponseWriter, r *http.Request) {
	// Outside the try in TS: a signed-out request is not a save error.
	actor, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	state := func() stateResult {
		const fallback = "Could not save time zone"
		f, err := readForm(r)
		if err != nil {
			return stateResult{Error: userFacing(err, fallback)}
		}
		tz, ok := f.get("timeZone")
		if !ok {
			return stateResult{Error: "Invalid input: expected string, received null"}
		}
		if !IsSupportedTimeZone(tz) {
			return stateResult{Error: "Select a supported IANA time zone"}
		}
		if tz != actor.TimeZone {
			// users + audit_events: no RLS; owner transaction like db.transaction().
			err := h.d.DB.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
				if _, err := h.d.DB.Q(ctx).Exec(ctx, `update users set time_zone = $2, updated_at = now() where id = $1`, actor.UserID, tz); err != nil {
					return err
				}
				return h.auditDirect(ctx, audit.Event{
					OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
					Action: "user.time_zone.updated", TargetType: "user", TargetID: actor.UserID,
					PreviousValues: map[string]any{"timeZone": actor.TimeZone}, NewValues: map[string]any{"timeZone": tz},
				})
			})
			if err != nil {
				return stateResult{Error: userFacing(err, fallback)}
			}
		}
		return stateResult{Message: "Time zone saved: " + tz}
	}()
	writeOK(w, state)
}
