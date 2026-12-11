# Parity inventory: auth-federation

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/authfederation`
- Web: `web/src/routes/authfederation.tsx, web/src/domains/authfederation/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/auth/saml/acs` | `src/app/api/auth/saml/acs/route.ts` |
| GET, PATCH | `/api/scim/v2/Groups` | `src/app/api/scim/v2/Groups/route.ts` |
| GET, PATCH, DELETE | `/api/scim/v2/Users/:id` | `src/app/api/scim/v2/Users/[id]/route.ts` |
| GET, POST | `/api/scim/v2/Users` | `src/app/api/scim/v2/Users/route.ts` |

## Better Auth endpoints

- [ ] `GET /api/auth/account-info -> accountInfo`
- [ ] `GET /api/auth/callback/:id/oauth-proxy -> oAuthProxyCompletion`
- [ ] `GET /api/auth/list-accounts -> listUserAccounts`
- [ ] `GET /api/auth/oauth-proxy-callback -> oAuthProxy`
- [ ] `GET /api/auth/sso/continue -> ssoContinue`
- [ ] `GET /api/auth/sso/saml/:orgSlug/login -> samlLogin`
- [ ] `GET /api/auth/sso/saml/:orgSlug/metadata -> samlMetadata`
- [ ] `GET|POST /api/auth/callback/:id -> callbackOAuth`
- [ ] `POST /api/auth/get-access-token -> getAccessToken`
- [ ] `POST /api/auth/link-social -> linkSocialAccount`
- [ ] `POST /api/auth/refresh-token -> refreshToken`
- [ ] `POST /api/auth/sign-in/social -> signInSocial`
- [ ] `POST /api/auth/sso/discover -> ssoDiscover`
- [ ] `POST /api/auth/sso/saml/:orgSlug/acs -> samlAcs`
- [ ] `POST /api/auth/unlink-account -> unlinkAccount`

## Services and libraries (exports)

- `src/lib/auth/providers.ts`: `PublicAuthProvider`, `authProviderConfiguration`, `publicAuthProviders`
- `src/lib/auth/saml-cache.ts`: `SAML_REQUEST_TTL_MS`, `createSamlRequestCache`, `reserveSamlAssertionId`
- `src/lib/auth/saml-config.ts`: `SamlSsoPolicy`, `SAML_CLOCK_SKEW_MS`, `SAML_MAX_ASSERTION_AGE_MS`, `samlPolicy`, `idpCertificates`, `createSamlClient`, `newSamlRequestId`, `SAML_REQUEST_COOKIE`, `serviceProviderMetadata`, `signRelayState`, `verifyRelayState`, `samlIdentity`, `SignedAssertionCheck`, `checkSignedAssertion`, `deploymentAuthBaseURL`
- `src/lib/auth/saml-paths.ts`: `SAML_PATH_PREFIX`, `SAML_LOGIN_PATH`, `SAML_ACS_PATH`, `SAML_METADATA_PATH`, `SSO_DISCOVER_PATH`, `SSO_CONTINUE_PATH`, `SSO_FAILED_ERROR`, `SSO_ERROR_METHOD`, `SSO_FAILED_MESSAGE`, `SSO_TWO_FACTOR_MESSAGE`, `ORGANISATION_SLUG_PATTERN`, `samlServiceProviderUrls`
- `src/lib/auth/saml-plugin.ts`: `samlSso`
- `src/server/services/domain-verification.ts`: `ScimDomain`, `TxtResolver`, `scimDomainTxtPrefix`, `sharedEmailProviderDomains`, `ScimDomainError`, `normaliseScimDomain`, `scimDomainTxtName`, `scimDomainTxtValue`, `emailDomain`, `isVerifiedScimDomain`, `txtRecordMatches`, `listScimDomains`, `addScimDomain`, `verifyScimDomain`, `removeScimDomain`
- `src/server/services/saml-sso.ts`: `SamlIdentity`, `SamlRejectReason`, `SamlResolution`, `SamlAccountAdapter`, `SamlRequestMeta`, `samlProviderId`, `SamlOrganisation`, `findSamlOrganisationBySlug`, `findSamlOrganisationByDomain`, `roleForGroups`, `auditSaml`, `resolveSamlSignIn`
- `src/server/services/scim.ts`: `ScimOrgContext`, `hashScimToken`, `createScimToken`, `authenticateScimRequest`, `ScimAuthError`, `ScimRequestError`, `scimError`, `toScimUser`, `listScimUsers`, `getScimUser`, `createScimUser`, `parseScimBoolean`, `patchScimUser`, `disableScimUser`, `isIdpAssignableRole`, `parseScimGroupRoles`, `listScimGroups`, `patchScimGroup`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/scim/v2/Users/[id]/route.test.ts` (1 cases)
  - [ ] returns SCIM 404 without querying
- `src/lib/auth/providers.test.ts` (2 cases)
  - [ ] enables only providers with complete server configuration
  - [ ] rejects unsafe custom provider identifiers
- `src/lib/auth/saml-config.test.ts` (16 cases)
  - [ ] requires protocol, entry point, certificate and issuer
  - [ ] builds per-organisation SP URLs with the metadata URL as entity ID
  - [ ] validates strictly: audience, signed assertions, InResponseTo, 60s skew
  - [ ] relaxes InResponseTo only when the org allows IdP-initiated sign-in
  - [ ] accepts PEM blocks for rotation and bare base64 bodies
  - [ ] round-trips a safe internal path for the same organisation
  - [ ] never yields an external URL
  - [ ] falls back for another organisation, tampering, expiry or junk
  - [ ] uses the configured attribute, lowercased
  - [ ] defaults to email, then an email-shaped NameID
  - [ ] reads groups only from the configured attribute
  - [ ] accepts a fresh bearer assertion and sets the replay deadline
  - [ ] rejects the reviewer
  - [ ] allows 60 seconds of clock skew
  - [ ] requires the signed confirmation to answer the response
  - [ ] rejects missing, malformed or non-SAML assertion XML
- `src/lib/auth/saml-plugin.integration.test.ts` (3 cases)
  - [ ] adds only the SAML prefix to the origin-check skip list
  - [ ] lets a cross-site IdP POST with cookies reach the ACS
  - [ ] still origin-checks the other SSO endpoints
- `src/lib/auth/saml-sso.integration.test.ts` (22 cases)
  - [ ] serves SP metadata with the per-organisation entity ID and ACS
  - [ ] valid SP-initiated login creates a session for the member
  - [ ] rejects a response for the wrong audience
  - [ ] rejects an assertion signed by an untrusted key
  - [ ] rejects a replayed SP-initiated response
  - [ ] rejects a replayed assertion even when IdP-initiated sign-in is allowed
  - [ ] rejects an expired bearer assertion even with IdP-initiated sign-in allowed
  - [ ] rejects an assertion whose bearer Recipient is another ACS
  - [ ] rejects an assertion issued more than five minutes ago
  - [ ] rejects a resubmitted assertion even after its tombstone has expired
  - [ ] rejects an unsolicited response (no InResponseTo) by default
  - [ ] rejects a response delivered to a browser that did not start the login
  - [ ] rejects a user who belongs only to another organisation
  - [ ] rejects a NameID already linked to a different user
  - [ ] JIT creates a member with the mapped role, never owner
  - [ ] JIT adds a membership for an existing verified user with read_only by default
  - [ ] JIT is denied for an email on an unverified domain
  - [ ] blocks a TOTP-enrolled user unless the organisation trusts IdP MFA
  - [ ] refuses SAML for a user who owns any organisation
  - [ ] does not sign in a member whose sessions are revoked into the future
  - [ ] discovery returns the same shape for known and unknown domains
  - [ ] unknown organisation slugs fail the same way as unconfigured ones
- `src/server/services/domain-verification.test.ts` (6 cases)
  - [ ] lowercases, trims and strips a trailing dot
  - [ ] derives the TXT record name and value
  - [ ] extracts email domains
  - [ ] only treats exact, verified domains as verified
  - [ ] queries the verification name and joins chunked records
  - [ ] fails on a mismatched token or a DNS error
- `src/server/services/saml-sso.test.ts` (4 cases)
  - [ ] defaults to read_only
  - [ ] picks the most privileged mapped role
  - [ ] never grants owner, platform administrator or unknown roles
  - [ ] scopes the linked account provider to the organisation
- `src/server/services/scim.integration.test.ts` (15 cases)
  - [ ] rejects creates whose email domain is not verified for the organisation
  - [ ] refuses to adopt an existing unverified account
  - [ ] attaches a verified-domain user from another organisation without mutating them
  - [ ] creates new users without touching global disabled state
  - [ ] deactivates tenant-locally via a string 
  - [ ] re-POST of a deactivated member restores the existing membership
  - [ ] never deactivates the last organisation owner
  - [ ] clears a legacy global disable only for single-organisation users
  - [ ] filters by userName case-insensitively and pages results
  - [ ] ignores group mappings to protected roles and never changes an owner
  - [ ] rejects shared providers and duplicates on add
  - [ ] does not verify on a DNS mismatch
  - [ ] verifies via TXT and blocks a second organisation from claiming it
  - [ ] removes domains, releasing the claim and auditing each step
  - [ ] validates shape, role names, and the actor

## Other files

- `src/test/saml-idp.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/authfederation`
- Web: `web/src/routes/authfederation.tsx, web/src/domains/authfederation/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/auth/saml/acs` | `src/app/api/auth/saml/acs/route.ts` |
| GET, PATCH | `/api/scim/v2/Groups` | `src/app/api/scim/v2/Groups/route.ts` |
| GET, PATCH, DELETE | `/api/scim/v2/Users/:id` | `src/app/api/scim/v2/Users/[id]/route.ts` |
| GET, POST | `/api/scim/v2/Users` | `src/app/api/scim/v2/Users/route.ts` |

## Better Auth endpoints

- [ ] `GET /api/auth/account-info -> accountInfo`
- [ ] `GET /api/auth/callback/:id/oauth-proxy -> oAuthProxyCompletion`
- [ ] `GET /api/auth/list-accounts -> listUserAccounts`
- [ ] `GET /api/auth/oauth-proxy-callback -> oAuthProxy`
- [ ] `GET /api/auth/sso/continue -> ssoContinue`
- [ ] `GET /api/auth/sso/saml/:orgSlug/login -> samlLogin`
- [ ] `GET /api/auth/sso/saml/:orgSlug/metadata -> samlMetadata`
- [ ] `GET|POST /api/auth/callback/:id -> callbackOAuth`
- [ ] `POST /api/auth/get-access-token -> getAccessToken`
- [ ] `POST /api/auth/link-social -> linkSocialAccount`
- [ ] `POST /api/auth/refresh-token -> refreshToken`
- [ ] `POST /api/auth/sign-in/social -> signInSocial`
- [ ] `POST /api/auth/sso/discover -> ssoDiscover`
- [ ] `POST /api/auth/sso/saml/:orgSlug/acs -> samlAcs`
- [ ] `POST /api/auth/unlink-account -> unlinkAccount`

## Services and libraries (exports)

- `src/lib/auth/providers.ts`: `PublicAuthProvider`, `authProviderConfiguration`, `publicAuthProviders`
- `src/lib/auth/saml-cache.ts`: `SAML_REQUEST_TTL_MS`, `createSamlRequestCache`, `reserveSamlAssertionId`
- `src/lib/auth/saml-config.ts`: `SamlSsoPolicy`, `SAML_CLOCK_SKEW_MS`, `SAML_MAX_ASSERTION_AGE_MS`, `samlPolicy`, `idpCertificates`, `createSamlClient`, `newSamlRequestId`, `SAML_REQUEST_COOKIE`, `serviceProviderMetadata`, `signRelayState`, `verifyRelayState`, `samlIdentity`, `SignedAssertionCheck`, `checkSignedAssertion`, `deploymentAuthBaseURL`
- `src/lib/auth/saml-paths.ts`: `SAML_PATH_PREFIX`, `SAML_LOGIN_PATH`, `SAML_ACS_PATH`, `SAML_METADATA_PATH`, `SSO_DISCOVER_PATH`, `SSO_CONTINUE_PATH`, `SSO_FAILED_ERROR`, `SSO_ERROR_METHOD`, `SSO_FAILED_MESSAGE`, `SSO_TWO_FACTOR_MESSAGE`, `ORGANISATION_SLUG_PATTERN`, `samlServiceProviderUrls`
- `src/lib/auth/saml-plugin.ts`: `samlSso`
- `src/server/services/domain-verification.ts`: `ScimDomain`, `TxtResolver`, `scimDomainTxtPrefix`, `sharedEmailProviderDomains`, `ScimDomainError`, `normaliseScimDomain`, `scimDomainTxtName`, `scimDomainTxtValue`, `emailDomain`, `isVerifiedScimDomain`, `txtRecordMatches`, `listScimDomains`, `addScimDomain`, `verifyScimDomain`, `removeScimDomain`
- `src/server/services/saml-sso.ts`: `SamlIdentity`, `SamlRejectReason`, `SamlResolution`, `SamlAccountAdapter`, `SamlRequestMeta`, `samlProviderId`, `SamlOrganisation`, `findSamlOrganisationBySlug`, `findSamlOrganisationByDomain`, `roleForGroups`, `auditSaml`, `resolveSamlSignIn`
- `src/server/services/scim.ts`: `ScimOrgContext`, `hashScimToken`, `createScimToken`, `authenticateScimRequest`, `ScimAuthError`, `ScimRequestError`, `scimError`, `toScimUser`, `listScimUsers`, `getScimUser`, `createScimUser`, `parseScimBoolean`, `patchScimUser`, `disableScimUser`, `isIdpAssignableRole`, `parseScimGroupRoles`, `listScimGroups`, `patchScimGroup`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/scim/v2/Users/[id]/route.test.ts` (1 cases)
  - [ ] returns SCIM 404 without querying
- `src/lib/auth/providers.test.ts` (2 cases)
  - [ ] enables only providers with complete server configuration
  - [ ] rejects unsafe custom provider identifiers
- `src/lib/auth/saml-config.test.ts` (16 cases)
  - [ ] requires protocol, entry point, certificate and issuer
  - [ ] builds per-organisation SP URLs with the metadata URL as entity ID
  - [ ] validates strictly: audience, signed assertions, InResponseTo, 60s skew
  - [ ] relaxes InResponseTo only when the org allows IdP-initiated sign-in
  - [ ] accepts PEM blocks for rotation and bare base64 bodies
  - [ ] round-trips a safe internal path for the same organisation
  - [ ] never yields an external URL
  - [ ] falls back for another organisation, tampering, expiry or junk
  - [ ] uses the configured attribute, lowercased
  - [ ] defaults to email, then an email-shaped NameID
  - [ ] reads groups only from the configured attribute
  - [ ] accepts a fresh bearer assertion and sets the replay deadline
  - [ ] rejects the reviewer
  - [ ] allows 60 seconds of clock skew
  - [ ] requires the signed confirmation to answer the response
  - [ ] rejects missing, malformed or non-SAML assertion XML
- `src/lib/auth/saml-plugin.integration.test.ts` (3 cases)
  - [ ] adds only the SAML prefix to the origin-check skip list
  - [ ] lets a cross-site IdP POST with cookies reach the ACS
  - [ ] still origin-checks the other SSO endpoints
- `src/lib/auth/saml-sso.integration.test.ts` (22 cases)
  - [ ] serves SP metadata with the per-organisation entity ID and ACS
  - [ ] valid SP-initiated login creates a session for the member
  - [ ] rejects a response for the wrong audience
  - [ ] rejects an assertion signed by an untrusted key
  - [ ] rejects a replayed SP-initiated response
  - [ ] rejects a replayed assertion even when IdP-initiated sign-in is allowed
  - [ ] rejects an expired bearer assertion even with IdP-initiated sign-in allowed
  - [ ] rejects an assertion whose bearer Recipient is another ACS
  - [ ] rejects an assertion issued more than five minutes ago
  - [ ] rejects a resubmitted assertion even after its tombstone has expired
  - [ ] rejects an unsolicited response (no InResponseTo) by default
  - [ ] rejects a response delivered to a browser that did not start the login
  - [ ] rejects a user who belongs only to another organisation
  - [ ] rejects a NameID already linked to a different user
  - [ ] JIT creates a member with the mapped role, never owner
  - [ ] JIT adds a membership for an existing verified user with read_only by default
  - [ ] JIT is denied for an email on an unverified domain
  - [ ] blocks a TOTP-enrolled user unless the organisation trusts IdP MFA
  - [ ] refuses SAML for a user who owns any organisation
  - [ ] does not sign in a member whose sessions are revoked into the future
  - [ ] discovery returns the same shape for known and unknown domains
  - [ ] unknown organisation slugs fail the same way as unconfigured ones
- `src/server/services/domain-verification.test.ts` (6 cases)
  - [ ] lowercases, trims and strips a trailing dot
  - [ ] derives the TXT record name and value
  - [ ] extracts email domains
  - [ ] only treats exact, verified domains as verified
  - [ ] queries the verification name and joins chunked records
  - [ ] fails on a mismatched token or a DNS error
- `src/server/services/saml-sso.test.ts` (4 cases)
  - [ ] defaults to read_only
  - [ ] picks the most privileged mapped role
  - [ ] never grants owner, platform administrator or unknown roles
  - [ ] scopes the linked account provider to the organisation
- `src/server/services/scim.integration.test.ts` (15 cases)
  - [ ] rejects creates whose email domain is not verified for the organisation
  - [ ] refuses to adopt an existing unverified account
  - [ ] attaches a verified-domain user from another organisation without mutating them
  - [ ] creates new users without touching global disabled state
  - [ ] deactivates tenant-locally via a string 
  - [ ] re-POST of a deactivated member restores the existing membership
  - [ ] never deactivates the last organisation owner
  - [ ] clears a legacy global disable only for single-organisation users
  - [ ] filters by userName case-insensitively and pages results
  - [ ] ignores group mappings to protected roles and never changes an owner
  - [ ] rejects shared providers and duplicates on add
  - [ ] does not verify on a DNS mismatch
  - [ ] verifies via TXT and blocks a second organisation from claiming it
  - [ ] removes domains, releasing the claim and auditing each step
  - [ ] validates shape, role names, and the actor

## Other files

- `src/test/saml-idp.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/authfederation`
- Web: `web/src/routes/authfederation.tsx, web/src/domains/authfederation/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/auth/saml/acs` | `src/app/api/auth/saml/acs/route.ts` |
| GET, PATCH | `/api/scim/v2/Groups` | `src/app/api/scim/v2/Groups/route.ts` |
| GET, PATCH, DELETE | `/api/scim/v2/Users/:id` | `src/app/api/scim/v2/Users/[id]/route.ts` |
| GET, POST | `/api/scim/v2/Users` | `src/app/api/scim/v2/Users/route.ts` |

## Better Auth endpoints

- [ ] `GET /api/auth/account-info -> accountInfo`
- [ ] `GET /api/auth/callback/:id/oauth-proxy -> oAuthProxyCompletion`
- [ ] `GET /api/auth/list-accounts -> listUserAccounts`
- [ ] `GET /api/auth/oauth-proxy-callback -> oAuthProxy`
- [ ] `GET /api/auth/sso/continue -> ssoContinue`
- [ ] `GET /api/auth/sso/saml/:orgSlug/login -> samlLogin`
- [ ] `GET /api/auth/sso/saml/:orgSlug/metadata -> samlMetadata`
- [ ] `GET|POST /api/auth/callback/:id -> callbackOAuth`
- [ ] `POST /api/auth/get-access-token -> getAccessToken`
- [ ] `POST /api/auth/link-social -> linkSocialAccount`
- [ ] `POST /api/auth/refresh-token -> refreshToken`
- [ ] `POST /api/auth/sign-in/social -> signInSocial`
- [ ] `POST /api/auth/sso/discover -> ssoDiscover`
- [ ] `POST /api/auth/sso/saml/:orgSlug/acs -> samlAcs`
- [ ] `POST /api/auth/unlink-account -> unlinkAccount`

## Services and libraries (exports)

- `src/lib/auth/providers.ts`: `PublicAuthProvider`, `authProviderConfiguration`, `publicAuthProviders`
- `src/lib/auth/saml-cache.ts`: `SAML_REQUEST_TTL_MS`, `createSamlRequestCache`, `reserveSamlAssertionId`
- `src/lib/auth/saml-config.ts`: `SamlSsoPolicy`, `SAML_CLOCK_SKEW_MS`, `SAML_MAX_ASSERTION_AGE_MS`, `samlPolicy`, `idpCertificates`, `createSamlClient`, `newSamlRequestId`, `SAML_REQUEST_COOKIE`, `serviceProviderMetadata`, `signRelayState`, `verifyRelayState`, `samlIdentity`, `SignedAssertionCheck`, `checkSignedAssertion`, `deploymentAuthBaseURL`
- `src/lib/auth/saml-paths.ts`: `SAML_PATH_PREFIX`, `SAML_LOGIN_PATH`, `SAML_ACS_PATH`, `SAML_METADATA_PATH`, `SSO_DISCOVER_PATH`, `SSO_CONTINUE_PATH`, `SSO_FAILED_ERROR`, `SSO_ERROR_METHOD`, `SSO_FAILED_MESSAGE`, `SSO_TWO_FACTOR_MESSAGE`, `ORGANISATION_SLUG_PATTERN`, `samlServiceProviderUrls`
- `src/lib/auth/saml-plugin.ts`: `samlSso`
- `src/server/services/domain-verification.ts`: `ScimDomain`, `TxtResolver`, `scimDomainTxtPrefix`, `sharedEmailProviderDomains`, `ScimDomainError`, `normaliseScimDomain`, `scimDomainTxtName`, `scimDomainTxtValue`, `emailDomain`, `isVerifiedScimDomain`, `txtRecordMatches`, `listScimDomains`, `addScimDomain`, `verifyScimDomain`, `removeScimDomain`
- `src/server/services/saml-sso.ts`: `SamlIdentity`, `SamlRejectReason`, `SamlResolution`, `SamlAccountAdapter`, `SamlRequestMeta`, `samlProviderId`, `SamlOrganisation`, `findSamlOrganisationBySlug`, `findSamlOrganisationByDomain`, `roleForGroups`, `auditSaml`, `resolveSamlSignIn`
- `src/server/services/scim.ts`: `ScimOrgContext`, `hashScimToken`, `createScimToken`, `authenticateScimRequest`, `ScimAuthError`, `ScimRequestError`, `scimError`, `toScimUser`, `listScimUsers`, `getScimUser`, `createScimUser`, `parseScimBoolean`, `patchScimUser`, `disableScimUser`, `isIdpAssignableRole`, `parseScimGroupRoles`, `listScimGroups`, `patchScimGroup`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/scim/v2/Users/[id]/route.test.ts` (1 cases)
  - [ ] returns SCIM 404 without querying
- `src/lib/auth/providers.test.ts` (2 cases)
  - [ ] enables only providers with complete server configuration
  - [ ] rejects unsafe custom provider identifiers
- `src/lib/auth/saml-config.test.ts` (16 cases)
  - [ ] requires protocol, entry point, certificate and issuer
  - [ ] builds per-organisation SP URLs with the metadata URL as entity ID
  - [ ] validates strictly: audience, signed assertions, InResponseTo, 60s skew
  - [ ] relaxes InResponseTo only when the org allows IdP-initiated sign-in
  - [ ] accepts PEM blocks for rotation and bare base64 bodies
  - [ ] round-trips a safe internal path for the same organisation
  - [ ] never yields an external URL
  - [ ] falls back for another organisation, tampering, expiry or junk
  - [ ] uses the configured attribute, lowercased
  - [ ] defaults to email, then an email-shaped NameID
  - [ ] reads groups only from the configured attribute
  - [ ] accepts a fresh bearer assertion and sets the replay deadline
  - [ ] rejects the reviewer
  - [ ] allows 60 seconds of clock skew
  - [ ] requires the signed confirmation to answer the response
  - [ ] rejects missing, malformed or non-SAML assertion XML
- `src/lib/auth/saml-plugin.integration.test.ts` (3 cases)
  - [ ] adds only the SAML prefix to the origin-check skip list
  - [ ] lets a cross-site IdP POST with cookies reach the ACS
  - [ ] still origin-checks the other SSO endpoints
- `src/lib/auth/saml-sso.integration.test.ts` (22 cases)
  - [ ] serves SP metadata with the per-organisation entity ID and ACS
  - [ ] valid SP-initiated login creates a session for the member
  - [ ] rejects a response for the wrong audience
  - [ ] rejects an assertion signed by an untrusted key
  - [ ] rejects a replayed SP-initiated response
  - [ ] rejects a replayed assertion even when IdP-initiated sign-in is allowed
  - [ ] rejects an expired bearer assertion even with IdP-initiated sign-in allowed
  - [ ] rejects an assertion whose bearer Recipient is another ACS
  - [ ] rejects an assertion issued more than five minutes ago
  - [ ] rejects a resubmitted assertion even after its tombstone has expired
  - [ ] rejects an unsolicited response (no InResponseTo) by default
  - [ ] rejects a response delivered to a browser that did not start the login
  - [ ] rejects a user who belongs only to another organisation
  - [ ] rejects a NameID already linked to a different user
  - [ ] JIT creates a member with the mapped role, never owner
  - [ ] JIT adds a membership for an existing verified user with read_only by default
  - [ ] JIT is denied for an email on an unverified domain
  - [ ] blocks a TOTP-enrolled user unless the organisation trusts IdP MFA
  - [ ] refuses SAML for a user who owns any organisation
  - [ ] does not sign in a member whose sessions are revoked into the future
  - [ ] discovery returns the same shape for known and unknown domains
  - [ ] unknown organisation slugs fail the same way as unconfigured ones
- `src/server/services/domain-verification.test.ts` (6 cases)
  - [ ] lowercases, trims and strips a trailing dot
  - [ ] derives the TXT record name and value
  - [ ] extracts email domains
  - [ ] only treats exact, verified domains as verified
  - [ ] queries the verification name and joins chunked records
  - [ ] fails on a mismatched token or a DNS error
- `src/server/services/saml-sso.test.ts` (4 cases)
  - [ ] defaults to read_only
  - [ ] picks the most privileged mapped role
  - [ ] never grants owner, platform administrator or unknown roles
  - [ ] scopes the linked account provider to the organisation
- `src/server/services/scim.integration.test.ts` (15 cases)
  - [ ] rejects creates whose email domain is not verified for the organisation
  - [ ] refuses to adopt an existing unverified account
  - [ ] attaches a verified-domain user from another organisation without mutating them
  - [ ] creates new users without touching global disabled state
  - [ ] deactivates tenant-locally via a string 
  - [ ] re-POST of a deactivated member restores the existing membership
  - [ ] never deactivates the last organisation owner
  - [ ] clears a legacy global disable only for single-organisation users
  - [ ] filters by userName case-insensitively and pages results
  - [ ] ignores group mappings to protected roles and never changes an owner
  - [ ] rejects shared providers and duplicates on add
  - [ ] does not verify on a DNS mismatch
  - [ ] verifies via TXT and blocks a second organisation from claiming it
  - [ ] removes domains, releasing the claim and auditing each step
  - [ ] validates shape, role names, and the actor

## Other files

- `src/test/saml-idp.ts`

<!-- domain notes -->

## Notes and progress

Branch `rewrite/auth-federation`. Go: `internal/app/authfederation`. Web:
`web/src/domains/authfederation` (+ empty `web/src/routes/authfederation.tsx`).
Ticked = implemented AND exercised by a Go/web test or a manual request
against the built binary. Tests: `go test ./internal/app/authfederation/`
(DB tests need `TEST_DATABASE_URL`, verified on `dingodocs_authfed_e2e`).

### HTTP routes

- [x] `GET|POST /api/auth/saml/acs` → 410 text/plain, same message (TestSAMLOriginCheckExemption, manual curl)
- [x] `GET /api/scim/v2/Users` filter/startIndex/count, 400 invalidFilter, 401 shapes, `application/scim+json` (TestSCIMIntegration/routes)
- [x] `POST /api/scim/v2/Users` 201, `userName is required`, invalid JSON 400, 413, password never echoed
- [x] `GET|PATCH|DELETE /api/scim/v2/Users/{id}` non-UUID → SCIM 404 without querying; 404 unknown; 204 delete; 409 last owner
- [x] `GET|PATCH /api/scim/v2/Groups` list (jsonb key order), id/displayName required, ignored protected mapping, members result

### Better Auth endpoints

- [x] `GET /api/auth/sso/saml/{orgSlug}/login` (302 to IdP, signed `dingodocs_saml_request` cookie SameSite=None Secure path=ACS, 10-min request id in verification_tokens, signed RelayState; unknown/unconfigured → `/sign-in?error=sso_failed`)
- [x] `GET /api/auth/sso/saml/{orgSlug}/metadata` (headers, 404 "Not found" for invalid slug)
- [x] `POST /api/auth/sso/saml/{orgSlug}/acs` (origin-check exempt; all 22 saml-sso integration cases)
- [x] `POST /api/auth/sso/discover` (same-length opaque ticket, origin checked)
- [x] `GET /api/auth/sso/continue`
- [x] `POST /api/auth/sign-in/social` (generic OIDC provider exercised end to end against a fake IdP: discovery, JWKS id_token verification, nonce, PKCE S256, state cookie + hashed `auth-state:` verification row)
- [x] `GET|POST /api/auth/callback/{id}` (POST→GET merge redirect, state single-use + browser binding, errors → `/api/auth/error?error=…`, implicit linking rules, second-factor guard, SIGN_UP_MODE closed)
- [x] `POST /api/auth/link-social` (redirect flow; email mismatch → `email_does_not_match`)
- [x] `POST /api/auth/unlink-account` (last account refused, `{status:true}`)
- [x] `GET /api/auth/list-accounts` (Better Auth key order verified against JS fixture)
- [x] `POST /api/auth/get-access-token` (decrypts stored token, refresh within 5s of expiry)
- [x] `POST /api/auth/refresh-token`
- [ ] `GET /api/auth/account-info` — implemented, not exercised by a test
- [ ] `GET /api/auth/callback/{id}/oauth-proxy`, `GET /api/auth/oauth-proxy-callback` — implemented (encrypted state package/profile, purpose keys), not exercised: only active when sign-in starts on a non-production trusted origin
- [ ] Google / GitHub / Entra providers — implemented (endpoints, scopes, user info mapping, Entra oid subject + placeholder email); only the generic OIDC path is exercised (no live IdPs)
- [ ] id_token sign-in / link (`idToken` body) — implemented, not tested

### Services ported

- [x] providers.ts (`AuthProviderConfiguration`, `PublicAuthProviders`; SPA reads `GET /api/app/authfederation/providers`)
- [x] saml-cache.ts (request cache consume/memo, assertion tombstones with advisory lock, never replaced)
- [x] saml-config.ts (policy, certificates, relay state, identity mapping, `CheckSignedAssertion`)
- [x] node-saml 5.2 `validatePostResponseAsync` subset (`saml_validate.go`, goxmldsig): error messages kept because they are audit reasons. Verified against a response signed by the original TS test IdP via xml-crypto (`testdata/saml-xmlcrypto.json`) incl. a tampered copy.
- [x] saml-paths.ts (Go + `web/src/domains/authfederation/saml-paths.ts`)
- [x] saml-sso.ts (`ResolveSAMLSignIn`, audits `sso.saml.*`)
- [x] scim.ts, domain-verification.ts (audits `scim.*`)
- [x] Better Auth crypto: `symmetricEncrypt/Decrypt`, `derivePurposeKey`, hashed verification identifiers — decrypt JS-produced fixtures (`testdata/fixtures.json` from `testdata/fixtures.mjs`)

### Server actions / settings (JSON endpoints, consumed by platform's /settings)

- [x] `POST /api/app/authfederation/create-scim-token` (integration:configure) — service tested; endpoint manual 401 only
- [x] `POST /api/app/authfederation/add-scim-domain|verify-scim-domain|remove-scim-domain` — services tested; endpoints not driven with a signed-in session
- [x] `GET /api/app/authfederation/settings` (user:manage; domain views + SP URLs) — manual 401 only
- `saveSsoPolicyAction` stays with platform (OWNERSHIP: security.ts is platform's). It can import nothing from Go here; `IdpCertificates`/`ParseScimGroupRoles` are exported in this package for platform to copy (cross-domain import is not allowed).

### Tests ported

- [x] providers.test.ts (2), domain-verification.test.ts (6 incl. it.each), saml-sso.test.ts (4), saml-config.test.ts (16, "validates strictly"/"relaxes InResponseTo" asserted via options + behaviour), saml-plugin.integration.test.ts (3), saml-sso.integration.test.ts (22), scim.integration.test.ts (15), Users/[id]/route.test.ts (1)
- [x] web vitest: saml-paths helpers, FederatedSignIn and settings sections (labels/roles)

### Web

- `FederatedSignIn` (provider buttons "Continue with …", "Sign in with SSO" disclosure, `#sso-sign-in`, label "Work email or organisation SSO name", "Continue with SSO") + `federationErrorMessage` for auth-core's sign-in page.
- `ScimSettingsSection`, `SamlServiceProviderSection` (+ `ScimTokenForm`, `ScimDomainsForm`, `SamlServiceProviderDetails`) for platform's /settings, same texts and ConfirmButton dialog.
- No e2e/testerarmy spec references SSO/SCIM/OAuth UI (grep), so no acceptance spec was run for this domain.

### Deviations / integration TODOs

- TODO(auth-core): session creation duplicates the auth.ts hooks (second-factor guard → `/sign-in?error=two_factor_required`, admin ban check, `authentication.session.created` audit); revoked-session guard, rate limiter (memory, per-process like Better Auth's memory store) and origin check are local copies. Rate-limit buckets are therefore not shared with auth-core's limiter.
- TODO(auth-core): verify-email mail on OAuth sign-up with an unverified provider email is only logged (`oauth.verification_email_pending`).
- Signature verification: goxmldsig instead of xml-crypto. The IdP certificate's validity period is not enforced (node-saml doesn't either). Encrypted assertions are rejected (DingoDocs never configured a decryption key).
- `ProviderConfig` keeps secrets in memory only; discovery is lazy (first request), retried on failure, 10s timeout.
- SCIM handlers run inside `RunInOrganisation` like TS; the Go `ScimRequestError` for non-UUID group members surfaces as a 400 "SCIM group patch failed" (TS: Postgres cast error → same 400).
- Parity doc skeleton above the marker is duplicated by the generator (foundation's `ownership.py`), left untouched.
