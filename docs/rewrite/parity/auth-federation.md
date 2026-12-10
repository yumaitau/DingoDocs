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

_Domain agent: record decisions, deviations and verification here._
