# Parity inventory: foundation

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/{config,db,httpx,apperr,authz,auth/session,audit,events,storage,email,server,webui,app}`
- Web: `web/src/{app,lib,components/ui,routes/index.ts,routes/types.ts,styles}`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/health` | `src/app/api/health/route.ts` |
| GET | `/api/ready` | `src/app/api/ready/route.ts` |

## Services and libraries (exports)

- `src/db/index.ts`: `Database`, `DatabaseTransaction`, `TenantScope`, `tenantScopeStorage`, `TenantScopeEndedError`, `tenantScopeState`, `activeTenantScope`, `withSystemDb`, `db`, `schema`, `sqlClient`
- `src/db/schema/asset-links.ts`: `assetEvidence`, `assetTasks`, `assetNotes`, `assetRetestAttempts`
- `src/db/schema/assets.ts`: `assets`, `assetScopeItems`
- `src/db/schema/audit.ts`: `auditEvents`, `backgroundJobs`
- `src/db/schema/auth.ts`: `users`, `accounts`, `sessions`, `verificationTokens`, `twoFactor`, `passkeys`, `loginAttempts`
- `src/db/schema/clients.ts`: `clients`, `clientContacts`
- `src/db/schema/collaboration.ts`: `notes`, `comments`, `tasks`, `timelineEvents`, `timeEntries`
- `src/db/schema/engagements.ts`: `engagements`, `engagementMembers`, `engagementContacts`, `scopeVersions`, `scopeItems`, `rulesOfEngagement`, `ruleAcknowledgements`, `engagementTransitions`
- `src/db/schema/enums.ts`: `organisationRoleEnum`, `engagementStatusEnum`, `severityEnum`, `findingStatusEnum`, `reportStatusEnum`, `evidenceClassificationEnum`, `taskStatusEnum`, `taskPriorityEnum`
- `src/db/schema/evidence.ts`: `evidence`, `evidenceFindings`, `retestEvidence`, `evidenceAnnotations`, `evidenceLegalHolds`
- `src/db/schema/findings.ts`: `FrameworkMapping`, `findingTemplates`, `findings`, `RiskMatrixDefinition`, `riskMatrices`, `findingAssets`, `findingVersions`, `findingTransitions`, `retestAttempts`, `remediationUpdates`, `retestNotes`
- `src/db/schema/index.ts`
- `src/db/schema/integrations.ts`: `serviceAccounts`, `apiKeys`, `webhooks`, `webhookDeliveries`, `notificationChannels`, `notifications`, `notificationDeliveries`, `aiConfigurations`, `aiAssistRuns`, `importRuns`, `importItems`
- `src/db/schema/organisations.ts`: `SecurityPolicy`, `organisations`, `organisationMembers`, `organisationInvitations`
- `src/db/schema/platform.ts`: `programs`, `opportunities`, `slaPolicies`, `savedViews`, `commentRevisions`, `integrationConnections`, `scimTokens`, `locales`
- `src/db/schema/reports.ts`: `ReportFormat`, `ReportCondition`, `ReportSectionDefinition`, `ReportExam`, `ReportTemplateDefinition`, `reportTemplates`, `reports`, `reportVersions`, `reportTransitions`, `reportReviews`
- `src/db/schema/runbooks.ts`: `runbookTemplates`, `runbookTemplateSteps`, `engagementRunbooks`, `engagementRunbookSteps`
- `src/db/tenant.ts`: `TENANT_ROLE`, `TenantScopeMismatchError`, `tenantRoleAvailable`, `resetTenantRoleCheck`, `withTenant`, `currentTenantOrganisationId`, `savepointIfScoped`, `TenantScopeEndedError`, `withSystemDb`
- `src/lib/api/authentication.ts`: `ApiAuthenticationError`, `ApiPrincipal`, `authenticateApiRequest`, `requireApiBearer`, `bearerToken`, `apiReadContext`, `serviceAccountDeniedPermissions`, `apiWriteContext`, `apiReadContextWithPermission`, `createApiCredential`, `revokeApiCredential`, `apiScopes`, `type ApiScope`, `defaultApiKeyLifetimeDays`, `maxApiKeyLifetimeDays`, `runInOrganisation`
- `src/lib/api/responses.ts`: `resolveRequestId`, `apiError`, `apiNotFound`
- `src/lib/api/scopes.ts`: `apiScopes`, `ApiScope`, `mcpRecommendedScopes`
- `src/lib/audit/log.ts`: `redactAuditValues`, `recordAudit`
- `src/lib/auth/active-organisation.ts`: `activeOrganisationCookie`, `OrganisationSessionRevokedError`, `resolveActiveOrganisation`, `resolvePageOrganisation`
- `src/lib/auth/errors.ts`: `AuthenticationRequiredError`
- `src/lib/auth/membership-sessions.ts`: `sessionRevokedForMembership`
- `src/lib/auth/mfa-modes.ts`: `MFA_MODES`, `MfaMode`
- `src/lib/auth/mfa-policy.ts`: `MFA_REQUIRED_MESSAGE`, `MFA_ENROLMENT_PATH`, `MfaRequiredError`, `MfaEnforcementInput`, `MfaEnforcementDecision`, `decideMfaEnforcement`, `isAccountSecurityPath`, `isAuthApiPath`, `mfaAccessDecision`, `loadMfaEnforcement`, `MFA_MODES`, `type MfaMode`
- `src/lib/auth/pathname-signature.ts`: `PATHNAME_HEADER`, `REQUEST_METHOD_HEADER`, `PATHNAME_SIGNATURE_HEADER`, `SignedRequest`, `signRequest`, `verifiedRequest`, `verifiedRequestFromHeaders`
- `src/lib/auth/secret.ts`: `DEVELOPMENT_AUTH_SECRET`, `isPlaceholderAuthSecret`, `resolveAuthSecret`
- `src/lib/auth/session.ts`: `getSession`, `requireSession`, `requirePageSession`, `AuthenticationRequiredError`
- `src/lib/errors.ts`: `userFacingError`
- `src/lib/observability/logger.ts`: `redactSensitive`, `structuredLog`
- `src/lib/permissions/access.ts`: `AccessActor`, `EngagementAccessError`, `engagementVisibility`, `withEngagementAccess`, `canListAllClients`, `clientVisibility`
- `src/lib/permissions/matrix.ts`: `roles`, `Role`, `permissions`, `Permission`, `permissionMatrix`, `hasPermission`, `organisationWideRoles`, `roleRank`, `engagementBoundPermissions`, `isOrganisationWideRole`, `isEngagementBoundPermission`, `serviceAccountPermissions`, `serviceAccountHasPermission`, `canSeeAllEngagements`, `canGrantRole`, `grantableRoles`, `effectiveRoles`, `assertPermissionMatrix`
- `src/lib/permissions/portal.ts`: `PortalActor`, `PortalNotFoundError`, `portalEngagementQuery`, `canWritePortal`, `requirePortalEngagement`
- `src/lib/permissions/require.ts`: `PermissionDeniedError`, `guardOrganisationMfa`, `requireOrganisationContext`, `runInOrganisation`, `requireInternalOrganisationContext`, `rolesForOperation`, `assertEngagementAccess`, `assertActorEngagementAccess`, `requirePermission`, `requireActorPermission`
- `src/lib/permissions/visibility.ts`: `visibleToAuthor`
- `src/lib/security/internal-path.ts`: `isSafeInternalPath`, `safeInternalPath`
- `src/lib/security/request-body.ts`: `RequestBodyTooLargeError`, `maxUploadRequestBytes`, `readBodyWithLimit`, `defaultJsonBodyLimit`, `scannerImportEnvelopeBytes`, `InvalidJsonBodyError`, `jsonWithLimit`, `optionalJsonWithLimit`, `formDataWithLimit`
- `src/lib/utils.ts`: `cn`, `formatDate`
- `src/server/repositories/tenant.ts`: `TenantScope`, `EngagementAccessScope`, `tenantWhere`, `listClients`, `getClient`, `listEngagements`, `getEngagement`

## UI components

- `src/app/(app)/error.tsx`
- `src/app/(app)/layout.tsx`
- `src/app/(portal)/portal/error.tsx`
- `src/app/(portal)/portal/layout.tsx`
- `src/app/global-error.tsx`
- `src/app/layout.tsx`
- `src/app/not-found.tsx`
- `src/components/radix-pointer-events-reset.tsx`
- `src/components/route-error.tsx`
- `src/components/ui/button.tsx`
- `src/components/ui/confirm-button.tsx`
- `src/components/ui/status-pill.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/db/tenant.integration.test.ts` (10 cases)
  - [ ] connects as a superuser that can still assume the tenant role
  - [ ] restricts unfiltered reads to the scoped organisation
  - [ ] rejects writes for another organisation with the WITH CHECK clause
  - [ ] leaves the owner path outside a scope unrestricted
  - [ ] runs nested db.transaction calls as savepoints of the tenant transaction
  - [ ] refuses to nest a scope for a different organisation
  - [ ] refuses db use from deferred work after the scope ends
  - [ ] lets deferred work open a fresh tenant scope explicitly
  - [ ] scopes /api/v1 handlers to the API key
  - [ ] isolates concurrent scopes for different organisations
- `src/db/tenant.test.ts` (2 cases)
  - [ ] sets only the organisation setting and warns once
  - [ ] rejects identifiers that are not organisation UUIDs
- `src/lib/api/authentication.test.ts` (7 cases)
  - [ ] allows authoring permissions on the allow-list
  - [ ] keeps the deny-list export consistent with the allow-list
  - [ ] denies service-account keys administrative reads
  - [ ] role-checks personal keys against the owner
  - [ ] requires the permission for session callers
  - [ ] rejects expiries in the past or beyond 365 days
  - [ ] stores an expiry within the limit
- `src/lib/auth/mfa-policy.test.ts` (17 cases)
  - [ ] treats enrolled MFA as satisfied and still stamps a missing clock
  - [ ] blocks immediately when grace is missing, zero, negative, or not a finite number
  - [ ] allows a positive grace window from now when enforcement has not started
  - [ ] allows until enforcedAt plus grace days, then blocks
  - [ ] accepts a fractional grace period
  - [ ] treats an invalid enforcement timestamp as unset
  - [ ] lets the enrolment page render and leaves auth enrolment open
  - [ ] fails closed for API calls, server actions, and an unknown path
  - [ ] redirects other blocked pages
  - [ ] denies a no-JS form POST to the account security page
  - [ ] denies when the method is unknown
  - [ ] still allows HEAD and auth API calls of any method
  - [ ] denies an /api/v1 request that spoofs an exempt x-pathname
  - [ ] still allows the account security page when the proxy signed a GET
  - [ ] denies a signed POST to /account/security with no next-action header
  - [ ] denies a POST that relabels itself as GET
  - [ ] uses a stable message
- `src/lib/auth/pathname-signature.test.ts` (7 cases)
  - [ ] ignores a spoofed pathname without a signature
  - [ ] returns the method and pathname when the proxy signature verifies
  - [ ] binds the method, so a signed GET cannot vouch for a POST
  - [ ] rejects methods that could shift the signed boundary
  - [ ] rejects tampered pathnames, signatures and other secrets
  - [ ] refuses to sign or verify without a secret
  - [ ] resolves the same secret as auth.ts, with a non-production fallback
- `src/lib/errors.test.ts` (4 cases)
  - [ ] returns the first Zod issue instead of the JSON issue dump
  - [ ] hides Drizzle query errors that embed SQL and params
  - [ ] hides raw Postgres errors identified by SQLSTATE code
  - [ ] keeps domain error messages and falls back for non-errors
- `src/lib/observability/logger.test.ts` (1 cases)
  - [ ] redacts nested secrets and payloads without mutating safe context
- `src/lib/permissions/matrix.test.ts` (6 cases)
  - [ ] covers every role and passes independence guards
  - [ ] contains only declared permissions
  - [ ] does not grant publication or restricted evidence to ordinary client users
  - [ ] prevents administrators from granting owner or platform roles
  - [ ] does not let consultants act on unassigned engagements
  - [ ] limits service accounts to an explicit authoring allow-list
- `src/lib/security/internal-path.test.ts` (1 cases)
  - [ ] keeps same-origin paths and query strings
- `src/lib/security/request-body.test.ts` (11 cases)
  - [ ] accepts a body exactly at the limit
  - [ ] aborts a streamed body without content-length once over the limit
  - [ ] rejects an oversized content-length before reading
  - [ ] parses form data within the limit
  - [ ] derives the aggregate cap from MAX_UPLOAD_BYTES unless overridden
  - [ ] parses UTF-8 JSON within the limit
  - [ ] rejects a body over the default 1 MiB limit with 413
  - [ ] rejects an oversized streamed body without content-length
  - [ ] honours a custom limit and declared content-length
  - [ ] maps malformed, empty and non-UTF-8 bodies to 400
  - [ ] treats an empty optional body as an empty object
- `src/server/repositories/tenant.integration.test.ts` (1 cases)
  - [ ] never returns a record through another organisation scope

## Other files

- `scripts/run-migrations.ts`
- `src/app/globals.css`
- `src/db/migrations/0000_shocking_dreadnoughts.sql`
- `src/db/migrations/0001_plain_mephistopheles.sql`
- `src/db/migrations/0002_tiresome_mystique.sql`
- `src/db/migrations/0003_flimsy_taskmaster.sql`
- `src/db/migrations/0004_nostalgic_demogoblin.sql`
- `src/db/migrations/0005_happy_newton_destine.sql`
- `src/db/migrations/0006_damp_lockjaw.sql`
- `src/db/migrations/0007_icy_piledriver.sql`
- `src/db/migrations/0008_graceful_patch.sql`
- `src/db/migrations/0009_aromatic_hercules.sql`
- `src/db/migrations/0010_runbook_execution.sql`
- `src/db/migrations/0011_rare_randall.sql`
- `src/db/migrations/0012_better_auth_1_7_mfa.sql`
- `src/db/migrations/0013_search_and_audit.sql`
- `src/db/migrations/0014_tier2_platform.sql`
- `src/db/migrations/0015_member_session_revocation.sql`
- `src/db/migrations/0016_tenant_rls_role.sql`
- `src/db/migrations/0017_report_redaction_terms.sql`
- `src/db/migrations/meta/0000_snapshot.json`
- `src/db/migrations/meta/0001_snapshot.json`
- `src/db/migrations/meta/0002_snapshot.json`
- `src/db/migrations/meta/0003_snapshot.json`
- `src/db/migrations/meta/0004_snapshot.json`
- `src/db/migrations/meta/0005_snapshot.json`
- `src/db/migrations/meta/0006_snapshot.json`
- `src/db/migrations/meta/0007_snapshot.json`
- `src/db/migrations/meta/0008_snapshot.json`
- `src/db/migrations/meta/0009_snapshot.json`
- `src/db/migrations/meta/0010_snapshot.json`
- `src/db/migrations/meta/0011_snapshot.json`
- `src/db/migrations/meta/0012_snapshot.json`
- `src/db/migrations/meta/0015_snapshot.json`
- `src/db/migrations/meta/0017_snapshot.json`
- `src/db/migrations/meta/_journal.json`
- `src/proxy.ts`
- `src/server/testing/delete-audit-events.ts`
- `src/test/server-only.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/{config,db,httpx,apperr,authz,auth/session,audit,events,storage,email,server,webui,app}`
- Web: `web/src/{app,lib,components/ui,routes/index.ts,routes/types.ts,styles}`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/health` | `src/app/api/health/route.ts` |
| GET | `/api/ready` | `src/app/api/ready/route.ts` |

## Services and libraries (exports)

- `src/db/index.ts`: `Database`, `DatabaseTransaction`, `TenantScope`, `tenantScopeStorage`, `TenantScopeEndedError`, `tenantScopeState`, `activeTenantScope`, `withSystemDb`, `db`, `schema`, `sqlClient`
- `src/db/schema/asset-links.ts`: `assetEvidence`, `assetTasks`, `assetNotes`, `assetRetestAttempts`
- `src/db/schema/assets.ts`: `assets`, `assetScopeItems`
- `src/db/schema/audit.ts`: `auditEvents`, `backgroundJobs`
- `src/db/schema/auth.ts`: `users`, `accounts`, `sessions`, `verificationTokens`, `twoFactor`, `passkeys`, `loginAttempts`
- `src/db/schema/clients.ts`: `clients`, `clientContacts`
- `src/db/schema/collaboration.ts`: `notes`, `comments`, `tasks`, `timelineEvents`, `timeEntries`
- `src/db/schema/engagements.ts`: `engagements`, `engagementMembers`, `engagementContacts`, `scopeVersions`, `scopeItems`, `rulesOfEngagement`, `ruleAcknowledgements`, `engagementTransitions`
- `src/db/schema/enums.ts`: `organisationRoleEnum`, `engagementStatusEnum`, `severityEnum`, `findingStatusEnum`, `reportStatusEnum`, `evidenceClassificationEnum`, `taskStatusEnum`, `taskPriorityEnum`
- `src/db/schema/evidence.ts`: `evidence`, `evidenceFindings`, `retestEvidence`, `evidenceAnnotations`, `evidenceLegalHolds`
- `src/db/schema/findings.ts`: `FrameworkMapping`, `findingTemplates`, `findings`, `RiskMatrixDefinition`, `riskMatrices`, `findingAssets`, `findingVersions`, `findingTransitions`, `retestAttempts`, `remediationUpdates`, `retestNotes`
- `src/db/schema/index.ts`
- `src/db/schema/integrations.ts`: `serviceAccounts`, `apiKeys`, `webhooks`, `webhookDeliveries`, `notificationChannels`, `notifications`, `notificationDeliveries`, `aiConfigurations`, `aiAssistRuns`, `importRuns`, `importItems`
- `src/db/schema/organisations.ts`: `SecurityPolicy`, `organisations`, `organisationMembers`, `organisationInvitations`
- `src/db/schema/platform.ts`: `programs`, `opportunities`, `slaPolicies`, `savedViews`, `commentRevisions`, `integrationConnections`, `scimTokens`, `locales`
- `src/db/schema/reports.ts`: `ReportFormat`, `ReportCondition`, `ReportSectionDefinition`, `ReportExam`, `ReportTemplateDefinition`, `reportTemplates`, `reports`, `reportVersions`, `reportTransitions`, `reportReviews`
- `src/db/schema/runbooks.ts`: `runbookTemplates`, `runbookTemplateSteps`, `engagementRunbooks`, `engagementRunbookSteps`
- `src/db/tenant.ts`: `TENANT_ROLE`, `TenantScopeMismatchError`, `tenantRoleAvailable`, `resetTenantRoleCheck`, `withTenant`, `currentTenantOrganisationId`, `savepointIfScoped`, `TenantScopeEndedError`, `withSystemDb`
- `src/lib/api/authentication.ts`: `ApiAuthenticationError`, `ApiPrincipal`, `authenticateApiRequest`, `requireApiBearer`, `bearerToken`, `apiReadContext`, `serviceAccountDeniedPermissions`, `apiWriteContext`, `apiReadContextWithPermission`, `createApiCredential`, `revokeApiCredential`, `apiScopes`, `type ApiScope`, `defaultApiKeyLifetimeDays`, `maxApiKeyLifetimeDays`, `runInOrganisation`
- `src/lib/api/responses.ts`: `resolveRequestId`, `apiError`, `apiNotFound`
- `src/lib/api/scopes.ts`: `apiScopes`, `ApiScope`, `mcpRecommendedScopes`
- `src/lib/audit/log.ts`: `redactAuditValues`, `recordAudit`
- `src/lib/auth/active-organisation.ts`: `activeOrganisationCookie`, `OrganisationSessionRevokedError`, `resolveActiveOrganisation`, `resolvePageOrganisation`
- `src/lib/auth/errors.ts`: `AuthenticationRequiredError`
- `src/lib/auth/membership-sessions.ts`: `sessionRevokedForMembership`
- `src/lib/auth/mfa-modes.ts`: `MFA_MODES`, `MfaMode`
- `src/lib/auth/mfa-policy.ts`: `MFA_REQUIRED_MESSAGE`, `MFA_ENROLMENT_PATH`, `MfaRequiredError`, `MfaEnforcementInput`, `MfaEnforcementDecision`, `decideMfaEnforcement`, `isAccountSecurityPath`, `isAuthApiPath`, `mfaAccessDecision`, `loadMfaEnforcement`, `MFA_MODES`, `type MfaMode`
- `src/lib/auth/pathname-signature.ts`: `PATHNAME_HEADER`, `REQUEST_METHOD_HEADER`, `PATHNAME_SIGNATURE_HEADER`, `SignedRequest`, `signRequest`, `verifiedRequest`, `verifiedRequestFromHeaders`
- `src/lib/auth/secret.ts`: `DEVELOPMENT_AUTH_SECRET`, `isPlaceholderAuthSecret`, `resolveAuthSecret`
- `src/lib/auth/session.ts`: `getSession`, `requireSession`, `requirePageSession`, `AuthenticationRequiredError`
- `src/lib/errors.ts`: `userFacingError`
- `src/lib/observability/logger.ts`: `redactSensitive`, `structuredLog`
- `src/lib/permissions/access.ts`: `AccessActor`, `EngagementAccessError`, `engagementVisibility`, `withEngagementAccess`, `canListAllClients`, `clientVisibility`
- `src/lib/permissions/matrix.ts`: `roles`, `Role`, `permissions`, `Permission`, `permissionMatrix`, `hasPermission`, `organisationWideRoles`, `roleRank`, `engagementBoundPermissions`, `isOrganisationWideRole`, `isEngagementBoundPermission`, `serviceAccountPermissions`, `serviceAccountHasPermission`, `canSeeAllEngagements`, `canGrantRole`, `grantableRoles`, `effectiveRoles`, `assertPermissionMatrix`
- `src/lib/permissions/portal.ts`: `PortalActor`, `PortalNotFoundError`, `portalEngagementQuery`, `canWritePortal`, `requirePortalEngagement`
- `src/lib/permissions/require.ts`: `PermissionDeniedError`, `guardOrganisationMfa`, `requireOrganisationContext`, `runInOrganisation`, `requireInternalOrganisationContext`, `rolesForOperation`, `assertEngagementAccess`, `assertActorEngagementAccess`, `requirePermission`, `requireActorPermission`
- `src/lib/permissions/visibility.ts`: `visibleToAuthor`
- `src/lib/security/internal-path.ts`: `isSafeInternalPath`, `safeInternalPath`
- `src/lib/security/request-body.ts`: `RequestBodyTooLargeError`, `maxUploadRequestBytes`, `readBodyWithLimit`, `defaultJsonBodyLimit`, `scannerImportEnvelopeBytes`, `InvalidJsonBodyError`, `jsonWithLimit`, `optionalJsonWithLimit`, `formDataWithLimit`
- `src/lib/utils.ts`: `cn`, `formatDate`
- `src/server/repositories/tenant.ts`: `TenantScope`, `EngagementAccessScope`, `tenantWhere`, `listClients`, `getClient`, `listEngagements`, `getEngagement`

## UI components

- `src/app/(app)/error.tsx`
- `src/app/(app)/layout.tsx`
- `src/app/(portal)/portal/error.tsx`
- `src/app/(portal)/portal/layout.tsx`
- `src/app/global-error.tsx`
- `src/app/layout.tsx`
- `src/app/not-found.tsx`
- `src/components/radix-pointer-events-reset.tsx`
- `src/components/route-error.tsx`
- `src/components/ui/button.tsx`
- `src/components/ui/confirm-button.tsx`
- `src/components/ui/status-pill.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/db/tenant.integration.test.ts` (10 cases)
  - [ ] connects as a superuser that can still assume the tenant role
  - [ ] restricts unfiltered reads to the scoped organisation
  - [ ] rejects writes for another organisation with the WITH CHECK clause
  - [ ] leaves the owner path outside a scope unrestricted
  - [ ] runs nested db.transaction calls as savepoints of the tenant transaction
  - [ ] refuses to nest a scope for a different organisation
  - [ ] refuses db use from deferred work after the scope ends
  - [ ] lets deferred work open a fresh tenant scope explicitly
  - [ ] scopes /api/v1 handlers to the API key
  - [ ] isolates concurrent scopes for different organisations
- `src/db/tenant.test.ts` (2 cases)
  - [ ] sets only the organisation setting and warns once
  - [ ] rejects identifiers that are not organisation UUIDs
- `src/lib/api/authentication.test.ts` (7 cases)
  - [ ] allows authoring permissions on the allow-list
  - [ ] keeps the deny-list export consistent with the allow-list
  - [ ] denies service-account keys administrative reads
  - [ ] role-checks personal keys against the owner
  - [ ] requires the permission for session callers
  - [ ] rejects expiries in the past or beyond 365 days
  - [ ] stores an expiry within the limit
- `src/lib/auth/mfa-policy.test.ts` (17 cases)
  - [ ] treats enrolled MFA as satisfied and still stamps a missing clock
  - [ ] blocks immediately when grace is missing, zero, negative, or not a finite number
  - [ ] allows a positive grace window from now when enforcement has not started
  - [ ] allows until enforcedAt plus grace days, then blocks
  - [ ] accepts a fractional grace period
  - [ ] treats an invalid enforcement timestamp as unset
  - [ ] lets the enrolment page render and leaves auth enrolment open
  - [ ] fails closed for API calls, server actions, and an unknown path
  - [ ] redirects other blocked pages
  - [ ] denies a no-JS form POST to the account security page
  - [ ] denies when the method is unknown
  - [ ] still allows HEAD and auth API calls of any method
  - [ ] denies an /api/v1 request that spoofs an exempt x-pathname
  - [ ] still allows the account security page when the proxy signed a GET
  - [ ] denies a signed POST to /account/security with no next-action header
  - [ ] denies a POST that relabels itself as GET
  - [ ] uses a stable message
- `src/lib/auth/pathname-signature.test.ts` (7 cases)
  - [ ] ignores a spoofed pathname without a signature
  - [ ] returns the method and pathname when the proxy signature verifies
  - [ ] binds the method, so a signed GET cannot vouch for a POST
  - [ ] rejects methods that could shift the signed boundary
  - [ ] rejects tampered pathnames, signatures and other secrets
  - [ ] refuses to sign or verify without a secret
  - [ ] resolves the same secret as auth.ts, with a non-production fallback
- `src/lib/errors.test.ts` (4 cases)
  - [ ] returns the first Zod issue instead of the JSON issue dump
  - [ ] hides Drizzle query errors that embed SQL and params
  - [ ] hides raw Postgres errors identified by SQLSTATE code
  - [ ] keeps domain error messages and falls back for non-errors
- `src/lib/observability/logger.test.ts` (1 cases)
  - [ ] redacts nested secrets and payloads without mutating safe context
- `src/lib/permissions/matrix.test.ts` (6 cases)
  - [ ] covers every role and passes independence guards
  - [ ] contains only declared permissions
  - [ ] does not grant publication or restricted evidence to ordinary client users
  - [ ] prevents administrators from granting owner or platform roles
  - [ ] does not let consultants act on unassigned engagements
  - [ ] limits service accounts to an explicit authoring allow-list
- `src/lib/security/internal-path.test.ts` (1 cases)
  - [ ] keeps same-origin paths and query strings
- `src/lib/security/request-body.test.ts` (11 cases)
  - [ ] accepts a body exactly at the limit
  - [ ] aborts a streamed body without content-length once over the limit
  - [ ] rejects an oversized content-length before reading
  - [ ] parses form data within the limit
  - [ ] derives the aggregate cap from MAX_UPLOAD_BYTES unless overridden
  - [ ] parses UTF-8 JSON within the limit
  - [ ] rejects a body over the default 1 MiB limit with 413
  - [ ] rejects an oversized streamed body without content-length
  - [ ] honours a custom limit and declared content-length
  - [ ] maps malformed, empty and non-UTF-8 bodies to 400
  - [ ] treats an empty optional body as an empty object
- `src/server/repositories/tenant.integration.test.ts` (1 cases)
  - [ ] never returns a record through another organisation scope

## Other files

- `scripts/run-migrations.ts`
- `src/app/globals.css`
- `src/db/migrations/0000_shocking_dreadnoughts.sql`
- `src/db/migrations/0001_plain_mephistopheles.sql`
- `src/db/migrations/0002_tiresome_mystique.sql`
- `src/db/migrations/0003_flimsy_taskmaster.sql`
- `src/db/migrations/0004_nostalgic_demogoblin.sql`
- `src/db/migrations/0005_happy_newton_destine.sql`
- `src/db/migrations/0006_damp_lockjaw.sql`
- `src/db/migrations/0007_icy_piledriver.sql`
- `src/db/migrations/0008_graceful_patch.sql`
- `src/db/migrations/0009_aromatic_hercules.sql`
- `src/db/migrations/0010_runbook_execution.sql`
- `src/db/migrations/0011_rare_randall.sql`
- `src/db/migrations/0012_better_auth_1_7_mfa.sql`
- `src/db/migrations/0013_search_and_audit.sql`
- `src/db/migrations/0014_tier2_platform.sql`
- `src/db/migrations/0015_member_session_revocation.sql`
- `src/db/migrations/0016_tenant_rls_role.sql`
- `src/db/migrations/0017_report_redaction_terms.sql`
- `src/db/migrations/meta/0000_snapshot.json`
- `src/db/migrations/meta/0001_snapshot.json`
- `src/db/migrations/meta/0002_snapshot.json`
- `src/db/migrations/meta/0003_snapshot.json`
- `src/db/migrations/meta/0004_snapshot.json`
- `src/db/migrations/meta/0005_snapshot.json`
- `src/db/migrations/meta/0006_snapshot.json`
- `src/db/migrations/meta/0007_snapshot.json`
- `src/db/migrations/meta/0008_snapshot.json`
- `src/db/migrations/meta/0009_snapshot.json`
- `src/db/migrations/meta/0010_snapshot.json`
- `src/db/migrations/meta/0011_snapshot.json`
- `src/db/migrations/meta/0012_snapshot.json`
- `src/db/migrations/meta/0015_snapshot.json`
- `src/db/migrations/meta/0017_snapshot.json`
- `src/db/migrations/meta/_journal.json`
- `src/proxy.ts`
- `src/server/testing/delete-audit-events.ts`
- `src/test/server-only.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/{config,db,httpx,apperr,authz,auth/session,audit,events,storage,email,server,webui,app}`
- Web: `web/src/{app,lib,components/ui,routes/index.ts,routes/types.ts,styles}`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET | `/api/health` | `src/app/api/health/route.ts` |
| GET | `/api/ready` | `src/app/api/ready/route.ts` |

## Services and libraries (exports)

- `src/db/index.ts`: `Database`, `DatabaseTransaction`, `TenantScope`, `tenantScopeStorage`, `TenantScopeEndedError`, `tenantScopeState`, `activeTenantScope`, `withSystemDb`, `db`, `schema`, `sqlClient`
- `src/db/schema/asset-links.ts`: `assetEvidence`, `assetTasks`, `assetNotes`, `assetRetestAttempts`
- `src/db/schema/assets.ts`: `assets`, `assetScopeItems`
- `src/db/schema/audit.ts`: `auditEvents`, `backgroundJobs`
- `src/db/schema/auth.ts`: `users`, `accounts`, `sessions`, `verificationTokens`, `twoFactor`, `passkeys`, `loginAttempts`
- `src/db/schema/clients.ts`: `clients`, `clientContacts`
- `src/db/schema/collaboration.ts`: `notes`, `comments`, `tasks`, `timelineEvents`, `timeEntries`
- `src/db/schema/engagements.ts`: `engagements`, `engagementMembers`, `engagementContacts`, `scopeVersions`, `scopeItems`, `rulesOfEngagement`, `ruleAcknowledgements`, `engagementTransitions`
- `src/db/schema/enums.ts`: `organisationRoleEnum`, `engagementStatusEnum`, `severityEnum`, `findingStatusEnum`, `reportStatusEnum`, `evidenceClassificationEnum`, `taskStatusEnum`, `taskPriorityEnum`
- `src/db/schema/evidence.ts`: `evidence`, `evidenceFindings`, `retestEvidence`, `evidenceAnnotations`, `evidenceLegalHolds`
- `src/db/schema/findings.ts`: `FrameworkMapping`, `findingTemplates`, `findings`, `RiskMatrixDefinition`, `riskMatrices`, `findingAssets`, `findingVersions`, `findingTransitions`, `retestAttempts`, `remediationUpdates`, `retestNotes`
- `src/db/schema/index.ts`
- `src/db/schema/integrations.ts`: `serviceAccounts`, `apiKeys`, `webhooks`, `webhookDeliveries`, `notificationChannels`, `notifications`, `notificationDeliveries`, `aiConfigurations`, `aiAssistRuns`, `importRuns`, `importItems`
- `src/db/schema/organisations.ts`: `SecurityPolicy`, `organisations`, `organisationMembers`, `organisationInvitations`
- `src/db/schema/platform.ts`: `programs`, `opportunities`, `slaPolicies`, `savedViews`, `commentRevisions`, `integrationConnections`, `scimTokens`, `locales`
- `src/db/schema/reports.ts`: `ReportFormat`, `ReportCondition`, `ReportSectionDefinition`, `ReportExam`, `ReportTemplateDefinition`, `reportTemplates`, `reports`, `reportVersions`, `reportTransitions`, `reportReviews`
- `src/db/schema/runbooks.ts`: `runbookTemplates`, `runbookTemplateSteps`, `engagementRunbooks`, `engagementRunbookSteps`
- `src/db/tenant.ts`: `TENANT_ROLE`, `TenantScopeMismatchError`, `tenantRoleAvailable`, `resetTenantRoleCheck`, `withTenant`, `currentTenantOrganisationId`, `savepointIfScoped`, `TenantScopeEndedError`, `withSystemDb`
- `src/lib/api/authentication.ts`: `ApiAuthenticationError`, `ApiPrincipal`, `authenticateApiRequest`, `requireApiBearer`, `bearerToken`, `apiReadContext`, `serviceAccountDeniedPermissions`, `apiWriteContext`, `apiReadContextWithPermission`, `createApiCredential`, `revokeApiCredential`, `apiScopes`, `type ApiScope`, `defaultApiKeyLifetimeDays`, `maxApiKeyLifetimeDays`, `runInOrganisation`
- `src/lib/api/responses.ts`: `resolveRequestId`, `apiError`, `apiNotFound`
- `src/lib/api/scopes.ts`: `apiScopes`, `ApiScope`, `mcpRecommendedScopes`
- `src/lib/audit/log.ts`: `redactAuditValues`, `recordAudit`
- `src/lib/auth/active-organisation.ts`: `activeOrganisationCookie`, `OrganisationSessionRevokedError`, `resolveActiveOrganisation`, `resolvePageOrganisation`
- `src/lib/auth/errors.ts`: `AuthenticationRequiredError`
- `src/lib/auth/membership-sessions.ts`: `sessionRevokedForMembership`
- `src/lib/auth/mfa-modes.ts`: `MFA_MODES`, `MfaMode`
- `src/lib/auth/mfa-policy.ts`: `MFA_REQUIRED_MESSAGE`, `MFA_ENROLMENT_PATH`, `MfaRequiredError`, `MfaEnforcementInput`, `MfaEnforcementDecision`, `decideMfaEnforcement`, `isAccountSecurityPath`, `isAuthApiPath`, `mfaAccessDecision`, `loadMfaEnforcement`, `MFA_MODES`, `type MfaMode`
- `src/lib/auth/pathname-signature.ts`: `PATHNAME_HEADER`, `REQUEST_METHOD_HEADER`, `PATHNAME_SIGNATURE_HEADER`, `SignedRequest`, `signRequest`, `verifiedRequest`, `verifiedRequestFromHeaders`
- `src/lib/auth/secret.ts`: `DEVELOPMENT_AUTH_SECRET`, `isPlaceholderAuthSecret`, `resolveAuthSecret`
- `src/lib/auth/session.ts`: `getSession`, `requireSession`, `requirePageSession`, `AuthenticationRequiredError`
- `src/lib/errors.ts`: `userFacingError`
- `src/lib/observability/logger.ts`: `redactSensitive`, `structuredLog`
- `src/lib/permissions/access.ts`: `AccessActor`, `EngagementAccessError`, `engagementVisibility`, `withEngagementAccess`, `canListAllClients`, `clientVisibility`
- `src/lib/permissions/matrix.ts`: `roles`, `Role`, `permissions`, `Permission`, `permissionMatrix`, `hasPermission`, `organisationWideRoles`, `roleRank`, `engagementBoundPermissions`, `isOrganisationWideRole`, `isEngagementBoundPermission`, `serviceAccountPermissions`, `serviceAccountHasPermission`, `canSeeAllEngagements`, `canGrantRole`, `grantableRoles`, `effectiveRoles`, `assertPermissionMatrix`
- `src/lib/permissions/portal.ts`: `PortalActor`, `PortalNotFoundError`, `portalEngagementQuery`, `canWritePortal`, `requirePortalEngagement`
- `src/lib/permissions/require.ts`: `PermissionDeniedError`, `guardOrganisationMfa`, `requireOrganisationContext`, `runInOrganisation`, `requireInternalOrganisationContext`, `rolesForOperation`, `assertEngagementAccess`, `assertActorEngagementAccess`, `requirePermission`, `requireActorPermission`
- `src/lib/permissions/visibility.ts`: `visibleToAuthor`
- `src/lib/security/internal-path.ts`: `isSafeInternalPath`, `safeInternalPath`
- `src/lib/security/request-body.ts`: `RequestBodyTooLargeError`, `maxUploadRequestBytes`, `readBodyWithLimit`, `defaultJsonBodyLimit`, `scannerImportEnvelopeBytes`, `InvalidJsonBodyError`, `jsonWithLimit`, `optionalJsonWithLimit`, `formDataWithLimit`
- `src/lib/utils.ts`: `cn`, `formatDate`
- `src/server/repositories/tenant.ts`: `TenantScope`, `EngagementAccessScope`, `tenantWhere`, `listClients`, `getClient`, `listEngagements`, `getEngagement`

## UI components

- `src/app/(app)/error.tsx`
- `src/app/(app)/layout.tsx`
- `src/app/(portal)/portal/error.tsx`
- `src/app/(portal)/portal/layout.tsx`
- `src/app/global-error.tsx`
- `src/app/layout.tsx`
- `src/app/not-found.tsx`
- `src/components/radix-pointer-events-reset.tsx`
- `src/components/route-error.tsx`
- `src/components/ui/button.tsx`
- `src/components/ui/confirm-button.tsx`
- `src/components/ui/status-pill.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/db/tenant.integration.test.ts` (10 cases)
  - [ ] connects as a superuser that can still assume the tenant role
  - [ ] restricts unfiltered reads to the scoped organisation
  - [ ] rejects writes for another organisation with the WITH CHECK clause
  - [ ] leaves the owner path outside a scope unrestricted
  - [ ] runs nested db.transaction calls as savepoints of the tenant transaction
  - [ ] refuses to nest a scope for a different organisation
  - [ ] refuses db use from deferred work after the scope ends
  - [ ] lets deferred work open a fresh tenant scope explicitly
  - [ ] scopes /api/v1 handlers to the API key
  - [ ] isolates concurrent scopes for different organisations
- `src/db/tenant.test.ts` (2 cases)
  - [ ] sets only the organisation setting and warns once
  - [ ] rejects identifiers that are not organisation UUIDs
- `src/lib/api/authentication.test.ts` (7 cases)
  - [ ] allows authoring permissions on the allow-list
  - [ ] keeps the deny-list export consistent with the allow-list
  - [ ] denies service-account keys administrative reads
  - [ ] role-checks personal keys against the owner
  - [ ] requires the permission for session callers
  - [ ] rejects expiries in the past or beyond 365 days
  - [ ] stores an expiry within the limit
- `src/lib/auth/mfa-policy.test.ts` (17 cases)
  - [ ] treats enrolled MFA as satisfied and still stamps a missing clock
  - [ ] blocks immediately when grace is missing, zero, negative, or not a finite number
  - [ ] allows a positive grace window from now when enforcement has not started
  - [ ] allows until enforcedAt plus grace days, then blocks
  - [ ] accepts a fractional grace period
  - [ ] treats an invalid enforcement timestamp as unset
  - [ ] lets the enrolment page render and leaves auth enrolment open
  - [ ] fails closed for API calls, server actions, and an unknown path
  - [ ] redirects other blocked pages
  - [ ] denies a no-JS form POST to the account security page
  - [ ] denies when the method is unknown
  - [ ] still allows HEAD and auth API calls of any method
  - [ ] denies an /api/v1 request that spoofs an exempt x-pathname
  - [ ] still allows the account security page when the proxy signed a GET
  - [ ] denies a signed POST to /account/security with no next-action header
  - [ ] denies a POST that relabels itself as GET
  - [ ] uses a stable message
- `src/lib/auth/pathname-signature.test.ts` (7 cases)
  - [ ] ignores a spoofed pathname without a signature
  - [ ] returns the method and pathname when the proxy signature verifies
  - [ ] binds the method, so a signed GET cannot vouch for a POST
  - [ ] rejects methods that could shift the signed boundary
  - [ ] rejects tampered pathnames, signatures and other secrets
  - [ ] refuses to sign or verify without a secret
  - [ ] resolves the same secret as auth.ts, with a non-production fallback
- `src/lib/errors.test.ts` (4 cases)
  - [ ] returns the first Zod issue instead of the JSON issue dump
  - [ ] hides Drizzle query errors that embed SQL and params
  - [ ] hides raw Postgres errors identified by SQLSTATE code
  - [ ] keeps domain error messages and falls back for non-errors
- `src/lib/observability/logger.test.ts` (1 cases)
  - [ ] redacts nested secrets and payloads without mutating safe context
- `src/lib/permissions/matrix.test.ts` (6 cases)
  - [ ] covers every role and passes independence guards
  - [ ] contains only declared permissions
  - [ ] does not grant publication or restricted evidence to ordinary client users
  - [ ] prevents administrators from granting owner or platform roles
  - [ ] does not let consultants act on unassigned engagements
  - [ ] limits service accounts to an explicit authoring allow-list
- `src/lib/security/internal-path.test.ts` (1 cases)
  - [ ] keeps same-origin paths and query strings
- `src/lib/security/request-body.test.ts` (11 cases)
  - [ ] accepts a body exactly at the limit
  - [ ] aborts a streamed body without content-length once over the limit
  - [ ] rejects an oversized content-length before reading
  - [ ] parses form data within the limit
  - [ ] derives the aggregate cap from MAX_UPLOAD_BYTES unless overridden
  - [ ] parses UTF-8 JSON within the limit
  - [ ] rejects a body over the default 1 MiB limit with 413
  - [ ] rejects an oversized streamed body without content-length
  - [ ] honours a custom limit and declared content-length
  - [ ] maps malformed, empty and non-UTF-8 bodies to 400
  - [ ] treats an empty optional body as an empty object
- `src/server/repositories/tenant.integration.test.ts` (1 cases)
  - [ ] never returns a record through another organisation scope

## Other files

- `scripts/run-migrations.ts`
- `src/app/globals.css`
- `src/db/migrations/0000_shocking_dreadnoughts.sql`
- `src/db/migrations/0001_plain_mephistopheles.sql`
- `src/db/migrations/0002_tiresome_mystique.sql`
- `src/db/migrations/0003_flimsy_taskmaster.sql`
- `src/db/migrations/0004_nostalgic_demogoblin.sql`
- `src/db/migrations/0005_happy_newton_destine.sql`
- `src/db/migrations/0006_damp_lockjaw.sql`
- `src/db/migrations/0007_icy_piledriver.sql`
- `src/db/migrations/0008_graceful_patch.sql`
- `src/db/migrations/0009_aromatic_hercules.sql`
- `src/db/migrations/0010_runbook_execution.sql`
- `src/db/migrations/0011_rare_randall.sql`
- `src/db/migrations/0012_better_auth_1_7_mfa.sql`
- `src/db/migrations/0013_search_and_audit.sql`
- `src/db/migrations/0014_tier2_platform.sql`
- `src/db/migrations/0015_member_session_revocation.sql`
- `src/db/migrations/0016_tenant_rls_role.sql`
- `src/db/migrations/0017_report_redaction_terms.sql`
- `src/db/migrations/meta/0000_snapshot.json`
- `src/db/migrations/meta/0001_snapshot.json`
- `src/db/migrations/meta/0002_snapshot.json`
- `src/db/migrations/meta/0003_snapshot.json`
- `src/db/migrations/meta/0004_snapshot.json`
- `src/db/migrations/meta/0005_snapshot.json`
- `src/db/migrations/meta/0006_snapshot.json`
- `src/db/migrations/meta/0007_snapshot.json`
- `src/db/migrations/meta/0008_snapshot.json`
- `src/db/migrations/meta/0009_snapshot.json`
- `src/db/migrations/meta/0010_snapshot.json`
- `src/db/migrations/meta/0011_snapshot.json`
- `src/db/migrations/meta/0012_snapshot.json`
- `src/db/migrations/meta/0015_snapshot.json`
- `src/db/migrations/meta/0017_snapshot.json`
- `src/db/migrations/meta/_journal.json`
- `src/proxy.ts`
- `src/server/testing/delete-audit-events.ts`
- `src/test/server-only.ts`

<!-- domain notes -->

## Notes and progress

_Domain agent: record decisions, deviations and verification here._
