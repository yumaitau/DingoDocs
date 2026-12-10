# Parity inventory: integrations-ops

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/integrationsops (+ internal/jobs, internal/outbound, internal/integrationcrypto)`
- Web: `web/src/routes/integrationsops.tsx, web/src/domains/integrationsops/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/integrations` | `src/app/(app)/integrations/page.tsx` | Integrations and automation |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/internal/jobs/run` | `src/app/api/internal/jobs/run/route.ts` |
| POST | `/api/internal/jobs/start` | `src/app/api/internal/jobs/start/route.go` |
| GET, POST | `/api/v1/notification-channels` | `src/app/api/v1/notification-channels/route.ts` |
| POST | `/api/v1/webhooks/:id/rotate` | `src/app/api/v1/webhooks/[id]/rotate/route.ts` |
| GET, POST | `/api/v1/webhooks` | `src/app/api/v1/webhooks/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/integrations.ts`
  - [ ] `SecretActionState`
  - [ ] `createApiKeyAction`
  - [ ] `revokeApiKeyAction`
  - [ ] `createWebhookAction`
  - [ ] `rotateWebhookAction`
  - [ ] `createNotificationChannelAction`
  - [ ] `configureAiAction`
  - [ ] `requestAiDraftAction`

## Services and libraries (exports)

- `src/lib/api/key-lifetime.ts`: `maxApiKeyLifetimeDays`, `defaultApiKeyLifetimeDays`, `assertApiKeyExpiry`, `apiKeyExpiryFromDate`, `apiKeyDateBounds`
- `src/lib/email/send.ts`: `smtpTransportOptions`, `sendAuthenticationEmail`
- `src/lib/integrations/constants.ts`: `notificationProviders`, `aiProviders`, `aiConfirmation`
- `src/lib/integrations/crypto.ts`: `integrationEncryptionKeyMaterial`, `encryptIntegrationSecret`, `decryptIntegrationSecret`
- `src/lib/jobs/internal-token.ts`: `internalJobToken`, `verifyInternalJobRequest`
- `src/lib/jobs/runner.ts`: `startJobRunner`
- `src/lib/jobs/service.ts`: `JOB_LEASE_SECONDS`, `claimJobs`, `completeJob`, `failJob`, `processNextJobs`, `runNodeJob`
- `src/lib/marketplace/aws/container-client.ts`: `AwsContainerLicenseCheckout`, `AwsContainerLicenseClient`, `awsContainerLicenseClient`
- `src/lib/marketplace/aws/container-license.ts`: `AWS_MARKETPLACE_LICENSE_REVALIDATE_MS`, `AWS_MARKETPLACE_STARTUP_RETRY_ATTEMPTS`, `AWS_MARKETPLACE_STARTUP_RETRY_MS`, `AWS_MARKETPLACE_TRANSIENT_FAILURE_LIMIT`, `AWS_MARKETPLACE_USAGE_ENTITLEMENT`, `AwsMarketplaceLicenseError`, `RevalidationState`, `MarketplaceLicenseLease`, `resolveAwsRuntimeRegion`, `assertAwsMarketplaceContainerLicense`, `enforceAwsMarketplaceLicenseOrExit`, `runMarketplaceRevalidationTick`
- `src/lib/marketplace/aws/identity.generated.ts`: `GENERATED_DISTRIBUTION`, `GENERATED_MARKETPLACE_IDENTITY`
- `src/lib/marketplace/aws/identity.ts`: `DingoDocsDistribution`, `AwsMarketplaceIdentity`, `DINGODOCS_DISTRIBUTION`, `AWS_MARKETPLACE_IDENTITY`, `isAwsMarketplaceDistribution`
- `src/lib/observability/telemetry.ts`: `withSpan`
- `src/lib/security/outbound-url.ts`: `OutboundUrlError`, `OutboundHttpError`, `HostLookup`, `OutboundUrlOptions`, `outboundFetchInit`, `assertPublicHttpUrl`, `OutboundRequestInit`, `outboundFetch`, `outboundErrorCategory`
- `src/lib/storage/azure-blob.ts`: `AzureBlobProviderDeps`, `AzureBlobStorageProvider`
- `src/lib/storage/index.ts`: `storage`, `storageForRegion`
- `src/lib/storage/local.ts`: `LocalStorageProvider`
- `src/lib/storage/s3.ts`: `downloadContentType`, `attachmentDisposition`, `inlineDisposition`, `S3StorageProvider`
- `src/lib/storage/types.ts`: `StoredObject`, `PutObjectInput`, `DownloadUrlOptions`, `StorageProvider`
- `src/server/services/ado.ts`: `IntegrationActor`, `saveAzureDevOpsConnection`, `createAzureDevOpsIssue`
- `src/server/services/ai.ts`: `findingAssistActions`, `FindingAssistAction`, `configureAiProvider`, `providerBaseUrl`, `requestAiDraft`, `requestFindingAssist`, `listCaptionImages`, `aiConfirmation`, `aiProviders`
- `src/server/services/domain-events.ts`: `CLIENT_VISIBLE_EVENT_TYPES`, `DomainEventAudience`, `isClientVisibleEventType`, `withClientAudience`, `emitDomainEvent`
- `src/server/services/github-issues.ts`: `IntegrationActor`, `saveGitHubIssuesConnection`, `createGitHubIssue`
- `src/server/services/jira.ts`: `IntegrationActor`, `saveJiraConnection`, `testJiraConnection`, `pushFindingToJira`, `pullJiraStatus`
- `src/server/services/notifications.ts`: `createNotificationChannel`, `queueNotification`, `deliverNotificationJob`, `notificationProviders`
- `src/server/services/servicenow.ts`: `IntegrationActor`, `saveServiceNowConnection`, `createServiceNowIncident`
- `src/server/services/webhooks.ts`: `IntegrationActor`, `signWebhookPayload`, `verifyWebhookSignature`, `createWebhook`, `rotateWebhookSecret`, `enqueueWebhookEvent`, `deliverWebhookJob`, `listWebhookFailures`

## UI components

- `src/app/(app)/integrations/integration-forms.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/api/key-lifetime.test.ts` (4 cases)
  - [ ] defaults to 90 days when no date is chosen
  - [ ] expires at the end of the chosen UTC day
  - [ ] accepts the last selectable date by capping at 365 days
  - [ ] rejects dates beyond 365 days or in the past
- `src/lib/email/send.test.ts` (4 cases)
  - [ ] uses the native SES provider without SMTP credentials
  - [ ] rejects disabled delivery while verification is required
  - [ ] preserves SMTP delivery for existing deployments
  - [ ] requires STARTTLS when SMTP does not use implicit TLS
- `src/lib/integrations/crypto.test.ts` (5 cases)
  - [ ] throws in production when INTEGRATION_ENCRYPTION_KEY is missing
  - [ ] throws in production when INTEGRATION_ENCRYPTION_KEY is a placeholder
  - [ ] ignores BETTER_AUTH_SECRET in production
  - [ ] prefers INTEGRATION_ENCRYPTION_KEY outside production
  - [ ] uses development fallbacks and warns once
- `src/lib/jobs/internal-token.test.ts` (3 cases)
  - [ ] matches the Go worker
  - [ ] accepts only the exact bearer token
  - [ ] refuses everything without a usable secret
- `src/lib/jobs/service.integration.test.ts` (2 cases)
  - [ ] reclaims an expired running job and fences the late original worker
  - [ ] dead-letters an expired running job that used its final attempt
- `src/lib/marketplace/aws/container-license.test.ts` (8 cases)
  - [ ] keeps community builds independent of buyer-controlled environment
  - [ ] checks the baked contract dimension in Marketplace builds
  - [ ] uses a fresh idempotency token for every checkout
  - [ ] fails closed when identity or entitlement is unavailable
  - [ ] uses usage entitlement when the single contract seat is already held
  - [ ] preserves transient heartbeat failures when the contract seat is held
  - [ ] revalidates with usage entitlement and checks in the consumed seat
  - [ ] tolerates two transient heartbeats, then fails closed
- `src/lib/security/outbound-url.test.ts` (9 cases)
  - [ ] accepts public HTTPS hosts after DNS resolution
  - [ ] rejects private literals, metadata hosts, and credentials
  - [ ] allows loopback HTTP only when explicitly requested
  - [ ] rejects hosts that resolve to a private address
  - [ ] rejects hostnames resolving to embedded private IPv4
  - [ ] refuses when any connect-time record is private
  - [ ] connects to the validated address and keeps the hostname
  - [ ] refuses redirects
  - [ ] never echoes raw error detail
- `src/lib/storage/azure-blob.test.ts` (6 cases)
  - [ ] requires AZURE_STORAGE_CONTAINER and account or connection string
  - [ ] presigns downloads with SharedKey SAS using safe content type and attachment disposition
  - [ ] presigns passive images with their stored content type using User Delegation SAS for Managed Identity
  - [ ] meters SHA-256 and size on put, and deletes on expectedSize mismatch
  - [ ] purges every version and snapshot of the exact key without touching siblings
  - [ ] checks container properties in healthCheck
- `src/lib/storage/s3.test.ts` (5 cases)
  - [ ] serves only passive image types with their stored type
  - [ ] encodes filenames so they cannot break the header
  - [ ] removes every version of the exact evidence key before its markers
  - [ ] keeps destruction pending when version listing is denied
  - [ ] presigns downloads as attachments with a safe content type
- `src/server/services/ai-base-url.test.ts` (5 cases)
  - [ ] allows loopback HTTP Ollama outside production
  - [ ] rejects tenant-supplied loopback or HTTP Ollama URLs in production
  - [ ] allows the operator-configured Ollama origin in production
  - [ ] trusts the standard local Ollama origin in production by default
  - [ ] keeps public HTTPS rules for production Ollama URLs
- `src/server/services/delivery-retention.integration.test.ts` (3 cases)
  - [ ] records a webhook attempt when fetch throws
  - [ ] rechecks the hold after waiting for a concurrent hold transaction
  - [ ] retries a failed storage deletion before recording destruction
- `src/server/services/domain-events.integration.test.ts` (4 cases)
  - [ ] sends client-visible engagement events only to that engagement
  - [ ] keeps internal engagement events from non-member staff and clients
  - [ ] never notifies clients about events without an engagement
  - [ ] only fans comment replies out to clients on client-visible threads
- `src/server/services/integrations.integration.test.ts` (5 cases)
  - [ ] shows API credentials once, hashes them, scopes them, and revalidates membership
  - [ ] rechecks personal write permissions after demotion while preserving service scopes
  - [ ] signs timestamped webhooks, redacts payloads, logs delivery, and rotates secrets
  - [ ] keeps notification content minimal and queues provider delivery
  - [ ] requires deployment, organisation, and per-request AI opt-in and records untrusted drafts

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/integrations-evidence.e2e.ts` (2 tests)
  - [ ] ${kind} credential enforces scopes and revocation
  - [ ] evidence ${classification} upload persists and downloads original bytes

## Other files

- `scripts/embed-marketplace-identity.mjs`
- `scripts/enforce-marketplace-license.ts`
- `scripts/esbuild-import-meta-url.js`
- `src/instrumentation.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/integrationsops (+ internal/jobs, internal/outbound, internal/integrationcrypto)`
- Web: `web/src/routes/integrationsops.tsx, web/src/domains/integrationsops/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/integrations` | `src/app/(app)/integrations/page.tsx` | Integrations and automation |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/internal/jobs/run` | `src/app/api/internal/jobs/run/route.ts` |
| POST | `/api/internal/jobs/start` | `src/app/api/internal/jobs/start/route.go` |
| GET, POST | `/api/v1/notification-channels` | `src/app/api/v1/notification-channels/route.ts` |
| POST | `/api/v1/webhooks/:id/rotate` | `src/app/api/v1/webhooks/[id]/rotate/route.ts` |
| GET, POST | `/api/v1/webhooks` | `src/app/api/v1/webhooks/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/integrations.ts`
  - [ ] `SecretActionState`
  - [ ] `createApiKeyAction`
  - [ ] `revokeApiKeyAction`
  - [ ] `createWebhookAction`
  - [ ] `rotateWebhookAction`
  - [ ] `createNotificationChannelAction`
  - [ ] `configureAiAction`
  - [ ] `requestAiDraftAction`

## Services and libraries (exports)

- `src/lib/api/key-lifetime.ts`: `maxApiKeyLifetimeDays`, `defaultApiKeyLifetimeDays`, `assertApiKeyExpiry`, `apiKeyExpiryFromDate`, `apiKeyDateBounds`
- `src/lib/email/send.ts`: `smtpTransportOptions`, `sendAuthenticationEmail`
- `src/lib/integrations/constants.ts`: `notificationProviders`, `aiProviders`, `aiConfirmation`
- `src/lib/integrations/crypto.ts`: `integrationEncryptionKeyMaterial`, `encryptIntegrationSecret`, `decryptIntegrationSecret`
- `src/lib/jobs/internal-token.ts`: `internalJobToken`, `verifyInternalJobRequest`
- `src/lib/jobs/runner.ts`: `startJobRunner`
- `src/lib/jobs/service.ts`: `JOB_LEASE_SECONDS`, `claimJobs`, `completeJob`, `failJob`, `processNextJobs`, `runNodeJob`
- `src/lib/marketplace/aws/container-client.ts`: `AwsContainerLicenseCheckout`, `AwsContainerLicenseClient`, `awsContainerLicenseClient`
- `src/lib/marketplace/aws/container-license.ts`: `AWS_MARKETPLACE_LICENSE_REVALIDATE_MS`, `AWS_MARKETPLACE_STARTUP_RETRY_ATTEMPTS`, `AWS_MARKETPLACE_STARTUP_RETRY_MS`, `AWS_MARKETPLACE_TRANSIENT_FAILURE_LIMIT`, `AWS_MARKETPLACE_USAGE_ENTITLEMENT`, `AwsMarketplaceLicenseError`, `RevalidationState`, `MarketplaceLicenseLease`, `resolveAwsRuntimeRegion`, `assertAwsMarketplaceContainerLicense`, `enforceAwsMarketplaceLicenseOrExit`, `runMarketplaceRevalidationTick`
- `src/lib/marketplace/aws/identity.generated.ts`: `GENERATED_DISTRIBUTION`, `GENERATED_MARKETPLACE_IDENTITY`
- `src/lib/marketplace/aws/identity.ts`: `DingoDocsDistribution`, `AwsMarketplaceIdentity`, `DINGODOCS_DISTRIBUTION`, `AWS_MARKETPLACE_IDENTITY`, `isAwsMarketplaceDistribution`
- `src/lib/observability/telemetry.ts`: `withSpan`
- `src/lib/security/outbound-url.ts`: `OutboundUrlError`, `OutboundHttpError`, `HostLookup`, `OutboundUrlOptions`, `outboundFetchInit`, `assertPublicHttpUrl`, `OutboundRequestInit`, `outboundFetch`, `outboundErrorCategory`
- `src/lib/storage/azure-blob.ts`: `AzureBlobProviderDeps`, `AzureBlobStorageProvider`
- `src/lib/storage/index.ts`: `storage`, `storageForRegion`
- `src/lib/storage/local.ts`: `LocalStorageProvider`
- `src/lib/storage/s3.ts`: `downloadContentType`, `attachmentDisposition`, `inlineDisposition`, `S3StorageProvider`
- `src/lib/storage/types.ts`: `StoredObject`, `PutObjectInput`, `DownloadUrlOptions`, `StorageProvider`
- `src/server/services/ado.ts`: `IntegrationActor`, `saveAzureDevOpsConnection`, `createAzureDevOpsIssue`
- `src/server/services/ai.ts`: `findingAssistActions`, `FindingAssistAction`, `configureAiProvider`, `providerBaseUrl`, `requestAiDraft`, `requestFindingAssist`, `listCaptionImages`, `aiConfirmation`, `aiProviders`
- `src/server/services/domain-events.ts`: `CLIENT_VISIBLE_EVENT_TYPES`, `DomainEventAudience`, `isClientVisibleEventType`, `withClientAudience`, `emitDomainEvent`
- `src/server/services/github-issues.ts`: `IntegrationActor`, `saveGitHubIssuesConnection`, `createGitHubIssue`
- `src/server/services/jira.ts`: `IntegrationActor`, `saveJiraConnection`, `testJiraConnection`, `pushFindingToJira`, `pullJiraStatus`
- `src/server/services/notifications.ts`: `createNotificationChannel`, `queueNotification`, `deliverNotificationJob`, `notificationProviders`
- `src/server/services/servicenow.ts`: `IntegrationActor`, `saveServiceNowConnection`, `createServiceNowIncident`
- `src/server/services/webhooks.ts`: `IntegrationActor`, `signWebhookPayload`, `verifyWebhookSignature`, `createWebhook`, `rotateWebhookSecret`, `enqueueWebhookEvent`, `deliverWebhookJob`, `listWebhookFailures`

## UI components

- `src/app/(app)/integrations/integration-forms.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/api/key-lifetime.test.ts` (4 cases)
  - [ ] defaults to 90 days when no date is chosen
  - [ ] expires at the end of the chosen UTC day
  - [ ] accepts the last selectable date by capping at 365 days
  - [ ] rejects dates beyond 365 days or in the past
- `src/lib/email/send.test.ts` (4 cases)
  - [ ] uses the native SES provider without SMTP credentials
  - [ ] rejects disabled delivery while verification is required
  - [ ] preserves SMTP delivery for existing deployments
  - [ ] requires STARTTLS when SMTP does not use implicit TLS
- `src/lib/integrations/crypto.test.ts` (5 cases)
  - [ ] throws in production when INTEGRATION_ENCRYPTION_KEY is missing
  - [ ] throws in production when INTEGRATION_ENCRYPTION_KEY is a placeholder
  - [ ] ignores BETTER_AUTH_SECRET in production
  - [ ] prefers INTEGRATION_ENCRYPTION_KEY outside production
  - [ ] uses development fallbacks and warns once
- `src/lib/jobs/internal-token.test.ts` (3 cases)
  - [ ] matches the Go worker
  - [ ] accepts only the exact bearer token
  - [ ] refuses everything without a usable secret
- `src/lib/jobs/service.integration.test.ts` (2 cases)
  - [ ] reclaims an expired running job and fences the late original worker
  - [ ] dead-letters an expired running job that used its final attempt
- `src/lib/marketplace/aws/container-license.test.ts` (8 cases)
  - [ ] keeps community builds independent of buyer-controlled environment
  - [ ] checks the baked contract dimension in Marketplace builds
  - [ ] uses a fresh idempotency token for every checkout
  - [ ] fails closed when identity or entitlement is unavailable
  - [ ] uses usage entitlement when the single contract seat is already held
  - [ ] preserves transient heartbeat failures when the contract seat is held
  - [ ] revalidates with usage entitlement and checks in the consumed seat
  - [ ] tolerates two transient heartbeats, then fails closed
- `src/lib/security/outbound-url.test.ts` (9 cases)
  - [ ] accepts public HTTPS hosts after DNS resolution
  - [ ] rejects private literals, metadata hosts, and credentials
  - [ ] allows loopback HTTP only when explicitly requested
  - [ ] rejects hosts that resolve to a private address
  - [ ] rejects hostnames resolving to embedded private IPv4
  - [ ] refuses when any connect-time record is private
  - [ ] connects to the validated address and keeps the hostname
  - [ ] refuses redirects
  - [ ] never echoes raw error detail
- `src/lib/storage/azure-blob.test.ts` (6 cases)
  - [ ] requires AZURE_STORAGE_CONTAINER and account or connection string
  - [ ] presigns downloads with SharedKey SAS using safe content type and attachment disposition
  - [ ] presigns passive images with their stored content type using User Delegation SAS for Managed Identity
  - [ ] meters SHA-256 and size on put, and deletes on expectedSize mismatch
  - [ ] purges every version and snapshot of the exact key without touching siblings
  - [ ] checks container properties in healthCheck
- `src/lib/storage/s3.test.ts` (5 cases)
  - [ ] serves only passive image types with their stored type
  - [ ] encodes filenames so they cannot break the header
  - [ ] removes every version of the exact evidence key before its markers
  - [ ] keeps destruction pending when version listing is denied
  - [ ] presigns downloads as attachments with a safe content type
- `src/server/services/ai-base-url.test.ts` (5 cases)
  - [ ] allows loopback HTTP Ollama outside production
  - [ ] rejects tenant-supplied loopback or HTTP Ollama URLs in production
  - [ ] allows the operator-configured Ollama origin in production
  - [ ] trusts the standard local Ollama origin in production by default
  - [ ] keeps public HTTPS rules for production Ollama URLs
- `src/server/services/delivery-retention.integration.test.ts` (3 cases)
  - [ ] records a webhook attempt when fetch throws
  - [ ] rechecks the hold after waiting for a concurrent hold transaction
  - [ ] retries a failed storage deletion before recording destruction
- `src/server/services/domain-events.integration.test.ts` (4 cases)
  - [ ] sends client-visible engagement events only to that engagement
  - [ ] keeps internal engagement events from non-member staff and clients
  - [ ] never notifies clients about events without an engagement
  - [ ] only fans comment replies out to clients on client-visible threads
- `src/server/services/integrations.integration.test.ts` (5 cases)
  - [ ] shows API credentials once, hashes them, scopes them, and revalidates membership
  - [ ] rechecks personal write permissions after demotion while preserving service scopes
  - [ ] signs timestamped webhooks, redacts payloads, logs delivery, and rotates secrets
  - [ ] keeps notification content minimal and queues provider delivery
  - [ ] requires deployment, organisation, and per-request AI opt-in and records untrusted drafts

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/integrations-evidence.e2e.ts` (2 tests)
  - [ ] ${kind} credential enforces scopes and revocation
  - [ ] evidence ${classification} upload persists and downloads original bytes

## Other files

- `scripts/embed-marketplace-identity.mjs`
- `scripts/enforce-marketplace-license.ts`
- `scripts/esbuild-import-meta-url.js`
- `src/instrumentation.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/integrationsops (+ internal/jobs, internal/outbound, internal/integrationcrypto)`
- Web: `web/src/routes/integrationsops.tsx, web/src/domains/integrationsops/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/integrations` | `src/app/(app)/integrations/page.tsx` | Integrations and automation |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/internal/jobs/run` | `src/app/api/internal/jobs/run/route.ts` |
| POST | `/api/internal/jobs/start` | `src/app/api/internal/jobs/start/route.go` |
| GET, POST | `/api/v1/notification-channels` | `src/app/api/v1/notification-channels/route.ts` |
| POST | `/api/v1/webhooks/:id/rotate` | `src/app/api/v1/webhooks/[id]/rotate/route.ts` |
| GET, POST | `/api/v1/webhooks` | `src/app/api/v1/webhooks/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/integrations.ts`
  - [ ] `SecretActionState`
  - [ ] `createApiKeyAction`
  - [ ] `revokeApiKeyAction`
  - [ ] `createWebhookAction`
  - [ ] `rotateWebhookAction`
  - [ ] `createNotificationChannelAction`
  - [ ] `configureAiAction`
  - [ ] `requestAiDraftAction`

## Services and libraries (exports)

- `src/lib/api/key-lifetime.ts`: `maxApiKeyLifetimeDays`, `defaultApiKeyLifetimeDays`, `assertApiKeyExpiry`, `apiKeyExpiryFromDate`, `apiKeyDateBounds`
- `src/lib/email/send.ts`: `smtpTransportOptions`, `sendAuthenticationEmail`
- `src/lib/integrations/constants.ts`: `notificationProviders`, `aiProviders`, `aiConfirmation`
- `src/lib/integrations/crypto.ts`: `integrationEncryptionKeyMaterial`, `encryptIntegrationSecret`, `decryptIntegrationSecret`
- `src/lib/jobs/internal-token.ts`: `internalJobToken`, `verifyInternalJobRequest`
- `src/lib/jobs/runner.ts`: `startJobRunner`
- `src/lib/jobs/service.ts`: `JOB_LEASE_SECONDS`, `claimJobs`, `completeJob`, `failJob`, `processNextJobs`, `runNodeJob`
- `src/lib/marketplace/aws/container-client.ts`: `AwsContainerLicenseCheckout`, `AwsContainerLicenseClient`, `awsContainerLicenseClient`
- `src/lib/marketplace/aws/container-license.ts`: `AWS_MARKETPLACE_LICENSE_REVALIDATE_MS`, `AWS_MARKETPLACE_STARTUP_RETRY_ATTEMPTS`, `AWS_MARKETPLACE_STARTUP_RETRY_MS`, `AWS_MARKETPLACE_TRANSIENT_FAILURE_LIMIT`, `AWS_MARKETPLACE_USAGE_ENTITLEMENT`, `AwsMarketplaceLicenseError`, `RevalidationState`, `MarketplaceLicenseLease`, `resolveAwsRuntimeRegion`, `assertAwsMarketplaceContainerLicense`, `enforceAwsMarketplaceLicenseOrExit`, `runMarketplaceRevalidationTick`
- `src/lib/marketplace/aws/identity.generated.ts`: `GENERATED_DISTRIBUTION`, `GENERATED_MARKETPLACE_IDENTITY`
- `src/lib/marketplace/aws/identity.ts`: `DingoDocsDistribution`, `AwsMarketplaceIdentity`, `DINGODOCS_DISTRIBUTION`, `AWS_MARKETPLACE_IDENTITY`, `isAwsMarketplaceDistribution`
- `src/lib/observability/telemetry.ts`: `withSpan`
- `src/lib/security/outbound-url.ts`: `OutboundUrlError`, `OutboundHttpError`, `HostLookup`, `OutboundUrlOptions`, `outboundFetchInit`, `assertPublicHttpUrl`, `OutboundRequestInit`, `outboundFetch`, `outboundErrorCategory`
- `src/lib/storage/azure-blob.ts`: `AzureBlobProviderDeps`, `AzureBlobStorageProvider`
- `src/lib/storage/index.ts`: `storage`, `storageForRegion`
- `src/lib/storage/local.ts`: `LocalStorageProvider`
- `src/lib/storage/s3.ts`: `downloadContentType`, `attachmentDisposition`, `inlineDisposition`, `S3StorageProvider`
- `src/lib/storage/types.ts`: `StoredObject`, `PutObjectInput`, `DownloadUrlOptions`, `StorageProvider`
- `src/server/services/ado.ts`: `IntegrationActor`, `saveAzureDevOpsConnection`, `createAzureDevOpsIssue`
- `src/server/services/ai.ts`: `findingAssistActions`, `FindingAssistAction`, `configureAiProvider`, `providerBaseUrl`, `requestAiDraft`, `requestFindingAssist`, `listCaptionImages`, `aiConfirmation`, `aiProviders`
- `src/server/services/domain-events.ts`: `CLIENT_VISIBLE_EVENT_TYPES`, `DomainEventAudience`, `isClientVisibleEventType`, `withClientAudience`, `emitDomainEvent`
- `src/server/services/github-issues.ts`: `IntegrationActor`, `saveGitHubIssuesConnection`, `createGitHubIssue`
- `src/server/services/jira.ts`: `IntegrationActor`, `saveJiraConnection`, `testJiraConnection`, `pushFindingToJira`, `pullJiraStatus`
- `src/server/services/notifications.ts`: `createNotificationChannel`, `queueNotification`, `deliverNotificationJob`, `notificationProviders`
- `src/server/services/servicenow.ts`: `IntegrationActor`, `saveServiceNowConnection`, `createServiceNowIncident`
- `src/server/services/webhooks.ts`: `IntegrationActor`, `signWebhookPayload`, `verifyWebhookSignature`, `createWebhook`, `rotateWebhookSecret`, `enqueueWebhookEvent`, `deliverWebhookJob`, `listWebhookFailures`

## UI components

- `src/app/(app)/integrations/integration-forms.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/api/key-lifetime.test.ts` (4 cases)
  - [ ] defaults to 90 days when no date is chosen
  - [ ] expires at the end of the chosen UTC day
  - [ ] accepts the last selectable date by capping at 365 days
  - [ ] rejects dates beyond 365 days or in the past
- `src/lib/email/send.test.ts` (4 cases)
  - [ ] uses the native SES provider without SMTP credentials
  - [ ] rejects disabled delivery while verification is required
  - [ ] preserves SMTP delivery for existing deployments
  - [ ] requires STARTTLS when SMTP does not use implicit TLS
- `src/lib/integrations/crypto.test.ts` (5 cases)
  - [ ] throws in production when INTEGRATION_ENCRYPTION_KEY is missing
  - [ ] throws in production when INTEGRATION_ENCRYPTION_KEY is a placeholder
  - [ ] ignores BETTER_AUTH_SECRET in production
  - [ ] prefers INTEGRATION_ENCRYPTION_KEY outside production
  - [ ] uses development fallbacks and warns once
- `src/lib/jobs/internal-token.test.ts` (3 cases)
  - [ ] matches the Go worker
  - [ ] accepts only the exact bearer token
  - [ ] refuses everything without a usable secret
- `src/lib/jobs/service.integration.test.ts` (2 cases)
  - [ ] reclaims an expired running job and fences the late original worker
  - [ ] dead-letters an expired running job that used its final attempt
- `src/lib/marketplace/aws/container-license.test.ts` (8 cases)
  - [ ] keeps community builds independent of buyer-controlled environment
  - [ ] checks the baked contract dimension in Marketplace builds
  - [ ] uses a fresh idempotency token for every checkout
  - [ ] fails closed when identity or entitlement is unavailable
  - [ ] uses usage entitlement when the single contract seat is already held
  - [ ] preserves transient heartbeat failures when the contract seat is held
  - [ ] revalidates with usage entitlement and checks in the consumed seat
  - [ ] tolerates two transient heartbeats, then fails closed
- `src/lib/security/outbound-url.test.ts` (9 cases)
  - [ ] accepts public HTTPS hosts after DNS resolution
  - [ ] rejects private literals, metadata hosts, and credentials
  - [ ] allows loopback HTTP only when explicitly requested
  - [ ] rejects hosts that resolve to a private address
  - [ ] rejects hostnames resolving to embedded private IPv4
  - [ ] refuses when any connect-time record is private
  - [ ] connects to the validated address and keeps the hostname
  - [ ] refuses redirects
  - [ ] never echoes raw error detail
- `src/lib/storage/azure-blob.test.ts` (6 cases)
  - [ ] requires AZURE_STORAGE_CONTAINER and account or connection string
  - [ ] presigns downloads with SharedKey SAS using safe content type and attachment disposition
  - [ ] presigns passive images with their stored content type using User Delegation SAS for Managed Identity
  - [ ] meters SHA-256 and size on put, and deletes on expectedSize mismatch
  - [ ] purges every version and snapshot of the exact key without touching siblings
  - [ ] checks container properties in healthCheck
- `src/lib/storage/s3.test.ts` (5 cases)
  - [ ] serves only passive image types with their stored type
  - [ ] encodes filenames so they cannot break the header
  - [ ] removes every version of the exact evidence key before its markers
  - [ ] keeps destruction pending when version listing is denied
  - [ ] presigns downloads as attachments with a safe content type
- `src/server/services/ai-base-url.test.ts` (5 cases)
  - [ ] allows loopback HTTP Ollama outside production
  - [ ] rejects tenant-supplied loopback or HTTP Ollama URLs in production
  - [ ] allows the operator-configured Ollama origin in production
  - [ ] trusts the standard local Ollama origin in production by default
  - [ ] keeps public HTTPS rules for production Ollama URLs
- `src/server/services/delivery-retention.integration.test.ts` (3 cases)
  - [ ] records a webhook attempt when fetch throws
  - [ ] rechecks the hold after waiting for a concurrent hold transaction
  - [ ] retries a failed storage deletion before recording destruction
- `src/server/services/domain-events.integration.test.ts` (4 cases)
  - [ ] sends client-visible engagement events only to that engagement
  - [ ] keeps internal engagement events from non-member staff and clients
  - [ ] never notifies clients about events without an engagement
  - [ ] only fans comment replies out to clients on client-visible threads
- `src/server/services/integrations.integration.test.ts` (5 cases)
  - [ ] shows API credentials once, hashes them, scopes them, and revalidates membership
  - [ ] rechecks personal write permissions after demotion while preserving service scopes
  - [ ] signs timestamped webhooks, redacts payloads, logs delivery, and rotates secrets
  - [ ] keeps notification content minimal and queues provider delivery
  - [ ] requires deployment, organisation, and per-request AI opt-in and records untrusted drafts

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/integrations-evidence.e2e.ts` (2 tests)
  - [ ] ${kind} credential enforces scopes and revocation
  - [ ] evidence ${classification} upload persists and downloads original bytes

## Other files

- `scripts/embed-marketplace-identity.mjs`
- `scripts/enforce-marketplace-license.ts`
- `scripts/esbuild-import-meta-url.js`
- `src/instrumentation.ts`

<!-- domain notes -->

## Notes and progress

_Domain agent: record decisions, deviations and verification here._
