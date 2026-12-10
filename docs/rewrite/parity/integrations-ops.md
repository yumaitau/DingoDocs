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

## Notes and progress (integrations-ops agent)

Branch `rewrite/integrations-ops`. `[x]` = implemented **and** exercised by a
Go/web test or a manual request against the running Go binary. `[~]` =
implemented, not exercised. `[ ]` = not done. Test DB:
`dingodocs_integrationsops_e2e` (migrated with `dingodocs migrate`, seeded
with `pnpm db:seed`).

Note: the generated skeleton above this marker repeats its sections three
times (generator bug in `tools/rewrite/ownership.py`, foundation-owned). Not
edited.

### Go layout

- `internal/app/integrationsops/` - `Service` (credentials, webhooks,
  channels, events, AI, Jira/ADO/GitHub/ServiceNow), handlers
  (`api_v1.go`, `api_app.go`, `api_internal.go`), `register.go`
  (`Provide`/`Register`/`Start`), `port.go` (extended Jobs port),
  `validate.go` (zod-compatible messages).
- `objstore/` local, S3 (s3/minio/r2, SSE AES256), Azure Blob (shared key,
  connection string, DefaultAzureCredential + user delegation SAS).
- `mail/` authentication email (smtp / ses / preview / none).
- `marketplace/` AWS Marketplace licence (identity via `-ldflags -X`).
- `telemetry/` `WithSpan` + optional OTLP/HTTP exporter.
- `internal/jobs` - `Registry` + `StartRuntime` (in-process, every job
  type); `legacy_node.go` keeps the old Go route building until `src/` is
  deleted.
- `internal/integrationcrypto` - `Encrypt`/`EncryptWithKey`/`KeyFromMaterial`
  plus the warn-once fallback warning.

### HTTP routes

- [x] `GET /api/v1/webhooks` - `apiReadContextWithPermission(webhooks:manage,
  integration:configure)`; 200 `{data:[{id,name,url,events,enabled,secretVersion,createdAt,rotatedAt}],requestId}`
  newest first; requestId = raw header or null. 401 / 403
  insufficient_scope / 403 service_account_forbidden verified.
- [x] `POST /api/v1/webhooks` - zod schema (name 2..100 trimmed, url, events
  1..50 x 1..80 trimmed), 400 validation_error with `path`, 400
  invalid_json, 201 `{data:{id,secret},requestId}`; private URL -> 500
  internal_error (TS threw a plain Error); "API key does not have an
  attributable owner" -> 500.
- [x] `POST /api/v1/webhooks/{id}/rotate` - uuid 400, 200
  `{data:{id,secret},requestId}`, unknown id -> 500 ("Webhook was not
  found" is a plain Error in TS).
- [x] `GET /api/v1/notification-channels` -
  `{data:[{id,name,provider,enabled,createdAt}],requestId}`.
- [x] `POST /api/v1/notification-channels` - enum, optional uuid/email/url,
  superRefine messages ("in_app channels require userId", "smtp channels
  require to", "this provider requires url"), 201 `{data:{id},requestId}`.
- [x] `POST /api/internal/jobs/run` - bearer = HMAC token (internal-token.ts),
  401 `{"error":"Unauthorized"}`, 400 `{"error":"Invalid job"}` (strict
  shape), 204, 500 `{"error":<message>}`. Now runs the job in-process.
- [x] `POST /api/internal/jobs/start` - same auth/503/401 shapes; reports the
  in-process dispatcher (`started:false`) or 500 when not started. Nothing
  calls it any more; kept for compatibility.

### Server actions -> `/api/app/integrationsops/*`

All `useActionState` actions return `200 {"ok":true,"data":SecretActionState}`
with `{error}` = `userFacingError` (first zod message / domain message /
fallback). 401 and `mfa_required` are returned as the normal envelope so the
SPA guard redirects (TS redirected inside the action).

- [x] `SecretActionState`
- [x] `createApiKeyAction` -> `POST create-api-key` (kind enum, optional ISO
  date, name, serviceAccountName for service, scopes >= 1 from `apiScopes`,
  `apiKeyExpiryFromDate`). Verified in browser + HTTP tests.
- [x] `revokeApiKeyAction` -> `POST revoke-api-key` (plain action:
  `{"ok":true}` / 422 action_failed "Active API key was not found").
- [x] `createWebhookAction` -> `POST create-webhook`
- [x] `rotateWebhookAction` -> `POST rotate-webhook`
- [x] `createNotificationChannelAction` -> `POST create-notification-channel`
- [x] `configureAiAction` -> `POST configure-ai` (blank apiKey keeps the
  stored key on update, as drizzle `undefined` did)
- [x] `requestAiDraftAction` -> `POST request-ai-draft` (internal context)
- [x] Page data `GET integrations` (requirePermission integration:configure;
  keys/hooks/channels/ai/failures + scope/provider constants).

### Page `/integrations` (web/src/domains/integrationsops)

- [x] Heading "Integrations and automation", MCP section, "API credentials",
  "Signed webhooks", "Notification channels", "Optional AI provider".
- [x] Placeholders/labels/buttons identical: "Credential name",
  `select[name=kind]`, "Service account name (if applicable)", "Expiry
  date", scope checkboxes labelled by scope, "Create credential", "One-time
  secret or untrusted draft", "Revoke" -> dialog "Revoke API key?" ->
  "Revoke key", "Webhook name", "Create webhook", "Rotate secret" dialog
  "Rotate webhook secret?", "Channel name", "Create channel", "Save AI
  configuration", "Generate untrusted draft", failure banner.
- [x] Document title stays "DingoDocs" (the Next page had no metadata).
- Verified: web vitest (4 cases) and a real Chromium run against the Go binary
  covering every form (create PAT + service key, scope 200/403, revoke ->
  401, webhook create/rotate v1->v2, channel create + private-URL alert, AI
  config, AI draft disabled alert). For that run `GET /api/app/session`
  (auth-core, not on this branch) was stubbed in the browser and the
  session cookie was minted with `session.Store.Create`.

### Libraries / services

- [x] key-lifetime (Go + web `apiKeyDateBounds`)
- [x] email/send (`mail.Sender` implements `email.Sender`; SES v2 via the
  default credential chain; SMTP with requireTLS / SMTP_REQUIRE_TLS)
- [x] integrations/constants, integrations/crypto (encrypt is byte-compatible:
  Go decrypts TS vectors, round trip tested)
- [x] jobs/internal-token, jobs/service (claim/complete/fail/fencing kept in
  `internal/jobs`), jobs/runner -> `Start` (in-process dispatcher, daily
  02:15 `CRON_TIMEZONE` retention enqueue). `JOB_RUNTIME=disabled` turns it
  off; `JOB_RUNTIME=node` no longer exists.
- [x] marketplace (Assert/Enforce/RevalidationTick/StartRevalidation/Lease)
- [~] marketplace real AWS calls (`AWSClient`) - compiled, not exercised
  against AWS.
- [x] observability/telemetry `WithSpan` (compiled; exporter only with
  `OTEL_EXPORTER_OTLP_ENDPOINT`) - [~] exporter not exercised.
- [x] outbound-url (existing `internal/outbound`, 9 cases already ported)
- [x] storage local / s3 / azure (+ `storageForRegion` via `Port`)
- [~] S3 put/get against a real bucket/MinIO and Azure put/get against
  Azurite/Azure - not exercised (only fakes + presign/SAS signing).
- [x] webhooks (sign/verify/create/rotate/enqueue/listFailures; delivery in
  `internal/jobs`)
- [x] notifications (create/queue; delivery in `internal/jobs`)
- [x] domain-events (`Emitter` replaces `events.Noop` in `Provide`)
- [x] ai: configureAiProvider, providerBaseUrl, requestAiDraft
- [~] ai: requestFindingAssist, listCaptionImages - implemented, exposed via
  `Port`, not tested (needs findings' Evidence port for the access SQL).
- [~] jira (save/test/push/pull), ado, github-issues, servicenow -
  implemented, only `MapJiraStatus` is unit tested; no HTTP tests against
  stub Jira/ADO/GitHub/ServiceNow yet.

### Unit/integration tests ported

- key-lifetime (4/4) `TestAPIKeyLifetime`
- email/send (4/4) `mail_test.go`
- integrations/crypto (5/5) `integrationcrypto` tests
- jobs/internal-token (3/3) covered by `TestInternalJobTokenMatchesTypeScript`
  + `TestInternalJobRoutes` (exact bearer / no secret)
- jobs/service.integration (2/2) existing `internal/jobs` tests
- marketplace/container-license (8/8) + startup retry
- security/outbound-url (9/9) existing `internal/outbound` tests
- storage/azure-blob (6/6) `objstore_test.go`
- storage/s3 (5/5) `objstore_test.go`
- ai-base-url (5/5) `TestProviderBaseURL`
- delivery-retention (1/3): webhook attempt on fetch failure. The two
  retention cases test `retention.ts`, which OWNERSHIP assigns to platform.
- domain-events (4/4) `events_test.go` (comment-reply case exercised through
  the emitter audience rule, not through portal's comments port)
- integrations.integration (5/5) `integrations_test.go`

### Cross-domain contract (for other agents / integrator)

- `d.Services.Jobs()` implements `app.Jobs`; type-assert to
  `integrationsops.Port` for `PushFindingToJira` (portal),
  `SaveJiraConnection`/`TestJiraConnection` (platform settings),
  `RequestFindingAssist`/`ListCaptionImages` (findings),
  `StorageForRegion`, `QueueNotification`, `EnqueueWebhookEvent`.
  Importing the package for the interface type is the documented way
  (ARCHITECTURE.md §4 port.go).
- `Jobs.Enqueue` uses `on conflict do nothing` and returns `""` when the
  idempotency key already exists.
- Job types `report.generate`, `evidence.scan`, `retention.process`,
  `retention.delete` have **no handler** until reports / findings / platform
  call `RegisterHandler`; such jobs fail with "No handler registered for job
  type X" and retry with backoff, then dead-letter.
- `d.Storage` is nil if the configured provider cannot be built (logged as
  `storage.unavailable`; readiness then falls back to foundation's check).
- `d.Email` = `mail.Sender`; `d.Events` = `Emitter`.

### Deviations / decisions

- `/api/internal/jobs/*` are kept but no longer needed (no Node process).
- Marketplace identity is compiled with `-ldflags -X
  dingodocs/internal/app/integrationsops/marketplace.{distribution,productCode,productSKU,contractDimension,keyFingerprint}=...`.
  Tooling must pass these in the Marketplace Docker build (replaces
  `embed-marketplace-identity.mjs` + `dist/enforce-marketplace-license.cjs`
  in `docker-entrypoint.sh`). Enforcement runs inside `serve` (`Start`).
- S3 uploads are spooled to a temp file so SigV4 can hash a seekable body on
  plain-HTTP endpoints (MinIO); size/hash are known before upload, so a size
  mismatch never uploads (TS uploaded then deleted).
- Azure blob URLs keep `/` unescaped like the JS SDK.
- Notification SMTP keeps the old Go behaviour (STARTTLS when offered, no
  requireTLS), matching TS nodemailer defaults for that path;
  authentication email uses `SMTP_REQUIRE_TLS` like `smtpTransportOptions`.
- Audit rows written by these services use the raw insert (no request
  metadata, no redaction) because the TS services inserted directly into
  `audit_events`; e.g. `integration.jira.issue_created.metadata.jiraKey`.
- Go module additions: AWS SDK v2 (s3, sesv2, licensemanager, config,
  credentials), Azure SDK (azblob, azidentity, azcore), google/uuid,
  OpenTelemetry (otel, sdk, otlptracehttp, trace). go mod tidy moved
  chi from indirect to direct and bumped only indirect grpc/protobuf/genproto
  pulled by OTLP. No direct requirement was bumped or removed.

### Not done / not verified

- tests/testerarmy/integrations-evidence.e2e.ts and tests/e2e/auth.spec.ts
  were **not** run as suites: they need auth-core sign-in, `/api/app/session`,
  the platform shell and `/api/v1/clients|findings` (other domains). The
  credential flow was replayed manually in Chromium (see above). The evidence
  upload test belongs to findings.
- Jira/ADO/GitHub/ServiceNow HTTP calls, finding assist, caption images:
  no tests.
- Real S3/MinIO, Azure/Azurite, SES, SMTP delivery, License Manager, OTLP
  export: not exercised against real services.
- SIEM forwarding is foundation's `audit.Logger` (unchanged).
- OWNERSHIP lists `scripts/*marketplace*` and `scripts/esbuild-import-meta-url.js`
  under this domain, but ARCHITECTURE.md gives `scripts/` to tooling; left
  untouched. They become obsolete once the Go image ships.
