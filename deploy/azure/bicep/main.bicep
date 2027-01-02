targetScope = 'resourceGroup'

@description('Short lowercase prefix (3-10 alphanumeric chars) used to derive unique Azure resource names.')
@minLength(3)
@maxLength(10)
param namePrefix string = 'dingo'

@description('Deployment environment name.')
@allowed(['dev', 'test', 'prod'])
param environment string = 'prod'

@description('Azure region for all resources (default: australiaeast).')
param location string = resourceGroup().location

@description('Network isolation mode. Restricted disables public network access on PostgreSQL, Blob Storage, Key Vault, and ACR, and places Container Apps behind private ingress.')
@allowed(['Public', 'Restricted'])
param networkMode string = 'Restricted'

@description('Enable zone-redundant HA on PostgreSQL Flexible Server and minReplicas=2 on Container Apps.')
param enableHighAvailability bool = (environment == 'prod')

@description('DingoDocs container image reference (e.g. acrdingoprod.azurecr.io/dingodocs:1.0.0 or ghcr.io/yumaitau/dingodocs:1.0.0).')
param containerImage string = 'ghcr.io/yumaitau/dingodocs:1.0.0'

@description('Public HTTPS origin users and IdPs connect to (e.g. https://dingodocs.example.com). Leave blank in Public mode to derive from the ACA FQDN.')
param publicOrigin string = ''

@description('Sign-up policy: open, invite (recommended), or closed (SSO/SCIM only).')
@allowed(['open', 'invite', 'closed'])
param signUpMode string = 'invite'

@description('Require email verification before login (set true in production with SMTP/ACS).')
param requireEmailVerification bool = true

@description('IANA time zone for daily retention schedules.')
param cronTimezone string = 'Australia/Sydney'

@description('PostgreSQL administrator login name (non-superuser application role is provisioned post-deploy for RLS).')
param postgresAdminUser string = 'dingodocs_admin'

@secure()
@description('PostgreSQL administrator password (stored immediately in Key Vault; never logged).')
param postgresAdminPassword string

@secure()
@description('Better Auth session signing secret (minimum 32 random bytes).')
param betterAuthSecret string

@secure()
@description('Optional second sign-in secret, set only while betterAuthSecret is being changed (see docs/admin/admin-sops.md, "Changing the sign-in secret").')
param betterAuthPreviousSecret string = ''

@description('Optional SESSION_IDLE_MINUTES (1-1440). Empty keeps the limit stored in the installation.')
param sessionIdleMinutes string = ''

@description('Optional SESSION_ABSOLUTE_HOURS (1-24). Empty keeps the limit stored in the installation.')
param sessionAbsoluteHours string = ''

@secure()
@description('AES-256 integration encryption key (minimum 32 random bytes).')
param integrationEncryptionKey string

@description('PostgreSQL Flexible Server SKU name.')
param postgresSkuName string = (environment == 'prod' ? 'Standard_D2ds_v4' : 'Standard_B2s')

@description('PostgreSQL storage size in GiB.')
param postgresStorageSizeGb int = (environment == 'prod' ? 128 : 32)

@description('PostgreSQL backup retention days (7-35).')
@minValue(7)
@maxValue(35)
param postgresBackupRetentionDays int = (environment == 'prod' ? 35 : 14)

@description('Log Analytics retention in days (30-730).')
@minValue(30)
@maxValue(730)
param logRetentionDays int = (environment == 'prod' ? 90 : 30)

@description('Optional existing Log Analytics Workspace resource ID (e.g. agency Microsoft Sentinel workspace). Leave empty to create a new workspace.')
param existingLogAnalyticsWorkspaceId string = ''

@description('Optional Microsoft Entra ID tenant GUID for OIDC sign-in.')
param entraTenantId string = ''

@description('Optional Microsoft Entra ID OAuth client ID.')
param entraClientId string = ''

@secure()
@description('Optional Microsoft Entra ID OAuth client secret.')
param entraClientSecret string = ''

@description('Email provider: smtp (Azure Communication Services / M365 relay) or none.')
@allowed(['smtp', 'none'])
param emailProvider string = 'smtp'

@description('SMTP host (e.g. smtp.azurecomm.net).')
param smtpHost string = ''

@description('SMTP port (default 587 for STARTTLS).')
param smtpPort string = '587'

@description('From address for transactional authentication emails.')
param emailFrom string = 'DingoDocs <noreply@example.com>'

@description('SMTP username (stored in Key Vault when provided).')
param smtpUser string = ''

@secure()
@description('SMTP password (stored in Key Vault when provided).')
param smtpPassword string = ''

@description('Optional SIEM webhook URL (public HTTPS only). Receives some audit events, with at most one attempt each.')
param siemWebhookUrl string = ''

@description('Resource tags applied to all resources.')
param tags object = {
  application: 'DingoDocs'
  environment: environment
  managedBy: 'bicep'
}

var suffix = uniqueString(resourceGroup().id, namePrefix, environment)
var shortSuffix = take(suffix, 6)
var restricted = networkMode == 'Restricted'

resource uami 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefix}-${environment}-mi'
  location: location
  tags: tags
}

module network 'modules/network.bicep' = {
  name: 'dingodocs-network'
  params: {
    namePrefix: namePrefix
    environment: environment
    location: location
    restricted: restricted
    tags: tags
  }
}

module monitoring 'modules/monitoring.bicep' = {
  name: 'dingodocs-monitoring'
  params: {
    namePrefix: namePrefix
    environment: environment
    location: location
    logRetentionDays: logRetentionDays
    existingLogAnalyticsWorkspaceId: existingLogAnalyticsWorkspaceId
    tags: tags
  }
}

module acr 'modules/acr.bicep' = {
  name: 'dingodocs-acr'
  params: {
    acrName: toLower('acr${namePrefix}${shortSuffix}')
    location: location
    restricted: restricted
    uamiPrincipalId: uami.properties.principalId
    privateEndpointsSubnetId: network.outputs.privateEndpointsSubnetId
    acrPrivateDnsZoneId: network.outputs.acrPrivateDnsZoneId
    logAnalyticsWorkspaceId: monitoring.outputs.workspaceId
    tags: tags
  }
}

module storage 'modules/storage.bicep' = {
  name: 'dingodocs-storage'
  params: {
    storageAccountName: toLower('st${namePrefix}${shortSuffix}')
    location: location
    restricted: restricted
    enableHighAvailability: enableHighAvailability
    uamiPrincipalId: uami.properties.principalId
    privateEndpointsSubnetId: network.outputs.privateEndpointsSubnetId
    blobPrivateDnsZoneId: network.outputs.blobPrivateDnsZoneId
    logAnalyticsWorkspaceId: monitoring.outputs.workspaceId
    tags: tags
  }
}

module postgres 'modules/postgres.bicep' = {
  name: 'dingodocs-postgres'
  params: {
    serverName: toLower('psql-${namePrefix}-${environment}-${shortSuffix}')
    location: location
    enableHighAvailability: enableHighAvailability
    skuName: postgresSkuName
    storageSizeGb: postgresStorageSizeGb
    backupRetentionDays: postgresBackupRetentionDays
    adminUser: postgresAdminUser
    adminPassword: postgresAdminPassword
    postgresSubnetId: network.outputs.postgresSubnetId
    postgresPrivateDnsZoneId: network.outputs.postgresPrivateDnsZoneId
    logAnalyticsWorkspaceId: monitoring.outputs.workspaceId
    tags: tags
  }
}

module keyVault 'modules/keyvault.bicep' = {
  name: 'dingodocs-keyvault'
  params: {
    keyVaultName: toLower('kv-${take(namePrefix, 6)}-${environment}-${shortSuffix}')
    location: location
    restricted: restricted
    uamiPrincipalId: uami.properties.principalId
    privateEndpointsSubnetId: network.outputs.privateEndpointsSubnetId
    keyVaultPrivateDnsZoneId: network.outputs.keyVaultPrivateDnsZoneId
    logAnalyticsWorkspaceId: monitoring.outputs.workspaceId
    databaseUrl: 'postgres://${postgresAdminUser}:${uriComponent(postgresAdminPassword)}@${postgres.outputs.fqdn}:5432/dingodocs?sslmode=require'
    betterAuthSecret: betterAuthSecret
    betterAuthPreviousSecret: betterAuthPreviousSecret
    hasBetterAuthPreviousSecret: !empty(betterAuthPreviousSecret)
    integrationEncryptionKey: integrationEncryptionKey
    hasEntraSecret: !empty(entraClientId) && !empty(entraTenantId)
    hasSmtpSecret: !empty(smtpUser)
    entraClientSecret: entraClientSecret
    smtpPassword: smtpPassword
    tags: tags
  }
}

module containerApps 'modules/container-apps.bicep' = {
  name: 'dingodocs-container-apps'
  params: {
    namePrefix: namePrefix
    environment: environment
    location: location
    restricted: restricted
    enableHighAvailability: enableHighAvailability
    containerImage: containerImage
    publicOrigin: publicOrigin
    signUpMode: signUpMode
    requireEmailVerification: requireEmailVerification
    cronTimezone: cronTimezone
    uamiId: uami.id
    uamiClientId: uami.properties.clientId
    acaSubnetId: network.outputs.acaSubnetId
    acrLoginServer: acr.outputs.loginServer
    storageAccountName: storage.outputs.accountName
    storageContainerName: storage.outputs.containerName
    keyVaultName: keyVault.outputs.keyVaultName
    databaseUrlSecretUri: keyVault.outputs.databaseUrlUri
    betterAuthSecretUri: keyVault.outputs.betterAuthUri
    betterAuthPreviousSecretUri: keyVault.outputs.betterAuthPreviousUri
    sessionIdleMinutes: sessionIdleMinutes
    sessionAbsoluteHours: sessionAbsoluteHours
    integrationEncryptionKeySecretUri: keyVault.outputs.integrationEncryptionUri
    entraClientSecretUri: keyVault.outputs.entraSecretUri
    smtpPasswordSecretUri: keyVault.outputs.smtpSecretUri
    entraTenantId: entraTenantId
    entraClientId: entraClientId
    emailProvider: emailProvider
    smtpHost: smtpHost
    smtpPort: smtpPort
    emailFrom: emailFrom
    smtpUser: smtpUser
    siemWebhookUrl: siemWebhookUrl
    logAnalyticsCustomerId: monitoring.outputs.customerId
    logAnalyticsWorkspaceId: monitoring.outputs.workspaceId
    appInsightsConnectionString: monitoring.outputs.appInsightsConnectionString
    tags: tags
  }
}

output resourceGroupName string = resourceGroup().name
output managedIdentityId string = uami.id
output managedIdentityClientId string = uami.properties.clientId
output managedIdentityPrincipalId string = uami.properties.principalId
output vnetId string = network.outputs.vnetId
output acrName string = acr.outputs.acrName
output acrLoginServer string = acr.outputs.loginServer
output storageAccountName string = storage.outputs.accountName
output storageContainerName string = storage.outputs.containerName
output postgresFqdn string = postgres.outputs.fqdn
output keyVaultName string = keyVault.outputs.keyVaultName
output containerAppName string = containerApps.outputs.appName
output migrationJobName string = containerApps.outputs.migrationJobName
output containerAppFqdn string = containerApps.outputs.appFqdn
output logAnalyticsWorkspaceId string = monitoring.outputs.workspaceId
