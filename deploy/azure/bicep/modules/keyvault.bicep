param keyVaultName string
param location string
param restricted bool
param uamiPrincipalId string
param privateEndpointsSubnetId string
param keyVaultPrivateDnsZoneId string
param logAnalyticsWorkspaceId string
@secure()
param databaseUrl string
@secure()
param betterAuthSecret string
@secure()
param betterAuthPreviousSecret string = ''
@secure()
param integrationEncryptionKey string
param hasBetterAuthPreviousSecret bool = false
param hasEntraSecret bool = false
param hasSmtpSecret bool = false
@secure()
param entraClientSecret string
@secure()
param smtpPassword string
param tags object

// Key Vault Secrets User built-in role
var kvSecretsUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')

resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: restricted ? 'Disabled' : 'Enabled'
    networkAcls: {
      defaultAction: restricted ? 'Deny' : 'Allow'
      bypass: 'AzureServices'
    }
  }
}

resource kvRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, uamiPrincipalId, kvSecretsUserRoleId)
  scope: kv
  properties: {
    principalId: uamiPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: kvSecretsUserRoleId
  }
}

resource secDb 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'dingodocs-database-url'
  properties: { value: databaseUrl }
}

resource secAuth 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'dingodocs-better-auth-secret'
  properties: { value: betterAuthSecret }
}

// Only while the sign-in secret is being changed.
resource secAuthPrevious 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (hasBetterAuthPreviousSecret) {
  parent: kv
  name: 'dingodocs-better-auth-previous-secret'
  properties: { value: betterAuthPreviousSecret }
}

resource secEnc 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'dingodocs-integration-encryption-key'
  properties: { value: integrationEncryptionKey }
}

resource secEntra 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (hasEntraSecret) {
  parent: kv
  name: 'dingodocs-entra-client-secret'
  properties: { value: entraClientSecret }
}

resource secSmtp 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (hasSmtpSecret) {
  parent: kv
  name: 'dingodocs-smtp-password'
  properties: { value: smtpPassword }
}

resource pe 'Microsoft.Network/privateEndpoints@2024-01-01' = if (restricted) {
  name: 'pe-${keyVaultName}'
  location: location
  tags: tags
  properties: {
    subnet: { id: privateEndpointsSubnetId }
    privateLinkServiceConnections: [
      {
        name: 'plsc-${keyVaultName}'
        properties: {
          privateLinkServiceId: kv.id
          groupIds: ['vault']
        }
      }
    ]
  }
}

resource peDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-01-01' = if (restricted) {
  parent: pe
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'keyvault'
        properties: {
          privateDnsZoneId: keyVaultPrivateDnsZoneId
        }
      }
    ]
  }
}

resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-log-analytics'
  scope: kv
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      { category: 'AuditEvent', enabled: true }
    ]
  }
}

output keyVaultName string = kv.name
output databaseUrlUri string = secDb.properties.secretUri
output betterAuthUri string = secAuth.properties.secretUri
output betterAuthPreviousUri string = hasBetterAuthPreviousSecret ? secAuthPrevious!.properties.secretUri : ''
output integrationEncryptionUri string = secEnc.properties.secretUri
output entraSecretUri string = hasEntraSecret ? secEntra!.properties.secretUri : ''
output smtpSecretUri string = hasSmtpSecret ? secSmtp!.properties.secretUri : ''
