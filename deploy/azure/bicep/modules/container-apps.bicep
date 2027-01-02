param namePrefix string
param environment string
param location string
param restricted bool
param enableHighAvailability bool
param containerImage string
param publicOrigin string
param signUpMode string
param requireEmailVerification bool
param cronTimezone string
param uamiId string
param uamiClientId string
param acaSubnetId string
param acrLoginServer string
param storageAccountName string
param storageContainerName string
param keyVaultName string
param databaseUrlSecretUri string
param betterAuthSecretUri string
param betterAuthPreviousSecretUri string = ''
param sessionIdleMinutes string = ''
param sessionAbsoluteHours string = ''
param integrationEncryptionKeySecretUri string
param entraClientSecretUri string
param smtpPasswordSecretUri string
param entraTenantId string
param entraClientId string
param emailProvider string
param smtpHost string
param smtpPort string
param emailFrom string
param smtpUser string
param siemWebhookUrl string
param logAnalyticsCustomerId string
param logAnalyticsWorkspaceId string
param appInsightsConnectionString string
param tags object

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-${namePrefix}-${environment}'
  location: location
  tags: tags
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: acaSubnetId
      internal: restricted
    }
    zoneRedundant: enableHighAvailability
    appLogsConfiguration: !empty(logAnalyticsCustomerId) ? {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalyticsCustomerId
        sharedKey: listKeys(logAnalyticsWorkspaceId, '2023-09-01').primarySharedKey
      }
    } : null
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
  }
}

var baseSecrets = [
  {
    name: 'database-url'
    keyVaultUrl: databaseUrlSecretUri
    identity: uamiId
  }
  {
    name: 'better-auth-secret'
    keyVaultUrl: betterAuthSecretUri
    identity: uamiId
  }
  {
    name: 'integration-encryption-key'
    keyVaultUrl: integrationEncryptionKeySecretUri
    identity: uamiId
  }
]

var previousAuthSecrets = !empty(betterAuthPreviousSecretUri) ? [
  {
    name: 'better-auth-previous-secret'
    keyVaultUrl: betterAuthPreviousSecretUri
    identity: uamiId
  }
] : []

var entraSecrets = !empty(entraClientSecretUri) ? [
  {
    name: 'entra-client-secret'
    keyVaultUrl: entraClientSecretUri
    identity: uamiId
  }
] : []

var smtpSecrets = !empty(smtpPasswordSecretUri) ? [
  {
    name: 'smtp-password'
    keyVaultUrl: smtpPasswordSecretUri
    identity: uamiId
  }
] : []

var allSecrets = concat(baseSecrets, previousAuthSecrets, entraSecrets, smtpSecrets)

var resolvedOrigin = !empty(publicOrigin) ? publicOrigin : 'https://ca-${namePrefix}-${environment}.${env.properties.defaultDomain}'

// One-shot Drizzle schema migration Container App Job (run before/during every release)
resource migrateJob 'Microsoft.App/jobs@2024-03-01' = {
  name: 'caj-${namePrefix}-${environment}-migrate'
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${uamiId}': {}
    }
  }
  properties: {
    environmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 600
      replicaRetryLimit: 1
      manualTriggerConfig: {
        parallelism: 1
        replicaCompletionCount: 1
      }
      registries: [
        {
          server: acrLoginServer
          identity: uamiId
        }
      ]
      secrets: [
        {
          name: 'database-url'
          keyVaultUrl: databaseUrlSecretUri
          identity: uamiId
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'migrate'
          image: containerImage
          args: ['migrate']
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            { name: 'NODE_ENV', value: 'production' }
            { name: 'DATABASE_URL', secretRef: 'database-url' }
          ]
        }
      ]
    }
  }
}

var baseEnv = [
  { name: 'NODE_ENV', value: 'production' }
  { name: 'PORT', value: '3000' }
  { name: 'HOSTNAME', value: '0.0.0.0' }
  { name: 'DATABASE_URL', secretRef: 'database-url' }
  { name: 'BETTER_AUTH_SECRET', secretRef: 'better-auth-secret' }
  { name: 'INTEGRATION_ENCRYPTION_KEY', secretRef: 'integration-encryption-key' }
  { name: 'APP_URL', value: resolvedOrigin }
  { name: 'BETTER_AUTH_URL', value: resolvedOrigin }
  { name: 'TRUSTED_ORIGINS', value: resolvedOrigin }
  { name: 'SIGN_UP_MODE', value: signUpMode }
  { name: 'REQUIRE_EMAIL_VERIFICATION', value: requireEmailVerification ? 'true' : 'false' }
  { name: 'STORAGE_PROVIDER', value: 'azure' }
  { name: 'AZURE_STORAGE_ACCOUNT', value: storageAccountName }
  { name: 'AZURE_STORAGE_CONTAINER', value: storageContainerName }
  { name: 'AZURE_CLIENT_ID', value: uamiClientId }
  { name: 'EMAIL_PROVIDER', value: emailProvider }
  { name: 'EMAIL_FROM', value: emailFrom }
  { name: 'SMTP_HOST', value: smtpHost }
  { name: 'SMTP_PORT', value: smtpPort }
  { name: 'SMTP_FROM', value: emailFrom }
  { name: 'SMTP_SECURE', value: 'false' }
  { name: 'SMTP_USER', value: smtpUser }
  { name: 'CRON_TIMEZONE', value: cronTimezone }
  { name: 'MAX_UPLOAD_BYTES', value: '104857600' }
  { name: 'JOB_LEASE_SECONDS', value: '1800' }
  { name: 'SIEM_WEBHOOK_URL', value: siemWebhookUrl }
  { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsightsConnectionString }
  { name: 'AZURE_KEY_VAULT_NAME', value: keyVaultName }
]

var previousAuthEnv = !empty(betterAuthPreviousSecretUri) ? [
  { name: 'BETTER_AUTH_PREVIOUS_SECRET', secretRef: 'better-auth-previous-secret' }
] : []

var sessionIdleEnv = !empty(sessionIdleMinutes) ? [
  { name: 'SESSION_IDLE_MINUTES', value: sessionIdleMinutes }
] : []

var sessionAbsoluteEnv = !empty(sessionAbsoluteHours) ? [
  { name: 'SESSION_ABSOLUTE_HOURS', value: sessionAbsoluteHours }
] : []

var entraEnv = (!empty(entraTenantId) && !empty(entraClientId) && !empty(entraClientSecretUri)) ? [
  { name: 'ENTRA_TENANT_ID', value: entraTenantId }
  { name: 'ENTRA_CLIENT_ID', value: entraClientId }
  { name: 'ENTRA_CLIENT_SECRET', secretRef: 'entra-client-secret' }
] : []

var smtpPassEnv = !empty(smtpPasswordSecretUri) ? [
  { name: 'SMTP_PASSWORD', secretRef: 'smtp-password' }
] : []

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-${namePrefix}-${environment}'
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${uamiId}': {}
    }
  }
  properties: {
    managedEnvironmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: !restricted
        targetPort: 3000
        transport: 'http'
        allowInsecure: false
        traffic: [
          { latestRevision: true, weight: 100 }
        ]
      }
      registries: [
        {
          server: acrLoginServer
          identity: uamiId
        }
      ]
      secrets: allSecrets
    }
    template: {
      containers: [
        {
          name: 'dingodocs'
          image: containerImage
          resources: {
            cpu: json('1.0')
            memory: '2Gi'
          }
          env: concat(baseEnv, previousAuthEnv, sessionIdleEnv, sessionAbsoluteEnv, entraEnv, smtpPassEnv)
          probes: [
            {
              type: 'Startup'
              httpGet: { path: '/api/health', port: 3000 }
              periodSeconds: 10
              failureThreshold: 18
              timeoutSeconds: 3
            }
            {
              type: 'Readiness'
              httpGet: { path: '/api/ready', port: 3000 }
              initialDelaySeconds: 10
              periodSeconds: 10
              failureThreshold: 6
              timeoutSeconds: 3
            }
            {
              type: 'Liveness'
              httpGet: { path: '/api/health', port: 3000 }
              initialDelaySeconds: 30
              periodSeconds: 30
              failureThreshold: 3
              timeoutSeconds: 5
            }
          ]
        }
      ]
      scale: {
        minReplicas: enableHighAvailability ? 2 : 1
        maxReplicas: 6
        rules: [
          {
            name: 'http-concurrency'
            http: {
              metadata: {
                concurrentRequests: '50'
              }
            }
          }
        ]
      }
    }
  }
}

output appName string = app.name
output migrationJobName string = migrateJob.name
output appFqdn string = app.properties.configuration.ingress.fqdn
