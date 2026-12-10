param namePrefix string
param environment string
param location string
param logRetentionDays int
param existingLogAnalyticsWorkspaceId string
param tags object

var createWorkspace = empty(existingLogAnalyticsWorkspaceId)

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (createWorkspace) {
  name: 'law-${namePrefix}-${environment}'
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: logRetentionDays
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}

var resolvedWorkspaceId = createWorkspace ? workspace.id : existingLogAnalyticsWorkspaceId

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-${namePrefix}-${environment}'
  location: location
  kind: 'web'
  tags: tags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: resolvedWorkspaceId
    RetentionInDays: logRetentionDays
    DisableLocalAuth: true
  }
}

output workspaceId string = resolvedWorkspaceId
output customerId string = createWorkspace ? workspace!.properties.customerId : ''
output appInsightsConnectionString string = appInsights.properties.ConnectionString
