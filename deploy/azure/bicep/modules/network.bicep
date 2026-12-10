param namePrefix string
param environment string
param location string
param restricted bool
param tags object

var vnetName = 'vnet-${namePrefix}-${environment}'

resource nsgAca 'Microsoft.Network/networkSecurityGroups@2024-01-01' = {
  name: 'nsg-${namePrefix}-${environment}-aca'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'AllowHttpsInboundFromVnet'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRange: '443'
          sourceAddressPrefix: restricted ? 'VirtualNetwork' : 'Internet'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

resource nsgPrivateEndpoints 'Microsoft.Network/networkSecurityGroups@2024-01-01' = {
  name: 'nsg-${namePrefix}-${environment}-pe'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'AllowAcaToPrivateEndpoints'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRange: '443'
          sourceAddressPrefix: '10.20.0.0/23'
          destinationAddressPrefix: '*'
        }
      }
      {
        name: 'DenyAllOtherInbound'
        properties: {
          priority: 4096
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: '*'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-01-01' = {
  name: vnetName
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.20.0.0/16']
    }
    subnets: [
      {
        name: 'snet-aca-infrastructure'
        properties: {
          addressPrefix: '10.20.0.0/23'
          networkSecurityGroup: {
            id: nsgAca.id
          }
          delegations: [
            {
              name: 'aca-delegation'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
      {
        name: 'snet-postgres-flexible'
        properties: {
          addressPrefix: '10.20.2.0/24'
          delegations: [
            {
              name: 'postgres-delegation'
              properties: {
                serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers'
              }
            }
          ]
        }
      }
      {
        name: 'snet-private-endpoints'
        properties: {
          addressPrefix: '10.20.3.0/24'
          networkSecurityGroup: {
            id: nsgPrivateEndpoints.id
          }
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
      {
        name: 'snet-app-gateway'
        properties: {
          addressPrefix: '10.20.4.0/24'
        }
      }
    ]
  }
}

resource dnsPostgres 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.postgres.database.azure.com'
  location: 'global'
  tags: tags
}

resource dnsPostgresLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: dnsPostgres
  name: '${vnetName}-link'
  location: 'global'
  properties: {
    virtualNetwork: { id: vnet.id }
    registrationEnabled: false
  }
}

resource dnsBlob 'Microsoft.Network/privateDnsZones@2020-06-01' = if (restricted) {
  name: 'privatelink.blob.${az.environment().suffixes.storage}'
  location: 'global'
  tags: tags
}

resource dnsBlobLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = if (restricted) {
  parent: dnsBlob
  name: '${vnetName}-link'
  location: 'global'
  properties: {
    virtualNetwork: { id: vnet.id }
    registrationEnabled: false
  }
}

resource dnsKeyVault 'Microsoft.Network/privateDnsZones@2020-06-01' = if (restricted) {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: tags
}

resource dnsKeyVaultLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = if (restricted) {
  parent: dnsKeyVault
  name: '${vnetName}-link'
  location: 'global'
  properties: {
    virtualNetwork: { id: vnet.id }
    registrationEnabled: false
  }
}

resource dnsAcr 'Microsoft.Network/privateDnsZones@2020-06-01' = if (restricted) {
  name: 'privatelink.azurecr.io'
  location: 'global'
  tags: tags
}

resource dnsAcrLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = if (restricted) {
  parent: dnsAcr
  name: '${vnetName}-link'
  location: 'global'
  properties: {
    virtualNetwork: { id: vnet.id }
    registrationEnabled: false
  }
}

output vnetId string = vnet.id
output acaSubnetId string = vnet.properties.subnets[0].id
output postgresSubnetId string = vnet.properties.subnets[1].id
output privateEndpointsSubnetId string = vnet.properties.subnets[2].id
output appGatewaySubnetId string = vnet.properties.subnets[3].id
output postgresPrivateDnsZoneId string = dnsPostgres.id
output blobPrivateDnsZoneId string = restricted ? dnsBlob.id : ''
output keyVaultPrivateDnsZoneId string = restricted ? dnsKeyVault.id : ''
output acrPrivateDnsZoneId string = restricted ? dnsAcr.id : ''
