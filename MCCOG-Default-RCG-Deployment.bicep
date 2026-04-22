//param location string = resourceGroup().location

// update these parameters as needed for the firewall rule collection group
param missionOwner string = 'SACA-Mission-Defaults'
//param firewallPolicyName string = '<existing firewall policy resource name>'
param firewallPolicyName string = 'saca-dev-usw2-hub-afwp'
param rcgName string = 'rcg-${missionOwner}-ppsm-001'
param rcgPriority int = 500

// reference existing firewall policy (needed for parent property)
resource firewallPolicy 'Microsoft.Network/firewallPolicies@2024-07-01' existing = {
  name: firewallPolicyName
}

// mcenNework includes all mcen network space
var mcenNetworks = [
  '138.156.0.0/15'
  '138.167.0.0/16'
  '138.168.0.0/16'
  '158.236.0.0/14'
  '158.244.0.0/15'
  '192.156.0.0/18'
  '192.156.64.0/20'
  '192.156.80.0/24'
  '192.168.0.0/16'
  '204.34.128.0/17'
  '204.223.0.0/16'
  '205.66.192.0/18'
  '205.109.0.0/16'
  '205.110.0.0/16'
  '214.1.255.0/24'
  '214.15.0.0/16'
  '214.43.0.0/16'
  '214.44.0.0/16'
  '214.45.0.0/16'
  '214.52.0.0/16'
  '158.243.0.0/16'
  '158.240.0.0/16'
  '137.232.0.0/14'
]

// sacaHub includes all saca network space
var sacaHub = [
  '172.31.192.0/24'
  '214.44.6.128/27'
  '214.52.4.0/24'
  '214.52.122.0/24'
  '214.52.123.0/26'
  '214.52.123.68/32'
  '214.52.123.69/32'
  '214.52.123.70/32'
  '214.52.123.71/32'
  '214.52.123.94/32'
  '214.52.123.91/32'
  '214.52.123.128/26'
]

// NOTE: the epoServer variable is retained for historical reference but not currently used

// create a rule collection group under an existing firewall policy
resource rcg 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2024-07-01' = {
  name: rcgName
  parent: firewallPolicy
  properties: {
    priority: rcgPriority
    ruleCollections: [
      {
        name: 'NetworkRules'
        priority: 1001
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        action: {
          type: 'Allow'
        }
        rules: [
          {
            ruleType: 'NetworkRule'
            name: 'AllowMcen25'
            ipProtocols: [
              'TCP'
              'UDP'
            ]
            sourceAddresses: mcenNetworks
            destinationAddresses: [
              '*'
            ]
            destinationPorts: [
              '25'
            ]
          }
          {
            ruleType: 'NetworkRule'
            name: 'AllowSacaToVnet'
            ipProtocols: [
              'TCP'
              'UDP'
            ]
            sourceAddresses: sacaHub
            destinationAddresses: [
              '*'
            ]
            destinationPorts: [
              '*'
            ]
          }
        ]
      }

      {
        name: 'Az-SvcTag-NetworkRule'
        priority: 300
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        action: {
          type: 'Allow'
        }
        rules: [
          {
            ruleType: 'NetworkRule'
            name: 'Az-SvcTag-NatGW-Rule'
            ipProtocols: [
              'TCP'
            ]
            sourceAddresses: [
              '*'
            ]
            destinationAddresses: [
                  'ApiManagement'
                  'AppConfiguration'
                  'ApplicationInsightsAvailability'
                  'AppService'
                  'AppServiceManagement'
                  'AzureActiveDirectory'
                  'AzureActiveDirectoryDomainServices'
                  'AzureAdvancedThreatProtection'
                  'AzureArcInfrastructure'
                  'AzureAttestation'
                  'AzureBackup'
                  'AzureBotService'
                  'AzureCloud'
            ]
            destinationPorts: [
              '443'
            ]
          }
        ]
      }

      {
        name: 'ApplicationRules'
        priority: 200
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        action: {
          type: 'Allow'
        }
        rules: [
          {
            ruleType: 'ApplicationRule'
            name: 'AllowWebOutbound'
            sourceAddresses: [
              '*'
            ]
            protocols: [
              {
                protocolType: 'Http'
                port: 80
              }
              {
                protocolType: 'Https'
                port: 443
              }
            ]
            targetFqdns: [
              'login.microsoftonline.us'
              'graph.microsoft.us'
            ]
            terminateTLS: false
          }
        ]
      }

    ]
  }

}
