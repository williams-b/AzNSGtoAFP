param firewallPolicyId string
param ruleCollectionGroupName string
param ruleCollectionGroupPriority int
param ruleCollections array

resource firewallPolicy 'Microsoft.Network/firewallPolicies@2023-11-01' existing = {
  name: split(firewallPolicyId, '/')[8]
}

resource ruleCollectionGroup 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-11-01' = {
  parent: firewallPolicy
  name: ruleCollectionGroupName
  properties: {
    priority: ruleCollectionGroupPriority
    ruleCollections: ruleCollections
  }
}
