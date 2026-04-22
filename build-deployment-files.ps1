param (
    [string]$JsonPath = ".\networkRules.json",
    [string]$BicepPath = ".\deploy-network-rules.bicep",
    [string]$ParametersPath = ".\deploy-network-rules.parameters.json",
    [string]$FirewallPolicyId = '',
    [string]$RuleCollectionGroupName = '',
    [int]$RuleCollectionGroupPriority = 0
)

$ErrorActionPreference = 'Stop'

function Get-SubscriptionIdFromResourceId([string]$resourceId) {
    if ($resourceId -match '^/subscriptions/([^/]+)/') {
        return $Matches[1]
    }

    throw "Could not parse subscription ID from resource ID: $resourceId"
}

function Get-FirewallAttachedPublicIpAddresses([string]$firewallPolicyId) {
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        throw "Azure CLI 'az' is required for DNAT pre-checks when FirewallPolicyId is provided."
    }

    $subscriptionId = Get-SubscriptionIdFromResourceId $firewallPolicyId
    $firewallsResponse = az rest --method get --url "https://management.azure.com/subscriptions/$subscriptionId/providers/Microsoft.Network/azureFirewalls?api-version=2023-11-01" --output json | ConvertFrom-Json
    $matchingFirewalls = @($firewallsResponse.value | Where-Object { $_.properties.firewallPolicy.id -eq $firewallPolicyId })

    if ($matchingFirewalls.Count -eq 0) {
        throw "DNAT pre-check could not find any Azure Firewall attached to firewall policy '$firewallPolicyId'."
    }

    $publicIpAddresses = @()
    foreach ($firewall in $matchingFirewalls) {
        $publicIpResourceIds = @($firewall.properties.ipConfigurations | ForEach-Object { $_.properties.publicIPAddress.id } | Where-Object { $_ })
        foreach ($publicIpResourceId in $publicIpResourceIds) {
            $publicIpResource = az resource show --ids $publicIpResourceId --output json | ConvertFrom-Json
            if ($publicIpResource.properties.ipAddress) {
                $publicIpAddresses += [string]$publicIpResource.properties.ipAddress
            }
        }
    }

    $publicIpAddresses = @($publicIpAddresses | Select-Object -Unique)
    if ($publicIpAddresses.Count -eq 0) {
        throw "DNAT pre-check could not resolve any public IP addresses attached to the Azure Firewall for policy '$firewallPolicyId'."
    }

    return $publicIpAddresses
}

function Test-DnatDestinations($ruleCollections, [string]$firewallPolicyId) {
    $natRules = @()
    foreach ($ruleCollection in @($ruleCollections)) {
        if ($ruleCollection.action.type -ne 'DNAT') {
            continue
        }

        foreach ($rule in @($ruleCollection.rules)) {
            if ($rule.ruleType -eq 'NatRule') {
                $natRules += $rule
            }
        }
    }

    if ($natRules.Count -eq 0) {
        return
    }

    if (-not $firewallPolicyId) {
        Write-Warning "Skipping DNAT pre-check because FirewallPolicyId was not provided."
        return
    }

    $allowedDestinationAddresses = @(Get-FirewallAttachedPublicIpAddresses -firewallPolicyId $firewallPolicyId)
    $invalidRules = @()

    foreach ($rule in $natRules) {
        $destinationAddresses = @($rule.destinationAddresses)
        $invalidDestinationAddresses = @($destinationAddresses | Where-Object { $_ -notin $allowedDestinationAddresses })
        if ($invalidDestinationAddresses.Count -gt 0) {
            $invalidRules += [pscustomobject]@{
                RuleName = $rule.name
                DestinationAddresses = $invalidDestinationAddresses
            }
        }
    }

    if ($invalidRules.Count -gt 0) {
        $invalidRuleSummary = $invalidRules | ForEach-Object {
            "$($_.RuleName): $([string]::Join(', ', $_.DestinationAddresses))"
        }

        throw "DNAT pre-check failed. DNAT destinationAddresses must match a public IP attached to the Azure Firewall for policy '$firewallPolicyId'. Allowed addresses: $([string]::Join(', ', $allowedDestinationAddresses)). Invalid rules: $([string]::Join('; ', $invalidRuleSummary))"
    }

    Write-Host "DNAT pre-check passed. Allowed firewall public IPs: $([string]::Join(', ', $allowedDestinationAddresses))"
}

if (-not (Test-Path $JsonPath)) {
    throw "JSON file not found: $JsonPath"
}

$payload = Get-Content $JsonPath -Raw | ConvertFrom-Json

if (-not $payload.ruleCollections) {
    throw "JSON payload does not contain 'ruleCollections'."
}

$ruleCollectionGroupName = if ($RuleCollectionGroupName) { $RuleCollectionGroupName } else { $payload.ruleCollectionGroupName }
if (-not $ruleCollectionGroupName) {
    throw "Rule collection group name is missing from the JSON payload and was not provided as an override."
}

$ruleCollectionGroupPriority = if ($RuleCollectionGroupPriority -gt 0) { $RuleCollectionGroupPriority } else { [int]$payload.ruleCollectionGroupPriority }
if (-not $ruleCollectionGroupPriority) {
    throw "Rule collection group priority is missing from the JSON payload and was not provided as an override."
}

if ($ruleCollectionGroupPriority -lt 100 -or $ruleCollectionGroupPriority -gt 65000) {
    throw "Rule collection group priority must be between 100 and 65000. Actual value: $ruleCollectionGroupPriority"
}

$ruleCollections = $payload.ruleCollections

if (@($ruleCollections).Count -eq 0) {
    throw "JSON payload does not contain any rule collections."
}

Test-DnatDestinations -ruleCollections $ruleCollections -firewallPolicyId $FirewallPolicyId

$deployBicep = @"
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
"@

$deployBicep | Out-File $BicepPath -Encoding utf8
Write-Host "Created Bicep file: $BicepPath"

$parameters = [ordered]@{
    '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'
    contentVersion = '1.0.0.0'
    parameters = [ordered]@{
        firewallPolicyId = [ordered]@{ value = $FirewallPolicyId }
        ruleCollectionGroupName = [ordered]@{ value = $ruleCollectionGroupName }
        ruleCollectionGroupPriority = [ordered]@{ value = $ruleCollectionGroupPriority }
        ruleCollections = [ordered]@{ value = $ruleCollections }
    }
}

$parameters | ConvertTo-Json -Depth 20 | Out-File $ParametersPath -Encoding utf8
Write-Host "Created parameters file: $ParametersPath"

if (-not $FirewallPolicyId) {
    Write-Host "NOTE: firewallPolicyId is empty in the generated parameters file. Provide the target firewall policy resource ID before deployment."
}
Write-Host "Deployment files are ready. Run: az deployment group create --resource-group <RG> --template-file $BicepPath --parameters $ParametersPath"