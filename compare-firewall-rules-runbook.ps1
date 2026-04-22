param(
    [Parameter(Mandatory = $true)]
    [string]$FirewallPolicyId,

    [Parameter(Mandatory = $false)]
    [string]$RuleCollectionGroupName,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Csv', 'Json')]
    [string]$InputType = 'Json',

    [Parameter(Mandatory = $false)]
    [string]$InputPath,

    [Parameter(Mandatory = $false)]
    [string]$InputUri,

    [Parameter(Mandatory = $false)]
    [string]$CsvContent,

    [Parameter(Mandatory = $false)]
    [string]$JsonContent,

    [Parameter(Mandatory = $false)]
    [string]$ReportPath,

    [Parameter(Mandatory = $false)]
    [switch]$DisableManagedIdentity
)

$ErrorActionPreference = 'Stop'

function Get-SingleValue($value) {
    if ($null -eq $value) { return $null }
    if ($value -is [System.Array]) {
        if ($value.Count -eq 0) { return $null }
        return $value[0]
    }
    return $value
}

function Split-List([string]$value) {
    if ([string]::IsNullOrWhiteSpace($value)) { return @() }
    return @(($value -split '[;,]' | ForEach-Object { $_.Trim() }) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function ConvertTo-List($value) {
    if ($null -eq $value) { return @() }
    if ($value -is [System.Array]) {
        return @($value | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    return @(Split-List $value)
}

function ConvertTo-RuleType([string]$value) {
    switch -Regex ($value) {
        '^networkrule$' { return 'NetworkRule' }
        '^applicationrule$' { return 'ApplicationRule' }
        '^natrule$' { return 'NatRule' }
        default { throw "Unsupported RuleType '$value'. Expected NetworkRule, ApplicationRule, or NatRule." }
    }
}

function New-ApplicationRuleProtocols([string]$protocolValue, [string]$destinationPortValue) {
    $protocolNames = ConvertTo-List $protocolValue
    $ports = ConvertTo-List $destinationPortValue

    if ($protocolNames.Count -eq 0) { throw 'Application rule is missing Protocol.' }
    if ($ports.Count -eq 0) { throw 'Application rule is missing DestinationPort.' }
    if ($ports.Count -ne 1) { throw "Application rule must contain exactly one DestinationPort. Value: '$destinationPortValue'" }

    $port = [int](Get-SingleValue $ports)

    return @(
        $protocolNames | ForEach-Object {
            [ordered]@{
                protocolType = (Get-Culture).TextInfo.ToTitleCase($_.ToLowerInvariant())
                port = $port
            }
        }
    )
}

function Get-RuleCollectionType([string]$ruleType) {
    switch ($ruleType) {
        'NatRule' { return 'FirewallPolicyNatRuleCollection' }
        'NetworkRule' { return 'FirewallPolicyFilterRuleCollection' }
        'ApplicationRule' { return 'FirewallPolicyFilterRuleCollection' }
        default { throw "Unsupported RuleType '$ruleType' for rule collection type mapping." }
    }
}

function Convert-CsvRowsToRulesModel($csvRows) {
    if (-not $csvRows -or @($csvRows).Count -eq 0) {
        throw 'CSV input is empty or could not be parsed.'
    }

    $collectionGroupNames = @($csvRows | Select-Object -ExpandProperty RuleCollectionGroupName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($collectionGroupNames.Count -gt 1) {
        Write-Warning "Multiple RuleCollectionGroupName values detected. Using first value: $($collectionGroupNames[0])"
    }

    $resolvedRuleCollectionGroupName = [string](Get-SingleValue $collectionGroupNames)

    $groupPriorityValues = @($csvRows | Select-Object -ExpandProperty RuleCollectionGroupPriority | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($groupPriorityValues.Count -gt 1) {
        Write-Warning "Multiple RuleCollectionGroupPriority values detected. Using first value: $($groupPriorityValues[0])"
    }

    $resolvedRuleCollectionGroupPriority = [int](Get-SingleValue $groupPriorityValues)

    $groupedRuleCollections = @(
        $csvRows | ForEach-Object {
            $_ | Add-Member -NotePropertyName NormalizedRuleType -NotePropertyValue (ConvertTo-RuleType $_.RuleType) -Force
            $_
        } | Group-Object RuleCollectionName
    )

    $sortedRuleCollectionGroups = @(
        $groupedRuleCollections | Sort-Object {
            [int](Get-SingleValue @($_.Group | Select-Object -ExpandProperty RuleCollectionPriority | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique))
        }
    )

    $ruleCollections = foreach ($group in $sortedRuleCollectionGroups) {
        $collectionName = [string](Get-SingleValue @($group.Group | Select-Object -ExpandProperty RuleCollectionName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique))
        $actions = @($group.Group | Select-Object -ExpandProperty Action | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        $ruleTypes = @($group.Group | Select-Object -ExpandProperty NormalizedRuleType | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        $collectionPriorities = @($group.Group | Select-Object -ExpandProperty RuleCollectionPriority | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)

        if (-not $collectionName) { throw 'Each rule collection must define RuleCollectionName.' }
        if ($actions.Count -ne 1) { throw "RuleCollectionName '$collectionName' must have exactly one Action value." }
        if ($ruleTypes.Count -ne 1) { throw "RuleCollectionName '$collectionName' must have exactly one RuleType value." }
        if ($collectionPriorities.Count -ne 1) { throw "RuleCollectionName '$collectionName' must have exactly one RuleCollectionPriority value." }

        $action = [string](Get-SingleValue $actions)
        $ruleType = [string](Get-SingleValue $ruleTypes)
        $ruleCollectionPriority = [int](Get-SingleValue $collectionPriorities)
        $ruleCollectionType = Get-RuleCollectionType $ruleType

        $rules = @(
            $group.Group | Sort-Object { [int]$_.Priority } | ForEach-Object {
                $row = $_

                $sourceAddresses = ConvertTo-List $row.SourceAddress
                $sourceIpGroups = ConvertTo-List $row.SourceIPGroup

                if ($sourceAddresses.Count -eq 0 -and $sourceIpGroups.Count -eq 0) {
                    throw "Rule '$($row.RuleName)' must define SourceAddress or SourceIPGroup."
                }

                $rule = [ordered]@{
                    name = $row.RuleName
                    ruleType = $ruleType
                }

                if ($sourceAddresses.Count -gt 0) { $rule.sourceAddresses = @($sourceAddresses) }
                if ($sourceIpGroups.Count -gt 0) { $rule.sourceIpGroups = @($sourceIpGroups) }

                switch ($ruleType) {
                    'NatRule' {
                        $destinationAddresses = ConvertTo-List $row.DestinationAddress
                        $destinationPorts = ConvertTo-List $row.DestinationPort
                        $ipProtocols = ConvertTo-List $row.Protocol
                        $translatedAddress = [string]$row.TranslatedAddress
                        $translatedFqdn = [string]$row.TranslatedFqdn
                        $translatedPort = [string]$row.TranslatedPort

                        if ($action -ne 'DNAT') { throw "Nat rule '$($row.RuleName)' must use Action 'DNAT'." }
                        if ($ipProtocols.Count -eq 0) { throw "Nat rule '$($row.RuleName)' must define Protocol." }
                        if ($destinationPorts.Count -eq 0) { throw "Nat rule '$($row.RuleName)' must define DestinationPort." }
                        if ($destinationAddresses.Count -eq 0) { throw "Nat rule '$($row.RuleName)' must define DestinationAddress." }
                        if ([string]::IsNullOrWhiteSpace($translatedAddress) -and [string]::IsNullOrWhiteSpace($translatedFqdn)) {
                            throw "Nat rule '$($row.RuleName)' must define TranslatedAddress or TranslatedFqdn."
                        }
                        if (-not [string]::IsNullOrWhiteSpace($translatedAddress) -and -not [string]::IsNullOrWhiteSpace($translatedFqdn)) {
                            throw "Nat rule '$($row.RuleName)' cannot define both TranslatedAddress and TranslatedFqdn."
                        }

                        $rule.ipProtocols = @($ipProtocols)
                        $rule.destinationPorts = @($destinationPorts)
                        $rule.destinationAddresses = @($destinationAddresses)
                        if (-not [string]::IsNullOrWhiteSpace($translatedAddress)) { $rule.translatedAddress = $translatedAddress }
                        if (-not [string]::IsNullOrWhiteSpace($translatedFqdn)) { $rule.translatedFqdn = $translatedFqdn }
                        if (-not [string]::IsNullOrWhiteSpace($translatedPort)) { $rule.translatedPort = $translatedPort }
                    }
                    'NetworkRule' {
                        $destinationAddresses = ConvertTo-List $row.DestinationAddress
                        $destinationIpGroups = ConvertTo-List $row.DestinationIPGroup
                        $destinationPorts = ConvertTo-List $row.DestinationPort
                        $ipProtocols = ConvertTo-List $row.Protocol

                        if ($ipProtocols.Count -eq 0) { throw "Network rule '$($row.RuleName)' must define Protocol." }
                        if ($destinationPorts.Count -eq 0) { throw "Network rule '$($row.RuleName)' must define DestinationPort." }
                        if ($destinationAddresses.Count -eq 0 -and $destinationIpGroups.Count -eq 0) {
                            throw "Network rule '$($row.RuleName)' must define DestinationAddress or DestinationIPGroup."
                        }

                        $rule.ipProtocols = @($ipProtocols)
                        $rule.destinationPorts = @($destinationPorts)
                        if ($destinationAddresses.Count -gt 0) { $rule.destinationAddresses = @($destinationAddresses) }
                        if ($destinationIpGroups.Count -gt 0) { $rule.destinationIpGroups = @($destinationIpGroups) }
                    }
                    'ApplicationRule' {
                        $targetFqdns = ConvertTo-List $row.targetFqdns
                        if ($targetFqdns.Count -eq 0) { throw "Application rule '$($row.RuleName)' must define targetFqdns." }
                        $rule.targetFqdns = @($targetFqdns)
                        $rule.protocols = New-ApplicationRuleProtocols -protocolValue $row.Protocol -destinationPortValue $row.DestinationPort
                    }
                    default {
                        throw "Unsupported rule type '$ruleType'."
                    }
                }

                $rule
            }
        )

        [ordered]@{
            name = $collectionName
            priority = $ruleCollectionPriority
            ruleCollectionType = $ruleCollectionType
            action = @{ type = $action }
            rules = $rules
        }
    }

    return [ordered]@{
        ruleCollectionGroupName = $resolvedRuleCollectionGroupName
        ruleCollectionGroupPriority = $resolvedRuleCollectionGroupPriority
        ruleCollections = @($ruleCollections)
    }
}

function Get-FirewallPolicyIdParts([string]$policyId) {
    if ([string]::IsNullOrWhiteSpace($policyId)) {
        throw 'FirewallPolicyId is required.'
    }

    $segments = $policyId.Trim('/') -split '/'
    if ($segments.Length -lt 8 -or $segments[0] -ne 'subscriptions' -or $segments[2] -ne 'resourceGroups') {
        throw "FirewallPolicyId is not in expected format: $policyId"
    }

    return [ordered]@{
        subscriptionId = $segments[1]
        resourceGroupName = $segments[3]
        policyName = $segments[7]
    }
}

function Get-InputText {
    param(
        [string]$Path,
        [string]$Uri,
        [string]$InlineContent,
        [string]$InputLabel
    )

    $providedCount = 0
    if (-not [string]::IsNullOrWhiteSpace($Path)) { $providedCount++ }
    if (-not [string]::IsNullOrWhiteSpace($Uri)) { $providedCount++ }
    if (-not [string]::IsNullOrWhiteSpace($InlineContent)) { $providedCount++ }

    if ($providedCount -ne 1) {
        throw "Provide exactly one of InputPath, InputUri, or inline content for $InputLabel input."
    }

    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        if (-not (Test-Path $Path)) { throw "InputPath not found: $Path" }
        return Get-Content -Path $Path -Raw
    }

    if (-not [string]::IsNullOrWhiteSpace($Uri)) {
        return (Invoke-WebRequest -Uri $Uri -UseBasicParsing).Content
    }

    return $InlineContent
}

function Get-ExpectedModel {
    if ($InputType -eq 'Csv') {
        $csvText = Get-InputText -Path $InputPath -Uri $InputUri -InlineContent $CsvContent -InputLabel 'CSV'
        $csvRows = $csvText | ConvertFrom-Csv
        return Convert-CsvRowsToRulesModel -csvRows $csvRows
    }

    $jsonText = Get-InputText -Path $InputPath -Uri $InputUri -InlineContent $JsonContent -InputLabel 'JSON'
    $jsonObj = $jsonText | ConvertFrom-Json -Depth 40

    # Supports both networkRules.json shape and deploy-network-rules.parameters.json shape.
    if ($jsonObj.parameters -and $jsonObj.parameters.ruleCollections) {
        return [ordered]@{
            ruleCollectionGroupName = [string]$jsonObj.parameters.ruleCollectionGroupName.value
            ruleCollectionGroupPriority = [int]$jsonObj.parameters.ruleCollectionGroupPriority.value
            ruleCollections = @($jsonObj.parameters.ruleCollections.value)
        }
    }

    if ($jsonObj.ruleCollections) {
        return [ordered]@{
            ruleCollectionGroupName = [string]$jsonObj.ruleCollectionGroupName
            ruleCollectionGroupPriority = [int]$jsonObj.ruleCollectionGroupPriority
            ruleCollections = @($jsonObj.ruleCollections)
        }
    }

    throw 'JSON input is missing expected ruleCollections structure.'
}

function ConvertTo-NormalizedStringArray($values, [switch]$Upper, [switch]$Lower) {
    $items = @($values | ForEach-Object { [string]$_ } | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($Upper) { $items = @($items | ForEach-Object { $_.ToUpperInvariant() }) }
    if ($Lower) { $items = @($items | ForEach-Object { $_.ToLowerInvariant() }) }
    return @($items | Sort-Object -Unique)
}

function ConvertTo-NormalizedProtocols($protocols) {
    if (-not $protocols) { return @() }

    $result = foreach ($p in @($protocols)) {
        if ($p -is [string]) {
            [ordered]@{ protocolType = $p.ToUpperInvariant(); port = $null }
        }
        else {
            [ordered]@{
                protocolType = ([string]$p.protocolType).ToUpperInvariant()
                port = if ($null -ne $p.port) { [int]$p.port } else { $null }
            }
        }
    }

    return @($result | Sort-Object { "$($_.protocolType)|$($_.port)" })
}

function New-NormalizedRuleRecord($collection, $rule) {
    $ruleType = [string]$rule.ruleType
    $collectionName = [string]$collection.name
    $ruleName = [string]$rule.name

    $normalized = [ordered]@{
        key = "${collectionName}|${ruleName}|${ruleType}"
        collectionName = $collectionName
        collectionPriority = [int]$collection.priority
        collectionType = [string]$collection.ruleCollectionType
        action = [string]$collection.action.type
        ruleName = $ruleName
        ruleType = $ruleType
        sourceAddresses = ConvertTo-NormalizedStringArray $rule.sourceAddresses
        sourceIpGroups = ConvertTo-NormalizedStringArray $rule.sourceIpGroups -Lower
        destinationAddresses = ConvertTo-NormalizedStringArray $rule.destinationAddresses
        destinationPorts = ConvertTo-NormalizedStringArray $rule.destinationPorts
        destinationIpGroups = ConvertTo-NormalizedStringArray $rule.destinationIpGroups -Lower
        ipProtocols = ConvertTo-NormalizedStringArray $rule.ipProtocols -Upper
        targetFqdns = ConvertTo-NormalizedStringArray $rule.targetFqdns -Lower
        protocols = ConvertTo-NormalizedProtocols $rule.protocols
        translatedAddress = [string]$rule.translatedAddress
        translatedFqdn = [string]$rule.translatedFqdn
        translatedPort = [string]$rule.translatedPort
    }

    return $normalized
}

function Build-RuleMap($model) {
    $map = @{}
    foreach ($collection in @($model.ruleCollections)) {
        foreach ($rule in @($collection.rules)) {
            $record = New-NormalizedRuleRecord -collection $collection -rule $rule
            $map[$record.key] = $record
        }
    }
    return $map
}

function Get-RuleFingerprint($record) {
    $object = [ordered]@{
        collectionPriority = $record.collectionPriority
        collectionType = $record.collectionType
        action = $record.action
        sourceAddresses = $record.sourceAddresses
        sourceIpGroups = $record.sourceIpGroups
        destinationAddresses = $record.destinationAddresses
        destinationPorts = $record.destinationPorts
        destinationIpGroups = $record.destinationIpGroups
        ipProtocols = $record.ipProtocols
        targetFqdns = $record.targetFqdns
        protocols = $record.protocols
        translatedAddress = $record.translatedAddress
        translatedFqdn = $record.translatedFqdn
        translatedPort = $record.translatedPort
    }

    return ($object | ConvertTo-Json -Compress -Depth 20)
}

function Get-LiveRuleCollectionGroup($policyId, $groupName) {
    $parts = Get-FirewallPolicyIdParts -policyId $policyId

    try {
        Select-AzSubscription -SubscriptionId $parts.subscriptionId -ErrorAction Stop | Out-Null

        $path = "/subscriptions/$($parts.subscriptionId)/resourceGroups/$($parts.resourceGroupName)/providers/Microsoft.Network/firewallPolicies/$($parts.policyName)/ruleCollectionGroups/$groupName?api-version=2023-11-01"
        $response = Invoke-AzRestMethod -Method GET -Path $path
        $payload = $response.Content | ConvertFrom-Json -Depth 40

        return [ordered]@{
            found = $true
            model = [ordered]@{
                ruleCollectionGroupName = [string]$payload.name
                ruleCollectionGroupPriority = [int]$payload.properties.priority
                ruleCollections = @($payload.properties.ruleCollections)
            }
        }
    }
    catch {
        $message = $_.Exception.Message
        if ($message -match '404' -or $message -match 'NotFound') {
            return [ordered]@{ found = $false; model = $null }
        }

        throw
    }
}

if (-not $DisableManagedIdentity) {
    Write-Output 'Authenticating with Azure using managed identity...'
    Connect-AzAccount -Identity | Out-Null
}

$expectedModel = Get-ExpectedModel
if ([string]::IsNullOrWhiteSpace($RuleCollectionGroupName)) {
    $RuleCollectionGroupName = [string]$expectedModel.ruleCollectionGroupName
}
if ([string]::IsNullOrWhiteSpace($RuleCollectionGroupName)) {
    throw 'RuleCollectionGroupName is required (or must be present in the input JSON/CSV).'
}

Write-Output "Loading live firewall rule collection group: $RuleCollectionGroupName"
$liveResult = Get-LiveRuleCollectionGroup -policyId $FirewallPolicyId -groupName $RuleCollectionGroupName

$expectedMap = Build-RuleMap -model $expectedModel
$actualMap = if ($liveResult.found) { Build-RuleMap -model $liveResult.model } else { @{} }

$expectedKeys = @($expectedMap.Keys | Sort-Object)
$actualKeys = @($actualMap.Keys | Sort-Object)

$missingInFirewall = @($expectedKeys | Where-Object { -not $actualMap.ContainsKey($_) } | ForEach-Object { $expectedMap[$_] })
$extraInFirewall = @($actualKeys | Where-Object { -not $expectedMap.ContainsKey($_) } | ForEach-Object { $actualMap[$_] })

$changed = @()
foreach ($key in @($expectedKeys | Where-Object { $actualMap.ContainsKey($_) })) {
    $expectedFingerprint = Get-RuleFingerprint -record $expectedMap[$key]
    $actualFingerprint = Get-RuleFingerprint -record $actualMap[$key]

    if ($expectedFingerprint -ne $actualFingerprint) {
        $changed += [ordered]@{
            key = $key
            expected = $expectedMap[$key]
            actual = $actualMap[$key]
        }
    }
}

$groupPriorityDifference = $null
if ($liveResult.found -and [int]$expectedModel.ruleCollectionGroupPriority -ne [int]$liveResult.model.ruleCollectionGroupPriority) {
    $groupPriorityDifference = [ordered]@{
        expected = [int]$expectedModel.ruleCollectionGroupPriority
        actual = [int]$liveResult.model.ruleCollectionGroupPriority
    }
}

$report = [ordered]@{
    timestampUtc = (Get-Date).ToUniversalTime().ToString('o')
    firewallPolicyId = $FirewallPolicyId
    ruleCollectionGroupName = $RuleCollectionGroupName
    liveGroupFound = [bool]$liveResult.found
    summary = [ordered]@{
        expectedRuleCount = $expectedKeys.Count
        actualRuleCount = $actualKeys.Count
        missingInFirewallCount = $missingInFirewall.Count
        extraInFirewallCount = $extraInFirewall.Count
        changedRuleCount = $changed.Count
        isInSync = ($missingInFirewall.Count -eq 0 -and $extraInFirewall.Count -eq 0 -and $changed.Count -eq 0 -and $null -eq $groupPriorityDifference)
    }
    groupPriorityDifference = $groupPriorityDifference
    missingInFirewall = $missingInFirewall
    extraInFirewall = $extraInFirewall
    changedRules = $changed
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $report | ConvertTo-Json -Depth 50 | Out-File -FilePath $ReportPath -Encoding utf8
    Write-Output "Diff report written to: $ReportPath"
}

Write-Output 'Diff Summary:'
$report.summary.GetEnumerator() | Sort-Object Name | ForEach-Object {
    Write-Output (" - {0}: {1}" -f $_.Key, $_.Value)
}

# Emit report object so Azure Automation captures it in output.
$report | ConvertTo-Json -Depth 50