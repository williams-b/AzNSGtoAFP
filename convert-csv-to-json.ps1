param (
    [string]$CsvPath = ".\MissionOwnerPPSM-Test1.csv",
    [string]$JsonPath = ".\networkRules.json"
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $CsvPath)) {
    throw "CSV file not found: $CsvPath"
}

$csv = Import-Csv $CsvPath
if (-not $csv) {
    throw "CSV file is empty or could not be parsed: $CsvPath"
}

function Get-SingleValue($value) {
    if ($null -eq $value) {
        return $null
    }

    if ($value -is [System.Array]) {
        if ($value.Count -eq 0) {
            return $null
        }

        return $value[0]
    }

    return $value
}

function Split-List([string]$value) {
    if ([string]::IsNullOrWhiteSpace($value)) {
        return ,@()
    }

    return ,@(($value -split '[;,]' | ForEach-Object { $_.Trim() }) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function ConvertTo-List($value) {
    if ($null -eq $value) {
        return ,@()
    }

    if ($value -is [System.Array]) {
        return ,@($value | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }

    return (Split-List $value)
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

    if ($protocolNames.Count -eq 0) {
        throw "Application rule is missing Protocol."
    }

    if ($ports.Count -eq 0) {
        throw "Application rule is missing DestinationPort."
    }

    if ($ports.Count -ne 1) {
        throw "Application rule must contain exactly one DestinationPort. Value: '$destinationPortValue'"
    }

    $port = [int](Get-SingleValue $ports)

    return ,@(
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

function Test-UniqueRuleCollectionPriorities($ruleCollections) {
    $priorityLookup = @{}
    foreach ($ruleCollection in @($ruleCollections)) {
        $priorityKey = [string]$ruleCollection.priority
        if (-not $priorityLookup.ContainsKey($priorityKey)) {
            $priorityLookup[$priorityKey] = @()
        }

        $priorityLookup[$priorityKey] += $ruleCollection.name
    }

    $duplicatePriorityGroups = @($priorityLookup.GetEnumerator() | Where-Object { $_.Value.Count -gt 1 })
    if ($duplicatePriorityGroups.Count -eq 0) {
        return
    }

    $duplicateSummary = $duplicatePriorityGroups | ForEach-Object {
        "$($_.Key): $([string]::Join(', ', $_.Value))"
    }

    throw "RuleCollectionPriority values must be unique within a ruleCollectionGroup. Duplicate priorities found: $([string]::Join('; ', $duplicateSummary))"
}

$collectionGroupNames = @($csv | Select-Object -ExpandProperty RuleCollectionGroupName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
if ($collectionGroupNames.Count -gt 1) {
    Write-Warning "Multiple RuleCollectionGroupName values detected. Using first value: $($collectionGroupNames[0])"
}

$ruleCollectionGroupName = [string](Get-SingleValue $collectionGroupNames)

$groupPriorityValues = @($csv | Select-Object -ExpandProperty RuleCollectionGroupPriority | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
if ($groupPriorityValues.Count -gt 1) {
    Write-Warning "Multiple RuleCollectionGroupPriority values detected. Using first value: $($groupPriorityValues[0])"
}

if ($groupPriorityValues.Count -gt 0) {
    $ruleCollectionGroupPriority = [int](Get-SingleValue $groupPriorityValues)
}

if ($ruleCollectionGroupPriority -lt 100 -or $ruleCollectionGroupPriority -gt 65000) {
    throw "RuleCollectionGroupPriority must be between 100 and 65000. Actual value: $ruleCollectionGroupPriority"
}

$groupedRuleCollections = @($csv | ForEach-Object {
    $_ | Add-Member -NotePropertyName NormalizedRuleType -NotePropertyValue (ConvertTo-RuleType $_.RuleType) -Force
    $_
} | Group-Object RuleCollectionName)

$sortedRuleCollectionGroups = @($groupedRuleCollections | Sort-Object {
    [int](Get-SingleValue @($_.Group | Select-Object -ExpandProperty RuleCollectionPriority | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique))
})

$ruleCollections = foreach ($group in $sortedRuleCollectionGroups) {
    $collectionName = [string](Get-SingleValue @($group.Group | Select-Object -ExpandProperty RuleCollectionName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique))
    $actions = @($group.Group | Select-Object -ExpandProperty Action | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $ruleTypes = @($group.Group | Select-Object -ExpandProperty NormalizedRuleType | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $collectionPriorities = @($group.Group | Select-Object -ExpandProperty RuleCollectionPriority | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)

    if (-not $collectionName) {
        throw "Each rule collection must define RuleCollectionName."
    }
    if ($actions.Count -ne 1) {
        throw "RuleCollectionName '$collectionName' must have exactly one Action value."
    }
    if ($ruleTypes.Count -ne 1) {
        throw "RuleCollectionName '$collectionName' must have exactly one RuleType value."
    }
    if ($collectionPriorities.Count -ne 1) {
        throw "RuleCollectionName '$collectionName' must have exactly one RuleCollectionPriority value."
    }

    $action = [string](Get-SingleValue $actions)
    $ruleType = [string](Get-SingleValue $ruleTypes)
    $ruleCollectionPriority = [int](Get-SingleValue $collectionPriorities)

    if ($ruleCollectionPriority -lt 100 -or $ruleCollectionPriority -gt 65000) {
        throw "RuleCollectionPriority for '$collectionName' must be between 100 and 65000. Actual value: $ruleCollectionPriority"
    }

    $ruleCollectionType = Get-RuleCollectionType $ruleType

    $rules = @($group.Group | Sort-Object {[int]$_.Priority} | ForEach-Object {
        $row = $_
        $descriptionParts = @()
        if (-not [string]::IsNullOrWhiteSpace($row.Priority)) {
            $descriptionParts += "Priority: $($row.Priority)"
        }
        if (-not [string]::IsNullOrWhiteSpace($row.Justification)) {
            $descriptionParts += $row.Justification
        }

        $sourceAddresses = ConvertTo-List $row.SourceAddress
        $sourceIpGroups = ConvertTo-List $row.SourceIPGroup

        if ($sourceAddresses.Count -eq 0 -and $sourceIpGroups.Count -eq 0) {
            throw "Rule '$($row.RuleName)' must define SourceAddress or SourceIPGroup."
        }

        $rule = [ordered]@{
            name = $row.RuleName
            ruleType = $ruleType
        }

        if ($sourceAddresses.Count -gt 0) {
            $rule.sourceAddresses = @($sourceAddresses)
        }
        if ($sourceIpGroups.Count -gt 0) {
            $rule.sourceIpGroups = @($sourceIpGroups)
        }

        switch ($ruleType) {
            'NatRule' {
                $destinationAddresses = ConvertTo-List $row.DestinationAddress
                $destinationPorts = ConvertTo-List $row.DestinationPort
                $ipProtocols = ConvertTo-List $row.Protocol
                $translatedAddress = [string]$row.TranslatedAddress
                $translatedFqdn = [string]$row.TranslatedFqdn
                $translatedPort = [string]$row.TranslatedPort

                if ($action -ne 'DNAT') {
                    throw "Nat rule '$($row.RuleName)' must use Action 'DNAT'. Actual value: '$action'"
                }
                if ($ipProtocols.Count -eq 0) {
                    throw "Nat rule '$($row.RuleName)' must define Protocol."
                }
                if ($destinationPorts.Count -eq 0) {
                    throw "Nat rule '$($row.RuleName)' must define DestinationPort."
                }
                if ($destinationAddresses.Count -eq 0) {
                    throw "Nat rule '$($row.RuleName)' must define DestinationAddress."
                }
                if ([string]::IsNullOrWhiteSpace($translatedAddress) -and [string]::IsNullOrWhiteSpace($translatedFqdn)) {
                    throw "Nat rule '$($row.RuleName)' must define TranslatedAddress or TranslatedFqdn."
                }
                if (-not [string]::IsNullOrWhiteSpace($translatedAddress) -and -not [string]::IsNullOrWhiteSpace($translatedFqdn)) {
                    throw "Nat rule '$($row.RuleName)' cannot define both TranslatedAddress and TranslatedFqdn."
                }

                $rule.ipProtocols = @($ipProtocols)
                $rule.destinationPorts = @($destinationPorts)
                $rule.destinationAddresses = @($destinationAddresses)
                if (-not [string]::IsNullOrWhiteSpace($translatedAddress)) {
                    $rule.translatedAddress = $translatedAddress
                }
                if (-not [string]::IsNullOrWhiteSpace($translatedFqdn)) {
                    $rule.translatedFqdn = $translatedFqdn
                }
                if (-not [string]::IsNullOrWhiteSpace($translatedPort)) {
                    $rule.translatedPort = $translatedPort
                }
            }
            'NetworkRule' {
                $destinationAddresses = ConvertTo-List $row.DestinationAddress
                $destinationIpGroups = ConvertTo-List $row.DestinationIPGroup
                $destinationPorts = ConvertTo-List $row.DestinationPort
                $ipProtocols = ConvertTo-List $row.Protocol

                if ($ipProtocols.Count -eq 0) {
                    throw "Network rule '$($row.RuleName)' must define Protocol."
                }
                if ($destinationPorts.Count -eq 0) {
                    throw "Network rule '$($row.RuleName)' must define DestinationPort."
                }
                if ($destinationAddresses.Count -eq 0 -and $destinationIpGroups.Count -eq 0) {
                    throw "Network rule '$($row.RuleName)' must define DestinationAddress or DestinationIPGroup."
                }

                $rule.ipProtocols = @($ipProtocols)
                $rule.destinationPorts = @($destinationPorts)
                if ($destinationAddresses.Count -gt 0) {
                    $rule.destinationAddresses = @($destinationAddresses)
                }
                if ($destinationIpGroups.Count -gt 0) {
                    $rule.destinationIpGroups = @($destinationIpGroups)
                }
            }
            'ApplicationRule' {
                $targetFqdns = ConvertTo-List $row.targetFqdns
                if ($targetFqdns.Count -eq 0) {
                    throw "Application rule '$($row.RuleName)' must define targetFqdns."
                }

                $rule.targetFqdns = @($targetFqdns)
                $rule.protocols = New-ApplicationRuleProtocols -protocolValue $row.Protocol -destinationPortValue $row.DestinationPort
            }
            default {
                throw "Rule type '$ruleType' is not supported by this script."
            }
        }

        if ($descriptionParts.Count -gt 0) {
            $rule.description = ($descriptionParts -join ' | ')
        }

        $rule
    })

    [ordered]@{
        name = $collectionName
        priority = $ruleCollectionPriority
        ruleCollectionType = $ruleCollectionType
        action = @{ type = $action }
        rules = $rules
    }
}

$result = [ordered]@{
    ruleCollectionGroupName = $ruleCollectionGroupName
    ruleCollectionGroupPriority = $ruleCollectionGroupPriority
    ruleCollections = $ruleCollections
}

Test-UniqueRuleCollectionPriorities -ruleCollections $ruleCollections

$result | ConvertTo-Json -Depth 20 | Out-File $JsonPath -Encoding utf8
Write-Host "Created JSON file: $JsonPath"
