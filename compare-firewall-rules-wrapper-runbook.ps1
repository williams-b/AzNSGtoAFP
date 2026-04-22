param(
    [Parameter(Mandatory = $true)]
    [string]$FirewallPolicyId,

    [Parameter(Mandatory = $false)]
    [string]$RuleCollectionGroupName,

    [Parameter(Mandatory = $true)]
    [string]$StorageAccountName,

    [Parameter(Mandatory = $true)]
    [string]$BlobContainerName,

    [Parameter(Mandatory = $true)]
    [string]$BlobName,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Auto', 'Csv', 'Json')]
    [string]$InputType = 'Auto',

    [Parameter(Mandatory = $false)]
    [switch]$SendToLogAnalytics,

    [Parameter(Mandatory = $false)]
    [string]$DceUri,

    [Parameter(Mandatory = $false)]
    [string]$DcrImmutableId,

    [Parameter(Mandatory = $false)]
    [string]$DcrStreamName = 'Custom-AzFirewallRuleDiff',

    [Parameter(Mandatory = $false)]
    [switch]$SendEmail,

    [Parameter(Mandatory = $false)]
    [string]$GraphSenderUserId,

    [Parameter(Mandatory = $false)]
    [string[]]$EmailTo,

    [Parameter(Mandatory = $false)]
    [string]$EmailSubjectPrefix = 'Azure Firewall Rule Diff',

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

function Get-ExpectedModelFromText([string]$inputText, [string]$resolvedInputType) {
    if ($resolvedInputType -eq 'Csv') {
        $csvRows = $inputText | ConvertFrom-Csv
        return Convert-CsvRowsToRulesModel -csvRows $csvRows
    }

    $jsonObj = $inputText | ConvertFrom-Json -Depth 40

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

    return [ordered]@{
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
}

function New-RuleMap($model) {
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

function Get-ResolvedInputType([string]$requestedInputType, [string]$blobName) {
    if ($requestedInputType -ne 'Auto') {
        if ($requestedInputType -eq 'Csv') { return 'Csv' }
        return 'Json'
    }

    $ext = [System.IO.Path]::GetExtension($blobName)
    if ([string]::IsNullOrWhiteSpace($ext)) {
        throw 'InputType=Auto requires BlobName with .csv or .json extension.'
    }

    switch ($ext.ToLowerInvariant()) {
        '.csv' { return 'Csv' }
        '.json' { return 'Json' }
        default { throw "InputType=Auto cannot infer format from extension '$ext'. Use Csv or Json explicitly." }
    }
}

function Get-BlobTextContent {
    param(
        [string]$AccountName,
        [string]$Container,
        [string]$Name
    )

    $ctx = New-AzStorageContext -StorageAccountName $AccountName -UseConnectedAccount
    $tempPath = Join-Path -Path $env:TEMP -ChildPath ("fw-rule-source-{0}-{1}" -f ([guid]::NewGuid().ToString('N')), $Name)

    try {
        Get-AzStorageBlobContent -Context $ctx -Container $Container -Blob $Name -Destination $tempPath -Force | Out-Null
        return Get-Content -Path $tempPath -Raw
    }
    finally {
        if (Test-Path $tempPath) {
            Remove-Item -Path $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Send-ReportToLogAnalytics {
    param(
        $Report,
        [string]$IngestionDceUri,
        [string]$IngestionDcrImmutableId,
        [string]$IngestionStreamName
    )

    if ([string]::IsNullOrWhiteSpace($IngestionDceUri) -or [string]::IsNullOrWhiteSpace($IngestionDcrImmutableId) -or [string]::IsNullOrWhiteSpace($IngestionStreamName)) {
        throw 'DceUri, DcrImmutableId, and DcrStreamName are required when SendToLogAnalytics is set.'
    }

    $token = (Get-AzAccessToken -ResourceUrl 'https://monitor.azure.com/').Token
    $uri = "{0}/dataCollectionRules/{1}/streams/{2}?api-version=2023-01-01" -f $IngestionDceUri.TrimEnd('/'), $IngestionDcrImmutableId, $IngestionStreamName

    $record = [ordered]@{
        TimeGenerated = (Get-Date).ToUniversalTime().ToString('o')
        FirewallPolicyId = [string]$Report.firewallPolicyId
        RuleCollectionGroupName = [string]$Report.ruleCollectionGroupName
        LiveGroupFound = [bool]$Report.liveGroupFound
        ExpectedRuleCount = [int]$Report.summary.expectedRuleCount
        ActualRuleCount = [int]$Report.summary.actualRuleCount
        MissingInFirewallCount = [int]$Report.summary.missingInFirewallCount
        ExtraInFirewallCount = [int]$Report.summary.extraInFirewallCount
        ChangedRuleCount = [int]$Report.summary.changedRuleCount
        IsInSync = [bool]$Report.summary.isInSync
        ReportJson = ($Report | ConvertTo-Json -Depth 50 -Compress)
    }

    $body = @($record) | ConvertTo-Json -Depth 20
    Invoke-RestMethod -Method POST -Uri $uri -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' -Body $body | Out-Null
}

function Send-ReportEmail {
    param(
        $Report,
        [string]$SenderUserId,
        [string[]]$Recipients,
        [string]$SubjectPrefix
    )

    if ([string]::IsNullOrWhiteSpace($SenderUserId)) {
        throw 'GraphSenderUserId is required when SendEmail is set.'
    }
    if (-not $Recipients -or $Recipients.Count -eq 0) {
        throw 'At least one EmailTo recipient is required when SendEmail is set.'
    }

    $status = if ($Report.summary.isInSync) { 'IN SYNC' } else { 'DIFF DETECTED' }
    $subject = "$SubjectPrefix - $status - $($Report.ruleCollectionGroupName)"

    $bodyHtml = @"
<h3>Azure Firewall Rule Diff Result</h3>
<p><b>Status:</b> $status</p>
<p><b>FirewallPolicyId:</b> $($Report.firewallPolicyId)</p>
<p><b>RuleCollectionGroupName:</b> $($Report.ruleCollectionGroupName)</p>
<ul>
  <li>ExpectedRuleCount: $($Report.summary.expectedRuleCount)</li>
  <li>ActualRuleCount: $($Report.summary.actualRuleCount)</li>
  <li>MissingInFirewallCount: $($Report.summary.missingInFirewallCount)</li>
  <li>ExtraInFirewallCount: $($Report.summary.extraInFirewallCount)</li>
  <li>ChangedRuleCount: $($Report.summary.changedRuleCount)</li>
</ul>
<p>Timestamp (UTC): $($Report.timestampUtc)</p>
"@

    $toRecipients = @($Recipients | ForEach-Object {
        @{ emailAddress = @{ address = $_ } }
    })

    $payload = @{
        message = @{
            subject = $subject
            body = @{
                contentType = 'HTML'
                content = $bodyHtml
            }
            toRecipients = $toRecipients
        }
        saveToSentItems = $false
    }

    $token = (Get-AzAccessToken -ResourceUrl 'https://graph.microsoft.com/').Token
    $uri = "https://graph.microsoft.com/v1.0/users/$SenderUserId/sendMail"

    Invoke-RestMethod -Method POST -Uri $uri -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' -Body ($payload | ConvertTo-Json -Depth 20) | Out-Null
}

if (-not $DisableManagedIdentity) {
    Write-Output 'Authenticating with Azure using managed identity...'
    Connect-AzAccount -Identity | Out-Null
}

$resolvedInputType = Get-ResolvedInputType -requestedInputType $InputType -blobName $BlobName
Write-Output "Downloading expected $resolvedInputType content from blob $BlobContainerName/$BlobName in $StorageAccountName"
$blobText = Get-BlobTextContent -AccountName $StorageAccountName -Container $BlobContainerName -Name $BlobName
$expectedModel = Get-ExpectedModelFromText -inputText $blobText -resolvedInputType $resolvedInputType

if ([string]::IsNullOrWhiteSpace($RuleCollectionGroupName)) {
    $RuleCollectionGroupName = [string]$expectedModel.ruleCollectionGroupName
}
if ([string]::IsNullOrWhiteSpace($RuleCollectionGroupName)) {
    throw 'RuleCollectionGroupName is required (or must be present in the source CSV/JSON).'
}

Write-Output "Loading live firewall rule collection group: $RuleCollectionGroupName"
$liveResult = Get-LiveRuleCollectionGroup -policyId $FirewallPolicyId -groupName $RuleCollectionGroupName

$expectedMap = New-RuleMap -model $expectedModel
$actualMap = if ($liveResult.found) { New-RuleMap -model $liveResult.model } else { @{} }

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
    sourceBlob = [ordered]@{
        storageAccountName = $StorageAccountName
        containerName = $BlobContainerName
        blobName = $BlobName
        inputType = $resolvedInputType
    }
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

if ($SendToLogAnalytics) {
    Write-Output 'Sending report to Log Analytics via Logs Ingestion API...'
    Send-ReportToLogAnalytics -Report $report -IngestionDceUri $DceUri -IngestionDcrImmutableId $DcrImmutableId -IngestionStreamName $DcrStreamName
}

if ($SendEmail) {
    Write-Output 'Sending report email via Microsoft Graph...'
    Send-ReportEmail -Report $report -SenderUserId $GraphSenderUserId -Recipients $EmailTo -SubjectPrefix $EmailSubjectPrefix
}

Write-Output 'Diff Summary:'
$report.summary.GetEnumerator() | Sort-Object Name | ForEach-Object {
    Write-Output (" - {0}: {1}" -f $_.Key, $_.Value)
}

$report | ConvertTo-Json -Depth 50