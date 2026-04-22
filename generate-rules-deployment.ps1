param (
    [string]$CsvPath = ".\MissionOwnerPPSM-Test1.csv",
    [string]$JsonPath = ".\networkRules.json",
    [string]$BicepPath = ".\deploy-network-rules.bicep",
    [string]$ParametersPath = ".\deploy-network-rules.parameters.json",
    [string]$FirewallPolicyId = '',
    [string]$RuleCollectionGroupName = '',
    [int]$RuleCollectionGroupPriority = 0,
    [switch]$RemoveIntermediate
)

$ErrorActionPreference = 'Stop'

$baseDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Step 1: Convert CSV to intermediate JSON..."
& "$baseDir\convert-csv-to-json.ps1" -CsvPath $CsvPath -JsonPath $JsonPath

Write-Host "Step 2: Build deployment files..."
& "$baseDir\build-deployment-files.ps1" `
    -JsonPath $JsonPath `
    -BicepPath $BicepPath `
    -ParametersPath $ParametersPath `
    -FirewallPolicyId $FirewallPolicyId `
    -RuleCollectionGroupName $RuleCollectionGroupName `
    -RuleCollectionGroupPriority $RuleCollectionGroupPriority

if ($RemoveIntermediate.IsPresent) {
    if (Test-Path $JsonPath) {
        Remove-Item $JsonPath -Force
        Write-Host "Removed intermediate JSON file: $JsonPath"
    }
}

Write-Host "All steps complete."
Write-Host "Generated: $BicepPath and $ParametersPath"
if (-not $FirewallPolicyId) {
    Write-Host "NOTE: firewallPolicyId was not provided. Update $ParametersPath before deployment."
}
