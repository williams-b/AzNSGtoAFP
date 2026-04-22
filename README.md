# Azure Firewall Rule Collection Deployment from CSV

This workspace provides a reusable flow to convert a firewall rules CSV into Azure Firewall Policy rule collection deployment files.

## Overview

The process is anchored by `MissionOwnerPPSM-Test1.csv`.

`MissionOwnerPPSM-Test1.csv` is the authoritative source file for this workflow. Use it as the primary CSV for rule authoring, generation, and deployment.

- `convert-csv-to-json.ps1` converts the CSV into a reusable JSON payload.
- `build-deployment-files.ps1` reads that JSON and creates:
  - `deploy-network-rules.bicep`
  - `deploy-network-rules.parameters.json`
- `generate-rules-deployment.ps1` runs both steps in sequence.

## Files

- `MissionOwnerPPSM-Test1.csv` — input source CSV
- `convert-csv-to-json.ps1` — step 1: CSV → `networkRules.json`
- `build-deployment-files.ps1` — step 2: `networkRules.json` → Bicep + parameters
- `generate-rules-deployment.ps1` — combined runner for both steps
- `deploy-network-rules.bicep` — generated deployment template
- `deploy-network-rules.parameters.json` — generated parameter file
- `networkRules.json` — intermediate JSON representation
- `MCCOG-Default-RCG-Deployment.bicep` — default rule collection group deployment template used for MCCOG baseline scenarios
- `PPSM-Deployment-Baseline/remove-nsg-customer-template-atelz-usgva-ppsm-001.ps1` — baseline utility script to remove the NSG customer template deployment artifact
- `compare-firewall-rules-runbook.ps1` — Azure Automation runbook script to compare expected CSV/JSON rules against live firewall policy rules and report differences
- `compare-firewall-rules-wrapper-runbook.ps1` — wrapper runbook that reads expected CSV/JSON from a Storage blob using managed identity, runs diff checks, and optionally sends results to Log Analytics or email
- `AZURE-RUNBOOK-WRAPPER-SETUP.md` — separate Azure configuration guide for identity, permissions, and output integration setup

## Usage

1. Generate deployment files using the two-step flow:

```powershell
.\convert-csv-to-json.ps1 -CsvPath .\MissionOwnerPPSM-Test1.csv -JsonPath .\networkRules.json
.\build-deployment-files.ps1 -JsonPath .\networkRules.json -FirewallPolicyId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>"
```

1. Or run the combined flow:

```powershell
.\generate-rules-deployment.ps1 -FirewallPolicyId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>"
```

1. Deploy to Azure:

```powershell
az deployment group create --resource-group <RG> --template-file .\deploy-network-rules.bicep --parameters .\deploy-network-rules.parameters.json
```

## Combined script

To run both steps and optionally remove the intermediate JSON file:

```powershell
.\generate-rules-deployment.ps1 -FirewallPolicyId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>"
```

To remove the intermediate JSON after generation:

```powershell
.\generate-rules-deployment.ps1 -FirewallPolicyId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>" -RemoveIntermediate
```

When `FirewallPolicyId` is provided, the build step also performs a DNAT pre-check. Any `NatRule` destination address must match a public IP currently attached to an Azure Firewall using that policy.

## Notes

- The CSV columns are expected to include `RuleCollectionGroupName`, `RuleCollectionName`, `RuleType`, `RuleCollectionPriority`, `RuleCollectionGroupPriority`, `RuleName`, `Protocol`, `SourceAddress`, `DestinationAddress`, `DestinationPort`, `Action`, `SourceType`, `Priority`, `SourceIPGroup`, `DestinationType`, `DestinationSvcTags`, `DestinationIPGroup`, `targetFqdns`, `TranslatedAddress`, `TranslatedFqdn`, `TranslatedPort`, and `Justification`.
- `RuleCollectionGroupPriority` must be between 100 and 65000.
- `NetworkRule` rows require protocol, source, destination, and destination port data.
- `ApplicationRule` rows require `targetFqdns` and a single destination port.
- `NatRule` rows require `Action = DNAT`, protocol, source, destination address, destination port, and exactly one of `TranslatedAddress` or `TranslatedFqdn`.
- `RuleCollectionPriority` must be unique across all rule collections in the same rule collection group.
- If the CSV contains invalid IP formats or invalid Firewall rule values, the deployment may fail. Correct the CSV data before running the flow.

## CSV Columns

The converter reads these columns from the CSV in this order:

- `RuleCollectionGroupName`: Name of the Azure Firewall rule collection group that will be created or updated.
- `RuleCollectionName`: The emitted rule collection `name` in `networkRules.json` and the deployed rule collection group payload.
- `RuleType`: Supported values are `NetworkRule`, `ApplicationRule`, and `NatRule`.
- `RuleCollectionPriority`: The emitted rule collection `priority` value for each collection.
- `RuleCollectionGroupPriority`: Priority for the rule collection group. Must be between 100 and 65000.
- `RuleName`: Name of the individual rule.
- `Protocol`: Rule protocol. For network and NAT rules this maps to `ipProtocols`. For application rules this maps to the generated `protocols` block.
- `SourceAddress`: Source CIDR, IP, or `*` for the rule.
- `DestinationAddress`: Destination IP or CIDR. Required for `NetworkRule` and `NatRule`.
- `DestinationPort`: Destination port or comma-separated port list. `ApplicationRule` currently requires a single port value.
- `Action`: `Allow`, `Deny`, or `DNAT` depending on the rule type.
- `SourceType`: Informational source field from the CSV. It is not currently transformed into the output JSON.
- `Priority`: Per-row sort order inside a generated collection. Also included in the generated description.
- `SourceIPGroup`: Optional source IP Group resource IDs.
- `DestinationType`: Informational destination field from the CSV. It is not currently transformed into the output JSON.
- `DestinationSvcTags`: Informational service tag field from the CSV. It is not currently transformed into the output JSON.
- `DestinationIPGroup`: Optional destination IP Group resource IDs for `NetworkRule`.
- `targetFqdns`: Required for `ApplicationRule`.
- `TranslatedAddress`: Optional translated private IP for `NatRule`. Use this or `TranslatedFqdn`, but not both.
- `TranslatedFqdn`: Optional translated FQDN for `NatRule`. Use this or `TranslatedAddress`, but not both.
- `TranslatedPort`: Optional translated port for `NatRule`.
- `Justification`: Freeform text appended to the generated rule description.

## Rule Requirements

- `NetworkRule` requires `Protocol`, one source field, `DestinationAddress` or `DestinationIPGroup`, and `DestinationPort`.
- `ApplicationRule` requires `Protocol`, one source field, `targetFqdns`, and a single `DestinationPort`.
- `NatRule` requires `Action = DNAT`, `Protocol`, one source field, `DestinationAddress`, `DestinationPort`, and exactly one of `TranslatedAddress` or `TranslatedFqdn`.
- Every row should include a usable `Priority` so rules are emitted in a predictable order within each generated collection.
- For `NatRule`, `DestinationAddress` must be one of the public IP addresses attached to the Azure Firewall that is using the target firewall policy.
- `RuleCollectionPriority` must be unique across collections. The converter now fails early if duplicate collection priorities are found.

## DNAT

DNAT is supported in `convert-csv-to-json.ps1` and will be emitted as NAT rule collections in the generated JSON.

### CSV fields required for DNAT

- Set `RuleType` to `NatRule`.
- Set `Action` to `DNAT`.
- Keep the inbound match fields: `Protocol`, `SourceAddress` or `SourceIPGroup`, `DestinationAddress`, and `DestinationPort`.
- Add `TranslatedAddress` when translating to an internal IP.
- Add `TranslatedPort` when the translated port is required.
- Add `TranslatedFqdn` instead of `TranslatedAddress` when translating to an FQDN.

### DNAT deployment shape

For DNAT deployment, the generated JSON must emit:

- `ruleCollectionType = FirewallPolicyNatRuleCollection`
- `action = @{ type = 'DNAT' }`
- NAT rules containing `ipProtocols`, `destinationAddresses`, `destinationPorts`, and one of `translatedAddress` or `translatedFqdn`, plus optional `translatedPort`

### DNAT public IP requirement

Azure Firewall DNAT rules do not accept an arbitrary public IP. The DNAT `DestinationAddress` must match a public IP currently attached to the Azure Firewall that is associated with the `FirewallPolicyId` used for deployment.

If `FirewallPolicyId` is supplied to `build-deployment-files.ps1` or `generate-rules-deployment.ps1`, the scripts now run a DNAT pre-check before writing deployment files. The pre-check queries Azure for Azure Firewalls attached to that policy, resolves their attached public IP addresses, and fails early if any DNAT rule uses a different destination address.

### Example DNAT row

```csv
RuleCollectionGroupName,RuleCollectionName,RuleType,RuleCollectionPriority,RuleCollectionGroupPriority,RuleName,Protocol,SourceAddress,DestinationAddress,DestinationPort,Action,Priority,TranslatedAddress,TranslatedPort,Justification
rcg-test,InboundHttps-NatCollection,NatRule,400,500,InboundHttps,TCP,*,40.65.80.150,443,DNAT,1100,10.1.2.4,443,Publish internal web server
```

### Current limitation

- DNAT rows must use `Action = DNAT`.
- DNAT rows must provide one translated target: `TranslatedAddress` or `TranslatedFqdn`, but not both.
- DNAT pre-check requires Azure CLI and access to read the target firewall policy, Azure Firewall resource, and its attached public IP resources.

## Runbook Diff Check

Use `compare-firewall-rules-runbook.ps1` as an Azure Automation PowerShell runbook to validate that live firewall rules match your expected rule source.

The runbook supports:

- CSV input (same schema as `MissionOwnerPPSM-Test1.csv`)
- JSON input (`networkRules.json` shape)
- deployment parameter JSON input (`deploy-network-rules.parameters.json` shape)

The runbook reports:

- rules missing in Azure Firewall
- extra rules present in Azure Firewall
- changed rules where the same key exists but properties differ
- rule collection group priority mismatch

### Example runbook parameters (JSON input)

```powershell
.\compare-firewall-rules-runbook.ps1 `
  -FirewallPolicyId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>" `
  -InputType Json `
  -InputPath .\networkRules.json `
  -ReportPath .\firewall-diff-report.json
```

### Example runbook parameters (CSV input)

```powershell
.\compare-firewall-rules-runbook.ps1 `
  -FirewallPolicyId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>" `
  -InputType Csv `
  -InputPath .\MissionOwnerPPSM-Test1.csv
```

### Azure Automation notes

- Import required modules: `Az.Accounts` and `Az.Resources`.
- Enable a system-assigned managed identity on the Automation Account.
- Grant the runbook identity at least Reader access to the target firewall policy scope.
- Provide input via `InputPath`, `InputUri`, or inline content (`CsvContent` or `JsonContent`).

## Wrapper Runbook (Blob Source + Notifications)

Use `compare-firewall-rules-wrapper-runbook.ps1` when you want a single Azure Automation runbook to:

- pull expected rules from Storage blob (`.csv` or `.json`) using managed identity
- compare expected rules to the live firewall policy rule collection group
- optionally send the diff summary and payload to Log Analytics (Logs Ingestion API)
- optionally send an email summary by Microsoft Graph

### Example wrapper runbook call

```powershell
.\compare-firewall-rules-wrapper-runbook.ps1 `
  -FirewallPolicyId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>" `
  -StorageAccountName "<storageAccount>" `
  -BlobContainerName "<container>" `
  -BlobName "networkRules.json" `
  -InputType Auto `
  -SendToLogAnalytics `
  -DceUri "https://<dce-name>.<region>-1.ingest.monitor.azure.com" `
  -DcrImmutableId "<dcr-immutable-id>" `
  -DcrStreamName "Custom-AzFirewallRuleDiff" `
  -SendEmail `
  -GraphSenderUserId "shared-mailbox@contoso.com" `
  -EmailTo "ops-team@contoso.com"
```

For full Azure configuration steps, see `AZURE-RUNBOOK-WRAPPER-SETUP.md`.
