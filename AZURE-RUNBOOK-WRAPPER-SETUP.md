# Azure Configuration Guide: Wrapper Runbook (Blob + Diff + Log Analytics or Email)

This guide configures Azure Automation to run `compare-firewall-rules-wrapper-runbook.ps1`.

## What This Wrapper Does

- Uses Automation Account managed identity.
- Pulls expected rule source from a Storage blob (`.csv` or `.json`).
- Compares against the live Azure Firewall Policy Rule Collection Group.
- Outputs a diff report.
- Optionally sends report to:
  - Log Analytics via Logs Ingestion API (DCR + DCE)
  - Email via Microsoft Graph

## 1. Prerequisites

- Existing Azure Automation Account.
- Existing Azure Firewall Policy with at least one Rule Collection Group.
- Storage account and blob container containing the expected source file.
- PowerShell 7.2 Runtime Environment recommended for the runbook.
- Runbook modules imported in Automation Account:
  - Az.Accounts
  - Az.Resources
  - Az.Storage

## 2. Enable Managed Identity On Automation Account

1. Open the Automation Account.
2. Go to Identity.
3. Enable System assigned identity.
4. Save.

## 3. Grant Required RBAC Permissions

Assign RBAC to the Automation Account managed identity:

- To read Firewall Policy + Rule Collection Groups:
  - Role: Reader
  - Scope: Firewall Policy resource, or Resource Group containing it

- To read blob content:
  - Role: Storage Blob Data Reader
  - Scope: Storage account or target container

- To send to Logs Ingestion API (if using Log Analytics output):
  - Role: Monitoring Metrics Publisher (or equivalent permission set allowing DCR ingestion)
  - Scope: Data Collection Rule resource

## 4. Import And Publish The Runbook

1. In Automation Account, go to Runbooks.
2. Import `compare-firewall-rules-wrapper-runbook.ps1`.
3. Set Runbook type to PowerShell.
4. Publish the runbook.

## 5. Configure Log Analytics Output (Optional)

This runbook uses Logs Ingestion API, which requires:

- Data Collection Endpoint (DCE)
- Data Collection Rule (DCR)
- Custom stream name matching `DcrStreamName` parameter (default `Custom-AzFirewallRuleDiff`)

### High-level setup

1. Create a DCE in the same region pattern required by your workspace.
2. Create or update a DCR with:
   - A stream declaration for `Custom-AzFirewallRuleDiff`
   - Destination set to your Log Analytics workspace
   - A transformation and table mapping
3. Capture:
   - `DceUri` (example: `https://<dce-name>.<region>-1.ingest.monitor.azure.com`)
   - `DcrImmutableId` (from DCR Overview)
   - `DcrStreamName` (stream you declared)

### Copy-paste Bicep example (DCE + DCR + custom table)

Use this example to deploy the ingestion resources. It creates:

- custom Log Analytics table `AzFirewallRuleDiff_CL`
- Data Collection Endpoint (DCE)
- Data Collection Rule (DCR) with stream `Custom-AzFirewallRuleDiff`

```bicep
@description('Region for all resources. Keep this aligned with your Log Analytics workspace region requirements.')
param location string = resourceGroup().location

@description('Existing Log Analytics workspace resource ID.')
param logAnalyticsWorkspaceResourceId string

@description('Name for the Data Collection Endpoint.')
param dceName string = 'dce-azfw-diff'

@description('Name for the Data Collection Rule.')
param dcrName string = 'dcr-azfw-diff'

@description('Logs Ingestion stream used by the runbook parameter DcrStreamName.')
param inputStreamName string = 'Custom-AzFirewallRuleDiff'

var workspaceName = last(split(logAnalyticsWorkspaceResourceId, '/'))

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource customTable 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: 'AzFirewallRuleDiff_CL'
  properties: {
    plan: 'Analytics'
    schema: {
      name: 'AzFirewallRuleDiff_CL'
      columns: [
        {
          name: 'TimeGenerated'
          type: 'dateTime'
        }
        {
          name: 'FirewallPolicyId'
          type: 'string'
        }
        {
          name: 'RuleCollectionGroupName'
          type: 'string'
        }
        {
          name: 'LiveGroupFound'
          type: 'boolean'
        }
        {
          name: 'ExpectedRuleCount'
          type: 'int'
        }
        {
          name: 'ActualRuleCount'
          type: 'int'
        }
        {
          name: 'MissingInFirewallCount'
          type: 'int'
        }
        {
          name: 'ExtraInFirewallCount'
          type: 'int'
        }
        {
          name: 'ChangedRuleCount'
          type: 'int'
        }
        {
          name: 'IsInSync'
          type: 'boolean'
        }
        {
          name: 'ReportJson'
          type: 'dynamic'
        }
      ]
    }
  }
}

resource dce 'Microsoft.Insights/dataCollectionEndpoints@2022-06-01' = {
  name: dceName
  location: location
  kind: 'Linux'
  properties: {
    networkAcls: {
      publicNetworkAccess: 'Enabled'
    }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2022-06-01' = {
  name: dcrName
  location: location
  kind: 'Direct'
  properties: {
    dataCollectionEndpointId: dce.id
    streamDeclarations: {
      '${inputStreamName}': {
        columns: [
          { name: 'TimeGenerated', type: 'datetime' }
          { name: 'FirewallPolicyId', type: 'string' }
          { name: 'RuleCollectionGroupName', type: 'string' }
          { name: 'LiveGroupFound', type: 'boolean' }
          { name: 'ExpectedRuleCount', type: 'int' }
          { name: 'ActualRuleCount', type: 'int' }
          { name: 'MissingInFirewallCount', type: 'int' }
          { name: 'ExtraInFirewallCount', type: 'int' }
          { name: 'ChangedRuleCount', type: 'int' }
          { name: 'IsInSync', type: 'boolean' }
          { name: 'ReportJson', type: 'dynamic' }
        ]
      }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'laDest'
          workspaceResourceId: logAnalyticsWorkspaceResourceId
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          inputStreamName
        ]
        destinations: [
          'laDest'
        ]
        transformKql: 'source'
        outputStream: 'Custom-AzFirewallRuleDiff_CL'
      }
    ]
  }
  dependsOn: [
    customTable
  ]
}

output dceUri string = dce.properties.logsIngestion.endpoint
output dcrImmutableId string = dcr.properties.immutableId
output dcrStreamName string = inputStreamName
```

Deploy example:

```powershell
az deployment group create `
  --resource-group <rg> `
  --template-file .\dcr-azfw-diff.bicep `
  --parameters logAnalyticsWorkspaceResourceId="/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace>"
```

Set runbook parameters from outputs:

- `DceUri` = `dceUri` output
- `DcrImmutableId` = `dcrImmutableId` output
- `DcrStreamName` = `dcrStreamName` output (or `Custom-AzFirewallRuleDiff`)

### Sample KQL queries

Latest status per rule collection group:

```kusto
AzFirewallRuleDiff_CL
| summarize arg_max(TimeGenerated, *) by RuleCollectionGroupName
| project TimeGenerated, RuleCollectionGroupName, IsInSync, MissingInFirewallCount, ExtraInFirewallCount, ChangedRuleCount
| order by TimeGenerated desc
```

Diff trend over time (hourly buckets):

```kusto
AzFirewallRuleDiff_CL
| summarize
    Runs = count(),
    DriftRuns = countif(IsInSync == false),
    Missing = sum(MissingInFirewallCount),
    Extra = sum(ExtraInFirewallCount),
    Changed = sum(ChangedRuleCount)
  by bin(TimeGenerated, 1h)
| order by TimeGenerated desc
```

Expanded details for mismatches from `ReportJson`:

```kusto
AzFirewallRuleDiff_CL
| where IsInSync == false
| extend Report = todynamic(ReportJson)
| project TimeGenerated, RuleCollectionGroupName,
          MissingInFirewall = Report.missingInFirewall,
          ExtraInFirewall = Report.extraInFirewall,
          ChangedRules = Report.changedRules
| order by TimeGenerated desc
```

## 6. Configure Email Output (Optional)

This runbook can send email with Microsoft Graph `sendMail`.

### Required identity permissions

1. Open Microsoft Entra ID.
2. Find the Enterprise Application for your Automation Account managed identity.
3. Grant Microsoft Graph application permission `Mail.Send`.
4. Grant admin consent.

### Sender mailbox requirements

- `GraphSenderUserId` must be a mailbox-enabled user (UPN or object ID supported by Graph users endpoint).
- Ensure organization policy allows application-permission mail send for that mailbox.

## 7. Create A Test Job

Use these runbook parameters for a JSON blob test:

- `FirewallPolicyId`: `/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/firewallPolicies/<policyName>`
- `StorageAccountName`: `<storageAccountName>`
- `BlobContainerName`: `<containerName>`
- `BlobName`: `networkRules.json`
- `InputType`: `Auto`
- `SendToLogAnalytics`: `true` or `false`
- `DceUri`: `<required if SendToLogAnalytics=true>`
- `DcrImmutableId`: `<required if SendToLogAnalytics=true>`
- `DcrStreamName`: `Custom-AzFirewallRuleDiff`
- `SendEmail`: `true` or `false`
- `GraphSenderUserId`: `<required if SendEmail=true>`
- `EmailTo`: `ops-team@contoso.com`

CSV blob test:

- Same parameters, but set `BlobName` to your CSV and either:
  - `InputType`: `Auto` (if extension is `.csv`)
  - or `InputType`: `Csv`

## 8. Validation Checklist

- Runbook job completes with no authentication error.
- Output includes `Diff Summary`.
- If Log Analytics enabled, record appears in the destination table.
- If email enabled, recipients receive summary email.
- `isInSync` reflects expected state.

## 9. Common Troubleshooting

- `AuthorizationPermissionMismatch` when reading blob:
  - Missing `Storage Blob Data Reader` RBAC on storage scope.

- `403` from Logs Ingestion API:
  - Missing DCR association/permissions or wrong DCE/DCR/stream values.

- `403` from Graph sendMail:
  - Missing Graph `Mail.Send` application permission and admin consent.

- `404` for rule collection group:
  - Wrong `RuleCollectionGroupName` or wrong `FirewallPolicyId`.

## 10. Security Recommendations

- Keep runbook output free of sensitive payload data when possible.
- Use least privilege RBAC on Storage, Firewall policy, DCR, and mail sender scope.
- Restrict which blobs are writable by upstream processes.
- Monitor Automation job failures and alert on repeated diff failures.
