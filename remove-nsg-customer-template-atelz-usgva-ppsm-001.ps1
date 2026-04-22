<#
.SYNOPSIS
    Remove specified rules from an existing Network Security Group.

.DESCRIPTION
    This script retrieves an NSG by resource group and name, removes a list of rules
    one-by-one using Remove-AzNetworkSecurityRuleConfig, and writes the NSG back with
    Set-AzNetworkSecurityGroup.

.PARAMETER NSGParams
    Hashtable with Name and ResourceGroupName of the target NSG.

.PARAMETER RuleParams
    Array of NSG rule names to delete.

.NOTES
    Created by Bob Williams, Microsoft Corporation, Sr. CSA
    File: remove-nsg-customer-template-atelz-usgva-ppsm-001.ps1
    Date: 2026-04-02
    Tested with Az.Network 9.x+

.EXAMPLE
    .\remove-nsg-customer-template-atelz-usgva-ppsm-001.ps1
#>


$NSGParams = @{
    Name              = "saca-dev-usw2-hub-nsg" #Change to match the mission owner NSG Name
    ResourceGroupName = "saca-dev-usw2-hub-rg-network" #Change to match the mission owner ResourceGroupName
}

    $RuleParams = @(
        'AllowMoVnetInbound'
        'AllowEpoServerInbound'
        'AllowSacaInbound'
        'AllowMcenInBound'
        'AllowAzureLbInBound'
        'DenyAllTrafficInBound'
        'AllowMoVnetOutbound'
        'AllowSacaOutbound'
        'AllowEpoServerOutbound'
        'AllowMcenOutBound'
        'AllowWebOutBound'
        'DenyAllTrafficOutBound'
    )
 


# Retrieve the NSG
$networkSecurityGroup = Get-AzNetworkSecurityGroup @NSGParams

# Remove each security rule from the NSG
foreach ($ruleName in $RuleParams) {
    $networkSecurityGroup = Remove-AzNetworkSecurityRuleConfig -Name $ruleName -NetworkSecurityGroup $networkSecurityGroup
}

# Update the NSG
Set-AzNetworkSecurityGroup -NetworkSecurityGroup $networkSecurityGroup