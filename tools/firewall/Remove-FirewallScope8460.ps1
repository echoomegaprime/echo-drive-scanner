<#
.SYNOPSIS
  Rollback HAMMER:8460 firewall scope rules (Remove-NetFirewallRule).

.DESCRIPTION
  Removes the ECHO DriveScanner 8460 Allow + Block rules created by Apply-FirewallScope8460.ps1.
  Does not touch python.exe program rules, app bind, middleware, or other firewall policy.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Remove-FirewallScope8460.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here 'constants.ps1')

$rules = @(
    Get-NetFirewallRule -Name $script:EchoDriveScanAllowRuleId -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Name $script:EchoDriveScanBlockRuleId -ErrorAction SilentlyContinue
)
$rules += @(
    Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object {
            $_.DisplayName -eq $script:EchoDriveScanAllowRuleName -or
            $_.DisplayName -eq $script:EchoDriveScanBlockRuleName -or
            $_.Group -eq $script:EchoDriveScanRuleGroup -or
            $_.DisplayName -like 'ECHO DriveScanner 8460*'
        }
)

# Deduplicate by Name
$seen = @{}
$unique = @()
foreach ($rule in $rules) {
    if (-not $rule) { continue }
    if ($seen.ContainsKey($rule.Name)) { continue }
    $seen[$rule.Name] = $true
    $unique += $rule
}
$rules = $unique

if ($rules.Count -eq 0) {
    Write-Host '[ok] No ECHO DriveScanner 8460 firewall rules present.'
    Write-Host 'REMOVE_FIREWALL_SCOPE_8460=ALREADY_CLEAN'
    exit 0
}

foreach ($rule in $rules) {
    if ($PSCmdlet.ShouldProcess($rule.DisplayName, 'Remove-NetFirewallRule')) {
        Write-Host ('[remove] {0} ({1})' -f $rule.DisplayName, $rule.Name)
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
    }
}

Write-Host ('[ok] Removed {0} rule(s).' -f $rules.Count)
Write-Host 'REMOVE_FIREWALL_SCOPE_8460=REMOVED'
exit 0
