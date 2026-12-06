<#
.SYNOPSIS
  Scope inbound TCP 8460 on HAMMER to loopback + Tailscale CGNAT (100.64.0.0/10).

.DESCRIPTION
  Production defense-in-depth for Intelligent Drive Scanner.
  - Leaves DRIVESCAN_HOST=0.0.0.0 (run_service.ps1) alone - loopback bind would kill 14 SDK caps.
  - Leaves application middleware allowlist alone (still exact-IP / token gate).
  - Adds an explicit Allow for loopback+CGNAT and a Block for all other IPv4 remotes.

  Why Block uses inverse ranges (not "Block Any"):
  Windows Firewall gives Block rules precedence over Allow. A Block-Any would dead-end Tailscale
  even with a matching Allow. Inverse ranges leave CGNAT + loopback unmatched by Block so the
  Allow (and/or existing python.exe program Allow) can pass them.

.PARAMETER Force
  Re-create rules even if identical rules already exist.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Apply-FirewallScope8460.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here 'constants.ps1')

function Get-EchoDriveScanRules {
    $byName = @(
        Get-NetFirewallRule -Name $script:EchoDriveScanAllowRuleId -ErrorAction SilentlyContinue
        Get-NetFirewallRule -Name $script:EchoDriveScanBlockRuleId -ErrorAction SilentlyContinue
    )
    if ($byName.Count -gt 0) { return $byName }
    return @(
        Get-NetFirewallRule -ErrorAction SilentlyContinue |
            Where-Object {
                $_.DisplayName -eq $script:EchoDriveScanAllowRuleName -or
                $_.DisplayName -eq $script:EchoDriveScanBlockRuleName
            }
    )
}

function Remove-EchoDriveScanRules {
    $existing = Get-EchoDriveScanRules
    foreach ($rule in $existing) {
        Write-Host ('[remove] {0} ({1})' -f $rule.DisplayName, $rule.Name)
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
    }
}

function Normalize-RemoteAddressToken {
    param([string]$Token)
    $t = $Token.Trim().ToLowerInvariant()
    # Windows often rewrites CIDR as dotted netmask, e.g. 100.64.0.0/10 -> 100.64.0.0/255.192.0.0
    if ($t -eq '100.64.0.0/10' -or $t -eq '100.64.0.0/255.192.0.0') {
        return '100.64.0.0/10'
    }
    return $t
}

function Test-EchoDriveScanRuleShape {
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][ValidateSet('Allow', 'Block')]$ExpectedAction,
        [Parameter(Mandatory = $true)][string[]]$ExpectedRemote
    )
    $enabled = [string]$Rule.Enabled
    if ($enabled -ne 'True' -and $enabled -ne 'true' -and $Rule.Enabled -ne $true) {
        return $false
    }
    if ([string]$Rule.Direction -ne 'Inbound') { return $false }
    if ([string]$Rule.Action -ne $ExpectedAction) { return $false }

    $port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule
    if ([string]$port.Protocol -ne 'TCP') { return $false }
    $localPorts = @($port.LocalPort | ForEach-Object { [string]$_ })
    if ($localPorts -notcontains [string]$script:EchoDriveScanPort -and $localPorts -notcontains 'Any') {
        return $false
    }

    $addr = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule
    $remote = @(
        $addr.RemoteAddress |
            ForEach-Object { Normalize-RemoteAddressToken -Token ([string]$_) } |
            Sort-Object -Unique
    )
    $want = @(
        $ExpectedRemote |
            ForEach-Object { Normalize-RemoteAddressToken -Token ([string]$_) } |
            Sort-Object -Unique
    )
    if ($remote.Count -ne $want.Count) { return $false }
    for ($i = 0; $i -lt $want.Count; $i++) {
        if ($remote[$i] -ne $want[$i]) { return $false }
    }
    return $true
}

Write-Host ('=== ECHO DriveScanner firewall scope apply (TCP {0}) ===' -f $script:EchoDriveScanPort)
Write-Host ('Allow remotes : {0}' -f ($script:EchoDriveScanAllowRemote -join ', '))
Write-Host ('Block remotes : {0}' -f ($script:EchoDriveScanBlockRemote -join ', '))
Write-Host 'NOTE: App bind stays 0.0.0.0; middleware allowlist unchanged.'

$existing = @(Get-EchoDriveScanRules)
$allowOk = $false
$blockOk = $false
foreach ($rule in $existing) {
    if ($rule.DisplayName -eq $script:EchoDriveScanAllowRuleName -or $rule.Name -eq $script:EchoDriveScanAllowRuleId) {
        $allowOk = Test-EchoDriveScanRuleShape -Rule $rule -ExpectedAction Allow -ExpectedRemote $script:EchoDriveScanAllowRemote
        Write-Host ('[state] Allow present shape_ok={0}' -f $allowOk)
    }
    if ($rule.DisplayName -eq $script:EchoDriveScanBlockRuleName -or $rule.Name -eq $script:EchoDriveScanBlockRuleId) {
        $blockOk = Test-EchoDriveScanRuleShape -Rule $rule -ExpectedAction Block -ExpectedRemote $script:EchoDriveScanBlockRemote
        Write-Host ('[state] Block present shape_ok={0}' -f $blockOk)
    }
}

if ($allowOk -and $blockOk -and -not $Force) {
    Write-Host '[ok] Rules already present and correctly shaped. Nothing to do.'
    Write-Host 'APPLY_FIREWALL_SCOPE_8460=ALREADY_OK'
    exit 0
}

if ($WhatIfPreference) {
    Write-Host ('[whatif] Would remove existing rules ({0}) and recreate Allow+Block.' -f $existing.Count)
    Write-Host 'APPLY_FIREWALL_SCOPE_8460=WHATIF'
    exit 0
}

if (-not $PSCmdlet.ShouldProcess(("TCP {0} inbound scope" -f $script:EchoDriveScanPort), 'Create Allow+Block NetFirewall rules')) {
    exit 0
}

Remove-EchoDriveScanRules

Write-Host ('[create] {0}' -f $script:EchoDriveScanAllowRuleName)
New-NetFirewallRule `
    -DisplayName $script:EchoDriveScanAllowRuleName `
    -Name $script:EchoDriveScanAllowRuleId `
    -Group $script:EchoDriveScanRuleGroup `
    -Description $script:EchoDriveScanDescription `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $script:EchoDriveScanPort `
    -RemoteAddress $script:EchoDriveScanAllowRemote `
    -Profile Any `
    -Enabled True `
    -ErrorAction Stop | Out-Null

Write-Host ('[create] {0}' -f $script:EchoDriveScanBlockRuleName)
New-NetFirewallRule `
    -DisplayName $script:EchoDriveScanBlockRuleName `
    -Name $script:EchoDriveScanBlockRuleId `
    -Group $script:EchoDriveScanRuleGroup `
    -Description $script:EchoDriveScanDescription `
    -Direction Inbound `
    -Action Block `
    -Protocol TCP `
    -LocalPort $script:EchoDriveScanPort `
    -RemoteAddress $script:EchoDriveScanBlockRemote `
    -Profile Any `
    -Enabled True `
    -ErrorAction Stop | Out-Null

Start-Sleep -Milliseconds 300

$after = @(Get-EchoDriveScanRules)
if ($after.Count -lt 2) {
    # Fallback lookup by exact Name
    $a = Get-NetFirewallRule -Name $script:EchoDriveScanAllowRuleId -ErrorAction SilentlyContinue
    $b = Get-NetFirewallRule -Name $script:EchoDriveScanBlockRuleId -ErrorAction SilentlyContinue
    $after = @()
    if ($a) { $after += $a }
    if ($b) { $after += $b }
}
if ($after.Count -lt 2) {
    throw ("Expected 2 rules after apply; found {0}" -f $after.Count)
}

$allowRule = $after | Where-Object {
    $_.DisplayName -eq $script:EchoDriveScanAllowRuleName -or $_.Name -eq $script:EchoDriveScanAllowRuleId
} | Select-Object -First 1
$blockRule = $after | Where-Object {
    $_.DisplayName -eq $script:EchoDriveScanBlockRuleName -or $_.Name -eq $script:EchoDriveScanBlockRuleId
} | Select-Object -First 1

if (-not $allowRule -or -not $blockRule) {
    throw ("Post-apply rule lookup failed (allow={0} block={1})" -f [bool]$allowRule, [bool]$blockRule)
}
if (-not (Test-EchoDriveScanRuleShape -Rule $allowRule -ExpectedAction Allow -ExpectedRemote $script:EchoDriveScanAllowRemote)) {
    throw 'Allow rule shape validation failed after create'
}
if (-not (Test-EchoDriveScanRuleShape -Rule $blockRule -ExpectedAction Block -ExpectedRemote $script:EchoDriveScanBlockRemote)) {
    throw 'Block rule shape validation failed after create'
}

Write-Host '[ok] Applied. Verify from FORGE:'
Write-Host '  Tailscale (must 200): curl -sS -m 5 -o /dev/null -w %{http_code} http://100.85.253.44:8460/health'
Write-Host '  LAN (must fail at TCP, not 403): curl -sS -m 3 http://192.168.1.50:8460/health'
Write-Host 'Rollback: powershell -File .\Remove-FirewallScope8460.ps1'
Write-Host 'APPLY_FIREWALL_SCOPE_8460=APPLIED'
exit 0
