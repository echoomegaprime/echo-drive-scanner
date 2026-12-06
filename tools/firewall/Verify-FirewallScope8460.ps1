<#
.SYNOPSIS
  Verify HAMMER:8460 firewall rules are present and correctly shaped.

.DESCRIPTION
  Local (on-HAMMER) verification of NetFirewall rules for Intelligent Drive Scanner.
  Pair with FORGE-side verify_scope.sh for live Tailscale-vs-LAN reachability checks.

.PARAMETER RequirePresent
  Exit non-zero if rules are missing (default: true).

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Verify-FirewallScope8460.ps1
#>
[CmdletBinding()]
param(
    [bool]$RequirePresent = $true
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here 'constants.ps1')

function Normalize-RemoteAddressToken {
    param([string]$Token)
    $t = $Token.Trim().ToLowerInvariant()
    if ($t -eq '100.64.0.0/10' -or $t -eq '100.64.0.0/255.192.0.0') {
        return '100.64.0.0/10'
    }
    return $t
}

function Get-RemoteList {
    param($Rule)
    $addr = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule
    return @(
        $addr.RemoteAddress |
            ForEach-Object { Normalize-RemoteAddressToken -Token ([string]$_) } |
            Sort-Object -Unique
    )
}

function Get-PortInfo {
    param($Rule)
    return Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule
}

$failures = New-Object System.Collections.Generic.List[string]

$allow = Get-NetFirewallRule -Name $script:EchoDriveScanAllowRuleId -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $allow) {
    $allow = Get-NetFirewallRule -DisplayName $script:EchoDriveScanAllowRuleName -ErrorAction SilentlyContinue |
        Select-Object -First 1
}

$block = Get-NetFirewallRule -Name $script:EchoDriveScanBlockRuleId -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $block) {
    $block = Get-NetFirewallRule -DisplayName $script:EchoDriveScanBlockRuleName -ErrorAction SilentlyContinue |
        Select-Object -First 1
}

Write-Host '=== Verify ECHO DriveScanner 8460 firewall scope ==='

if (-not $allow) {
    $msg = 'MISSING Allow rule: ' + $script:EchoDriveScanAllowRuleName
    Write-Host ('[fail] {0}' -f $msg)
    [void]$failures.Add($msg)
} else {
    $port = Get-PortInfo -Rule $allow
    $remote = Get-RemoteList -Rule $allow
    Write-Host ('[allow] Enabled={0} Action={1} Dir={2} Proto={3} Port={4}' -f `
        $allow.Enabled, $allow.Action, $allow.Direction, $port.Protocol, ($port.LocalPort -join ','))
    Write-Host ('[allow] RemoteAddress={0}' -f ($remote -join ', '))
    if ([string]$allow.Action -ne 'Allow') { [void]$failures.Add('Allow rule Action != Allow') }
    if ([string]$allow.Direction -ne 'Inbound') { [void]$failures.Add('Allow rule Direction != Inbound') }
    if ([string]$port.Protocol -ne 'TCP') { [void]$failures.Add('Allow rule Protocol != TCP') }
    $lp = @($port.LocalPort | ForEach-Object { [string]$_ })
    if ($lp -notcontains [string]$script:EchoDriveScanPort) {
        [void]$failures.Add('Allow rule LocalPort missing ' + $script:EchoDriveScanPort)
    }
    $wantAllow = @($script:EchoDriveScanAllowRemote | Sort-Object)
    $gotAllow = @($remote | Sort-Object)
    if (($wantAllow -join '|') -ne ($gotAllow -join '|')) {
        [void]$failures.Add(('Allow RemoteAddress mismatch want=[{0}] got=[{1}]' -f ($wantAllow -join ', '), ($gotAllow -join ', ')))
    }
}

if (-not $block) {
    $msg = 'MISSING Block rule: ' + $script:EchoDriveScanBlockRuleName
    Write-Host ('[fail] {0}' -f $msg)
    [void]$failures.Add($msg)
} else {
    $port = Get-PortInfo -Rule $block
    $remote = Get-RemoteList -Rule $block
    Write-Host ('[block] Enabled={0} Action={1} Dir={2} Proto={3} Port={4}' -f `
        $block.Enabled, $block.Action, $block.Direction, $port.Protocol, ($port.LocalPort -join ','))
    Write-Host ('[block] RemoteAddress={0}' -f ($remote -join ', '))
    if ([string]$block.Action -ne 'Block') { [void]$failures.Add('Block rule Action != Block') }
    if ([string]$block.Direction -ne 'Inbound') { [void]$failures.Add('Block rule Direction != Inbound') }
    if ([string]$port.Protocol -ne 'TCP') { [void]$failures.Add('Block rule Protocol != TCP') }
    $lp = @($port.LocalPort | ForEach-Object { [string]$_ })
    if ($lp -notcontains [string]$script:EchoDriveScanPort) {
        [void]$failures.Add('Block rule LocalPort missing ' + $script:EchoDriveScanPort)
    }
    $wantBlock = @($script:EchoDriveScanBlockRemote | Sort-Object)
    $gotBlock = @($remote | Sort-Object)
    if (($wantBlock -join '|') -ne ($gotBlock -join '|')) {
        [void]$failures.Add(('Block RemoteAddress mismatch want=[{0}] got=[{1}]' -f ($wantBlock -join ', '), ($gotBlock -join ', ')))
    }
    foreach ($r in $remote) {
        if ($r -eq '100.64.0.0/10') {
            [void]$failures.Add('Block remote unexpectedly covers Tailscale CGNAT entry: ' + $r)
        }
    }
}

$listen = Get-NetTCPConnection -LocalPort $script:EchoDriveScanPort -State Listen -ErrorAction SilentlyContinue
if ($listen) {
    $addrs = @($listen | Select-Object -ExpandProperty LocalAddress -Unique)
    Write-Host ('[listen] TCP {0} on: {1}' -f $script:EchoDriveScanPort, ($addrs -join ', '))
    if ($addrs -contains '127.0.0.1' -and $addrs -notcontains '0.0.0.0') {
        Write-Host '[warn] Process appears loopback-bound - that would break Tailscale SDK caps. Bind must stay 0.0.0.0.'
    }
} else {
    Write-Host ('[warn] Nothing listening on TCP {0} right now (service may be down).' -f $script:EchoDriveScanPort)
}

if ($failures.Count -gt 0) {
    Write-Host ('[FAIL] {0} check(s) failed:' -f $failures.Count)
    foreach ($f in $failures) {
        Write-Host ('  - {0}' -f $f)
    }
    Write-Host 'VERIFY_FIREWALL_SCOPE_8460=FAIL'
    if ($RequirePresent) { exit 1 }
    exit 2
}

Write-Host '[ok] Allow+Block rules present and correctly shaped.'
Write-Host 'VERIFY_FIREWALL_SCOPE_8460=PASS'
exit 0
