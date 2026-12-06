# Shared constants for HAMMER:8460 Intelligent Drive Scanner firewall scoping.
# DO NOT bind the app to loopback - 14 SDK caps target http://100.85.253.44:8460 over Tailscale.
# Defense-in-depth at the network layer only; leave DRIVESCAN_HOST=0.0.0.0 and middleware alone.

$script:EchoDriveScanPort = 8460

# Display names - stable identifiers for apply/remove/verify (Remove-NetFirewallRule rollback).
$script:EchoDriveScanAllowRuleName = 'ECHO DriveScanner 8460 Allow loopback+Tailscale'
$script:EchoDriveScanBlockRuleName = 'ECHO DriveScanner 8460 Block non-tailscale'
$script:EchoDriveScanRuleGroup     = 'ECHO DriveScanner 8460'

# Stable -Name values (not DisplayName) for reliable lookup after create.
$script:EchoDriveScanAllowRuleId = 'ECHO-DriveScanner-8460-Allow-Loopback-Tailscale'
$script:EchoDriveScanBlockRuleId = 'ECHO-DriveScanner-8460-Block-NonTailscale'

# Trusted remotes at the firewall:
#   - Loopback IPv4 (local health/admin). ::1 is rejected by New-NetFirewallRule as RemoteAddress.
#   - Tailscale CGNAT 100.64.0.0/10 (FORGE gate 100.113.87.107 + fleet tailnet peers)
$script:EchoDriveScanAllowRemote = @(
    '127.0.0.1',
    '100.64.0.0/10'
)

# Inverse of (loopback 127.0.0.0/8 + CGNAT 100.64.0.0/10).
# Windows Firewall Block takes precedence over Allow, so we cannot "Block Any + Allow subset".
# Block every IPv4 range that is NOT loopback and NOT Tailscale CGNAT.
# CGNAT: 100.64.0.0-100.127.255.255. Loopback: 127.0.0.0-127.255.255.255.
$script:EchoDriveScanBlockRemote = @(
    '0.0.0.0-100.63.255.255',
    '100.128.0.0-126.255.255.255',
    '128.0.0.0-255.255.255.255'
)

$script:EchoDriveScanDescription = 'Defense-in-depth for Intelligent Drive Scanner TCP 8460. Allow loopback+Tailscale CGNAT 100.64.0.0/10. Block other IPv4. Does not change app bind 0.0.0.0 or middleware. Rollback: Remove-NetFirewallRule DisplayName ECHO DriveScanner 8460*'
