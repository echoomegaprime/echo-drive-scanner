# echo_drivescan_firewall_scope

**Security hardening:** scope HAMMER TCP **8460** (Intelligent Drive Scanner) at the
Windows Firewall to **loopback + Tailscale CGNAT `100.64.0.0/10`**.

| Item | Value |
|------|--------|
| Host | HAMMER (`100.85.253.44` / LAN `192.168.1.50` etc.) |
| Port | **8460** / TCP inbound |
| App bind | **`0.0.0.0` (unchanged)** — do **not** loopback-bind |
| Middleware | Unchanged (`DRIVESCAN_TRUSTED_CLIENTS=127.0.0.1,::1,100.113.87.107`) |
| Why firewall | Defense-in-depth: LAN was reachable pre-auth at TCP (middleware returned 403) |

## Why not bind loopback?

Measured 2026-07-28: **14 registered SDK caps** target `http://100.85.253.44:8460/...`
over Tailscale. `run_service.ps1` deliberately sets `DRIVESCAN_HOST=0.0.0.0` and trusts
FORGE gate identity `100.113.87.107`. A loopback bind takes all 14 offline.

## Why inverse Block ranges?

Windows Firewall **Block rules take precedence over Allow**. Today LAN reachability rides
a broad **python.exe** program Allow, not a port rule. Therefore:

1. **Allow** rule: TCP 8460 from `127.0.0.1`, `100.64.0.0/10`  
   (`::1` is intentionally omitted — `New-NetFirewallRule` rejects loopback IPv6 as RemoteAddress)
2. **Block** rule: TCP 8460 from every IPv4 range **except** loopback `127.0.0.0/8` and
   CGNAT `100.64.0.0/10`  
   (`0.0.0.0-100.63.255.255`, `100.128.0.0-126.255.255.255`, `128.0.0.0-255.255.255.255`)

Tailscale sources do not match the Block → existing Allow (explicit + python.exe) works.  
LAN/public sources match Block → TCP fail before middleware.

Windows may display the CGNAT allow as `100.64.0.0/255.192.0.0` (dotted netmask form of `/10`);
apply/verify scripts normalize both forms.

## Files

| File | Role |
|------|------|
| `constants.ps1` | Port, rule names, allow/block remote sets |
| `Apply-FirewallScope8460.ps1` | Idempotent apply (recreate if shape drifts) |
| `Remove-FirewallScope8460.ps1` | Rollback via `Remove-NetFirewallRule` |
| `Verify-FirewallScope8460.ps1` | On-HAMMER rule shape verification |
| `verify_scope.sh` | FORGE dual-direction smoke (Tailscale 200 + LAN TCP fail) |
| `scope_ranges.py` | Range invariants (Python mirror of constants) |
| `tests/test_scope_ranges.py` | Offline unit tests |

## Apply on HAMMER (elevated shell not required if account can write firewall)

```powershell
cd C:\ECHO_OMEGA_PRIME\SYSTEMS\echo_drivescan_firewall_scope
# or: C:\Users\bobmc\echo-drive-scanner\tools\firewall

powershell -NoProfile -ExecutionPolicy Bypass -File .\Apply-FirewallScope8460.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\Verify-FirewallScope8460.ps1
```

## Verify (from FORGE)

```bash
# Must stay 200
curl -sS -m 5 -o /dev/null -w '%{http_code}\n' http://100.85.253.44:8460/health

# Must fail at TCP (connection refused / timeout) — NOT HTTP 403
curl -sS -m 3 -o /dev/null -w '%{http_code}\n' http://192.168.1.50:8460/health || true

# Combined gate
bash SYSTEMS/echo_drivescan_firewall_scope/verify_scope.sh
```

## Rollback

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Remove-FirewallScope8460.ps1
# equivalent:
# Remove-NetFirewallRule -DisplayName "ECHO DriveScanner 8460*"
```

## Tests (offline, any host)

```bash
cd SYSTEMS/echo_drivescan_firewall_scope
python3 -m pytest tests/ -q
```

## Live paths

| Path | Purpose |
|------|---------|
| `C:\ECHO_OMEGA_PRIME\SYSTEMS\echo_drivescan_firewall_scope\` | Canonical on HAMMER |
| `C:\Users\bobmc\echo-drive-scanner\tools\firewall\` | Beside live service + `run_service.ps1` |
| Scheduled task `echo-drive-scanner-8460` | Unchanged (still launches uvicorn `0.0.0.0:8460`) |
