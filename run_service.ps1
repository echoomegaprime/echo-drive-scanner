# Intelligent Drive Scanner service launcher (port 8460).
# Idempotent and secure-by-default: non-loopback access is restricted by the
# application middleware to exact trusted client IPs or an internal token.
$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\bobmc\echo-drive-scanner'
$py   = Join-Path $repo '.venv\Scripts\python.exe'
$busy = Get-NetTCPConnection -LocalPort 8460 -State Listen -ErrorAction SilentlyContinue
if ($busy) { exit 0 }

if (-not $env:DRIVESCAN_HOST) { $env:DRIVESCAN_HOST = '0.0.0.0' }
if (-not $env:DRIVESCAN_PORT) { $env:DRIVESCAN_PORT = '8460' }
if (-not $env:DRIVESCAN_SERVICE_TOKEN) {
  # Per-boot token. Never committed. The dashboard receives it via the
  # rendered page, so its own fetches authenticate without loopback
  # being blanket-trusted.
  $env:DRIVESCAN_SERVICE_TOKEN = [guid]::NewGuid().ToString('N')
}
if (-not $env:DRIVESCAN_TRUSTED_CLIENTS) {
  # FORGE Tailscale identity used by the SDK gate (14 registered caps reach
  # this service from there). Loopback is deliberately NOT listed: any local
  # process could otherwise read the whole capability surface unauthenticated,
  # /openapi.json included. The dashboard authenticates with the token above.
  $env:DRIVESCAN_TRUSTED_CLIENTS = '100.113.87.107'
}
if (-not $env:DRIVESCAN_PROTECTED_PATHS) {
  # Fail-safe baseline. Operators should extend this with every personal root.
  $env:DRIVESCAN_PROTECTED_PATHS = @(
    'C:\Users\bobmc\Documents\personal',
    'C:\Users\bobmc\OneDrive\Personal',
    'C:\ECHO_OMEGA_PRIME\MEMORY_CORE',
    'C:\ECHO_OMEGA_PRIME\VAULT'
  ) -join [IO.Path]::PathSeparator
}

$logDir = Join-Path $repo 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stdout = Join-Path $logDir 'service_out.log'
$stderr = Join-Path $logDir 'service_err.log'

# Keep uvicorn in this task's process tree.  The old detached launcher
# returned success immediately, so Task Scheduler showed a healthy completed
# task even after the service child disappeared.  Blocking here makes task
# state and exit status truthful, lets RestartCount recover a crash, and lets
# stopping the task reap the owned child tree.
Push-Location -LiteralPath $repo
try {
  $service = Start-Process -FilePath $py `
    -ArgumentList '-m','uvicorn','dashboard.server:app','--host',$env:DRIVESCAN_HOST,'--port',$env:DRIVESCAN_PORT `
    -WorkingDirectory $repo `
    -NoNewWindow `
    -Wait `
    -PassThru `
    -RedirectStandardOutput $stdout `
    -RedirectStandardError $stderr
  $serviceExitCode = $service.ExitCode
} finally {
  Pop-Location
}

if ($serviceExitCode -ne 0) {
  throw "Intelligent Drive Scanner exited with code $serviceExitCode"
}
