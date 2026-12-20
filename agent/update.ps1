<#
CyberTron agent auto-update (Windows). install.ps1 copies this to
"%ProgramFiles%\CyberTron\update.ps1"; the scheduled task "CyberTronUpdate" runs it hourly as
SYSTEM. When the console serves a different agent version it downloads the console's
install.ps1 and runs it in upgrade mode (no -Token: keeps the enrollment). Never runs the
installer if the console is unreachable or answers with anything but a version.
Log: "%ProgramData%\CyberTron\update.log".
#>
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Prefix = Join-Path $env:ProgramFiles "CyberTron"
$State = Join-Path $env:ProgramData "CyberTron"
$Config = Join-Path $State "agent.json"
$Log = Join-Path $State "update.log"

function Say([string]$m) { Add-Content -Path $Log -Value ("{0:u} {1}" -f (Get-Date).ToUniversalTime(), $m) }

function Get-Text([string]$url) {
  $c = (Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 30).Content
  if ($c -is [byte[]]) { $c = [Text.Encoding]::ASCII.GetString($c) }
  return "$c".Trim()
}

if (-not (Test-Path $Config)) { return }
# Held open without sharing: a second run fails to open it. Released when this process exits.
try { $lock = [IO.File]::Open((Join-Path $State "update.lock"), "OpenOrCreate", "ReadWrite", "None") }
catch { Say "another update is running; skipping"; return }
try {
  $cfg = Get-Content -Raw $Config | ConvertFrom-Json
  $console = "$($cfg.console_url)".TrimEnd("/")
  if ($console -notmatch '^https?://') { Say "no console_url in $Config; skipping"; return }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  # Updates run as SYSTEM: only over verified HTTPS (plain http only to this machine, for testing).
  if ($cfg.verify_tls -eq $false) { Say "TLS verification is off for this device; automatic updates skipped"; return }
  if ($console -match '^http://' -and $console -notmatch '^http://(127\.0\.0\.1|localhost)(:\d+)?$') {
    Say "console is not https; automatic updates skipped"; return
  }

  try { $want = Get-Text "$console/downloads/agent-version.txt" }
  catch { Say "console $console unreachable; skipping"; return }
  if ($want -notmatch '^[0-9]+(\.[0-9]+){1,3}$') { Say "console did not return a valid version; skipping"; return }
  try { $have = "$(& (Join-Path $Prefix 'venv\Scripts\python.exe') -c 'import cybertron_agent as a; print(a.__version__)')".Trim() }
  catch { $have = "" }
  if ($want -eq $have) { return }

  Say "updating agent $(if ($have) { $have } else { 'unknown' }) -> $want"
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ("cybertron-install-" + [Guid]::NewGuid() + ".ps1")
  try {
    try { Invoke-WebRequest -Uri "$console/install.ps1" -OutFile $tmp -UseBasicParsing -TimeoutSec 300 }
    catch { Say "installer download failed; skipping"; return }
    if (-not (Select-String -Path $tmp -SimpleMatch -Quiet "CyberTron agent installer")) {
      Say "console did not return an installer; skipping"; return
    }
    # Continue: under "Stop", Windows PowerShell 5.1 aborts on the first redirected stderr line.
    $ErrorActionPreference = "Continue"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp *>> $Log
    $code = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($code -eq 0) { Say "updated to $want" }
    else { Say "installer failed (exit $code); will retry at the next check" }
  } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
} catch {
  Say "update failed: $($_.Exception.Message)"
} finally {
  $lock.Dispose()
}
