<#
CyberTron agent installer for Windows 10/11 and Windows Server 2016+ (64-bit).
Run in PowerShell opened with "Run as administrator":

  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; & ([scriptblock]::Create((irm https://CONSOLE/install.ps1))) -Console https://CONSOLE -Token cte_XXXX

Options: -Name NAME, -Interface DEV (Npcap device; default auto), -Insecure (self-signed test
consoles only), -Uninstall. Re-run without -Token to upgrade and keep the enrollment.

Also turns on process-creation auditing (Security event 4688 + command line) so the agent sees
every program start; the previous setting is saved and -Uninstall restores it.

Layout: uv + uv-managed Python 3.12 + venv in "%ProgramFiles%\CyberTron"; config, buffer,
quarantine and log in "%ProgramData%\CyberTron" (ACL: SYSTEM + Administrators only).
Service: scheduled task "CyberTronAgent" running as SYSTEM at startup, re-launched every
5 minutes if it is not running (Python cannot be a native Windows service without extra
binaries such as pywin32 or NSSM; the task needs nothing beyond Windows itself).
Auto-update: scheduled task "CyberTronUpdate" (SYSTEM, hourly) runs "%ProgramFiles%\CyberTron\update.ps1",
which re-runs this installer when the console serves a new agent version.
#>
param(
  [string]$Console = "",
  [string]$Token = "",
  [string]$Name = "",
  [string]$Interface = "",
  [switch]$Insecure,
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Prefix = Join-Path $env:ProgramFiles "CyberTron"
$State = Join-Path $env:ProgramData "CyberTron"
$Config = Join-Path $State "agent.json"
$Log = Join-Path $State "agent.log"
$Venv = Join-Path $Prefix "venv"
$Exe = Join-Path $Venv "Scripts\cybertron-agent.exe"
$Uv = Join-Path $Prefix "bin\uv.exe"
$Task = "CyberTronAgent"
$UpdTask = "CyberTronUpdate"
$AuditPrev = Join-Path $State "audit-prev.json"
$ProcGuid = "{0CCE922B-69AE-11D9-BED3-505054503030}"  # audit subcategory "Process Creation"
$WfpGuid = "{0CCE9226-69AE-11D9-BED3-505054503030}"   # "Filtering Platform Connection" (5156/5157)
$MinSecLog = 268435456  # 256 MB Security log, so connection events never push out older ones
$CmdKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
$CmdVal = "ProcessCreationIncludeCmdLine_Enabled"

function Say([string]$m) { Write-Host "[cybertron] $m" -ForegroundColor Cyan }
function Fail([string]$m) { Write-Host "[cybertron] ERROR: $m" -ForegroundColor Red; throw "cybertron: $m" }
function Check([string]$what) { if ($LASTEXITCODE -ne 0) { Fail "$what failed (exit $LASTEXITCODE)" } }

function Stop-Agent {
  Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
  # The console-script launcher starts python.exe from the venv; stop both.
  Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith("$Prefix\", [StringComparison]::OrdinalIgnoreCase) } |
    Stop-Process -Force -ErrorAction SilentlyContinue
}

# Process-creation auditing (event 4688 with the command line) lets the agent see every program
# start, even ones that live a few milliseconds. The previous settings are saved once and put
# back by -Uninstall. auditpol /backup has a numeric "Setting Value" column (0 none, 1 success,
# 2 failure, 3 both), so this works on every Windows language.
function Get-ProcAudit([string]$Guid = $ProcGuid) {
  $f = Join-Path ([IO.Path]::GetTempPath()) ("ct-audit-" + [Guid]::NewGuid() + ".csv")
  try {
    auditpol /backup /file:"$f" | Out-Null
    $row = Import-Csv $f | Where-Object { $_."Subcategory GUID" -eq $Guid } | Select-Object -First 1
    if ($row) { return [int]$row."Setting Value" } else { return 0 }
  } finally { Remove-Item $f -ErrorAction SilentlyContinue }
}

function Enable-ProcAudit {
  if (-not (Test-Path $AuditPrev)) {
    $prev = @{ audit = (Get-ProcAudit); cmdline = $null }
    $cur = Get-ItemProperty -Path $CmdKey -Name $CmdVal -ErrorAction SilentlyContinue
    if ($cur) { $prev.cmdline = [int]$cur.$CmdVal }
    $prev | ConvertTo-Json | Set-Content -Encoding ASCII $AuditPrev
  }
  auditpol /set /subcategory:"$ProcGuid" /success:enable | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "[cybertron] WARNING: could not enable process auditing; using 250 ms process polling" -ForegroundColor Yellow
    return
  }
  New-Item -Path $CmdKey -Force | Out-Null
  New-ItemProperty -Path $CmdKey -Name $CmdVal -PropertyType DWord -Value 1 -Force | Out-Null
  Say "process-creation auditing on (event 4688 with command line)"
  Enable-ConnAudit
}

# Firewall connection log (5156 permitted / 5157 blocked): without Npcap this is how the agent
# sees sub-second connections, UDP and blocked port scans. Saved into the same file once
# (also on upgrade from an agent that did not set it), restored by -Uninstall.
function Enable-ConnAudit {
  $prev = Get-Content -Raw $AuditPrev | ConvertFrom-Json
  if ($null -eq $prev.wfp) {
    $size = [int64]((wevtutil gl Security | Select-String "maxSize:").ToString().Split(":")[1].Trim())
    $prev | Add-Member -NotePropertyName wfp -NotePropertyValue (Get-ProcAudit $WfpGuid) -Force
    $prev | Add-Member -NotePropertyName seclog -NotePropertyValue $size -Force
    $prev | ConvertTo-Json | Set-Content -Encoding ASCII $AuditPrev
  }
  auditpol /set /subcategory:"$WfpGuid" /success:enable /failure:enable | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "[cybertron] WARNING: could not enable the firewall connection log; short connections may be missed" -ForegroundColor Yellow
    return
  }
  if ([int64]$prev.seclog -lt $MinSecLog) { wevtutil sl Security /ms:$MinSecLog | Out-Null }
  Say "firewall connection log on (events 5156/5157)"
}

function Restore-ProcAudit {
  if (-not (Test-Path $AuditPrev)) { return }
  $prev = Get-Content -Raw $AuditPrev | ConvertFrom-Json
  $ok = if ($prev.audit -band 1) { "enable" } else { "disable" }
  $bad = if ($prev.audit -band 2) { "enable" } else { "disable" }
  auditpol /set /subcategory:"$ProcGuid" "/success:$ok" "/failure:$bad" | Out-Null
  if ($null -eq $prev.cmdline) { Remove-ItemProperty -Path $CmdKey -Name $CmdVal -ErrorAction SilentlyContinue }
  else { New-ItemProperty -Path $CmdKey -Name $CmdVal -PropertyType DWord -Value $prev.cmdline -Force | Out-Null }
  if ($null -ne $prev.wfp) {
    $ok = if ($prev.wfp -band 1) { "enable" } else { "disable" }
    $bad = if ($prev.wfp -band 2) { "enable" } else { "disable" }
    auditpol /set /subcategory:"$WfpGuid" "/success:$ok" "/failure:$bad" | Out-Null
  }
  if ($prev.seclog) { wevtutil sl Security /ms:$($prev.seclog) | Out-Null }
  Say "audit settings restored to their previous values"
}

function Get-File([string]$url, [string]$out) {
  $p = @{ Uri = $url; OutFile = $out; UseBasicParsing = $true }
  if ($Insecure) {
    if ($PSVersionTable.PSVersion.Major -ge 6) { $p.SkipCertificateCheck = $true }
    else { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
  }
  Invoke-WebRequest @p
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail "please open PowerShell with 'Run as administrator' and paste the command again"
}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

if ($Uninstall) {
  Say "uninstalling CyberTron agent"
  $gone = "Remove the device in the console to invalidate its key."
  # Never let a console that is offline stop the uninstall (native stderr is an error under Stop).
  if (Test-Path $Exe) {
    try { & $Exe unenroll --config $Config; if ($LASTEXITCODE -eq 0) { $gone = "This device is gone from your dashboard." } }
    catch { Say "could not reach the console" }
  }
  Stop-Agent
  Unregister-ScheduledTask -TaskName $UpdTask -Confirm:$false -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetFirewallRule -DisplayName "CyberTron-block-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Restore-ProcAudit
  Remove-Item -Recurse -Force $Prefix, $State -ErrorAction SilentlyContinue
  Say "removed. $gone"
  return
}

if ($Console) {
  $Console = $Console.TrimEnd("/")
  if ($Console -notmatch '^https?://') { Fail "-Console must start with http:// or https://" }
}
if ($Token) {
  if (-not $Console) { Fail "-Console is required with -Token" }
  $Mode = "enroll"
} elseif (Test-Path $Config) {
  $Mode = "upgrade"
  $cfg = Get-Content -Raw $Config | ConvertFrom-Json
  if (-not $Console) { $Console = $cfg.console_url }
  if ($cfg.verify_tls -eq $false) { $Insecure = $true }
  Say "existing enrollment found ($Config); upgrading in place"
} else {
  Fail "-Console and -Token are required for a first install"
}
if (-not [Environment]::Is64BitOperatingSystem) { Fail "a 64-bit Windows is required" }

Stop-Agent
New-Item -ItemType Directory -Force -Path (Join-Path $Prefix "bin"), $State | Out-Null
# Only SYSTEM (the agent) and Administrators may read the agent key, buffer and quarantine.
icacls $State /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
Check "icacls"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("cybertron-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
  Say "downloading agent from $Console/downloads/cybertron-agent.tar.gz"
  try { Get-File "$Console/downloads/cybertron-agent.tar.gz" "$tmp\agent.tar.gz" }
  catch { Fail "download failed; is $Console reachable? ($($_.Exception.Message))" }
  # Windows' own bsdtar: a GNU tar earlier in PATH (Git for Windows) misreads "C:" as a host.
  & (Join-Path $env:SystemRoot "System32\tar.exe") -xzf "$tmp\agent.tar.gz" -C $tmp
  Check "extracting the agent"
  if (-not (Test-Path "$tmp\agent\pyproject.toml")) { Fail "unexpected tarball layout (expected agent/)" }
  Remove-Item -Recurse -Force (Join-Path $Prefix "src") -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path (Join-Path $Prefix "src") | Out-Null
  Move-Item "$tmp\agent" (Join-Path $Prefix "src\agent")
  Copy-Item -Force (Join-Path $Prefix "src\agent\update.ps1") (Join-Path $Prefix "update.ps1")

  if (-not (Test-Path $Uv)) {
    Say "installing uv into $Prefix\bin"
    $env:UV_INSTALL_DIR = Join-Path $Prefix "bin"
    $env:UV_NO_MODIFY_PATH = "1"
    & powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://astral.sh/uv/install.ps1 | iex" | Out-Null
    if (-not (Test-Path $Uv)) { Fail "uv installation failed" }
  }
  $env:UV_PYTHON_INSTALL_DIR = Join-Path $Prefix "python"
  $env:UV_PYTHON_PREFERENCE = "only-managed"
  $env:UV_CACHE_DIR = Join-Path $tmp "uv-cache"
  $env:UV_LINK_MODE = "copy"
  if (-not (Test-Path "$Venv\Scripts\python.exe")) {
    Say "creating Python 3.12 virtualenv at $Venv"
    & $Uv venv --quiet --python 3.12 $Venv
    Check "creating the virtualenv"
  }
  Say "installing cybertron-agent"
  & $Uv pip install --quiet --python "$Venv\Scripts\python.exe" --reinstall-package cybertron-agent "$Prefix\src\agent[capture]"
  Check "installing the agent"
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

if ($Mode -eq "enroll") {
  Say "enrolling with $Console"
  $enroll = @("enroll", "--console", $Console, "--token", $Token, "--config", $Config)
  if ($Name) { $enroll += @("--name", $Name) }
  if ($Interface) { $enroll += @("--interface", $Interface) }
  if ($Insecure) { $enroll += "--insecure" }
  & $Exe @enroll
  Check "enrollment"
}

Enable-ProcAudit

Say "registering the startup task $Task (runs as SYSTEM)"
$action = New-ScheduledTaskAction -Execute $Exe -Argument "--log-file `"$Log`" run --config `"$Config`""
$atBoot = New-ScheduledTaskTrigger -AtStartup
$watchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$runAs = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
  -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $atBoot, $watchdog -Principal $runAs `
  -Settings $settings -Description "CyberTron endpoint agent" -Force | Out-Null
Start-ScheduledTask -TaskName $Task
# Registered only once: re-registering would end the running update task that runs this installer.
if (-not (Get-ScheduledTask -TaskName $UpdTask -ErrorAction SilentlyContinue)) {
  Say "registering the hourly auto-update task $UpdTask (runs as SYSTEM)"
  $updAction = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Prefix 'update.ps1')`""
  $hourly = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(30) `
    -RepetitionInterval (New-TimeSpan -Hours 1) -RandomDelay (New-TimeSpan -Minutes 30)
  $updSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $UpdTask -Action $updAction -Trigger $hourly -Principal $runAs `
    -Settings $updSettings -Description "CyberTron agent auto-update" -Force | Out-Null
}
Start-Sleep -Seconds 5
if ((Get-ScheduledTask -TaskName $Task).State -eq "Running") { Say "agent is running" }
else { Write-Host "[cybertron] WARNING: the agent is not running yet; see $Log" -ForegroundColor Yellow }
& $Exe status --config $Config
Say "done. This device will appear in your dashboard within a minute. Logs: $Log"
