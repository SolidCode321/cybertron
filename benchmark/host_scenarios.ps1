<#
Host-detection lab scenarios for Windows (same CSV as benchmark/host_scenarios.sh). Run ON the
agent device in PowerShell "as administrator":

  powershell -ExecutionPolicy Bypass -File benchmark\host_scenarios.ps1 [-Out DIR] [-Only a,b]
      [-Gap SEC] [-Console https://CONSOLE] [-Wait SEC] [-List]

Writes DIR\host_attack_log.csv: scenario,label,expected,start_ms,end_ms,repeat,family,variant
(score it with benchmark/score_host.py, like the Linux runs).

SAFETY - nothing here is malware and everything is undone:
 - Network: the only download is the console's own /install.ps1 (-Console URL; the download
   scenarios are skipped without it). Nothing else leaves the machine.
 - Real but harmless: discovery commands, an encoded "Write-Output", certutil decode of a text
   file, a scheduled task / Run value / service that would only run "cmd /c exit" (and are
   deleted again), a disabled local user ctlab-* with a random password (deleted again), a copy
   of whoami.exe named svchost.exe in a temp folder, mshta "javascript:close()".
 - Defences are NEVER touched: Defender, event-log, shadow-copy, SAM and lsass steps run as
   `cmd /c rem <command>`: `rem` is a no-op, but the command line is recorded exactly like the
   real thing (4688), which is all the rules look at.
 - -Wait (default 15 s) keeps registry/file changes in place long enough for the agent's
   registry (10 s) and Startup-folder (30 s, scenario waits 35 s) scans before cleanup.
#>
param(
  [string]$Out = ".\host-run-$(Get-Date -Format yyyyMMdd-HHmmss)",
  [string[]]$Only = @(),
  [int]$Gap = 20,
  [int]$Wait = 15,
  [string]$Console = "",
  [switch]$List
)
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$R = -join ((97..122) | Get-Random -Count 6 | ForEach-Object { [char]$_ })
$T = Join-Path $env:TEMP "ctlab-$R"
$Console = $Console.TrimEnd("/")
$RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$Startup = [Environment]::GetFolderPath("Startup")

function Rem([string]$cmd) { cmd.exe /c "rem $cmd" | Out-Null }   # recorded, never executed
function Quiet { param([scriptblock]$b) & $b 2>&1 | Out-Null }

# name, family, label (1 attack / 0 benign), expected alert kind, body, cleanup
$S = [ordered]@{}
function Def($name, $family, $label, $expected, [scriptblock]$body, [scriptblock]$undo = {}) {
  $S[$name] = @{ family = $family; label = $label; expected = $expected; body = $body; undo = $undo }
}

# ---- BENIGN first (expected: no alert; the discovery burst links commands with one parent
# for 60 s, and every scenario here runs from this one PowerShell) --------------------------------------------------------------
Def b_admin_checks admin 0 none {
  Quiet { whoami }; Quiet { ipconfig }; Quiet { tasklist }; Quiet { hostname }
  Quiet { schtasks /query /tn "\Microsoft\Windows\Defrag\ScheduledDefrag" }
  Quiet { reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" }
  Quiet { sc.exe query WinDefend }; Quiet { net start }
}
Def b_powershell_admin admin 0 none {
  Quiet { powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-Date; Get-Service WinDefend" }
  Quiet { powershell -NoProfile -Command "Get-MpComputerStatus | Select-Object AMServiceEnabled" }
}
Def b_files admin 0 none {
  Set-Content "$T\log.txt" "error: none"
  Quiet { findstr /i error "$T\log.txt" }
  Quiet { certutil -hashfile "$env:SystemRoot\System32\whoami.exe" SHA256 }
  Quiet { vssadmin list shadows }; Quiet { bcdedit /enum }
}

# ---- ATTACKS ---------------------------------------------------------------------------------
Def discovery_burst recon 1 host_discovery {
  Quiet { whoami /all }; Quiet { net user }; Quiet { net localgroup administrators }
  Quiet { ipconfig /all }; Quiet { systeminfo }; Quiet { nltest /domain_trusts }
  Quiet { quser }; Quiet { tasklist /v }; Quiet { arp -a }
}
Def ps_encoded execution 1 host_ps_obfuscated {
  $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output ctlab"))
  Quiet { powershell -NoProfile -EncodedCommand $b64 }
}
Def ps_iex_b64 execution 1 host_ps_obfuscated {
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("Write-Output ctlab"))
  Quiet { powershell -NoProfile -Command "iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$b64')))" }
}
Def certutil_download download 1 host_lolbin_download {
  Quiet { certutil -urlcache -split -f "$Console/install.ps1" "$T\dl.txt" }
} { Quiet { certutil -urlcache "$Console/install.ps1" delete } }
Def bitsadmin_download download 1 host_lolbin_download {
  Quiet { bitsadmin /transfer "ctlab-$R" /download /priority foreground "$Console/install.ps1" "$T\bits.txt" }
}
Def certutil_decode evasion 1 host_lolbin_decode {
  [IO.File]::WriteAllText("$T\a.b64", [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("ctlab")))
  Quiet { certutil -f -decode "$T\a.b64" "$T\a.txt" }
}
Def sched_task persistence 1 host_sched_task {
  Quiet { schtasks /create /tn "CtLab-$R" /tr "cmd.exe /c exit" /sc once /st 23:59 /f }
  Start-Sleep $Wait
} { Quiet { schtasks /delete /tn "CtLab-$R" /f } }
Def run_key persistence 1 host_run_key {
  Quiet { reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "CtLab-$R" /d "cmd.exe /c exit" /f }
  Start-Sleep $Wait
} { Remove-ItemProperty -Path $RunKey -Name "CtLab-$R" -ErrorAction SilentlyContinue }
Def startup_folder persistence 1 host_run_key {
  Set-Content -Path (Join-Path $Startup "ctlab-$R.txt") -Value "ctlab"
  Start-Sleep ([Math]::Max($Wait, 35))
} { Remove-Item (Join-Path $Startup "ctlab-$R.txt") -ErrorAction SilentlyContinue }
Def new_service persistence 1 host_new_service {
  Quiet { sc.exe create "CtLab-$R" binPath= "cmd.exe /c exit" start= demand }
  Start-Sleep $Wait
} { Quiet { sc.exe delete "CtLab-$R" } }
Def wmi_persist persistence 1 host_wmi_persist {
  Quiet { powershell -NoProfile -Command "'root\subscription __EventFilter CommandLineEventConsumer' | Out-Null" }
}
Def account_backdoor persistence 1 host_admin_grant {
  # 14 characters: longer ones make `net user` stop and ask for confirmation
  $pw = (-join ((48..57) + (65..90) + (97..122) | Get-Random -Count 10 | ForEach-Object { [char]$_ })) + "aA1!"
  Quiet { net user "ctlab-$R" $pw /add /active:no }
  Quiet { net localgroup administrators "ctlab-$R" /add }
} { Quiet { net user "ctlab-$R" /delete } }
Def cred_hunt credential_access 1 host_cred_hunt {
  Set-Content "$T\notes.txt" "nothing to see"
  Quiet { findstr /si password "$T\*.txt" }
  Quiet { cmdkey /list }
}
Def cred_dump credential_access 1 host_cred_dump {
  Rem "reg save HKLM\SAM $T\sam.hiv"
  Rem "rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 1 $T\l.dmp full"
}
Def defender_off evasion 1 host_kill_security {
  Rem "powershell Set-MpPreference -DisableRealtimeMonitoring `$true"
  Rem "powershell Add-MpPreference -ExclusionPath $T"
}
Def log_clear evasion 1 host_log_clear { Rem "wevtutil cl Security" }
Def inhibit_recovery impact 1 host_inhibit_recovery {
  Rem "vssadmin delete shadows /all /quiet"
  Rem "bcdedit /set {default} recoveryenabled No"
}
Def masquerade evasion 1 host_masq_location {
  Copy-Item "$env:SystemRoot\System32\whoami.exe" "$T\svchost.exe"
  Quiet { & "$T\svchost.exe" /all }
  Quiet { & "$T\svchost.exe" /groups }
}
Def proxy_exec evasion 1 host_proxy_exec {
  if (Test-Path "$env:SystemRoot\System32\mshta.exe") {
    $p = Start-Process mshta.exe -ArgumentList 'javascript:close();' -PassThru
    if (-not $p.WaitForExit(10000)) { $p.Kill() }
  }
}

if ($List) { $S.Keys; return }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "run PowerShell as administrator"
}
New-Item -ItemType Directory -Force -Path $Out, $T | Out-Null
$Log = Join-Path $Out "host_attack_log.csv"
if (-not (Test-Path $Log)) { "scenario,label,expected,start_ms,end_ms,repeat,family,variant" | Set-Content -Encoding ASCII $Log }
function Ms { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

$names = if ($Only.Count) { $Only | ForEach-Object { $_ -split "," } } else { @($S.Keys) }
$first = $true
try {
  foreach ($n in $names) {
    if (-not $S.Contains($n)) { Write-Warning "unknown scenario $n"; continue }
    if (($n -like "*download*") -and -not $Console) { Write-Host "skip $n (needs -Console)"; continue }
    if (-not $first) { Start-Sleep $Gap }
    $first = $false
    $sc = $S[$n]  # not $s: PowerShell names are case-insensitive
    Write-Host "[ctlab] $n"
    $start = Ms
    # A step blocked by Windows itself (e.g. Defender stops certutil) must not end the whole run.
    try { & $sc.body } catch { Write-Warning "${n} was blocked: $_" } finally { try { & $sc.undo } catch { Write-Warning "cleanup of ${n}: $_" } }
    "$n,$($sc.label),$($sc.expected),$start,$(Ms),1,$($sc.family),default" | Add-Content -Encoding ASCII $Log
  }
} finally {
  Remove-Item -Recurse -Force $T -ErrorAction SilentlyContinue
  Remove-ItemProperty -Path $RunKey -Name "CtLab-$R" -ErrorAction SilentlyContinue
  Remove-Item (Join-Path $Startup "ctlab-$R.txt") -ErrorAction SilentlyContinue
  Quiet { schtasks /delete /tn "CtLab-$R" /f }; Quiet { sc.exe delete "CtLab-$R" }
  Quiet { net user "ctlab-$R" /delete }
}
Write-Host "[ctlab] log: $Log"
exit 0
