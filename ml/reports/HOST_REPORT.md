# Host (process) model report

Feature version 2, model RandomForestClassifier(class_weight=balanced), trained 2026-12-19T10:43:05+00:00.
Sources: BETH:beth, lab:lab_r1.jsonl.

Data: 10118 processes (444 malicious) on 20 hosts;
host-grouped split train/val/test = 4561/2284/3273
(38 malicious in test). Threshold 0.796, chosen on validation
for FPR <= 1%.

| split | precision | recall | F1 | FPR |
|---|---|---|---|---|
| validation | 0.000 | 0.000 | 0.000 | 0.0057 |
| test | 0.677 | 0.553 | 0.609 | 0.0031 |
| lab hold-out (AWS, unseen run) | 0.577 | 0.319 | 0.411 | 0.0248 |
Test confusion matrix: TN 3225, FP 10, FN 17, TP 21.

## Feature importances
| feature | importance |
|---|---|
| uid_root | 0.375 |
| n_open_files | 0.188 |
| parent_is_shell | 0.114 |
| argc | 0.109 |
| ppid_init | 0.048 |
| name_is_shell | 0.048 |
| parent_is_net_service | 0.038 |
| mnt_ns_host | 0.034 |
| children | 0.024 |
| threads | 0.009 |
| cmdline_has_devtcp | 0.007 |
| cmdline_has_download_exec | 0.002 |
| n_connections | 0.001 |
| exe_in_tmp | 0.001 |
| n_outbound_uncommon_port | 0.001 |
| name_is_known_tool | 0.001 |
| pid_low | 0.000 |
| exe_deleted | 0.000 |

## Caveats
- BETH is one honeypot campaign (a single attack family) on a small host set; high scores
  mostly show that this attack is separable, not that unseen attacks are caught.
- BETH records kernel syscalls; our agent polls psutil/proc events, so connection, open-file
  and thread counts differ in distribution (domain shift). Lab data is small.
- Host-grouped split prevents leakage across hosts but the test set is still few hosts.
- BETH per-host 2021may files lack threadId/mountNamespace (neutral defaults used), and only
  2 of its 6 hosts carry evil labels; validation holds very few malicious processes, so the
  threshold and validation numbers are noisy.
- Rules tier (`host_rules`) remains the primary defence for known-bad patterns.

## Live AWS validation (2026-12-19)

Agent 0.4.0 on an EC2 t3.small (Ubuntu 24.04), console on EC2 in ap-southeast-2, scenarios from
`benchmark/host_scenarios.sh`, scored with `benchmark/score_host.py` against the alerts the live
console raised. Round 1 trained the lab part of this model; round 2 is a held-out run it never saw,
after adding the download-and-run rule and fixing the web-shell scenario.

| round | attacks detected | with expected kind | benign runs with a warning |
|---|---|---|---|
| 1 (before fixes) | 8/10 | 7 | 0/6 |
| 2 (held-out) | 10/10 | 9 | 1/6 (AI-model tier only; 25 s window) |

Round 2 per scenario:

| scenario | repeat | attack | alerted | named | alert kinds |
|---|---|---|---|---|---|
| reverse_shell | 1 | True | True | True | host_ml, host_reverse_shell |
| tmp_exec | 1 | True | True | True | host_tmp_exec, host_tmp_exec_file |
| deleted_exe | 1 | True | True | False | host_tmp_exec |
| miner | 1 | True | True | True | host_miner |
| cron_persist | 1 | True | True | True | host_persistence |
| ssh_key_added | 1 | True | True | True | host_credentials |
| suid_drop | 1 | True | True | True | host_new_suid |
| web_shell | 1 | True | True | True | host_service_shell |
| scanner | 1 | True | True | True | host_scanner |
| download_exec | 1 | True | True | True | host_download_exec |
| benign_admin | 1 | False | False | False |  |
| benign_python_web | 1 | False | False | False |  |
| benign_backup | 1 | False | False | False |  |
| benign_download | 1 | False | False | False |  |
| benign_build | 1 | False | False | False |  |
| benign_user_shell | 1 | False | True | False | host_ml |

The rules tier made every detection. The AI tier fired on the reverse shell (already caught by a
rule) and on normal programs (`lesspipe` during a login, a Python build job): on the held-out lab
run it has 32 % recall at 2.5 % FPR per process. Its alerts are therefore **low** severity on
the console ("worth a look", no instant email). The per-device "new program" baseline needs 24 h
of learning per device and is covered by unit tests, not by these runs.

## Phase 4: automated analyst, pilot results (2026-12-19)

All on the live AWS console and agent device (agent 0.5.0). 95% Wilson intervals.

**Unit tests:** console 575, agent 107, ml 56 pass; frontend builds; CI green.

**Detection rules, randomised lab (36 scenarios × 3 repeats = 108 runs, 20 techniques):**

| | before | after |
|---|---|---|
| attack runs caught, repeats 1-2 (tuning set) | 18/40 | 38/40 |
| attack runs caught, repeat 3 (validation) | 9/20 | 17/20 (85%, 64-95%) |
| benign runs flagged (medium+) | 0/48 | 0/48 (0-7.4%) |
| background events alerted outside attack windows | 0 | 0 of 6489 events |

**Blind test** (23 scenarios written separately, never used for tuning, scored once):
attacks caught 7/15 (47%, 25-70%); normal activity flagged 1/8 (13%, 2-47%; a user adding a cron job).
Missed techniques were ones the lab never contained: systemd timers, cron.hourly, LD_PRELOAD, process-name
masquerading, credential hunting, timestomping, killing monitors. Telemetry limits: shell builtins leave no
process, short-lived files are missed by the 30 s file poll, cmdlines are cut at ~200 characters.

**Host model v3** (BETH + lab; lab hold-out round): recall 26%, false-flag rate 0.9%, precision 75%
(v2: 32% / 2.5% / 58%). Shown only as a low "worth a look" hint.

**L1 triage** (held-out round): attacks wrongly auto-closed 0/10 (0-27.8%). Benign activity produced no
incidents at all in the lab, so auto-close precision is not yet measurable.

**One-click response, live on the device:** stop program, quarantine file, block address (nftables, auto-expiry)
and unblock/undo all executed and reported back. Restore-from-quarantine is covered by unit tests only.

**Dashboard pilot** (local stack, browser): Home shows "Possible attack on <device>"; incident detail shows the
plain-language story, timeline, recommended actions with what-it-does / is-it-safe, confirm dialog, "Waiting for
device…", Undo. Fixed during pilot: two identical "Stop this program" buttons now name their target.

## Rules for the blind-test gaps (2026-12-19)

Seven new rules: timer persistence, cron.daily/weekly/monthly drops, LD_PRELOAD, process masquerading,
credential hunting, timestomping, stopping security tools. The earlier blind run was used to build them, so it
is no longer blind (on it: 8/15 -> 11/15). Fresh validation on AWS with new lab variants (2 rounds):
attack runs caught 10/14 (71%, 45-88%), normal runs flagged 0/10 (0-28%). Still missed: timestomping
(`touch` exits before the agent sees it) and file drops written and removed within the 30 s file poll.
Closing these needs agent changes (inotify on cron/systemd/ld.so.preload paths).

## Windows and macOS host detection (agent 0.7.0, 2026-12-20)

**Why.** A live test on a real Windows Server 2022 agent produced one alert for a dozen harmless
attack steps: the 250 ms process poller missed short commands (`whoami`, `net user`,
`schtasks /create`, `findstr /si password`), and the rules were Linux-shaped, so recorded
`powershell -EncodedCommand`, `certutil -urlcache` and `systeminfo` raised nothing.

**Capture.** Windows reads every process creation from the Security log (event 4688 with the
command line; the installer turns that auditing on and the uninstaller restores the previous
setting). On the same Server 2022 box 11 of 11 short commands (10 × `whoami`, `net user`) were
captured with command line, user and parent; a registry read of all watched values takes ~46 ms.
Registry persistence (Run/RunOnce for every user, Winlogon, IFEO, new services) is polled every
10 s. macOS uses `eslogger` when the agent may (Full Disk Access), else a 100 ms poller. CI
(GitHub runners): Windows 11/11 short commands via 4688 and the installed service sees `whoami`;
the installed macOS launchd agent ran eslogger and caught 10/10 `whoami`; the 100 ms poller alone
caught 2/11.

**Rules.** 23 new alert kinds with ATT&CK ids (table in docs/CONTRACT.md, Phase 3 notes):
encoded/hidden PowerShell, certutil/bitsadmin/mshta/rundll32/regsvr32/msiexec abuse, scheduled
tasks, Run keys and the Startup folder, Winlogon, IFEO, services, WMI subscriptions, new accounts
and admin grants, SAM/lsass dumping, password searches, Defender/firewall/audit switched off,
event-log wiping, shadow-copy/backup deletion, system names in the wrong folder; on macOS
LaunchAgents/Daemons, login items, fake password dialogs, keychain dumps, Gatekeeper/SIP/TCC off,
`log erase`, Time Machine off, `dscl` admin users. Windows and macOS commands also feed the
"look around" (discovery) burst.

**False positives.** The 162 real events from the live box (Windows Update, svchost, sshd,
amazon-ssm-agent, Defender, the agent itself) give exactly the 3 alerts for the 3 attack steps
in them and 0 for the 159 others (`console/tests/test_host_os.py::test_live_windows_events`);
~60 further benign look-alikes (Windows/macOS admin commands, update/Defender noise, System32
patching, Microsoft task folders) stay quiet in unit tests.

**Scenarios.** `benchmark/host_scenarios.ps1` (22 scenarios, 3 benign) and
`benchmark/host_scenarios_macos.sh` (14, 2 benign) write the same `host_attack_log.csv` as the
Linux harness. Anything that would weaken a real defence is only *named*, never run (`cmd /c rem
<command>` on Windows, a renamed copy of bash on macOS); everything created is deleted again.
CI (windows-latest, macos-latest) runs the agent against the fake console, runs the scenario
process steps (Windows: discovery, encoded PowerShell, certutil download, Run key, renamed
svchost, admin user, SAM/Defender `rem` steps; macOS: LaunchAgent, SIP/TCC/Gatekeeper probes,
curl|sh, dscl) and checks every exec/file/registry event arrives.

**Known gaps.** No live scoring run of the full scenario sets against a console yet; macOS without
Full Disk Access misses sub-100 ms commands; registry values are shown by name, not by their data
(no schema change), and Run values are reported for new/changed values only; tasks created under
`\Microsoft\` and changes to existing System32 files are ignored to keep Patch Tuesday quiet.

## Windows agent, live test (2026-12-20)

Real Windows Server 2022 (EC2) running agent 0.7.0, enrolled on the live console (Security-log
event 4688 capture, registry watch). `benchmark/host_scenarios.ps1`, scored with
`benchmark/score_host.py`:

- Attacks: **18/18** detected with the expected kind (horizon 120 s); **17/18** with an 18 s horizon
  (shorter than the 20 s gap between scenarios, so no overlap). Benign: **0/3** false alarms at 18 s
  (the 2/3 at 120 s were the next scenario's alerts inside the window).
- Microsoft Defender itself blocked `certutil -urlcache` and the `cmd /c rem` lsass-dump step; the
  runner now records a blocked step and continues instead of stopping.
- One-click actions live on Windows: block_ip / unblock_ip (Windows Firewall rules), kill_process,
  quarantine_file / restore_file all `done`; quarantine of `C:\Windows\System32\...` and the agent's own
  `C:\ProgramData\CyberTron\` refused by the console.
- Caveat: the scenarios were written together with the rules (not a blind test); real-world recall
  will be lower. No cleanup leftovers (users, tasks, services, Run values, WMI, firewall rules).

## macOS agent, live test (2026-12-20)

A real Mac (macOS 27.0.1, Apple silicon) running agent 0.8.0, enrolled on the live console.
Flows: nfstream (`packets`). Exec feed: `eslogger` once Full Disk Access was granted (switched
from the 100 ms poller on its own within 5 minutes, no restart). `benchmark/host_scenarios_macos.sh`
(14 steps, harmless: dangerous commands are renamed no-op copies of bash):

| | 45 s horizon | 18 s horizon |
|---|---|---|
| attacks detected | 12/12 (11 with the expected kind) | 12/12 (11) |
| benign runs flagged | 2/2 | 1/2 (`b_security_reads` -> `host_discovery`) |

Not a blind test (the scenarios were written with the rules). Two agent bugs found and fixed in
0.8.1: (1) granting Full Disk Access made the file watch see the login-items folder for the first
time and report 6 old files as "new login item"; a folder that becomes readable is now a baseline.
(2) `bash -c "curl ... | sh; sleep 1"` was reported as `sleep` because the process had already
exec'd again when it was looked up, so `download_exec` was missed; the event now keeps the exec
record's command line. Also seen on this everyday Mac during the hour: `unusual_activity` (new
ports, low) and one `botnet` "regular check-ins" alert on an HTTPS service every 60 s.
(3) The login-item database (`/private/var/db/com.apple.backgroundtaskmanagement/*.btm`) is
rewritten by macOS every few minutes, so `host_login_item` fired 67 times in an hour on an idle
Mac. A change to that file cannot tell what was added, so the console no longer alerts on it and
0.8.1 stops watching it. Login items installed as LaunchAgent/LaunchDaemon plists are still
caught; ones registered inside an app bundle (SMAppService) are not seen on macOS now.
