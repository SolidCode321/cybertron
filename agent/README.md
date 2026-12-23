# cybertron-agent

The CyberTron endpoint agent is a **detection-only sensor**. It captures flow *metadata*
(no payloads) with [nfstream](https://www.nfstream.org/), buffers flow records locally in
SQLite, and ships them in batches over HTTPS to the CyberTron console. The console runs
all detection. The agent never makes its own verdicts and never blocks traffic.

```
nfstream (libpcap) -> FlowRecord -> SQLite buffer (/var/lib/cybertron/buffer.db)
                                       -> shipper -> POST {console}/api/v1/ingest/batch
```

The wire format (FlowRecord), the endpoints and the on-device layout are defined in
[`docs/CONTRACT.md`](../docs/CONTRACT.md).

## Supported platforms

| Platform | Status |
|---|---|
| Ubuntu 22.04/24.04, Debian 12, Raspberry Pi OS **64-bit** (x86_64, arm64) | supported (systemd service) |
| Fedora / RHEL / Rocky / Alma / Amazon Linux | best effort (dnf) |
| Any Linux with Docker | `--docker` mode |
| macOS 12+ (Apple silicon, Intel) | supported (launchd daemon, runs as root), see "macOS and Windows" |
| Windows 10/11, Server 2016+ (64-bit) | supported (SYSTEM startup task), see "macOS and Windows" |

**Why Linux first?** The agent is meant to run on an always-on box at home (a mini-PC, a
NAS, a Raspberry Pi, later the CyberTron appliance). Those boxes run Linux. Linux also gives
us libpcap with promiscuous mode, systemd supervision with fine-grained capabilities
(`CAP_NET_RAW`/`CAP_NET_ADMIN` instead of root), journald logging, and prebuilt nfstream
wheels for x86_64 and aarch64. 32-bit Raspberry Pi OS (armv7) has no nfstream wheel. Use the
64-bit image.

## Install (one line)

In the console, generate an enrollment token. It shows a command like this one; run it on
the device:

```bash
curl -fsSL https://CONSOLE/install.sh | sudo bash -s -- --console https://CONSOLE --token cte_XXXX
```

Options: `--name NAME` (default: hostname), `--interface IFACE` (default: the interface that
holds the default route), `--insecure` (self-signed test consoles only), `--docker`.

What the installer does:
1. Installs `curl ca-certificates tar libpcap` with apt or dnf.
2. Installs [uv](https://docs.astral.sh/uv/) to `/opt/cybertron/bin`, a uv-managed CPython
   3.12 to `/opt/cybertron/python`, and a venv to `/opt/cybertron/venv`.
3. Downloads `CONSOLE/downloads/cybertron-agent.tar.gz` to `/opt/cybertron/src/agent` and
   installs it with the `capture` extra (nfstream).
4. Creates the system user `cybertron` and the directories `/etc/cybertron`
   (root:cybertron 0750) and `/var/lib/cybertron` (cybertron 0750).
5. Runs `cybertron-agent enroll`, which exchanges the single-use token for a long-lived agent
   API key. The key is stored in `/etc/cybertron/agent.json` (root:cybertron 0640) and is
   never printed.
6. Installs `cybertron-agent.service`, then enables and starts it.

**Upgrade:** run the same command again without `--token`. The existing enrollment is kept;
the code is refreshed and the service restarted. To re-enroll, pass a new `--token`.

**Uninstall:**
```bash
curl -fsSL https://CONSOLE/install.sh | sudo bash -s -- --uninstall
```
This removes the service, the container and image, `/opt/cybertron`, `/etc/cybertron`,
`/var/lib/cybertron` and the `cybertron` user. Also revoke the agent in the console.

## Automatic updates

Native installs (Linux, macOS, Windows) update themselves. Every hour (with a random delay of
up to 30 minutes) a root/SYSTEM job runs `update.sh` (`update.ps1` on Windows), which reads the
console URL from the agent config, fetches `CONSOLE/downloads/agent-version.txt` and compares it
with the installed agent. Only when the two differ does it download the console's `install.sh`
(`install.ps1`) and run it in upgrade mode, which keeps the enrollment. It does nothing when the
console is unreachable or does not answer with a version, and a lock stops two runs overlapping.

| OS | Job | Log | Turn it off |
|---|---|---|---|
| Linux | `cybertron-agent-update.timer` | `journalctl -u cybertron-agent-update` | `sudo systemctl disable --now cybertron-agent-update.timer` |
| macOS | LaunchDaemon `com.cybertron.agent.update` | `/var/log/cybertron-agent-update.log` | `sudo launchctl disable system/com.cybertron.agent.update; sudo launchctl bootout system/com.cybertron.agent.update` |
| Windows | scheduled task `CyberTronUpdate` | `%ProgramData%\CyberTron\update.log` | `Disable-ScheduledTask -TaskName CyberTronUpdate` (admin) |

On Linux, re-running the installer by hand turns the timer back on; on macOS and Windows a
disabled job stays disabled. Uninstall removes the job and the script. Docker
mode has no updater: rebuild the image by re-running the installer with `--docker`.

## Docker

```bash
curl -fsSL https://CONSOLE/install.sh | sudo bash -s -- --console https://CONSOLE --token cte_XXXX --docker
```
or by hand, from this directory:
```bash
docker build -t cybertron-agent .
sudo mkdir -p /etc/cybertron /var/lib/cybertron
docker run --rm --network host -v /etc/cybertron:/etc/cybertron cybertron-agent \
  enroll --console https://CONSOLE --token cte_XXXX --config /etc/cybertron/agent.json
docker run -d --name cybertron-agent --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  --restart unless-stopped -v /etc/cybertron:/etc/cybertron -v /var/lib/cybertron:/var/lib/cybertron \
  cybertron-agent
```
`--network host` is required so the agent sees the host's real interfaces. Inside the
container the process runs as root, because packet capture needs raw sockets. Only
`NET_RAW` and `NET_ADMIN` are granted; it is **not** `--privileged`. Docker Desktop on
macOS/Windows cannot see the host LAN, so use a Linux host.

## CLI

```
cybertron-agent enroll --console URL --token cte_... [--name N] [--interface I] [--config PATH] [--insecure]
cybertron-agent run    [--config PATH] [--synthetic [--rate N] [--seed S]] [--interface I] [--no-host]
cybertron-agent status [--config PATH]
cybertron-agent --version          # -v/--verbose for debug logs
```
The config path resolves in this order: `--config`, then `$CYBERTRON_CONFIG`, then
`/etc/cybertron/agent.json`.

Config keys (JSON): `console_url, api_key, agent_id, interface (null = auto), verify_tls,
batch_size (500, max 2000), flush_interval_s (5), buffer_path, max_buffer_rows (200000)`.

### Shipping and retry behaviour
* The agent sends a batch every `flush_interval_s` seconds, or sooner once `batch_size` flows
  are buffered.
* `2xx`: the batch is deleted from the buffer. `422`: the batch is logged and dropped as
  poison. `401/403`: "agent key rejected (revoked?)"; the data is kept and the agent retries
  after 5 min. `5xx`, `429` and network errors: exponential backoff from 1 s up to 300 s,
  with jitter.
* The buffer persists across restarts. When it reaches `max_buffer_rows`, the oldest flows
  are dropped and a warning is logged.
* On SIGTERM/SIGINT the agent makes a final flush attempt; anything left stays buffered.

## Development (macOS or Linux, no root needed)

```bash
cd agent
uv venv --python 3.12 .venv
uv pip install --python .venv -e ".[dev]"          # add ,capture for nfstream
.venv/bin/ruff check . && .venv/bin/pytest -q

# Synthetic flows (benign DNS/HTTPS plus a 30-port scan burst every 60 s) against a local console
cat > /tmp/agent.json <<'JSON'
{"console_url": "http://127.0.0.1:8000", "api_key": "ctk_...", "agent_id": "...",
 "buffer_path": "/tmp/cybertron-buffer.db"}
JSON
.venv/bin/cybertron-agent -v run --synthetic --config /tmp/agent.json
```
Live capture on macOS needs root (`sudo .venv/bin/cybertron-agent run --interface en0 ...`).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `journalctl -u cybertron-agent -f` shows `agent key rejected (revoked?)` | The agent was revoked or deleted in the console. Re-enroll: rerun the installer with a fresh `--token`. |
| `enrollment token rejected` | Tokens are single-use and short-lived. Generate a new one. |
| `nfstream is not installed` | `sudo /opt/cybertron/bin/uv pip install --python /opt/cybertron/venv/bin/python '/opt/cybertron/src/agent[capture]'` |
| `capture failed to start: ... permission` | Run via the systemd unit (it grants CAP_NET_RAW/CAP_NET_ADMIN) or as root. |
| No flows from the expected interface | Set `"interface": "eth0"` in `/etc/cybertron/agent.json`, then `systemctl restart cybertron-agent`. |
| `ingest failed (connection error ...)` | Check that the console is reachable: `cybertron-agent status --config /etc/cybertron/agent.json`. Flows stay buffered until it is. |
| Self-signed console certificate | Install with `--insecure` (testing only), or give the console a real certificate (Caddy does this automatically). |
| Only seeing your own traffic | This is expected on a switched LAN. Run the agent on the gateway, or use a mirror/SPAN port, to see other devices. |

## Host telemetry (process + file)

Besides flows, the agent reports what runs on the device (detection-only, nothing is ever killed
or blocked). Events go to `POST /api/v1/ingest/host` with their own local buffer
(`buffer-host.db`); an old console answering 404 turns host shipping off and flows continue.

- **Processes** (`kind="process"`): psutil poll every 5 s plus Linux kernel exec notifications
  (proc connector). One event when a process is first seen, then only on a material change (new
  connection or listening port, threads doubled, CPU >= 80 % for 30 s, exe deleted). Fields:
  name, exe, cmdline, cwd, user, parent chain, mount namespace, threads, CPU/RAM, up to 20 open
  files and 20 sockets. The agent's own process tree is excluded.
- **Files** (`kind="file"`): every 30 s, hash/stat watch of persistence (cron, systemd, rc,
  profiles), credentials (passwd, shadow, sudoers, authorized_keys), new executables in
  `/tmp`, `/var/tmp`, `/dev/shm`, and system binaries. The first scan is a silent baseline.
- **Flows** carry `process: {pid, name, exe}` when the local socket's owner is known.
- **Masking**: command lines have values after password/passwd/pwd/token/secret/key/auth,
  `Bearer ...` and `user:pass@` replaced by `***` before leaving the device; file contents are
  never sent, only hashes.
- **Opt out**: `cybertron-agent run --no-host` or `"host_monitoring": false` in the config.
- **Capabilities**: `CAP_NET_ADMIN` (exec notifications), `CAP_SYS_PTRACE` (read other users'
  `/proc`), `CAP_DAC_READ_SEARCH` (read watched files). The systemd unit grants them and uses
  `ProtectHome=read-only` and no `PrivateTmp` so the real `/tmp` and home dirs are visible.
  Docker mode needs `--pid host` plus the same caps (install.sh sets them). Without them the
  agent still works with reduced visibility.

## One-click response (v0.5.0)

The agent polls `GET /api/v1/agent/actions` every 10 s and runs `kill_process`, `quarantine_file`,
`restore_file`, `block_ip`, `unblock_ip`, reporting `done|failed|refused`. The console is treated
as untrusted: every action is re-validated locally (pid/start_ms match, protected pids, allowed
path roots with symlink/`..` resolution, no private/console/gateway/DNS IPs, TTL <= 7 d).
Quarantined files go to `/var/lib/cybertron/quarantine/<sha256>` (mode 000) with a JSON sidecar.
Blocks use `nft` table `inet cybertron` (sets `block4`/`block6` with timeouts).
Disable with `cybertron-agent run --no-response` or `"response_actions": false` (reports `refused`).

Extra capabilities in the systemd unit, and why: `CAP_KILL` (signal other users' processes),
`CAP_DAC_OVERRIDE` + `CAP_FOWNER` (read, unlink and chmod other users' files; restore chowns
files back, which also needs `CAP_CHOWN` if the owner differs from the agent). `CAP_NET_ADMIN`
(already granted) drives nftables. `ProtectSystem=strict` makes the filesystem read-only, so the
allowed quarantine roots are listed in `ReadWritePaths` (rename/unlink needs write on the source
directory). `/etc/crontab` itself is not covered (its directory `/etc` stays read-only).

## macOS and Windows (v0.6.0, exec feeds and registry watch v0.7.0, firewall log v0.8.0)

Same package, same features, same record schema and the same safety rules. OS specifics live in
`cybertron_agent/platforms/{linux,darwin,windows}.py` (paths, allowed/denied roots, watch lists,
firewall, gateway/DNS discovery, protected processes); everything else is shared.

**Install** (the dashboard's "Add a device" shows the right line per OS):
```bash
# macOS (Terminal) - same script as Linux
curl -fsSL https://CONSOLE/install.sh | sudo bash -s -- --console https://CONSOLE --token cte_XXXX
```
```powershell
# Windows (PowerShell, "Run as administrator")
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; & ([scriptblock]::Create((irm https://CONSOLE/install.ps1))) -Console https://CONSOLE -Token cte_XXXX
```
**Uninstall:** `curl -fsSL https://CONSOLE/install.sh | sudo bash -s -- --uninstall` (macOS) or
`& ([scriptblock]::Create((irm https://CONSOLE/install.ps1))) -Uninstall` (Windows). Both stop the
service, remove the firewall entries, the code, the config/buffer/quarantine and the log.

| | Linux | macOS | Windows |
|---|---|---|---|
| Service | systemd, user `cybertron` + capabilities | launchd `com.cybertron.agent`, root | scheduled task `CyberTronAgent`, SYSTEM, at boot + re-launch every 5 min |
| Paths | `/opt/cybertron`, `/etc/cybertron`, `/var/lib/cybertron` | same | `%ProgramFiles%\CyberTron`, `%ProgramData%\CyberTron` (ACL: SYSTEM + Administrators) |
| Logs | journald | `/var/log/cybertron-agent.log` | `%ProgramData%\CyberTron\agent.log` |
| Flows | nfstream (libpcap) | nfstream (built-in libpcap) | nfstream if Npcap is installed, else connection-table flows (below) |
| New processes (`source="exec"`) | kernel proc connector | `eslogger exec` (Endpoint Security) if the agent has Full Disk Access, else 100 ms pid watcher | Security log event 4688 with command line (install.ps1 turns auditing on, `-Uninstall` restores it), else 250 ms pid watcher |
| Persistence watch | cron, systemd, rc, profiles, ld.so.preload | LaunchAgents/Daemons (system + users), /etc/periodic, crontabs, login items (.btm), shell profiles; sudoers, /etc/hosts | Startup folders, `System32\Tasks`, GP scripts, PowerShell profiles; registry Run/RunOnce (HKLM + every user), Winlogon Shell/Userinit, IFEO Debugger, new services |
| Process poll, file watch, heartbeat, buffer/retry | yes | yes | yes |
| `block_ip` | nftables set with timeout | pf table in anchor `com.apple/cybertron`, TTL enforced by the agent | Windows Firewall rules `CyberTron-block-<ip>` (in + out), TTL enforced by the agent |
| `kill_process` | psutil; never pid 1/2, kernel threads, sshd listener, the agent | + never `/System/...`, launchd | + never pid 4 and critical processes (csrss, lsass, svchost, ...) |
| `quarantine_file` roots | `/tmp /var/tmp /dev/shm /home /root /opt /usr/local`, cron/systemd dirs | `/private/tmp`, `/private/var/folders`, `/Users`, `/opt`, `/usr/local`, LaunchAgents/Daemons, crontabs | `C:\Users`, `%ProgramData%`, `%SystemRoot%\Temp`, `%SystemRoot%\System32\Tasks` (never Program Files or the rest of `%SystemRoot%`; same list as the console's `check_path`) |

**Approximations, honestly:**
* *Windows without Npcap* (Npcap's free licence forbids silent installs, so the installer does not
  install it): flows come from the TCP/UDP connection table sampled every second. Packet/byte
  counts per direction are real for TCP (Windows TCP extended statistics, counted from the first
  sample, so about one second of a connection can be missed); there are no per-packet statistics,
  so no `features`, and the ML tiers see only the basic fields. Connections shorter than a second,
  UDP without a connected peer, and loopback are not seen by the table. Records carry
  `"capture": "conntable"` and an exact `process` owner. Since 0.8.0 the Windows firewall's
  connection log (events 5156 permitted / 5157 blocked, audit subcategory "Filtering Platform
  Connection", turned on by install.ps1 with a 256 MB Security log, both restored by `-Uninstall`)
  fills that gap: a connection the table never showed (sub-second TCP, UDP) or an inbound probe
  the firewall dropped becomes a zero-length record with `"capture": "wfp"` (sizes unknown; a
  blocked probe counts as one unanswered packet), so port scans against a firewalled Windows
  machine are seen. Site names (since 0.9.1) are read from the start of each outgoing IPv4 HTTPS
  connection through a raw socket, as Administrator and without a driver; IPv6 and QUIC
  connections only get the name last seen for their address. Install Npcap yourself to get full nfstream flows: the dashboard says so on
  the device card while it is missing.
* *macOS*: if libpcap cannot open the interface the same fallback is used, with 0 byte counts.
  Without Full Disk Access the exec feed falls back to the 100 ms pid watcher; the agent retries
  `eslogger` every 5 minutes, and the device card shows the exact program to add under
  System Settings → Privacy & Security → Full Disk Access.
* *What each agent can see* is reported in the heartbeat (`capture`: `flows` packets | conntable |
  conntable+firewall_log, `exec` kernel | audit_log | eslogger | polling, and on macOS while
  polling `fix_path`); the dashboard turns a reduced value into a one-step fix.
* *Exec events on Windows* come from the Security log (event 4688, read with `wevtapi.dll` through
  ctypes every 0.5 s with a record-id bookmark: no extra dependency, no child processes). The event
  outlives the process, so a 20 ms `whoami` is seen with its full command line and user (checked on
  Windows Server 2022: 11/11 short commands). install.ps1 enables the "Process Creation" audit
  subcategory and `ProcessCreationIncludeCmdLine_Enabled`, saving the previous values to
  `%ProgramData%\CyberTron\audit-prev.json`; `-Uninstall` puts them back. The 250 ms pid watcher runs
  until the first 4688 record arrives, and stays on if auditing cannot be enabled (e.g. a Group
  Policy overrides it). If someone turns auditing off later, exec capture stops (the console's
  `auditpol` rule alerts on that command). If the Security log is cleared the bookmark resets.
* *Exec events on macOS*: `eslogger` needs Full Disk Access for the agent, which only the user (or
  an MDM profile) can grant (System Settings > Privacy & Security > Full Disk Access, add
  `/opt/cybertron/venv/bin/python3`'s real binary). Without it the agent polls the pid list every
  100 ms: processes living less than ~0.1 s (`id`, `sw_vers`) can be missed. eslogger mutes the
  session that started it (for the launchd daemon: only the agent itself); `CYBERTRON_EXEC_FEED=poll`
  forces the poller (used by the integration test, which starts the agent from pytest). OpenBSM
  `/dev/auditpipe` was not used: Apple deprecated the audit subsystem and it is off by default.
* `mnt_ns_host` and `exe_deleted` are Linux-only (omitted / false). Windows `num_fds` = handles,
  `uid` = -1, file `mode` reflects only the read-only bit. Registry values are reported as file
  events (`path` = registry path, `sha256` = hash of the value data; see docs/CONTRACT.md).
* macOS pf: the anchor sits under `com.apple/` so the stock `/etc/pf.conf` evaluates it without
  editing the main ruleset; if pf was off the agent enables it with a reference token and releases
  it when the last block is removed. pf state does not survive a reboot (like nftables).

**Tests:** `tests/test_platforms.py` (mocked, every OS); `tests/integration/` runs the real agent
against a stdlib fake console (`CYBERTRON_IT=1`, root/admin for response actions) and
`python -m tests.integration.installer_check` does install -> service -> uninstall. CI runs both
on ubuntu, macOS and Windows runners (job "Agent on ...").
