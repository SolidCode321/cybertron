"""macOS: pf anchor for blocks, scutil/route for DNS and gateways, launchd service.

Paths match Linux (/etc/cybertron, /var/lib/cybertron, /opt/cybertron); /etc, /var and /tmp
are symlinks into /private, so the roots below are the resolved forms that realpath returns.
"""

from __future__ import annotations

import os
import re

from cybertron_agent.platforms.common import BlockLedger, run

CONFIG_PATH = "/etc/cybertron/agent.json"
STATE_DIR = "/var/lib/cybertron"
ALLOWED_ROOTS = (
    "/private/tmp",
    "/private/var/tmp",
    "/private/var/folders",  # per-user $TMPDIR
    "/Users",
    "/private/var/root",
    "/opt",
    "/usr/local",
)
ALLOWED_PREFIXES = ("/Library/LaunchAgents/", "/Library/LaunchDaemons/", "/private/var/at/tabs/")
DENIED_ROOTS = (
    "/opt/cybertron",
    "/private/var/lib/cybertron",
    "/private/etc/cybertron",
    "/Library/LaunchDaemons/com.cybertron.agent.plist",
)
CASE_INSENSITIVE = True  # APFS default: /OPT/CyberTron is /opt/cybertron
EXEC_MAGIC = (
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit
    b"\xca\xfe\xba\xbe",  # universal binary
)

FILE_WATCH = {
    "persistence": (
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/Users/*/Library/LaunchAgents",
        "/Library/StartupItems",
        "/etc/crontab",
        "/usr/lib/cron/tabs",
        "/private/var/at/tabs",
        "/etc/periodic",
        "/private/var/db/com.apple.backgroundtaskmanagement",  # login items (macOS 13+)
        "/Users/*/Library/Application Support/com.apple.backgroundtaskmanagementagent",
        "/etc/profile",
        "/etc/zshrc",
        "/etc/bashrc",
        "/var/root/.zshrc",
        "/Users/*/.zshrc",
        "/Users/*/.zprofile",
        "/Users/*/.bash_profile",
    ),
    "credentials": (
        "/etc/passwd",
        "/etc/master.passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/hosts",
        "/var/root/.ssh/authorized_keys",
        "/Users/*/.ssh/authorized_keys",
    ),
    # /tmp itself is a symlink (the scanner never follows one), so watch its target
    "tmp_exec": ("/private/tmp", "/var/tmp", "/private/var/folders/*/*/T", "/Users/Shared"),
    "system_bin": ("/usr/bin", "/usr/sbin", "/bin", "/sbin"),
}

ANCHOR = "com.apple/cybertron"  # stock /etc/pf.conf evaluates anchor "com.apple/*"
TABLE = "cybertron_block"
PF_RULES = f"block drop out quick to <{TABLE}>\n" f"block drop in quick from <{TABLE}>\n"
LEDGER = BlockLedger(os.path.join(STATE_DIR, "blocks.json"))
TOKEN_FILE = os.path.join(STATE_DIR, "pf.token")
_NS = re.compile(r"nameserver\[\d+\]\s*:\s*(\S+)")


def valid_path(path: str) -> bool:
    return path.startswith("/")


def protected_process(proc) -> str | None:
    exe = proc.exe() or ""
    if exe.startswith("/System/") or proc.name() in ("launchd", "kernel_task"):
        return "macOS system process"
    return None


def gateways() -> set[str]:
    out = set()
    for fam in ([], ["-inet6"]):
        r = run(["route", "-n", "get", *fam, "default"], timeout=5)
        for line in r.stdout.splitlines():
            k, _, v = line.strip().partition(":")
            if k == "gateway" and v.strip():
                out.add(v.strip().split("%")[0])
    return out


def nameservers() -> set[str]:
    out = set(_NS.findall(run(["scutil", "--dns"], timeout=5).stdout))
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as f:
            out |= {
                ln.split()[1] for ln in f if ln.startswith("nameserver") and len(ln.split()) > 1
            }
    except OSError:
        pass
    return {s.split("%")[0] for s in out}


def _pf(args: list[str], stdin: str | None = None) -> str:
    r = run(["pfctl", *args], stdin)
    if r.returncode:
        raise RuntimeError(f"pfctl {' '.join(args[:4])} failed: {r.stderr.strip()[:200]}")
    return r.stdout + r.stderr


def _ensure_pf() -> None:
    # Main ruleset never loaded (pf off since boot): load the stock pf.conf, which only
    # references the com.apple anchors. A custom non-empty ruleset is left untouched.
    if not run(["pfctl", "-sr"]).stdout.strip():
        _pf(["-f", "/etc/pf.conf"])
    _pf(["-a", ANCHOR, "-f", "-"], PF_RULES)  # no table definition: reloading keeps entries
    if "Status: Enabled" not in run(["pfctl", "-s", "info"]).stdout:
        m = re.search(r"Token\s*:\s*(\d+)", _pf(["-E"]))  # reference-counted enable
        if m:
            os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
            with open(TOKEN_FILE, "w", encoding="utf-8") as f:
                f.write(m.group(1))


def block(ip: str, ttl_s: int) -> None:
    _ensure_pf()
    _pf(["-a", ANCHOR, "-t", TABLE, "-T", "add", ip])
    LEDGER.add(ip, ttl_s)


def unblock(ip: str) -> None:
    r = run(["pfctl", "-a", ANCHOR, "-t", TABLE, "-T", "delete", ip])
    if r.returncode and "does not exist" not in r.stderr:
        raise RuntimeError(f"pfctl delete failed: {r.stderr.strip()[:200]}")
    if LEDGER.remove(ip):  # last block gone: release our pf enable reference
        try:
            with open(TOKEN_FILE, encoding="utf-8") as f:
                token = f.read().strip()
            os.unlink(TOKEN_FILE)
        except OSError:
            return
        if token.isdigit():
            run(["pfctl", "-X", token])


def blocked() -> set[str]:
    r = run(["pfctl", "-a", ANCHOR, "-t", TABLE, "-T", "show"])
    return {ln.strip() for ln in r.stdout.splitlines() if ln.strip()}


def expire_blocks() -> None:
    for ip in LEDGER.expired():
        unblock(ip)
