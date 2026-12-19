"""Host (process + file) detection (docs/CONTRACT.md, Phase 3).

Tiers, first final verdict wins: ``host_rules`` (hard rules) -> ``host_ml`` (optional
classifier from the model bundle) -> ``host_baseline`` (per-agent learned normal).
"""

from __future__ import annotations

import json
import logging
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import HostBaseline
from app.models.base import as_utc

log = logging.getLogger("cybertron.host")

CLASSIFIER_FILE = "host_classifier.joblib"
CARD_FILE = "host_card.json"
SEVERITY_VERDICT = {"high": "malicious", "medium": "suspicious", "low": "suspicious"}

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash"}
SERVICES = {
    "nginx",
    "apache2",
    "httpd",
    "php-fpm",
    "mysqld",
    "mariadbd",
    "postgres",
    "mongod",
    "redis-server",
    "tomcat",
    "caddy",
    "lighttpd",
    "gunicorn",
    "uvicorn",
}
INTERACTIVE_PARENTS = {
    "sshd",
    "login",
    "sudo",
    "su",
    "tmux",
    "screen",
    "systemd",
    "gnome-terminal-",
    "konsole",
    "xterm",
    "terminal",
    "iterm2",
    "code",
    "cron",
    "crond",
    "docker-init",
    "containerd-shim",
}
MINERS = {
    "xmrig",
    "minerd",
    "cpuminer",
    "ethminer",
    "nbminer",
    "t-rex",
    "phoenixminer",
    "kdevtmpfsi",
    "kinsing",
    "xmr-stak",
    "cgminer",
    "bfgminer",
}
SCANNERS = {"nmap", "masscan", "hydra", "hping3"}
COMMON_PORTS = {22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3306, 5432, 8080, 8443}
TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")  # noqa: S108
PKG_MANAGERS = {"apt", "apt-get", "dpkg", "yum", "dnf", "pacman", "unattended-upgr", "snapd", "rpm"}
REVERSE_SHELL = re.compile(
    r"/dev/tcp/|\b(nc|ncat|netcat)\b.*\s-[a-z]*e\b|mkfifo.*\b(nc|ncat)\b|"
    r"socat\b.*\bexec:|python[0-9.]*\s+-c\s+.*socket.*connect|bash\s+-i\s+>&",
    re.I,
)
MINER_CMD = re.compile(
    r"stratum\+(tcp|ssl)|--donate-level|nanopool|minexmr|supportxmr|moneroocean|2miners|f2pool",
    re.I,
)

SOCKET_SHELL = re.compile(
    r"\b(perl|python[0-9.]*|ruby|php|lua|node)\b.*\bsocket\b.*"
    r"(\bdup2\b|pty\.spawn|open\(STDIN|exec\(|/bin/(ba)?sh|subprocess|\bsystem\()",
    re.I,
)
OBFUSCATED = re.compile(
    r"(base64\s+(-d|--decode|-D)|xxd\s+-r|openssl\s+(enc\s+-d|base64\s+-d))[^|;]*"
    r"\|\s*(sudo\s+)?(ba|da|z)?sh\b|eval\b.*base64\s+(-d|--decode)|"
    r"(b64decode|decode\(.base64.\)|unhexlify|fromhex)[^;]*(os\.system|exec\(|eval\(|popen|subprocess)|"
    r"(os\.system|exec\(|eval\(|popen|subprocess)[^;]*(b64decode|unhexlify|fromhex)",
    re.I,
)
LOG_TAMPER = re.compile(
    r"\b(shred|truncate)\b[^|;]*(/var/log/|_history\b)|"
    r"\bsed\s+(-[a-z]*i|--in-place)[^|;]*(/var/log/|_history\b)|"
    r"\b(rm|unlink)\b[^|;]*(/var/log/\S*(?<!\.gz)(?<!\.\d)(?<!\.old)(?=\s|$)|_history\b)|"
    r"\bdd\b[^|;]*of=/var/log/|/dev/null[^|;]*(/var/log/|_history\b)|"
    r"unset\s+HISTFILE|HISTFILE=/dev/null|history\s+-c\b",
    re.I,
)
SHADOW = re.compile(r"/etc/g?shadow(?![\w.-])")
SHADOW_OK = {  # programs that legitimately open the password-hash files, or only look at metadata
    "sudo", "su", "login", "sshd", "passwd", "chpasswd", "useradd", "usermod", "userdel",
    "adduser", "deluser", "groupadd", "vipw", "pwck", "pwconv", "unix_chkpwd", "cron", "crond",
    "systemd", "systemd-logind", "polkitd", "lightdm", "gdm", "ls", "stat", "chmod", "chown",
    "getfacl", "lsattr", "test", "getent", "dpkg", "apt", "apt-get", "rpm", "lynis", "auditd",
}  # fmt: skip
DOWNLOADERS = {"curl", "wget", "fetch", "aria2c", "lwp-download"}
ARCHIVERS = {"tar", "zip", "7z", "7za", "rar", "cpio"}
NET_SENDERS = {"nc", "ncat", "netcat", "socat", "scp", "sftp", "ftp"}
UPLOAD_FLAGS = re.compile(
    r"\s(-T|--upload-file|--data-binary|--data-raw|-F|--form|--post-file|--post-data)\b|\s-d\s*@"
)
PY_UPLOAD = re.compile(r"socket.*\.send(all)?\(.*open\(", re.I)
URL = re.compile(r"\b(https?|ftp)://", re.I)
RECON_CMDS = {
    "id", "whoami", "uname", "hostname", "hostnamectl", "ifconfig", "netstat", "ss", "ps", "arp",
    "route", "lsb_release", "getcap", "lscpu", "w", "who", "last", "groups", "mount", "df",
    "lsmod", "printenv", "ip", "lsof", "lspci", "lsusb", "dmidecode",
}  # fmt: skip
RECON_FILES = re.compile(
    r"/etc/(passwd|group|sudoers|os-release|issue|resolv\.conf|hosts|crontab|ssh/)|"
    r"/proc/(version|net/|cpuinfo)"
)
BURST_WINDOW_MS = 60_000
PIPE_WINDOW_MS = 5_000
BRUTE_MIN, RECON_MIN = 6, 5
PKG_CHAIN = PKG_MANAGERS | {"dpkg", "apt.systemd.dai", "apt-helper"}


@dataclass
class HostVerdict:
    """Mirrors the attributes the worker reads from a flow ``Verdict``."""

    verdict: str
    confidence: float
    reason: str
    tier: str
    kind: str
    severity: str
    key: str  # aggregation key: further hits update the alert already raised
    detail: dict[str, Any]
    window_s: float = 3600.0
    score: float | None = None


DOWNLOAD_EXEC = re.compile(r"(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b")
SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/")


def _hit(rule: str, sev: str, reason: str, subject: str, detail: dict, **extra) -> HostVerdict:
    return HostVerdict(
        SEVERITY_VERDICT[sev],
        0.95,
        reason,
        "host_rules",
        f"host_{rule}",
        sev,
        f"{rule}:{subject}",
        {"rule": rule, **detail},
        **extra,
    )


def _base(name: str | None) -> str:
    return (name or "").lstrip("-").lower()


def _private(addr: str | None) -> bool:
    a = addr or ""
    return (
        not a
        or a.startswith(("10.", "127.", "192.168.", "169.254.", "::1", "fe80", "fc", "fd"))
        or bool(re.match(r"172\.(1[6-9]|2\d|3[01])\.", a))
    )


def _short(text: str, n: int = 80) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


def _download_dest(name: str, cmd: str) -> str | None:
    """Where a downloader (curl/wget/python urlretrieve) writes its file, when visible."""
    m = re.search(r"urlretrieve\(\s*[^,]+,\s*['\"]([^'\"]+)", cmd)
    if m:
        return m.group(1)
    if name not in DOWNLOADERS:
        return None
    t = cmd.split()
    for i, tok in enumerate(t[:-1]):
        if tok in ("--output", "--output-document") or re.fullmatch(r"-[A-Za-z]*[oO]", tok):
            return t[i + 1] if t[i + 1].startswith("/") else None
    return None


def _hidden_or_bare(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lstrip(".")
    return "." not in base or base.endswith((".sh", ".py", ".pl", ".bin", ".elf"))


def _recon_key(name: str, cmd: str) -> str | None:
    """A short label when the command is a 'look around the machine' step, else None."""
    t = cmd.split()[1:]
    if name == "sudo":
        return "sudo-l" if "-l" in t else None
    if name == "find":
        return "find-perm" if any(x in ("-perm", "-writable") for x in t) else None
    if name == "crontab":
        return "crontab-l" if "-l" in t else None
    if name == "cat":
        m = RECON_FILES.search(cmd)
        return f"cat:{m.group(0)}" if m else None
    if name == "ls":
        return "ls-cron" if "/etc/cron" in cmd else None
    return name if name in RECON_CMDS else None


def _is_decoder(name: str, cmd: str) -> bool:
    t = cmd.split()[1:]
    if name == "base64":
        return any(x in ("-d", "--decode", "-D") for x in t)
    return (name == "xxd" and "-r" in t) or (name == "openssl" and "-d" in t)


def _reads_stdin(name: str, cmd: str) -> bool:
    """A shell with no script or -c command: it runs whatever is piped into it."""
    t = cmd.split()[1:]
    return name in SHELLS and all(x.startswith("-") and x != "-c" or "/fd/" in x for x in t)


def _is_uploader(name: str, cmd: str) -> bool:
    if name in DOWNLOADERS:
        return bool(UPLOAD_FLAGS.search(cmd)) and "@" in cmd
    if name in NET_SENDERS:
        return not re.search(r"\s-[a-z]*[zl]", cmd)
    return bool(PY_UPLOAD.search(cmd))


# --- stealth / hands-on-keyboard techniques (behavioural, not tied to any lab name) ---
BROAD_ROOT = r"(?:/|/home|/etc|/var|/root|/opt|/srv|~|/home/[^/\s]+)/?"
CRED_WORDS = re.compile(
    r"passw|secret|token|api[_-]?key|id_rsa|id_ed25519|credentials?|\.aws\b|"
    r"\.ssh\b|private[_ ]key|\.pem\b|\.kdbx|\.netrc|git-credentials",
    re.I,
)
GREPS = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"}
CRED_FILES = re.compile(
    r"/\.aws/credentials|/\.ssh/id_[\w.*-]*(?<!\.pub)(?=\s|$)|\.git-credentials|/\.netrc(?=\s|$)|"
    r"/\.config/gcloud/(?:credentials|application_default)|/\.docker/config\.json|/\.kube/config"
)
FILE_READERS = {
    "cat", "less", "more", "head", "tail", "cp", "base64", "xxd", "strings", "tar", "zip", "7z",
    "scp", "rsync", "nl", "od", "tac", "bat",
}  # fmt: skip
MONITORS = re.compile(
    r"cybertron|auditd|falco|osquery|rsyslog|syslog-ng|journald|fail2ban|ufw|apparmor|"
    r"clamav|clamd|freshclam|wazuh|ossec|sysmon",
    re.I,
)
STOP_VERBS = {"stop", "disable", "mask", "kill"}
SERVICE_CTL = {"systemctl", "service", "invoke-rc.d", "rc-service"}
DISGUISE = re.compile(
    r"^(kworker|ksoftirqd|kthreadd|kswapd|migration|rcu_\w+|systemd(-\w+)?|sshd|cron|crond|"
    r"rsyslogd|auditd|dbus-daemon|udevd|agetty|cybertron-agent|falco|osqueryd|fail2ban)\b"
)
TIMER_DIRS = re.compile(r"/etc/systemd/system/|/\.config/systemd/user/|/usr/lib/systemd/system/")
CRON_DROP = re.compile(r"/etc/cron\.(hourly|daily|weekly|monthly)/")
WRITERS = {"cp", "tee", "install", "mv", "cat", "ln", "dd", "printf", "echo", "sed", "rsync"}
STOMP_PATHS = (
    *TMP_PREFIXES,
    "/etc/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/opt/",
    "/root/",
    "/var/",
    "/home/",
)


def _argv0(cmd: str) -> str:
    first = cmd.split(None, 1)[0] if cmd.strip() else ""
    return first.rstrip(":").rsplit("/", 1)[-1] if not first.startswith("[") else first


def _old_stamp(tok: str) -> bool:
    """True when a touch -d/-t value names a past year or a relative 'ago'."""
    now_year = datetime.now(UTC).year
    if re.search(r"\bago\b|yesterday", tok, re.I):
        return True
    m = re.match(r"(\d{4})-\d\d-\d\d", tok)
    if m:
        return int(m.group(1)) < now_year
    m = re.match(r"(\d{4})\d{8}(?:\.\d\d)?$", tok)  # touch -t CCYYMMDDhhmm
    if m:
        return int(m.group(1)) < now_year
    m = re.match(r"(\d\d)\d{8}(?:\.\d\d)?$", tok)  # touch -t YYMMDDhhmm
    if m:
        yy = int(m.group(1))
        return (1900 + yy if yy >= 69 else 2000 + yy) < now_year
    return False


def _stealth_rules(e: dict[str, Any], name: str, exe: str, cmd: str) -> HostVerdict | None:
    """Timer/cron/LD_PRELOAD persistence, masquerading, credential hunting, timestomping,
    and stopping security tools. Shell built-ins (>, kill, env prefixes) never show up as
    their own process, so only commands that start a program are visible here."""
    label = e.get("name") or "a program"
    subject = exe or name
    d = {"name": e.get("name"), "exe": exe or None, "cmdline": _short(cmd, 200) or None}
    t = cmd.split()[1:]
    chain = set(e.get("parent_chain") or [])
    pkg = bool(PKG_CHAIN & chain) or "logrotate" in chain
    # 1. timers and cron drop directories
    if name == "systemd-run" and any(
        x.startswith(("--on-calendar", "--on-active", "--on-boot", "--on-startup", "--on-unit"))
        for x in t
    ):
        return _hit(
            "timer_persist", "medium",
            f"Something was set to run on a timer ({_short(cmd, 60)}).", subject, d,
        )  # fmt: skip
    if (
        name == "systemctl"
        and {"enable", "start", "reenable", "link", "restart"} & set(t)
        and any(x.endswith(".timer") for x in t)
        and not pkg
    ):
        return _hit(
            "timer_persist", "medium",
            f"Something was set to run on a timer ({_short(cmd, 60)}).", subject, d,
        )  # fmt: skip
    if (
        name in WRITERS
        and TIMER_DIRS.search(cmd)
        and re.search(r"\.(timer|service)\b", cmd)
        and not pkg
    ):
        return _hit(
            "timer_persist", "medium",
            f"Something was set to run on a timer ({_short(cmd, 60)}).", subject, d,
        )  # fmt: skip
    if name in WRITERS and CRON_DROP.search(cmd) and not pkg:
        return _hit(
            "cron_drop", "medium",
            f"A script was dropped into a folder that runs automatically on a schedule "
            f"({_short(cmd, 60)}).", subject, d,
        )  # fmt: skip
    # 2. LD_PRELOAD abuse
    if ("ld.so.preload" in cmd and name not in ("cat", "ls", "stat", "grep")) or re.search(
        r"(?:^|\s)LD_PRELOAD=", cmd
    ):
        return _hit(
            "ld_preload", "high",
            "A program was told to load extra code into other programs, a trick used to "
            f"hide or take over ({_short(cmd, 60)}).", subject, d,
        )  # fmt: skip
    # 3. process-name masquerading
    argv0, eb = _argv0(cmd), exe.rsplit("/", 1)[-1].lower()
    if e.get("mnt_ns_host") is not False and exe and not exe.startswith(("/snap/", "/var/lib/")):
        a = argv0.lower()
        bracket = a.startswith("[") and a.endswith("]") and name != "[kthreadd]"
        shown = a.strip("[]") if bracket else a
        odd_place = exe.startswith(("/home/", "/root/", "/srv/", "/mnt/")) and (
            DISGUISE.match(name) or DISGUISE.match(shown)
        )
        faked = (
            DISGUISE.match(shown)
            and eb != shown
            and not eb.startswith(shown)
            and not shown.startswith(eb)
        )
        if bracket or odd_place or faked or (name in SHELLS and re.search(r"\bexec\s+-a\b", cmd)):
            return _hit(
                "masquerade", "high" if odd_place else "medium",
                f"A program is pretending to be a system program ({_short(argv0, 40)} is "
                f"really {eb or label}).", f"{eb}>{shown}", d,
            )  # fmt: skip
    # 4. credential hunting
    if name in GREPS or name == "find":
        broad = re.search(rf"(?:^|\s){BROAD_ROOT}(?=\s|$)", cmd)
        recursive = name in ("rg", "ag", "ack", "find") or any(
            re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*|--recursive|--include=\S*", x) for x in t
        )
        names_only = name != "find" or any(x in ("-name", "-iname", "-regex", "-path") for x in t)
        if broad and recursive and names_only and CRED_WORDS.search(" ".join(t)):
            return _hit(
                "cred_hunt", "medium",
                f"Someone searched the computer for passwords or keys ({_short(cmd, 60)}).",
                subject, d,
            )  # fmt: skip
    if name in FILE_READERS and CRED_FILES.search(cmd):
        return _hit(
            "cred_hunt", "medium",
            f"Someone read or copied a file of saved passwords or keys ({_short(cmd, 60)}).",
            subject, d,
        )  # fmt: skip
    # 5. timestomping
    if name == "touch":
        ref = any(x in ("-r", "--reference") or x.startswith("--reference=") for x in t)
        old = any(_old_stamp(x) for x in t if not x.startswith("-"))
        stamp = any(x in ("-d", "-t", "--date") or x.startswith(("--date=", "-d", "-t")) for x in t)
        targets = [x for x in t if x.startswith(STOMP_PATHS)]
        if targets and (ref or (stamp and old)) and not pkg:
            return _hit(
                "timestomp", "medium",
                f"A program changed a file's date to hide it ({_short(cmd, 60)}).", subject, d,
            )  # fmt: skip
    # 6. stopping security or monitoring tools
    if not pkg:
        words = [x for x in t if not x.startswith("-")]
        hit = None
        if name in ("pkill", "killall"):
            hit = next((w for w in words if MONITORS.search(w)), None)
        elif name in SERVICE_CTL or "/etc/init.d/" in cmd:
            if STOP_VERBS & set(words):
                hit = next((w for w in words if MONITORS.search(w)), None)
        elif name == "ufw" and "disable" in words:
            hit = "ufw"
        elif name in ("aa-teardown", "aa-disable") or (name == "auditctl" and t[:2] == ["-e", "0"]):
            hit = name
        if hit:
            return _hit(
                "kill_security", "medium",
                f"A security or monitoring program was stopped ({_short(cmd, 60)}).", subject, d,
            )  # fmt: skip
    return None


def process_rules(e: dict[str, Any]) -> HostVerdict | None:
    from app.detection.host_os import os_process_rules  # noqa: PLC0415 - imports this module

    v = os_process_rules(e)
    if v:
        return v
    name, parent = _base(e.get("name")), _base(e.get("parent_name"))
    exe, cmd = e.get("exe") or "", e.get("cmdline") or ""
    label = e.get("name") or "a program"
    subject = exe or name
    d = {"name": e.get("name"), "exe": exe or None, "cmdline": _short(cmd, 200) or None}
    if name in SHELLS and parent in SERVICES:
        return _hit(
            "service_shell",
            "high",
            f"A website or database program ({e.get('parent_name')}) started a command "
            f"shell. This is a common sign of a break-in.",
            subject,
            d,
        )
    if PY_UPLOAD.search(cmd):
        return _hit(
            "exfil",
            "high",
            f"A script is sending a file's contents over the network ({_short(cmd, 60)}).",
            subject,
            d,
        )
    if REVERSE_SHELL.search(cmd):
        return _hit(
            "reverse_shell",
            "high",
            f"A program is connecting a command shell to a remote computer ({_short(cmd, 60)}).",
            subject,
            d,
        )
    toks = cmd.split()[1:]
    if SOCKET_SHELL.search(cmd):
        return _hit(
            "reverse_shell",
            "high",
            f"A script is opening a network connection and handing it a command shell "
            f"({_short(cmd, 60)}).",
            subject,
            d,
        )
    if (
        name in SHELLS
        and any(x.startswith("-") and not x.startswith("--") and "i" in x for x in toks)
        and any(
            str(c.get("status", "")).upper() == "ESTABLISHED" for c in e.get("connections") or []
        )
    ):
        return _hit(
            "reverse_shell",
            "high",
            "An interactive command shell is attached to a network connection. This is how "
            "someone controls a computer from far away.",
            subject,
            d,
        )
    if OBFUSCATED.search(cmd):
        return _hit(
            "obfuscated_exec",
            "high",
            f"A program decoded hidden text and ran it as commands ({_short(cmd, 60)}).",
            subject,
            d,
        )
    if (
        name not in SHADOW_OK
        and "/etc/" in (cmd + " ".join(e.get("open_files") or []))
        and (SHADOW.search(cmd) or any(SHADOW.search(f) for f in e.get("open_files") or []))
    ):
        return _hit(
            "credentials",
            "high",
            f"{label} read the file that stores everyone's password fingerprints. Only "
            f"login programs normally touch it.",
            subject,
            d,
        )
    if LOG_TAMPER.search(cmd) and "logrotate" not in (name, *(e.get("parent_chain") or [])):
        return _hit(
            "log_tamper",
            "high",
            f"A program is erasing activity records or command history ({_short(cmd, 60)}). "
            f"Intruders do this to hide.",
            subject,
            d,
        )
    if name in ("tee", "cp", "mv", "install", "sed", "ssh-copy-id") and "authorized_keys" in cmd:
        return _hit(
            "credentials",
            "high",
            "A new key that allows logging in without a password is being added "
            f"({_short(cmd, 60)}).",
            subject,
            d,
        )
    if name == "chmod" and any(
        re.fullmatch(r"[0-7]?[4-7][0-7]{3}|[ugoa]*[+=][rwxXt]*s[rwxXt]*", x) for x in toks
    ):
        return _hit(
            "new_suid",
            "high",
            f"A file is being given administrator rights ({_short(cmd, 60)}).",
            subject,
            d,
            window_s=86400.0,
        )
    if (
        name in ("cp", "install", "mv")
        and toks[-1:]
        and toks[-1].startswith(TMP_PREFIXES)
        and _hidden_or_bare(toks[-1])
        and any(x.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")) for x in toks[:-1])
    ):
        return _hit(
            "new_suid",
            "medium",
            "A system program was copied to a hidden spot in a temporary folder. This is a "
            f"common step before giving a copy extra powers ({_short(cmd, 60)}).",
            subject,
            d,
            window_s=86400.0,
        )
    if name == "crontab" and toks and "-l" not in toks and "-r" not in toks:
        return _hit(
            "persistence",
            "medium",
            f"A scheduled job was added so a program starts by itself ({_short(cmd, 60)}).",
            subject,
            d,
        )
    if (
        name == "systemctl"
        and "enable" in toks
        and not any(x.endswith(".timer") for x in toks)  # reported as timer_persist below
        and not PKG_CHAIN & set(e.get("parent_chain") or [])
    ):
        return _hit(
            "persistence",
            "medium",
            f"A service was set to start automatically at boot ({_short(cmd, 60)}).",
            subject,
            d,
        )
    if _is_uploader(name, cmd) and (name in DOWNLOADERS or name.startswith("python")):
        return _hit(
            "exfil",
            "medium",
            f"A file is being sent to another computer ({_short(cmd, 60)}).",
            subject,
            d,
        )
    if DOWNLOAD_EXEC.search(cmd) or re.search(r"urlopen\(.*\bexec\(", cmd):
        return _hit(
            "download_exec",
            "high",
            f"A script was downloaded from the internet and run straight away ({_short(cmd, 60)}).",
            subject,
            d,
        )
    if name in SHELLS and parent not in INTERACTIVE_PARENTS:
        for c in e.get("connections") or []:
            port = c.get("rport") or 0
            if (
                str(c.get("status", "")).upper() == "ESTABLISHED"
                and not _private(c.get("raddr"))
                and port not in COMMON_PORTS
            ):
                return _hit(
                    "shell_outbound",
                    "high",
                    f"A command shell is talking to a remote computer on an unusual "
                    f"port ({c.get('raddr')}:{port}).",
                    subject,
                    d,
                )
    if name in MINERS or MINER_CMD.search(cmd):
        return _hit(
            "miner",
            "high",
            f"{label} looks like a crypto-currency miner using your computer's power.",
            subject,
            d,
        )
    if exe.startswith(TMP_PREFIXES):
        return _hit(
            "tmp_exec",
            "high",
            f"A program started from a temporary folder ({_short(exe)}).",
            subject,
            d,
        )
    # A package upgrade replaces binaries under system folders while old processes keep running.
    if e.get("exe_deleted") and not (exe or "").startswith(SYSTEM_PREFIXES):
        return _hit(
            "exe_deleted",
            "high",
            f"{label} is running but its file was deleted from disk. Malware often "
            f"does this to hide.",
            subject,
            d,
        )
    if name in SCANNERS or (
        name in NET_SENDERS and re.search(r"\s-[a-z]*z\b[^|;]*\s\d+-\d+\b", cmd)
    ):
        return _hit(
            "scanner",
            "medium",
            f"{label} is a tool for scanning networks or guessing passwords. Fine if "
            f"you started it, suspicious if not.",
            subject,
            d,
        )
    return _stealth_rules(e, name, exe, cmd)


def file_rules(e: dict[str, Any]) -> HostVerdict | None:
    from app.detection.host_os import os_file_rules  # noqa: PLC0415 - imports this module

    handled, v = os_file_rules(e)
    if handled:
        return v
    path, cat, change = e.get("path") or "", e.get("category"), e.get("change")
    d = {"path": path, "category": cat, "change": change}
    verb = {"created": "was added", "modified": "was changed", "deleted": "was removed"}.get(
        change or "", "had its permissions changed"
    )
    if (e.get("by_name") or "") in PKG_MANAGERS and cat == "system_bin":
        return None  # normal software update
    try:
        suid = bool(int(e.get("mode") or "0", 8) & 0o4000)
    except ValueError:
        suid = False
    if suid and change in ("created", "mode", "modified"):
        return _hit(
            "new_suid",
            "high",
            f"A file that runs with administrator rights appeared or changed ({_short(path)}).",
            path,
            d,
            window_s=86400.0,
        )
    if cat == "tmp_exec" and change != "deleted":
        return _hit(
            "tmp_exec_file",
            "high",
            f"A new program was dropped into a temporary folder ({_short(path)}).",
            path,
            d,
        )
    if cat == "system_bin":
        return _hit(
            "system_bin", "high", f"A core system program {verb} ({_short(path)}).", path, d
        )
    if cat == "credentials":
        return _hit(
            "credentials",
            "high",
            f"A file that controls logins and passwords {verb} ({_short(path)}).",
            path,
            d,
        )
    if path == "/etc/ld.so.preload" and change != "deleted":
        return _hit(
            "ld_preload", "high",
            f"The list of code injected into every program {verb}.", path, d,
        )  # fmt: skip
    if (e.get("by_name") or "") not in PKG_MANAGERS and change != "deleted":
        if CRON_DROP.search(path):
            return _hit(
                "cron_drop", "medium",
                f"A script was dropped into a folder that runs automatically on a schedule "
                f"({_short(path)}).", path, d,
            )  # fmt: skip
        if TIMER_DIRS.search(path) and path.endswith(".timer"):
            return _hit(
                "timer_persist", "medium",
                f"Something was set to run on a timer ({_short(path)}).", path, d,
            )  # fmt: skip
    if cat == "persistence":
        return _hit(
            "persistence",
            "medium",
            f"A file that makes programs start automatically {verb} ({_short(path)}).",
            path,
            d,
        )
    return None


def rules(e: dict[str, Any]) -> HostVerdict | None:
    return process_rules(e) if e.get("kind") == "process" else file_rules(e)


# ------------------------------------------------------------------ tier 2
class HostML:
    """Optional host classifier; ``enabled`` is False when anything is missing or mismatched."""

    def __init__(self, model_dir: str | Path | None) -> None:
        self.clf: Any = None
        self.vector: Any = None
        self.threshold = 0.5
        self.error: str | None = None
        base = Path(model_dir) if model_dir else None
        if (
            base is None
            or not (base / CLASSIFIER_FILE).is_file()
            or not (base / CARD_FILE).is_file()
        ):
            return
        try:
            from cybertron_ml.host_features import (  # noqa: PLC0415
                HOST_FEATURE_VERSION,
                HOST_FEATURES,
                host_vector,
            )
        except ImportError as exc:
            self.error = f"host_features unavailable ({exc}); host_ml disabled"
            log.info(self.error)
            return
        try:
            card = json.loads((base / CARD_FILE).read_text(encoding="utf-8"))
            if str(card.get("feature_version")) != str(HOST_FEATURE_VERSION):
                raise ValueError("feature_version mismatch")
            if list(card.get("features") or []) != list(HOST_FEATURES):
                raise ValueError("features differ from HOST_FEATURES")
            import joblib  # noqa: PLC0415

            self.clf = joblib.load(base / CLASSIFIER_FILE)
            self.threshold = float(card["threshold"])
            self.vector = host_vector
        except Exception as exc:  # noqa: BLE001 - never crash the worker over a model
            self.clf = None
            self.error = f"host model rejected: {exc}"
            log.warning(self.error)

    @property
    def enabled(self) -> bool:
        return self.clf is not None

    def score(self, events: list[dict[str, Any]]) -> list[float]:
        proba = self.clf.predict_proba([self.vector(e) for e in events])
        return [float(p[1]) for p in proba]


# ------------------------------------------------------------------ detector
def pair_key(e: dict[str, Any]) -> str:
    return f"{_base(e.get('parent_name'))}>{_base(e.get('name'))}"[:600]


class HostDetector:
    def __init__(self, model_dir: str | Path | None = None, learning_hours: int = 24) -> None:
        self.ml = HostML(model_dir)
        self.learning = timedelta(hours=learning_hours)
        # Small per-agent memory of recent process starts (about 2 minutes, 300 entries):
        # lets rules link events such as "downloader then shell" or "many recon commands".
        self._recent: dict[Any, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=300))
        self._downloads: dict[Any, dict[str, int]] = defaultdict(dict)  # path -> ts_ms

    def score_batch(
        self,
        session: Session,
        user_id: Any,
        agent_id: Any,
        events: list[dict[str, Any]],
        now: datetime | None = None,
    ) -> list[HostVerdict | None]:
        now = now or datetime.now(UTC)
        out: list[HostVerdict | None] = [rules(e) for e in events]
        for i, e in enumerate(events):
            if e.get("kind") == "process":
                v = self._context(agent_id, e)
                if out[i] is None:
                    out[i] = v
        rest = [i for i, v in enumerate(out) if v is None and events[i]["kind"] == "process"]
        if rest and self.ml.enabled:
            try:
                for i, p in zip(rest, self.ml.score([events[i] for i in rest]), strict=True):
                    if p >= self.ml.threshold:
                        e = events[i]
                        out[i] = HostVerdict(
                            "suspicious",
                            min(0.99, p),
                            f"{e.get('name')} looks a little like known malicious programs "
                            f"(AI model, score {p:.2f}). Probably fine, but worth a look.",
                            "host_ml",
                            "host_ml",
                            "low",  # AWS hold-out: 32 % recall at 2.5 % FPR, a hint only
                            f"ml:{e.get('exe') or e.get('name')}",
                            {"name": e.get("name"), "exe": e.get("exe")},
                            score=p,
                        )
            except Exception:  # noqa: BLE001 - a broken model must not block scoring
                log.exception("host_ml scoring failed; skipping tier 2")
        self._baseline(session, agent_id, events, out, now)
        return out

    def _context(self, agent_id: Any, e: dict[str, Any]) -> HostVerdict | None:
        """Rules that need the last minute of this device's process starts."""
        from app.detection.host_os import recon_key  # noqa: PLC0415 - imports this module

        ts = int(e.get("ts_ms") or 0)
        name, cmd, ppid = _base(e.get("name")), e.get("cmdline") or "", e.get("ppid")
        recent = self._recent[agent_id]
        while recent and recent[0]["ts"] < ts - 2 * BURST_WINDOW_MS:
            recent.popleft()
        d = {"name": e.get("name"), "cmdline": _short(cmd, 200) or None}
        kin = [
            r
            for r in recent
            if r["ppid"] == ppid
            and ppid
            and r["pid"] != e.get("pid")
            and abs(ts - r["ts"]) <= BURST_WINDOW_MS
        ]
        close = [r for r in kin if abs(ts - r["ts"]) <= PIPE_WINDOW_MS]
        me = {
            "ts": ts, "ppid": ppid, "pid": e.get("pid"), "name": name, "cmd": cmd,
            "dl": name in DOWNLOADERS and bool(URL.search(cmd)),
            "stdin_sh": _reads_stdin(name, cmd), "dec": _is_decoder(name, cmd),
            "arch": name in ARCHIVERS, "up": _is_uploader(name, cmd) and name not in DOWNLOADERS,
            "ssh": name == "ssh", "recon": _recon_key(name, cmd) or recon_key(name, cmd),
        }  # fmt: skip
        recent.append(me)
        subject = f"{ppid}"
        downloads = self._downloads[agent_id]
        for path, t in list(downloads.items()):
            if t < ts - 120_000:
                del downloads[path]
        dest = _download_dest(name, cmd)
        if dest and dest.startswith(TMP_PREFIXES) and _hidden_or_bare(dest):
            downloads[dest] = ts
            return _hit(
                "download_exec", "medium",
                f"A program was downloaded into a temporary folder ({_short(dest)}). It is "
                f"often run right after.", subject, d,
            )  # fmt: skip
        for path in downloads:
            base = path.rsplit("/", 1)[-1]
            if (
                (path in cmd and name != "curl" and name != "wget")
                or e.get("exe") == path
                or name == base
            ):
                return _hit(
                    "download_exec", "high",
                    f"A file that was just downloaded was started ({_short(path)}).",
                    path, d,
                )  # fmt: skip
        if me["stdin_sh"] and any(r["dl"] for r in close):
            return _hit(
                "download_exec", "high",
                "A command shell is running a script that another program is downloading "
                "from the internet, right now.", subject, d,
            )  # fmt: skip
        if (me["stdin_sh"] and any(r["dec"] for r in close)) or (
            me["dec"] and any(r["stdin_sh"] for r in close)
        ):
            return _hit(
                "obfuscated_exec", "high",
                "Hidden (encoded) text is being decoded and handed straight to a command "
                "shell to run.", subject, d,
            )  # fmt: skip
        if me["up"] and any(r["arch"] for r in kin):
            return _hit(
                "exfil", "high",
                "Files were bundled into an archive and then sent to another computer.",
                subject, d,
            )  # fmt: skip
        if me["ssh"] and sum(r["ssh"] for r in kin) + 1 >= BRUTE_MIN:
            return _hit(
                "bruteforce", "medium",
                "Many login attempts over SSH were started within a minute. This looks like "
                "someone guessing passwords.", subject, d,
            )  # fmt: skip
        if me["recon"]:
            kinds = {r["recon"] for r in kin if r["recon"]} | {me["recon"]}
            if len(kinds) >= RECON_MIN:
                return _hit(
                    "discovery", "medium",
                    f"{len(kinds)} different 'look around' commands (users, network, system) "
                    f"ran within a minute. Fine if you ran them, typical of an intruder otherwise.",
                    subject, d,
                )  # fmt: skip
        return None

    def _baseline(self, session, agent_id, events, out, now) -> None:
        idx = [i for i, v in enumerate(out) if v is None and events[i]["kind"] == "process"]
        if not idx:
            return
        want = {("pair", pair_key(events[i])) for i in idx}
        want |= {("exe", events[i]["exe"]) for i in idx if events[i].get("exe")}
        rows = {
            (r.key_type, r.key): r
            for r in session.scalars(
                select(HostBaseline).where(
                    HostBaseline.agent_id == agent_id,
                    HostBaseline.key.in_([k for _, k in want]),
                )
            )
        }
        start = session.scalar(
            select(func.min(HostBaseline.first_seen)).where(HostBaseline.agent_id == agent_id)
        )
        start = as_utc(start) or now
        learning = now < start + self.learning
        for i in idx:
            e = events[i]
            keys = [("pair", pair_key(e))] + ([("exe", e["exe"])] if e.get("exe") else [])
            unseen = [k for k in keys if k not in rows]
            if unseen and not learning:
                what = e.get("exe") or e.get("name")
                out[i] = HostVerdict(
                    "suspicious",
                    0.5,
                    f"A program CyberTron has not seen on this device before started: "
                    f"{_short(str(what))}.",
                    "host_baseline",
                    "host_new_program",
                    "low",
                    f"new:{what}",
                    {"name": e.get("name"), "exe": e.get("exe"), "pair": pair_key(e)},
                    window_s=86400.0,
                )
                continue
            for k in keys:  # learning window, or already known: count it
                if k in rows:
                    rows[k].count += 1
                else:
                    rows[k] = HostBaseline(
                        agent_id=agent_id, key_type=k[0], key=k[1], first_seen=now, count=1
                    )
                    session.add(rows[k])


def mark_normal(session: Session, agent_id: Any, detail: dict[str, Any], now: datetime) -> int:
    """Add an alert's pair/exe to the agent's baseline. Returns the number of keys added."""
    added = 0
    for ktype, key in (("pair", detail.get("pair")), ("exe", detail.get("exe"))):
        if not key:
            continue
        found = session.scalar(
            select(HostBaseline.id).where(
                HostBaseline.agent_id == agent_id,
                HostBaseline.key_type == ktype,
                HostBaseline.key == key,
            )
        )
        if found is None:
            session.add(HostBaseline(agent_id=agent_id, key_type=ktype, key=key, first_seen=now))
            added += 1
    return added
