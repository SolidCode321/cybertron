"""Linux: the reference platform (nftables + proc connector code lives in respond/execwatch)."""

from __future__ import annotations

CONFIG_PATH = "/etc/cybertron/agent.json"
STATE_DIR = "/var/lib/cybertron"
# Contract roots; /etc/cron.* is a prefix match. The agent's own install is never quarantinable.
ALLOWED_ROOTS = ("/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/opt", "/usr/local")
# CT4-07: separators included, so /etc/crontab or /etc/systemd/system.conf never match.
ALLOWED_PREFIXES = ("/etc/cron.", "/etc/systemd/system/")
DENIED_ROOTS = ("/opt/cybertron", "/var/lib/cybertron")
CASE_INSENSITIVE = False
EXEC_MAGIC = (b"\x7fELF",)

FILE_WATCH = {
    "persistence": (
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron",
        "/etc/systemd/system",
        "/etc/rc.local",
        "/etc/init.d",
        "/etc/profile",
        "/etc/profile.d",
        "/etc/bash.bashrc",
        "/etc/ld.so.preload",
        "/root/.bashrc",
        "/root/.profile",
        "/home/*/.bashrc",
        "/home/*/.profile",
    ),
    "credentials": (
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/root/.ssh/authorized_keys",
        "/home/*/.ssh/authorized_keys",
    ),
    "tmp_exec": ("/tmp", "/var/tmp", "/dev/shm"),
    "system_bin": ("/usr/bin", "/usr/sbin", "/bin", "/sbin"),
}


def valid_path(path: str) -> bool:
    return path.startswith("/")


def protected_process(proc) -> str | None:
    return None  # Linux rules (pid 1/2, kernel threads, sshd listener) live in respond.py


def expire_blocks() -> None:
    return None  # nftables set elements carry their own timeout
