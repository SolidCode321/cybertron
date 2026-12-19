"""Host (process + file) detection (docs/CONTRACT.md, Phase 3).

Tiers, first final verdict wins: ``host_rules`` (hard rules) -> ``host_ml`` (optional
classifier from the model bundle) -> ``host_baseline`` (per-agent learned normal).
"""

from __future__ import annotations

import json
import logging
import re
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


def process_rules(e: dict[str, Any]) -> HostVerdict | None:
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
    if REVERSE_SHELL.search(cmd):
        return _hit(
            "reverse_shell",
            "high",
            f"A program is connecting a command shell to a remote computer ({_short(cmd, 60)}).",
            subject,
            d,
        )
    if DOWNLOAD_EXEC.search(cmd):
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
    if name in SCANNERS:
        return _hit(
            "scanner",
            "medium",
            f"{label} is a tool for scanning networks or guessing passwords. Fine if "
            f"you started it, suspicious if not.",
            subject,
            d,
        )
    return None


def file_rules(e: dict[str, Any]) -> HostVerdict | None:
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
