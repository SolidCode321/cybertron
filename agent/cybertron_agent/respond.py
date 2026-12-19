"""One-click response executor; the console is untrusted, so every action is re-validated.

Polls GET /api/v1/agent/actions and reports POST /api/v1/agent/actions/{id}/result.
Kinds: kill_process, quarantine_file, restore_file, block_ip, unblock_ip.
Linux uses nftables (below); macOS/Windows firewall, roots and protected processes come from
cybertron_agent.platforms. The safety rules are the same on every OS.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import psutil
import requests

from cybertron_agent.platforms import IS_LINUX
from cybertron_agent.platforms import current as P
from cybertron_agent.procmon import start_ms
from cybertron_agent.shipper import USER_AGENT

log = logging.getLogger(__name__)

ACTIONS_PATH = "/api/v1/agent/actions"
POLL_S = 10
MAX_PER_POLL = 20
MAX_QUARANTINE_BYTES = 256 * 1024 * 1024
MAX_TTL_S = 7 * 86400
QUARANTINE_DIR = Path(P.STATE_DIR) / "quarantine"
# Per-OS roots (see platforms/linux.py for the Linux contract roots and CT4-07 prefixes).
ALLOWED_ROOTS = P.ALLOWED_ROOTS
ALLOWED_PREFIXES = P.ALLOWED_PREFIXES
# CT4-06: behind systemd-resolved /etc/resolv.conf only names the 127.0.0.53 stub.
RESOLV_FILES = ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")
DENIED_ROOTS = P.DENIED_ROOTS
_O_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
_O_FLAGS |= getattr(os, "O_BINARY", 0)  # Windows: no newline translation
_SHA = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


class Refused(Exception):
    """Action violates a safety rule (reported as `refused`)."""


def _fold(s: str) -> str:
    return s.casefold() if P.CASE_INSENSITIVE else s


def _under(real: str, root: str) -> bool:
    real, root = _fold(real), _fold(root.rstrip(os.sep))
    return real == root or real.startswith(root + os.sep)


def _chmod(f, path, mode: int) -> None:
    if hasattr(os, "fchmod"):
        os.fchmod(f.fileno(), mode)
    else:  # Windows: only the read-only bit; access is governed by the state dir's ACL
        os.chmod(path, mode)


# ---------------------------------------------------------------- files
def _checked_path(path) -> str:
    """Absolute path under an allowed root (parent resolved); leaf is not a symlink."""
    if not isinstance(path, str) or "\0" in path or len(path) > 4096 or not P.valid_path(path):
        raise Refused("path must be an absolute string")
    parent, name = os.path.split(os.path.normpath(path))
    if not name or name in (".", ".."):
        raise Refused("bad path")
    real = os.path.join(os.path.realpath(parent), name)  # also resolves any ".." / symlinked dirs
    if any(_under(real, d) for d in DENIED_ROOTS):
        raise Refused("path is protected")
    if not (
        any(_under(real, r) for r in ALLOWED_ROOTS)
        or any(_fold(real).startswith(_fold(p)) for p in ALLOWED_PREFIXES)
    ):
        raise Refused("path outside allowed roots")
    return real


def quarantine_file(params: dict) -> str:
    real = _checked_path(params.get("path"))
    if not hasattr(os, "O_NOFOLLOW"):  # Windows: refuse symlinks / reparse points up front
        try:
            lst = os.lstat(real)
        except OSError as exc:
            raise Refused(f"cannot open file safely: {exc.strerror}") from None
        if stat.S_ISLNK(lst.st_mode) or getattr(lst, "st_file_attributes", 0) & 0x400:
            raise Refused("cannot open file safely: reparse point")
    try:
        fd = os.open(real, _O_FLAGS)  # O_NOFOLLOW refuses a symlink leaf
    except OSError as exc:
        raise Refused(f"cannot open file safely: {exc.strerror}") from None
    st = os.fstat(fd)
    if (st.st_mode & 0o170000) != 0o100000:
        os.close(fd)
        raise Refused("not a regular file")
    with os.fdopen(fd, "rb") as src:
        if st.st_size > MAX_QUARANTINE_BYTES:
            raise Refused("file too large")
        QUARANTINE_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
        tmp = QUARANTINE_DIR / f".tmp.{os.getpid()}.{time.time_ns()}"
        h = hashlib.sha256()
        with open(tmp, "xb") as dst:
            _chmod(dst, tmp, 0o600)
            for chunk in iter(lambda: src.read(1 << 20), b""):
                h.update(chunk)
                dst.write(chunk)
        sha = h.hexdigest()
        dest = QUARANTINE_DIR / sha
        meta = {
            "orig_path": real,
            "mode": st.st_mode & 0o7777,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mtime": st.st_mtime,
            "ts": int(time.time()),
        }
        (QUARANTINE_DIR / f"{sha}.json").write_text(json.dumps(meta))
        os.replace(tmp, dest)
        os.chmod(dest, 0)
    # Source closed first: Windows cannot delete a file that is still open.
    now = os.lstat(real)  # unlink only the very file we copied (guards swap races)
    if (now.st_ino, now.st_dev) != (st.st_ino, st.st_dev):
        raise RuntimeError("file changed during quarantine; original left in place")
    os.unlink(real)
    return f"quarantined {real} as {sha}"


def restore_file(params: dict) -> str:
    sha = params.get("sha256")
    if not isinstance(sha, str) or not _SHA.fullmatch(sha):
        raise Refused("bad sha256")
    side, blob = QUARANTINE_DIR / f"{sha}.json", QUARANTINE_DIR / sha
    try:
        meta = json.loads(side.read_text())
    except (OSError, ValueError):
        raise Refused("no quarantine record") from None
    real = _checked_path(meta.get("orig_path"))
    if os.path.lexists(real):
        raise Refused("destination exists; not overwriting")
    os.chmod(blob, 0o600)  # quarantined as 000; we own it
    with open(blob, "rb") as src, open(real, "xb") as dst:  # "x": never clobber
        shutil.copyfileobj(src, dst)
        if hasattr(os, "fchown"):
            os.fchmod(dst.fileno(), int(meta["mode"]) & 0o7777)
            os.fchown(dst.fileno(), int(meta["uid"]), int(meta["gid"]))
    if not hasattr(os, "fchown"):  # Windows: read-only bit only; owner comes from the ACL
        os.chmod(real, int(meta["mode"]) & 0o7777)
    os.utime(real, (time.time(), float(meta["mtime"])))
    blob.unlink()
    side.unlink()
    return f"restored {real}"


# ---------------------------------------------------------------- processes
def kill_process(params: dict) -> str:
    pid, sms = params.get("pid"), params.get("start_ms")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (pid, sms)):
        raise Refused("pid and start_ms must be integers")
    if pid <= 1 or pid == 2 or pid > 4194304 or (not IS_LINUX and pid == 4):
        raise Refused("protected pid")
    me = psutil.Process()
    if pid == me.pid or pid in {p.pid for p in me.parents()}:
        raise Refused("refusing to kill the agent or its parents")
    try:
        proc = psutil.Process(pid)
        if abs(start_ms(proc) - sms) > 1000:
            raise Refused("start_ms mismatch (pid reused?)")
        if proc.ppid() == 2 or not proc.cmdline():
            raise Refused("kernel thread / no cmdline")
        if proc.name() == "sshd" and proc.ppid() == 1:
            raise Refused("sshd listener")
        why = P.protected_process(proc)
        if why:
            raise Refused(why)
        proc.terminate()  # psutil re-checks process identity before signalling
        try:
            proc.wait(5)
        except psutil.TimeoutExpired:
            proc.kill()
    except psutil.NoSuchProcess:
        return "process already gone"
    except psutil.AccessDenied as exc:
        raise RuntimeError(f"access denied: {exc}") from None
    return f"killed pid {pid}"


# ---------------------------------------------------------------- network
def _gateways() -> set[str]:
    if not IS_LINUX:
        return P.gateways()
    out = set()
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if f[1] == "00000000":
                out.add(str(ipaddress.IPv4Address(int(f[2], 16).to_bytes(4, "little"))))
        for line in Path("/proc/net/ipv6_route").read_text().splitlines():
            f = line.split()
            if f[0] == "0" * 32 and f[1] == "00":
                out.add(str(ipaddress.IPv6Address(bytes.fromhex(f[4]))))
    except (OSError, ValueError, IndexError):
        pass
    return out


def _nameservers() -> set[str]:
    if not IS_LINUX:
        return P.nameservers()
    out: set[str] = set()
    for f in RESOLV_FILES:
        try:
            lines = Path(f).read_text().splitlines()
        except OSError:
            continue
        out |= {
            ln.split()[1] for ln in lines if ln.startswith("nameserver") and len(ln.split()) > 1
        }
    return out


def _console_ips(console_url: str) -> set[str]:
    host = urlsplit(console_url).hostname
    if not host:
        raise Refused("console host unknown")
    try:
        return {i[4][0] for i in socket.getaddrinfo(host, None)}
    except OSError:
        raise Refused("cannot resolve console; refusing (fail closed)") from None


def _checked_ip(ip, console_url: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        raise Refused("not an IP address") from None
    a = getattr(a, "ipv4_mapped", None) or a
    if (
        a.is_loopback
        or a.is_private
        or a.is_link_local
        or a.is_multicast
        or a.is_unspecified
        or a.is_reserved
        or not a.is_global  # CT4-06: also CGNAT 100.64/10 (carrier gateways, Tailscale)
    ):
        raise Refused("non-public address")
    protected = _gateways() | _nameservers() | _console_ips(console_url)
    for p in protected:
        try:
            if ipaddress.ip_address(p.split("%")[0]) == a:
                raise Refused("console/gateway/DNS address")
        except ValueError:
            continue
    return str(a)


NFT_SETUP = """\
add table inet cybertron
add set inet cybertron block4 { type ipv4_addr; flags timeout; }
add set inet cybertron block6 { type ipv6_addr; flags timeout; }
add chain inet cybertron out { type filter hook output priority 0; policy accept; }
add chain inet cybertron in { type filter hook input priority 0; policy accept; }
flush chain inet cybertron out
flush chain inet cybertron in
add rule inet cybertron out ip daddr @block4 drop
add rule inet cybertron out ip6 daddr @block6 drop
add rule inet cybertron in ip saddr @block4 drop
add rule inet cybertron in ip6 saddr @block6 drop
"""


def _nft(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["nft", *args], input=stdin, capture_output=True, text=True, timeout=15, check=False
    )


def _set_for(ip: str) -> str:
    return "block6" if ":" in ip else "block4"


def block_ip(params: dict, console_url: str) -> str:
    ttl = params.get("ttl_s")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= MAX_TTL_S:
        raise Refused(f"ttl_s must be 1..{MAX_TTL_S}")
    ip = _checked_ip(params.get("ip"), console_url)
    if not IS_LINUX:
        P.block(ip, ttl)
        return f"blocked {ip} for {ttl}s"
    for cmd, stdin in (
        (["-f", "-"], NFT_SETUP),
        (["add", "element", "inet", "cybertron", _set_for(ip), f"{{ {ip} timeout {ttl}s }}"], None),
    ):
        r = _nft(cmd, stdin)
        if r.returncode:
            raise RuntimeError(f"nft failed: {r.stderr.strip()[:200]}")
    return f"blocked {ip} for {ttl}s"


def unblock_ip(params: dict, console_url: str) -> str:
    ip = _checked_ip(params.get("ip"), console_url)
    if not IS_LINUX:
        P.unblock(ip)
        return f"unblocked {ip}"
    r = _nft(["delete", "element", "inet", "cybertron", _set_for(ip), f"{{ {ip} }}"])
    if r.returncode and "No such file" not in r.stderr:
        raise RuntimeError(f"nft failed: {r.stderr.strip()[:200]}")
    return f"unblocked {ip}"


# ---------------------------------------------------------------- poller
class Responder:
    def __init__(
        self,
        console_url: str,
        api_key: str,
        *,
        enabled: bool = True,
        verify_tls: bool = True,
        session: requests.Session | None = None,
        interval_s: float = POLL_S,
    ) -> None:
        self.console_url = console_url.rstrip("/")
        self.api_key = api_key
        self.enabled = enabled
        self.verify_tls = verify_tls
        self.session = session or requests.Session()
        self.interval_s = interval_s
        self.disabled = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _req(self, method: str, path: str, **kw):
        return self.session.request(
            method,
            self.console_url + path,
            headers={"Authorization": f"Bearer {self.api_key}", "User-Agent": USER_AGENT},
            timeout=15,
            verify=self.verify_tls,
            **kw,
        )

    def execute(self, action: dict) -> tuple[str, str]:
        kind = action.get("kind")
        params = action.get("params")
        if not self.enabled:
            return "refused", "response actions disabled on this agent"
        if not isinstance(params, dict):
            return "refused", "malformed params"
        try:
            if kind == "kill_process":
                return "done", kill_process(params)
            if kind == "quarantine_file":
                return "done", quarantine_file(params)
            if kind == "restore_file":
                return "done", restore_file(params)
            if kind == "block_ip":
                return "done", block_ip(params, self.console_url)
            if kind == "unblock_ip":
                return "done", unblock_ip(params, self.console_url)
            return "refused", "unknown action kind"
        except Refused as exc:
            return "refused", str(exc)
        except Exception as exc:  # report, never crash the thread
            log.exception("action %s failed", kind)
            return "failed", f"{exc.__class__.__name__}: {exc}"[:300]

    def poll_once(self) -> int:
        """Fetch and run pending actions; returns how many were handled."""
        try:
            resp = self._req("GET", ACTIONS_PATH)
        except requests.RequestException as exc:
            log.debug("action poll failed: %s", exc.__class__.__name__)
            return 0
        if resp.status_code == 404:
            self.disabled = True
            log.info("console has no response endpoint (old console?); response disabled")
            return 0
        if resp.status_code != 200:
            return 0
        try:
            actions = resp.json().get("actions", [])
        except (ValueError, AttributeError):
            return 0
        n = 0
        for a in actions[:MAX_PER_POLL] if isinstance(actions, list) else []:
            aid = a.get("id") if isinstance(a, dict) else None
            aid = str(aid) if isinstance(aid, (int, str)) and not isinstance(aid, bool) else ""
            if not _ID.fullmatch(aid):
                continue  # cannot report on it
            status, detail = self.execute(a)
            log.info("action %s %s -> %s: %s", aid, a.get("kind"), status, detail)
            try:
                self._req(
                    "POST",
                    f"{ACTIONS_PATH}/{quote(aid, safe='')}/result",
                    json={"status": status, "detail": detail},
                )
            except requests.RequestException as exc:
                log.warning("could not report action %s: %s", aid, exc.__class__.__name__)
            n += 1
        return n

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="cybertron-respond", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.interval_s) and not self.disabled:
            try:
                if self.enabled:
                    P.expire_blocks()  # macOS/Windows: TTLs are enforced by the agent
                self.poll_once()
            except Exception:
                log.exception("unexpected responder error")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(5)
