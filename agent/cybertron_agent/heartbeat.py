"""Periodic heartbeat: tells the console this agent's hostname/os/version and local IPs."""

from __future__ import annotations

import logging
import platform
import socket
import threading
import time
from collections.abc import Callable

import requests

from cybertron_agent import __version__
from cybertron_agent.netinfo import local_ips
from cybertron_agent.shipper import USER_AGENT, make_session

log = logging.getLogger(__name__)

HEARTBEAT_PATH = "/api/v1/agents/heartbeat"
HEARTBEAT_INTERVAL_S = 60.0  # the console calls a device offline after 3 missed beats (ONLINE_WINDOW)
HEARTBEAT_TIMEOUT_S = 10

# What this agent can see, set by the capture code ("flows": packets | conntable |
# conntable+firewall_log; "exec": kernel | audit_log | eslogger | polling; on macOS while
# polling, "fix_path": the program to give Full Disk Access). The dashboard turns a reduced
# value into a fix-it hint. A change is reported within CHANGE_CHECK_S.
CAPTURE: dict[str, str] = {}
CHANGE_CHECK_S = 30.0


def heartbeat_payload(ips_provider: Callable[[], list[str]] | None = None) -> dict:
    return {
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "agent_version": __version__,
        "ips": (ips_provider or local_ips)(),
        **({"capture": dict(CAPTURE)} if CAPTURE else {}),
    }


def send_heartbeat(
    session: requests.Session,
    console_url: str,
    api_key: str,
    *,
    verify_tls: bool = True,
    ips_provider: Callable[[], list[str]] | None = None,
) -> bool:
    """POST one heartbeat. Never raises; returns True on 2xx."""
    url = console_url.rstrip("/") + HEARTBEAT_PATH
    try:
        payload = heartbeat_payload(ips_provider)
        resp = session.post(
            url,
            json=payload,
            headers={"Authorization": f"Bearer {api_key}", "User-Agent": USER_AGENT},
            timeout=HEARTBEAT_TIMEOUT_S,
            verify=verify_tls,
        )
    except requests.RequestException as exc:
        log.warning("heartbeat failed: %s: %s", exc.__class__.__name__, exc)
        return False
    except Exception as exc:  # never let a heartbeat break the agent
        log.warning("heartbeat failed: %s", exc)
        return False
    code = resp.status_code
    if 200 <= code < 300:
        log.debug("heartbeat ok (ips=%s)", payload["ips"])
        return True
    if code == 404:
        log.debug("console has no heartbeat endpoint (older console); ignoring")
    elif code in (401, 403):
        log.warning("heartbeat: agent key rejected (HTTP %d)", code)
    else:
        log.warning("heartbeat failed: HTTP %d", code)
    return False


class Heartbeat:
    """Daemon thread sending a heartbeat at start and then every `interval_s` seconds."""

    def __init__(
        self,
        console_url: str,
        api_key: str,
        *,
        verify_tls: bool = True,
        session: requests.Session | None = None,
        interval_s: float = HEARTBEAT_INTERVAL_S,
        clock: Callable[[], float] = time.monotonic,
        ips_provider: Callable[[], list[str]] | None = None,
    ) -> None:
        self.console_url = console_url
        self.api_key = api_key
        self.verify_tls = verify_tls
        self.session = session or make_session()
        self.interval_s = interval_s
        self._clock = clock
        self._ips_provider = ips_provider
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.next_at = 0.0  # first tick sends immediately
        self.sent_total = 0
        self._sent_capture: dict | None = None

    def tick(self) -> bool:
        """Send a heartbeat if one is due. Returns True if a request was attempted."""
        now = self._clock()
        if now < self.next_at and (self._sent_capture == CAPTURE or self._sent_capture is None):
            return False
        self.next_at = now + self.interval_s
        self._sent_capture = dict(CAPTURE)
        send_heartbeat(
            self.session,
            self.console_url,
            self.api_key,
            verify_tls=self.verify_tls,
            ips_provider=self._ips_provider,
        )
        self.sent_total += 1
        return True

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="cybertron-heartbeat", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # pragma: no cover - send_heartbeat never raises
                log.exception("unexpected heartbeat error")
            self._stop.wait(min(CHANGE_CHECK_S, max(0.05, self.next_at - self._clock())))

    def stop(self, timeout: float = 5) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
