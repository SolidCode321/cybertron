"""Background shipper: drains the local buffer to the console's /api/v1/ingest/batch."""

from __future__ import annotations

import json
import logging
import random
import threading
import time
from collections.abc import Callable
from enum import Enum

import requests

from cybertron_agent import __version__
from cybertron_agent.buffer import FlowBuffer

log = logging.getLogger(__name__)

USER_AGENT = f"cybertron-agent/{__version__}"
INGEST_PATH = "/api/v1/ingest/batch"
MAX_BATCH = 2000  # console contract: 1..2000 flows per batch
REQUEST_TIMEOUT_S = 15
BACKOFF_MIN_S = 1.0
BACKOFF_MAX_S = 300.0
AUTH_BACKOFF_S = 300.0


class Outcome(str, Enum):
    OK = "ok"
    EMPTY = "empty"
    DROPPED = "dropped"  # 422: poison batch removed
    AUTH = "auth"  # 401/403: key rejected, keep data
    RETRY = "retry"  # 5xx/429/network: keep data, back off


def make_session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    return s


class Shipper:
    def __init__(
        self,
        buffer: FlowBuffer,
        console_url: str,
        api_key: str,
        *,
        batch_size: int = 500,
        flush_interval_s: float = 5,
        verify_tls: bool = True,
        path: str = INGEST_PATH,
        key: str = "flows",
        max_bytes: int | None = None,
        disable_on_404: bool = False,
        session: requests.Session | None = None,
        clock: Callable[[], float] = time.monotonic,
        rand: Callable[[], float] = random.random,
    ) -> None:
        self.buffer = buffer
        self.url = console_url.rstrip("/") + path
        self.api_key = api_key
        self.batch_size = max(1, min(batch_size, MAX_BATCH))
        self.flush_interval_s = flush_interval_s
        self.verify_tls = verify_tls
        self.key, self.max_bytes, self.disable_on_404 = key, max_bytes, disable_on_404
        self.disabled = False
        self.session = session or make_session()
        self.session.headers["User-Agent"] = USER_AGENT
        self._clock = clock
        self._rand = rand
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self.backoff_until = 0.0
        self._backoff_s = 0.0
        self.shipped_total = 0
        self.dropped_total = 0

    # ---- single-batch logic (unit-testable, no threads) ----
    def send_batch(self) -> Outcome:
        batch = self.buffer.peek(self.batch_size)
        if not batch:
            return Outcome.EMPTY
        if self.max_bytes:
            total = keep = 0
            for _, rec in batch:
                total += len(json.dumps(rec, separators=(",", ":"))) + 1
                if total > self.max_bytes and keep:
                    break
                keep += 1
            batch = batch[:keep]
        ids = [rid for rid, _ in batch]
        payload = {self.key: [rec for _, rec in batch]}
        try:
            resp = self.session.post(
                self.url,
                json=payload,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "User-Agent": USER_AGENT,
                },
                timeout=REQUEST_TIMEOUT_S,
                verify=self.verify_tls,
            )
        except requests.RequestException as exc:
            self._schedule_backoff(f"connection error: {exc.__class__.__name__}: {exc}")
            return Outcome.RETRY

        code = resp.status_code
        if 200 <= code < 300:
            self.buffer.delete(ids)
            self.shipped_total += len(ids)
            self._backoff_s = 0.0
            self.backoff_until = 0.0
            log.debug("shipped %d flow(s) (HTTP %d)", len(ids), code)
            return Outcome.OK
        if code == 404 and self.disable_on_404:
            self.disabled = True
            self.buffer.delete(ids)
            log.warning(
                "console has no %s endpoint (old console?); disabled, flows continue", self.url
            )
            return Outcome.DROPPED
        if code == 422:
            self.buffer.delete(ids)
            self.dropped_total += len(ids)
            log.error(
                "console rejected batch of %d flow(s) as invalid (422), dropping it: %s",
                len(ids),
                _short(resp),
            )
            return Outcome.DROPPED
        if code in (401, 403):
            self.backoff_until = self._clock() + AUTH_BACKOFF_S
            log.error(
                "agent key rejected (revoked?) - HTTP %d; keeping %d buffered flow(s), "
                "retrying in %ds",
                code,
                self.buffer.count(),
                int(AUTH_BACKOFF_S),
            )
            return Outcome.AUTH
        self._schedule_backoff(f"HTTP {code}: {_short(resp)}")
        return Outcome.RETRY

    def _schedule_backoff(self, reason: str) -> None:
        self._backoff_s = (
            BACKOFF_MIN_S if self._backoff_s <= 0 else min(self._backoff_s * 2, BACKOFF_MAX_S)
        )
        delay = min(self._backoff_s * (0.5 + self._rand()), BACKOFF_MAX_S)  # jitter 0.5x-1.5x
        self.backoff_until = self._clock() + delay
        log.warning("ingest failed (%s); retrying in %.1fs", reason, delay)

    def in_backoff(self) -> bool:
        return self._clock() < self.backoff_until

    def drain(self, max_batches: int | None = None) -> Outcome:
        """Send batches until the buffer is empty, a failure occurs, or max_batches reached."""
        outcome = Outcome.EMPTY
        n = 0
        while (
            not self.in_backoff() and not self.disabled and (max_batches is None or n < max_batches)
        ):
            outcome = self.send_batch()
            n += 1
            if outcome not in (Outcome.OK, Outcome.DROPPED):
                break
            if self._stop.is_set() and max_batches is None:
                break
        return outcome

    # ---- thread lifecycle ----
    def notify(self) -> None:
        """Called by the producer after buffering; wakes the shipper early on a full batch."""
        if self.buffer.count() >= self.batch_size:
            self._wake.set()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="cybertron-shipper", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set() and not self.disabled:
            timeout = self.flush_interval_s
            if self.in_backoff():
                timeout = max(0.05, self.backoff_until - self._clock())
            self._wake.wait(timeout)
            self._wake.clear()
            if self._stop.is_set():
                break
            if self.in_backoff():
                continue
            try:
                self.drain()
            except Exception:  # never let the shipper thread die
                log.exception("unexpected shipper error")
                self._schedule_backoff("internal error")

    def stop(self, final_flush: bool = True, timeout: float = 20) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)
        if final_flush and not self.in_backoff() and self.buffer.count():
            log.info("final flush of %d buffered flow(s)", self.buffer.count())
            try:
                self.drain(max_batches=5)
            except Exception:
                log.exception("final flush failed")
        remaining = self.buffer.count()
        if remaining:
            log.info("%d flow(s) remain buffered for the next run", remaining)


def _short(resp: requests.Response, limit: int = 200) -> str:
    try:
        text = resp.text or ""
    except Exception:
        text = ""
    return text[:limit].replace("\n", " ")
