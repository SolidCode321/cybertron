"""Host telemetry pipeline: collectors -> own buffer -> own shipper (POST /api/v1/ingest/host)."""

from __future__ import annotations

import logging
import os
import sys
import threading
from pathlib import Path

from cybertron_agent.buffer import FlowBuffer
from cybertron_agent.config import AgentConfig
from cybertron_agent.heartbeat import CAPTURE
from cybertron_agent.shipper import Shipper

log = logging.getLogger(__name__)

HOST_PATH = "/api/v1/ingest/host"
PROC_POLL_S, FILE_POLL_S, REG_POLL_S = 5, 30, 10
ESLOGGER_RETRY_S = 300
PID_POLL_S = {"darwin": 0.1, "win32": 0.25}  # fallback pid poller interval


class HostPipeline:
    def __init__(self, cfg: AgentConfig, session=None, synthetic: bool = False, seed=None):
        p = Path(cfg.buffer_path)
        self.buffer = FlowBuffer(str(p.with_name(p.stem + "-host.db")), max_rows=50_000)
        self.shipper = Shipper(
            self.buffer,
            cfg.console_url,
            cfg.api_key,
            batch_size=min(cfg.batch_size, 1000),
            flush_interval_s=cfg.flush_interval_s,
            verify_tls=cfg.verify_tls,
            path=HOST_PATH,
            key="events",
            max_bytes=1_000_000,
            disable_on_404=True,
            session=session,
        )
        self.synthetic, self.seed = synthetic, seed
        self._stop = threading.Event()
        self._watches: list = []
        from cybertron_agent.procmon import ProcMon, SockTable

        self.socks = SockTable()
        self.procmon = ProcMon(self.emit, self.socks)

    def emit(self, events: list[dict]) -> None:
        if self.shipper.disabled or not events:
            return
        self.buffer.put_many(events)
        self.shipper.notify()

    def annotate(self, rec: dict) -> None:
        try:
            self.socks.annotate(rec)
        except Exception:  # attribution must never disturb capture
            log.debug("flow attribution failed", exc_info=True)

    def _every(self, interval: float, fn) -> None:
        def run():
            while not self._stop.wait(interval):
                try:
                    fn()
                except Exception:
                    log.exception("host collector error")

        threading.Thread(target=run, name="cybertron-host", daemon=True).start()

    def start(self) -> None:
        self.shipper.start()
        if self.synthetic:
            from cybertron_agent.synthetic import host_events

            self._every(10, lambda: self.emit(host_events(self.seed)))
            return
        from cybertron_agent.execwatch import ExecWatch
        from cybertron_agent.filewatch import FileWatch

        fw = FileWatch(self.emit)
        self._watches = []
        if sys.platform.startswith("linux"):
            self._watches.append(ExecWatch(self.procmon.observe_exec))
            CAPTURE["exec"] = "kernel" if self._watches[0].start() else "polling"
        else:
            # OS event feed first (sees every exec, even 10 ms ones); the pid poller runs until
            # the feed proves itself, and for good if the feed is unavailable.
            poll = self._poller()
            self._watches.append(poll)
            # Test knob: eslogger mutes the session that started it, which is pytest's in CI.
            only_poll = os.environ.get("CYBERTRON_EXEC_FEED") == "poll"
            if sys.platform == "win32":
                from cybertron_agent.regwatch import RegWatch
                from cybertron_agent.winevents import ProcessAuditWatch

                feed = ProcessAuditWatch(
                    self.procmon.observe_record, on_working=lambda: self._feed_ok(poll, "audit_log")
                )
                self._every(REG_POLL_S, RegWatch(self.emit).scan)
            else:
                feed = self._eslogger(poll)
            CAPTURE["exec"] = "polling"
            if sys.platform == "darwin":
                CAPTURE["fix_path"] = os.path.realpath(sys.executable)[:512]
            if not only_poll and feed.start():
                self._watches.append(feed)
            elif sys.platform == "darwin" and not only_poll:
                # Full Disk Access may be granted later: try again every few minutes.
                self._every(ESLOGGER_RETRY_S, lambda: self._retry_eslogger(poll))
        self._every(PROC_POLL_S, self.procmon.poll)
        self._every(FILE_POLL_S, fw.scan)
        fw_first = threading.Thread(target=fw.scan, daemon=True)  # silent baseline
        fw_first.start()

    def _feed_ok(self, poll, name: str) -> None:
        poll.stop()
        CAPTURE["exec"] = name
        CAPTURE.pop("fix_path", None)

    def _eslogger(self, poll):
        from cybertron_agent.execwatch import EsloggerWatch

        def lost():
            CAPTURE["exec"] = "polling"
            self._watches.append(self._poller())

        return EsloggerWatch(
            self.procmon.observe_record, on_working=lambda: self._feed_ok(poll, "eslogger"),
            on_lost=lost,
        )  # fmt: skip

    def _retry_eslogger(self, poll) -> None:
        """Runs on its own timer thread (one call at a time)."""
        alive = [w for w in self._watches if getattr(w, "_proc", None) and w._proc.poll() is None]
        if CAPTURE.get("exec") != "polling" or alive:
            return
        feed = self._eslogger(poll)
        if feed.start():
            self._watches.append(feed)

    def _poller(self):
        from cybertron_agent.execwatch import PidWatch

        poll = PidWatch(self.procmon.observe_exec, PID_POLL_S.get(sys.platform, 0.25))
        poll.start()
        return poll

    def stop(self) -> None:
        self._stop.set()
        for w in self._watches:
            w.stop()
        self.shipper.stop(final_flush=True, timeout=5)
        self.buffer.close()
