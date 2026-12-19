"""Host telemetry pipeline: collectors -> own buffer -> own shipper (POST /api/v1/ingest/host)."""

from __future__ import annotations

import logging
import sys
import threading
from pathlib import Path

from cybertron_agent.buffer import FlowBuffer
from cybertron_agent.config import AgentConfig
from cybertron_agent.shipper import Shipper

log = logging.getLogger(__name__)

HOST_PATH = "/api/v1/ingest/host"
PROC_POLL_S, FILE_POLL_S = 5, 30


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
        self._execwatch = None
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
        from cybertron_agent.execwatch import ExecWatch, PidWatch
        from cybertron_agent.filewatch import FileWatch

        fw = FileWatch(self.emit)
        watch = ExecWatch if sys.platform.startswith("linux") else PidWatch
        self._execwatch = watch(self.procmon.observe_exec)
        self._execwatch.start()
        self._every(PROC_POLL_S, self.procmon.poll)
        self._every(FILE_POLL_S, fw.scan)
        fw_first = threading.Thread(target=fw.scan, daemon=True)  # silent baseline
        fw_first.start()

    def stop(self) -> None:
        self._stop.set()
        if self._execwatch:
            self._execwatch.stop()
        self.shipper.stop(final_flush=True, timeout=5)
        self.buffer.close()
