"""Scoring worker: ``python -m app.worker``.

Consumes ``cybertron:flows`` as consumer group ``scorers``, stores each flow, runs the
detection engine (Tier 1 per flow, Tier 2/3 batch-vectorised per stream message), writes
alerts for malicious/suspicious verdicts (deduplicated by the engine's AlertAggregator) and
XACKs only after the database commit (at-least-once processing).

Rules are cached per user for 30 s in this process, so rule changes made through the API
(including promoted alerts) take effect in the worker within ~30 s.

A background thread runs the data-retention cleanup (app.retention) at start and then every
``CLEANUP_INTERVAL_S`` (default 1 h). Another one (re)trains the per-device anomaly baselines
(app.baseline) at start and then every ``BASELINE_INTERVAL_MIN`` (default 15 min); training
runs outside any database transaction, so scoring is never blocked by it.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import socket
import threading
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import redis
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.baseline import run_baseline_cycle
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.detection.baselines import BaselineCache
from app.detection.engine import DetectionEngine
from app.ingest.stream import get_redis
from app.models import Agent, Alert, Flow
from app.retention import run_cleanup

log = logging.getLogger("cybertron.worker")

SEVERITY = {"malicious": "high", "suspicious": "medium"}
READ_COUNT = 50
BLOCK_MS = 2000
RECLAIM_IDLE_MS = 60_000
RECLAIM_EVERY_S = 30.0


def _ms_to_dt(ms: Any) -> datetime:
    return datetime.fromtimestamp(int(ms) / 1000.0, tz=UTC)


def _flow_row(user_id: uuid.UUID, agent_id: uuid.UUID, rec: dict[str, Any]) -> Flow:
    return Flow(
        user_id=user_id,
        agent_id=agent_id,
        flow_start=_ms_to_dt(rec["flow_start_ms"]),
        flow_end=_ms_to_dt(rec["flow_end_ms"]),
        src_ip=rec["src_ip"],
        src_port=int(rec["src_port"]),
        dst_ip=rec["dst_ip"],
        dst_port=int(rec["dst_port"]),
        protocol=int(rec["protocol"]),
        ip_version=rec.get("ip_version"),
        src_mac=rec.get("src_mac"),
        packets=int(rec["bidirectional_packets"]),
        bytes=int(rec["bidirectional_bytes"]),
        src2dst_packets=rec.get("src2dst_packets"),
        src2dst_bytes=rec.get("src2dst_bytes"),
        dst2src_packets=rec.get("dst2src_packets"),
        dst2src_bytes=rec.get("dst2src_bytes"),
        duration_ms=rec.get("duration_ms"),
        application=rec.get("application_name"),
        server_name=rec.get("requested_server_name"),
        features=rec.get("features"),
    )


def process_message(session: Session, engine: DetectionEngine, fields: dict[str, Any]) -> dict:
    """Store and score one stream message. Pure w.r.t. Redis, so it is unit-testable.

    Returns ``{"flows": n, "alerts": m}``. Malformed messages are logged and skipped (the
    caller still acks them); database errors propagate so the message is retried.
    """
    try:
        user_id = uuid.UUID(str(fields["user_id"]))
        agent_id = uuid.UUID(str(fields["agent_id"]))
        records = json.loads(fields["flows"])
        if not isinstance(records, list):
            raise ValueError("flows is not a list")
    except (KeyError, ValueError, TypeError) as exc:
        log.warning("dropping malformed stream message: %s", exc)
        return {"flows": 0, "alerts": 0}

    agent_ok = session.scalar(
        select(Agent.id).where(Agent.id == agent_id, Agent.user_id == user_id)
    )
    if agent_ok is None:
        log.warning("dropping message for unknown agent %s / user %s", agent_id, user_id)
        return {"flows": 0, "alerts": 0}

    rows: list[tuple[Flow, dict[str, Any]]] = []
    for rec in records:
        try:
            rows.append((_flow_row(user_id, agent_id, rec), rec))
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            log.warning("skipping malformed flow record: %s", exc)

    # Tier 1 per flow, then one vectorised Tier 2/3 call for the whole message.
    verdicts = engine.score_batch(session, user_id, agent_id, [rec for _, rec in rows])
    n_flows = n_alerts = 0
    for (flow, _rec), verdict in zip(rows, verdicts, strict=True):
        flow.verdict = verdict.verdict
        flow.confidence = verdict.confidence
        flow.reason = verdict.reason
        flow.tier = verdict.tier
        session.add(flow)
        n_flows += 1
        if verdict.verdict in SEVERITY and verdict.alert:
            session.flush()  # assign flow.id
            session.add(
                Alert(
                    user_id=user_id,
                    agent_id=agent_id,
                    flow_id=flow.id,
                    # Anomaly-only detections are weak signals: low severity.
                    severity="low" if verdict.tier == "anomaly" else SEVERITY[verdict.verdict],
                    verdict=verdict.verdict,
                    confidence=verdict.confidence,
                    tier=verdict.tier or "rules",
                    kind=verdict.kind,
                    reason=verdict.reason[:512],
                    src_ip=flow.src_ip,
                    dst_ip=flow.dst_ip,
                    dst_port=flow.dst_port,
                    status="open",
                )
            )
            n_alerts += 1
    session.commit()
    return {"flows": n_flows, "alerts": n_alerts}


class Worker:
    def __init__(self, client: redis.Redis, engine: DetectionEngine, consumer: str) -> None:
        settings = get_settings()
        self.client = client
        self.engine = engine
        self.stream = settings.flow_stream
        self.group = settings.consumer_group
        self.consumer = consumer
        self.sessions = get_sessionmaker()
        self.stopping = False

    def ensure_group(self) -> None:
        try:
            self.client.xgroup_create(self.stream, self.group, id="0", mkstream=True)
            log.info("created consumer group %s on %s", self.group, self.stream)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def handle(self, entries: list[tuple[str, dict]]) -> None:
        for entry_id, fields in entries:
            if fields is None:  # entry trimmed by MAXLEN while pending
                self.client.xack(self.stream, self.group, entry_id)
                continue
            with self.sessions() as session:
                try:
                    result = process_message(session, self.engine, fields)
                except Exception:
                    session.rollback()
                    raise
            self.client.xack(self.stream, self.group, entry_id)
            if result["flows"]:
                log.info(
                    "entry %s: %d flows, %d alerts", entry_id, result["flows"], result["alerts"]
                )

    def reclaim(self) -> None:
        """Take over entries left pending by dead consumers (e.g. a recreated container)."""
        start = "0-0"
        while not self.stopping:
            resp = self.client.xautoclaim(
                self.stream,
                self.group,
                self.consumer,
                RECLAIM_IDLE_MS,
                start_id=start,
                count=READ_COUNT,
            )
            start, entries = resp[0], resp[1]
            if entries:
                log.info("reclaimed %d stale pending entries", len(entries))
                self.handle(entries)
            if start in ("0-0", b"0-0") or not entries:
                break

    def run(self) -> None:
        self.ensure_group()
        read_id = "0"  # first drain our own pending entries, then switch to new ones
        last_reclaim = 0.0
        while not self.stopping:
            try:
                if time.monotonic() - last_reclaim > RECLAIM_EVERY_S:
                    self.reclaim()
                    last_reclaim = time.monotonic()
                resp = self.client.xreadgroup(
                    self.group,
                    self.consumer,
                    {self.stream: read_id},
                    count=READ_COUNT,
                    block=None if read_id == "0" else BLOCK_MS,
                )
                entries = resp[0][1] if resp else []
                if read_id == "0" and not entries:
                    read_id = ">"
                    continue
                self.handle(entries)
            except redis.ResponseError as exc:
                if "NOGROUP" in str(exc):
                    self.ensure_group()
                    continue
                log.exception("redis error; retrying")
                time.sleep(2)
            except Exception:
                log.exception("processing failed; will retry pending entries")
                read_id = "0"
                time.sleep(2)
        log.info("worker stopped")


def cleanup_loop(stop: threading.Event, interval_s: float) -> None:
    """Run the retention cleanup now and then every ``interval_s`` until ``stop`` is set."""
    sessions = get_sessionmaker()
    while not stop.is_set():
        started = time.monotonic()
        try:
            with sessions() as session:
                counts = run_cleanup(session)
            log.info(
                "retention cleanup deleted %s in %.1fs",
                ", ".join(f"{n} {table}" for table, n in counts.items()),
                time.monotonic() - started,
            )
        except Exception:
            log.exception("retention cleanup failed; will retry next interval")
        stop.wait(interval_s)


def baseline_loop(stop: threading.Event, interval_s: float) -> None:
    """(Re)train due device baselines now and then every ``interval_s`` until ``stop``."""
    sessions = get_sessionmaker()
    while not stop.is_set():
        started = time.monotonic()
        try:
            results = run_baseline_cycle(sessions)
            log.info(
                "baseline cycle: %d device baseline(s) trained in %.1fs",
                len(results),
                time.monotonic() - started,
            )
        except Exception:
            log.exception("baseline cycle failed; will retry next interval")
        stop.wait(interval_s)


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = get_settings()
    consumer = os.environ.get("WORKER_CONSUMER") or f"{socket.gethostname()}-{os.getpid()}"
    engine = DetectionEngine(
        model_dir=settings.model_dir,
        baselines=BaselineCache(ttl=float(settings.baseline_cache_ttl_s)),
    )
    if not engine.models.loaded:
        log.warning("no ML models loaded from %s: running rules-only", settings.model_dir)
    worker = Worker(get_redis(), engine, consumer)

    def _stop(signum, _frame) -> None:
        log.info("signal %s received, finishing current batch", signum)
        worker.stopping = True

    stop_cleanup = threading.Event()
    threading.Thread(
        target=cleanup_loop,
        args=(stop_cleanup, float(settings.cleanup_interval_s)),
        name="retention",
        daemon=True,
    ).start()
    threading.Thread(
        target=baseline_loop,
        args=(stop_cleanup, float(settings.baseline_interval_min) * 60.0),
        name="baselines",
        daemon=True,
    ).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log.info(
        "worker %s consuming %s as group %s",
        consumer,
        settings.flow_stream,
        settings.consumer_group,
    )
    while not worker.stopping:
        try:
            worker.run()
        except redis.ConnectionError:
            log.warning("redis unavailable; retrying in 3s")
            time.sleep(3)
    stop_cleanup.set()


if __name__ == "__main__":
    main()
