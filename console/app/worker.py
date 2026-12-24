"""Scoring worker: ``python -m app.worker``.

Consumes ``cybertron:flows`` as consumer group ``scorers``, stores each flow, runs the
detection engine (Tier 1 per flow, Tier 2/3 batch-vectorised per stream message), writes
alerts for malicious/suspicious verdicts (aggregated by the engine's AlertAggregator: repeats
update the existing alert's occurrences / last_seen_at) and
XACKs (and XDELs, CT3-03) only after the database commit (at-least-once processing).

Poison-pill resilience (docs/security/round-1.md CT-01): every flow record is re-validated
against the ingest schema (``FlowRecord``) and bad records are skipped and counted, never
allowed to fail the whole message. If a message still fails (an unforeseen bug, a database
``DataError``, ...) it is rolled back and retried a bounded number of times
(``FLOW_MAX_DELIVERIES``, counted in memory and via the stream's XPENDING delivery count, so
restarts count too); after that it is moved to the dead-letter stream
``cybertron:flows:dead`` (original payload + error, user_id, agent_id) and XACKed, so one
message can never stop the worker. Database *outages* (the DB does not answer ``SELECT 1``)
are not counted: the batch stays pending and is retried until the database is back.

Rules are cached per user for 30 s in this process, so rule changes made through the API
(including promoted alerts) take effect in the worker within ~30 s.

A background thread runs the data-retention cleanup (app.retention) at start and then every
``CLEANUP_INTERVAL_S`` (default 1 h). Another one (re)trains the per-device anomaly baselines
(app.baseline) at start and then every ``BASELINE_INTERVAL_MIN`` (default 15 min); training
runs outside any database transaction, so scoring is never blocked by it. A third one
(app.notifier) sends alert emails, webhooks and digests for the new serious alerts this loop
queues on ``notify:alerts``; the loop also writes ``worker:heartbeat`` for ``GET /status``.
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
from datetime import UTC, datetime, timedelta
from typing import Any

import redis
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, DisconnectionError, OperationalError
from sqlalchemy.orm import Session

from app.analyst import pipeline as analyst
from app.analyst.intel import intel_loop
from app.baseline import run_baseline_cycle
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.detection.baselines import BaselineCache
from app.detection.engine import DetectionEngine
from app.detection.host import HostDetector
from app.host_schemas import HostEvent as HostEventIn
from app.ingest.stream import get_redis
from app.models import Agent, Alert, Flow, HostEvent
from app.models.base import as_utc
from app.notifier import enqueue_alerts, heartbeat, is_serious, notifier_loop
from app.retention import run_cleanup, trim_dead_letters
from app.schemas import FlowRecord

log = logging.getLogger("cybertron.worker")

SEVERITY = {"malicious": "high", "suspicious": "medium"}
READ_COUNT = 50
BLOCK_MS = 2000
RECLAIM_IDLE_MS = 60_000
RECLAIM_EVERY_S = 30.0
DEAD_LETTER_MAXLEN = 10_000
MAX_TRACKED_FAILURES = 10_000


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
        process=rec.get("process"),
    )


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


def _count_occurrence(alert: Alert, verdict: Any, severity: str, now: datetime) -> None:
    """One more occurrence of ``alert``: count it, keep the highest severity seen.

    The reason is never appended to; when the activity escalates (higher severity) the
    stronger verdict's reason, verdict and confidence replace the old ones.
    """
    alert.occurrences = (alert.occurrences or 1) + 1
    alert.last_seen_at = now
    if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(alert.severity, 0):
        alert.severity = severity
        alert.verdict = verdict.verdict
        alert.confidence = verdict.confidence
        alert.reason = verdict.reason[:512]
    elif verdict.confidence > alert.confidence and verdict.verdict == alert.verdict:
        alert.confidence = verdict.confidence


def process_message(
    session: Session,
    engine: DetectionEngine,
    fields: dict[str, Any],
    notify: list[str] | None = None,
) -> dict:
    """Store and score one stream message. Pure w.r.t. Redis, so it is unit-testable.

    ``alerts`` counts *new* alert rows; repeats of an already-raised alert only update its
    ``occurrences`` / ``last_seen_at`` (aggregation v2).

    The ids of new *serious* alerts are appended to ``notify`` (sent to the notifier after the
    commit by the caller).

    Returns ``{"flows": n, "alerts": m}`` (plus ``"skipped": k`` when k > 0 records were
    invalid and dropped). Malformed messages are logged and skipped (the caller still acks
    them); other errors propagate so the caller can retry / dead-letter the message.
    """
    try:
        user_id = uuid.UUID(str(fields["user_id"]))
        agent_id = uuid.UUID(str(fields["agent_id"]))
        records = json.loads(fields["flows"])
        if not isinstance(records, list):
            raise ValueError("flows is not a list")
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        log.warning("dropping malformed stream message: %s", exc)
        return {"flows": 0, "alerts": 0}

    agent_ok = session.scalar(
        select(Agent.id).where(Agent.id == agent_id, Agent.user_id == user_id)
    )
    if agent_ok is None:
        log.warning("dropping message for unknown agent %s / user %s", agent_id, user_id)
        return {"flows": 0, "alerts": 0}

    rows: list[tuple[Flow, dict[str, Any]]] = []
    skipped = 0
    for raw in records:
        # Re-validate against the ingest schema: the stream may hold entries written by an
        # older API, or by anything else that can XADD. Bad records are skipped, not fatal.
        try:
            rec = FlowRecord.model_validate(raw).model_dump(exclude_none=True)
            rows.append((_flow_row(user_id, agent_id, rec), rec))
        except Exception as exc:  # noqa: BLE001 - one bad flow must not fail the message
            skipped += 1
            log.warning("skipping invalid flow record: %s", str(exc).splitlines()[0][:300])
    if skipped:
        log.warning(
            "agent %s / user %s: skipped %d of %d invalid flow record(s)",
            agent_id,
            user_id,
            skipped,
            len(records),
        )

    # Tier 1 per flow, then one vectorised Tier 2/3 call for the whole message.
    verdicts = engine.score_batch(session, user_id, agent_id, [rec for _, rec in rows])
    n_flows = n_alerts = 0
    new_ids: list[uuid.UUID] = []
    now = datetime.now(UTC)
    for (flow, _rec), verdict in zip(rows, verdicts, strict=True):
        flow.verdict = verdict.verdict
        flow.confidence = verdict.confidence
        flow.reason = verdict.reason
        flow.tier = verdict.tier
        flow.allowed_by_rule = verdict.allowed
        session.add(flow)
        n_flows += 1
        if verdict.verdict not in SEVERITY or not (verdict.alert or verdict.repeat):
            continue
        # Anomaly-only detections are weak signals: low severity.
        severity = "low" if verdict.tier == "anomaly" else SEVERITY[verdict.verdict]
        if verdict.repeat:
            # Aggregation v2 (DG-2): a further occurrence updates the alert already raised.
            alert_id = engine.aggregator.alert_id(verdict.alert_key)
            existing = session.get(Alert, alert_id) if alert_id is not None else None
            if existing is not None and existing.user_id == user_id:
                _count_occurrence(existing, verdict, severity, now)
                continue
            # The alert row is gone (deleted, or its transaction was rolled back and retried):
            # fall through and raise a fresh alert for this occurrence.
        session.flush()  # assign flow.id
        proc = (_rec.get("process") or {}).get("name")
        reason = f"{verdict.reason} (program: {proc})" if proc else verdict.reason
        alert = Alert(
            user_id=user_id,
            agent_id=agent_id,
            flow_id=flow.id,
            severity=severity,
            verdict=verdict.verdict,
            confidence=verdict.confidence,
            tier=verdict.tier or "rules",
            kind=verdict.kind,
            reason=reason[:512],
            src_ip=flow.src_ip,
            dst_ip=flow.dst_ip,
            dst_port=flow.dst_port,
            status="open",
            occurrences=1,
            last_seen_at=now,
        )
        session.add(alert)
        session.flush()  # assign alert.id
        engine.aggregator.bind(verdict.alert_key, alert.id)
        new_ids.append(alert.id)
        n_alerts += 1
        if notify is not None and is_serious(alert):
            notify.append(str(alert.id))
    session.commit()
    if new_ids:
        analyst.after_alerts(session, new_ids, notify)
    out = {"flows": n_flows, "alerts": n_alerts}
    if skipped:
        out["skipped"] = skipped
    return out


def _context(e: dict[str, Any]) -> dict[str, Any]:
    """Event fields the analyst needs on the alert (process id, remote IPs, file writer)."""
    ctx = {
        k: e[k]
        for k in ("pid", "ppid", "start_ms", "by_pid", "user", "exe", "name")
        if e.get(k) is not None
    }
    remote = [c.get("raddr") for c in e.get("connections") or [] if c.get("raddr")]
    return {**ctx, **({"remote_ips": remote[:10]} if remote else {})}


def process_host_message(
    session: Session,
    detector: HostDetector,
    fields: dict[str, Any],
    notify: list[str] | None = None,
) -> dict:
    """Store and score one ``ct:host`` message; repeats update the alert already raised."""
    try:
        user_id = uuid.UUID(str(fields["user_id"]))
        agent_id = uuid.UUID(str(fields["agent_id"]))
        records = json.loads(fields["events"])
        if not isinstance(records, list):
            raise ValueError("events is not a list")
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        log.warning("dropping malformed host message: %s", exc)
        return {"events": 0, "alerts": 0}
    agent_ok = session.scalar(
        select(Agent.id).where(
            Agent.id == agent_id, Agent.user_id == user_id, Agent.revoked_at.is_(None)
        )
    )
    if agent_ok is None:
        log.warning("dropping host message for unknown/removed agent %s", agent_id)
        return {"events": 0, "alerts": 0}

    events: list[dict[str, Any]] = []
    for raw in records:
        try:
            events.append(HostEventIn.model_validate(raw).model_dump(exclude_none=True))
        except Exception as exc:  # noqa: BLE001 - one bad event must not fail the message
            log.warning("skipping invalid host event: %s", str(exc).splitlines()[0][:300])
    now = datetime.now(UTC)
    verdicts = detector.score_batch(session, user_id, agent_id, events, now)
    recent = {
        (a.detail or {}).get("key"): a
        for a in session.scalars(
            select(Alert).where(
                Alert.agent_id == agent_id,
                Alert.user_id == user_id,
                Alert.tier.like("host\\_%", escape="\\"),
                func.coalesce(Alert.last_seen_at, Alert.created_at) >= now - timedelta(days=1),
            )
        )
    }
    n_alerts = 0
    new_ids: list[uuid.UUID] = []
    for e, v in zip(events, verdicts, strict=True):
        ev = e.copy()
        session.add(
            HostEvent(
                user_id=user_id,
                agent_id=agent_id,
                ts=_ms_to_dt(ev.pop("ts_ms")),
                kind=ev.pop("kind"),
                data=ev,
                verdict=v.verdict if v else "unknown",
                tier=v.tier if v else None,
                score=v.score if v else None,
            )
        )
        if v is None:
            continue
        old = recent.get(v.key)
        last = old and as_utc(old.last_seen_at or old.created_at)
        if old is not None and (now - last).total_seconds() <= v.window_s:
            _count_occurrence(old, v, v.severity, now)
            continue
        alert = Alert(
            user_id=user_id,
            agent_id=agent_id,
            severity=v.severity,
            verdict=v.verdict,
            confidence=v.confidence,
            tier=v.tier,
            kind=v.kind,
            reason=v.reason[:512],
            status="open",
            occurrences=1,
            last_seen_at=now,
            detail={**v.detail, "key": v.key, **_context(e)},
        )
        session.add(alert)
        session.flush()
        recent[v.key] = alert
        new_ids.append(alert.id)
        n_alerts += 1
        if notify is not None and is_serious(alert):
            notify.append(str(alert.id))
    session.commit()
    if new_ids:
        analyst.after_alerts(session, new_ids, notify)
    return {"flows": 0, "events": len(events), "alerts": n_alerts}


class Worker:
    def __init__(
        self,
        client: redis.Redis,
        engine: Any,
        consumer: str,
        *,
        host: bool = False,
    ) -> None:
        settings = get_settings()
        self.client = client
        self.engine = engine
        self.processor = process_host_message if host else process_message
        self.stream = settings.host_stream if host else settings.flow_stream
        self.dead_stream = (
            settings.host_dead_letter_stream if host else settings.flow_dead_letter_stream
        )
        self.max_deliveries = max(1, settings.flow_max_deliveries)
        self.group = settings.consumer_group
        self.consumer = consumer
        self.sessions = get_sessionmaker()
        self.stopping = False
        self.read_id = "0"  # first drain our own pending entries, then switch to new ones
        self.last_reclaim = 0.0
        self.retry_sleep_s = 2.0
        self.block_ms = BLOCK_MS
        self.failures: dict[str, int] = {}  # entry id -> failed attempts in this process

    def ensure_group(self) -> None:
        try:
            self.client.xgroup_create(self.stream, self.group, id="0", mkstream=True)
            log.info("created consumer group %s on %s", self.group, self.stream)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def trim_processed(self) -> int:
        """Drop entries the group has already processed (CT3-03), e.g. ones acked by a worker
        version that did not XDEL yet. Keeps everything from the oldest pending entry on, or
        everything after the last delivered id when nothing is pending. Returns the count."""
        try:
            group = next(
                (g for g in self.client.xinfo_groups(self.stream) if g["name"] == self.group),
                None,
            )
            if group is None:
                return 0
            pending = self.client.xpending(self.stream, self.group)
            if pending["pending"]:
                minid = str(pending["min"])
            else:
                last = str(group["last-delivered-id"])
                ms, _, seq = last.partition("-")
                if last in ("0-0", "0"):
                    return 0
                minid = f"{ms}-{int(seq or 0) + 1}"
            removed = int(self.client.xtrim(self.stream, minid=minid, approximate=False))
        except redis.RedisError as exc:
            log.warning("could not trim processed stream entries: %s", exc)
            return 0
        if removed:
            log.info("trimmed %d already-processed entries from %s", removed, self.stream)
        return removed

    # ------------------------------------------------------------ poison handling
    def _db_alive(self) -> bool:
        try:
            with self.sessions() as session:
                session.execute(text("SELECT 1"))
            return True
        except Exception:  # noqa: BLE001
            return False

    def _attempts(self, entry_id: str) -> int:
        """Failed attempts so far: max(in-memory count, Redis delivery count)."""
        n = self.failures.get(entry_id, 0)
        try:
            info = self.client.xpending_range(
                self.stream, self.group, min=entry_id, max=entry_id, count=1
            )
            if info:
                n = max(n, int(info[0]["times_delivered"]))
        except Exception as exc:  # noqa: BLE001 - best effort, the in-memory count still bounds it
            log.debug("xpending lookup for %s failed: %s", entry_id, exc)
        return n

    def _done(self, entry_id: str) -> None:
        """XACK + XDEL a finished entry (CT3-03): the stream then holds only the unprocessed
        backlog, so Redis memory stays small in normal operation and ``--maxmemory`` is only
        reached by a real backlog (ingest then answers 503 and agents retry)."""
        pipe = self.client.pipeline(transaction=False)
        pipe.xack(self.stream, self.group, entry_id)
        pipe.xdel(self.stream, entry_id)
        pipe.execute()

    def dead_letter(self, entry_id: str, fields: dict, exc: BaseException, attempts: int) -> None:
        user_id, agent_id = str(fields.get("user_id", "")), str(fields.get("agent_id", ""))
        error = f"{type(exc).__name__}: {exc}"[:2000]
        log.error(
            "dead-lettering stream entry %s (user %s, agent %s) after %d attempt(s) to %s: %s",
            entry_id,
            user_id,
            agent_id,
            attempts,
            self.dead_stream,
            error,
        )
        self.client.xadd(
            self.dead_stream,
            {
                "entry_id": str(entry_id),
                "user_id": user_id,
                "agent_id": agent_id,
                "error": error,
                "attempts": str(attempts),
                "failed_at": datetime.now(UTC).isoformat(),
                "flows": str(fields.get("flows") or fields.get("events") or "")[:5_000_000],
            },
            maxlen=DEAD_LETTER_MAXLEN,
            approximate=True,
        )
        self._done(entry_id)
        self.failures.pop(entry_id, None)

    def handle(self, entries: list[tuple[str, dict]]) -> bool:
        """Process stream entries. Returns True if some stay pending for a retry.

        A failing entry never blocks the ones after it: it is retried up to
        ``max_deliveries`` times, then dead-lettered and acked.
        """
        retry = False
        for entry_id, fields in entries:
            if fields is None:  # entry trimmed by MAXLEN while pending
                self._done(entry_id)
                self.failures.pop(entry_id, None)
                continue
            try:
                notify: list[str] = []
                with self.sessions() as session:
                    try:
                        result = self.processor(session, self.engine, fields, notify)
                    except Exception:
                        session.rollback()
                        raise
            except (OperationalError, DisconnectionError, DBAPIError) as exc:
                if isinstance(exc, DBAPIError) and exc.connection_invalidated:
                    raise  # connection lost: outage, keep everything pending
                if not self._db_alive():
                    raise  # database outage, not a poison message: retry the whole batch
                retry |= self._failed(entry_id, fields, exc)
                continue
            except Exception as exc:  # noqa: BLE001 - poison message or bug: bounded retries
                retry |= self._failed(entry_id, fields, exc)
                continue
            self._done(entry_id)
            self.failures.pop(entry_id, None)
            enqueue_alerts(self.client, notify)
            if result["flows"] or result.get("events") or result.get("skipped"):
                log.info(
                    "entry %s: %d flows, %d alerts, %d skipped",
                    entry_id,
                    result["flows"],
                    result["alerts"],
                    result.get("skipped", 0),
                )
        return retry

    def _failed(self, entry_id: str, fields: dict, exc: BaseException) -> bool:
        """Record one failed attempt; dead-letter at the limit. True = retry later."""
        if len(self.failures) > MAX_TRACKED_FAILURES:
            self.failures.clear()
        self.failures[entry_id] = self.failures.get(entry_id, 0) + 1
        attempts = self._attempts(entry_id)
        if attempts >= self.max_deliveries:
            self.dead_letter(entry_id, fields, exc, attempts)
            return False
        log.warning(
            "stream entry %s failed (attempt %d/%d), will retry: %s: %s",
            entry_id,
            attempts,
            self.max_deliveries,
            type(exc).__name__,
            str(exc)[:500],
        )
        return True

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
                if self.handle(entries):
                    self.read_id = "0"
            if start in ("0-0", b"0-0") or not entries:
                break

    def step(self) -> None:
        """One read/process iteration (unit-testable; ``run`` loops it)."""
        heartbeat(self.client)
        if time.monotonic() - self.last_reclaim > RECLAIM_EVERY_S:
            self.reclaim()
            self.last_reclaim = time.monotonic()
        resp = self.client.xreadgroup(
            self.group,
            self.consumer,
            {self.stream: self.read_id},
            count=READ_COUNT,
            block=None if self.read_id == "0" else self.block_ms,
        )
        entries = resp[0][1] if resp else []
        if self.read_id == "0" and not entries:
            self.read_id = ">"
            return
        if self.handle(entries):
            # Some entries stay pending: re-drain them (bounded by max_deliveries).
            self.read_id = "0"
            time.sleep(self.retry_sleep_s)
        elif self.read_id == "0" and len(entries) < READ_COUNT:
            self.read_id = ">"

    def run(self) -> None:
        self.ensure_group()
        self.trim_processed()
        self.read_id = "0"
        while not self.stopping:
            try:
                self.step()
            except redis.ResponseError as exc:
                if "NOGROUP" in str(exc):
                    self.ensure_group()
                    continue
                log.exception("redis error; retrying")
                time.sleep(2)
            except Exception:
                log.exception("processing failed (database outage?); will retry pending entries")
                self.read_id = "0"
                time.sleep(self.retry_sleep_s)
        log.info("worker stopped")


def cleanup_loop(stop: threading.Event, interval_s: float) -> None:
    """Run the retention cleanup now and then every ``interval_s`` until ``stop`` is set."""
    sessions = get_sessionmaker()
    while not stop.is_set():
        started = time.monotonic()
        try:
            with sessions() as session:
                counts = run_cleanup(session)
            trim_dead_letters(get_redis(), get_settings())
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


def host_loop(worker: Worker) -> None:
    """Run the ``ct:host`` consumer in its own thread (same reliability as the flow loop)."""
    while not worker.stopping:
        try:
            worker.run()
        except redis.ConnectionError:
            log.warning("redis unavailable (host worker); retrying in 3s")
            time.sleep(3)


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
        anomaly_gate_flows=int(settings.anomaly_alert_min_flows),
        anomaly_gate_s=float(settings.anomaly_alert_gate_s),
    )
    if not engine.models.loaded:
        log.warning("no ML models loaded from %s: running rules-only", settings.model_dir)
    worker = Worker(get_redis(), engine, consumer)

    host_worker = Worker(
        get_redis(),
        HostDetector(settings.model_dir, settings.host_learning_hours),
        f"{consumer}-host",
        host=True,
    )

    def _stop(signum, _frame) -> None:
        log.info("signal %s received, finishing current batch", signum)
        worker.stopping = host_worker.stopping = True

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

    threading.Thread(
        target=notifier_loop,
        args=(stop_cleanup, get_redis()),
        name="notifier",
        daemon=True,
    ).start()

    analyst.set_redis(get_redis())
    threading.Thread(
        target=intel_loop, args=(stop_cleanup, get_redis()), name="intel", daemon=True
    ).start()
    threading.Thread(target=host_loop, args=(host_worker,), name="host", daemon=True).start()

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
