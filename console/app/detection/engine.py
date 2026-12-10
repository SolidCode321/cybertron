"""Tiered detection engine (runs on the console, inside the worker).

Tier 1  rules    - (a) user + global allow/deny ``Rule`` rows (final verdicts),
                   (b) port-scan heuristics over an in-memory sliding window per agent.
Tier 2  ml       - supervised classifier (Phase 1b; stub until a model artifact exists).
Tier 3  anomaly  - IsolationForest-style novelty detector (Phase 1b; stub).

Every tier returns ``Verdict | None``; the first non-None verdict wins. Flows that no tier
decides on are labelled ``unknown``.
"""

from __future__ import annotations

import ipaddress
import logging
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import Rule

log = logging.getLogger(__name__)

VerdictLabel = Literal["benign", "suspicious", "malicious", "unknown"]
TierName = Literal["rules", "ml", "anomaly"]


@dataclass(frozen=True)
class Verdict:
    verdict: VerdictLabel
    confidence: float
    reason: str
    tier: TierName | None = None
    # False when the flow is still labelled (e.g. part of an ongoing scan) but an alert for
    # the same activity was already raised within the cooldown window.
    alert: bool = True


UNKNOWN = Verdict(
    verdict="unknown", confidence=0.0, reason="No tier matched (ML tiers not yet trained)"
)


# --------------------------------------------------------------------------- Tier 1a: rules
@dataclass(frozen=True)
class _CompiledRule:
    action: str
    field: str
    value: str
    reason: str | None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    def matches(self, flow: dict[str, Any]) -> bool:
        if self.field == "dst_port":
            try:
                return int(flow.get("dst_port", -1)) == int(self.value)
            except (TypeError, ValueError):
                return False
        if self.field in ("src_ip", "dst_ip"):
            ip = flow.get(self.field)
            if not ip:
                return False
            if self.network is not None:
                try:
                    return ipaddress.ip_address(ip) in self.network
                except ValueError:
                    return False
            return ip == self.value
        if self.field == "server_name":
            name = (flow.get("requested_server_name") or "").lower().rstrip(".")
            if not name:
                return False
            pattern = self.value.lower().rstrip(".")
            if pattern.startswith("*."):  # *.example.com -> subdomains and apex
                pattern = pattern[2:]
                return name == pattern or name.endswith("." + pattern)
            return name == pattern
        return False


def _compile(rule: Rule) -> _CompiledRule:
    network = None
    if rule.field in ("src_ip", "dst_ip") and "/" in rule.value:
        try:
            network = ipaddress.ip_network(rule.value, strict=False)
        except ValueError:
            network = None
    return _CompiledRule(rule.action, rule.field, rule.value.strip(), rule.reason, network)


class RuleTier:
    """User and global allow/deny rules, cached per user for ``ttl`` seconds.

    Precedence (first match wins): user allow > user deny > global allow > global deny.
    A tenant's own intent overrides global defaults; within a scope an explicit allow-list
    entry beats a deny so users can suppress false positives.
    """

    def __init__(self, ttl: float = 30.0, clock=time.monotonic) -> None:
        self.ttl = ttl
        self._clock = clock
        self._cache: dict[uuid.UUID, tuple[float, list[_CompiledRule], list[_CompiledRule]]] = {}

    def invalidate(self, user_id: uuid.UUID | None = None) -> None:
        if user_id is None:
            self._cache.clear()
        else:
            self._cache.pop(user_id, None)

    def _rules_for(
        self, session: Session, user_id: uuid.UUID
    ) -> tuple[list[_CompiledRule], list[_CompiledRule]]:
        now = self._clock()
        cached = self._cache.get(user_id)
        if cached and now - cached[0] < self.ttl:
            return cached[1], cached[2]
        rows = session.scalars(
            select(Rule).where(
                Rule.enabled.is_(True), or_(Rule.user_id == user_id, Rule.user_id.is_(None))
            )
        ).all()
        user_rules = [_compile(r) for r in rows if r.user_id is not None]
        global_rules = [_compile(r) for r in rows if r.user_id is None]
        self._cache[user_id] = (now, user_rules, global_rules)
        return user_rules, global_rules

    def evaluate(
        self, session: Session, user_id: uuid.UUID, flow: dict[str, Any]
    ) -> Verdict | None:
        user_rules, global_rules = self._rules_for(session, user_id)
        for scope, rules in (("user", user_rules), ("global", global_rules)):
            for action in ("allow", "deny"):
                for rule in rules:
                    if rule.action == action and rule.matches(flow):
                        desc = f"{scope} {action} rule {rule.field}={rule.value}"
                        if rule.reason:
                            desc += f": {rule.reason}"
                        if action == "allow":
                            return Verdict("benign", 1.0, f"Matched {desc}", "rules", alert=False)
                        return Verdict("malicious", 1.0, f"Matched {desc}", "rules")
        return None


# ---------------------------------------------------------------- Tier 1b: scan heuristics
class PortScanDetector:
    """Sliding-window port-scan heuristics, keyed per agent (state is in-memory, per worker).

    * vertical:   one src -> one dst touching > ``threshold`` distinct dst ports in ``window`` s
    * horizontal: one src hitting the same dst_port on > ``threshold`` distinct dst IPs
    Only TCP/UDP flows count; horizontal additionally only counts probe-sized flows and skips
    chatty discovery/infra ports (DNS, NTP, mDNS, SSDP...) to keep false positives down.
    Event time is the flow's ``flow_start_ms`` so offline replays behave like live traffic.
    """

    SCAN_PROTOCOLS = frozenset({6, 17})
    HORIZONTAL_IGNORED_PORTS = frozenset({53, 67, 68, 123, 137, 138, 1900, 5353, 5355})
    PROBE_MAX_PACKETS = 4

    def __init__(
        self, threshold: int = 20, window_s: float = 60.0, cooldown_s: float = 300.0
    ) -> None:
        self.threshold = threshold
        self.window_s = window_s
        self.cooldown_s = cooldown_s
        # key -> OrderedDict(item -> last seen ts), oldest first
        self._vertical: dict[tuple, OrderedDict] = {}
        self._horizontal: dict[tuple, OrderedDict] = {}
        self._last_alert: dict[tuple, float] = {}
        self._last_gc = 0.0

    @staticmethod
    def _touch(
        windows: dict[tuple, OrderedDict], key: tuple, item: Any, ts: float, horizon: float
    ) -> int:
        win = windows.setdefault(key, OrderedDict())
        win[item] = max(ts, win.get(item, ts))
        win.move_to_end(item)
        while win:
            first_item, first_ts = next(iter(win.items()))
            if first_ts >= horizon:
                break
            del win[first_item]
        return len(win)

    def _gc(self, ts: float) -> None:
        if ts - self._last_gc < self.window_s:
            return
        self._last_gc = ts
        horizon = ts - self.window_s
        for windows in (self._vertical, self._horizontal):
            for key in [
                k for k, w in windows.items() if not w or next(reversed(w.values())) < horizon
            ]:
                del windows[key]
        for key in [k for k, t in self._last_alert.items() if ts - t > self.cooldown_s]:
            del self._last_alert[key]

    def _verdict(self, agent_id: str, src: str, kind: str, ts: float, reason: str) -> Verdict:
        key = (agent_id, src, kind)
        last = self._last_alert.get(key)
        fresh = last is None or ts - last >= self.cooldown_s
        if fresh:
            self._last_alert[key] = ts
        confidence = 0.8 if kind == "vertical" else 0.7
        return Verdict("suspicious", confidence, reason, "rules", alert=fresh)

    def observe(self, agent_id: uuid.UUID | str, flow: dict[str, Any]) -> Verdict | None:
        try:
            proto = int(flow.get("protocol", -1))
            src, dst = str(flow["src_ip"]), str(flow["dst_ip"])
            dport = int(flow["dst_port"])
            ts = float(flow.get("flow_start_ms", 0)) / 1000.0
        except (KeyError, TypeError, ValueError):
            return None
        if proto not in self.SCAN_PROTOCOLS:
            return None
        agent = str(agent_id)
        horizon = ts - self.window_s
        self._gc(ts)

        n_ports = self._touch(self._vertical, (agent, src, dst), dport, ts, horizon)
        if n_ports > self.threshold:
            return self._verdict(
                agent,
                src,
                "vertical",
                ts,
                f"Port scan (vertical): {src} probed {n_ports} distinct ports on {dst} "
                f"within {int(self.window_s)}s",
            )

        packets = int(flow.get("bidirectional_packets") or 0)
        if packets <= self.PROBE_MAX_PACKETS and dport not in self.HORIZONTAL_IGNORED_PORTS:
            n_hosts = self._touch(self._horizontal, (agent, src, dport), dst, ts, horizon)
            if n_hosts > self.threshold:
                return self._verdict(
                    agent,
                    src,
                    "horizontal",
                    ts,
                    f"Port scan (horizontal): {src} probed port {dport} on {n_hosts} distinct "
                    f"hosts within {int(self.window_s)}s",
                )
        return None


# ------------------------------------------------------------- Tier 2/3: pluggable stubs
class _ArtifactTier:
    """Base for model-backed tiers: loads ``<MODEL_DIR>/<artifact>`` with joblib if present.

    joblib/scikit-learn are *not* console dependencies in Phase 1a, so a missing library or
    artifact simply leaves the tier disabled (``predict`` returns None).
    """

    artifact_name = ""
    tier: TierName = "ml"

    def __init__(self, model_dir: str | None) -> None:
        self.model: Any = None
        if not model_dir:
            return
        path = Path(model_dir) / self.artifact_name
        if not path.is_file():
            return
        try:
            import joblib  # noqa: PLC0415 - optional dependency

            self.model = joblib.load(path)  # trusted, locally-built artifact only
            log.info("loaded %s model from %s", self.tier, path)
        except Exception:  # noqa: BLE001 - tier stays disabled on any load problem
            log.exception("could not load %s model from %s", self.tier, path)
            self.model = None

    @property
    def enabled(self) -> bool:
        return self.model is not None

    def predict(self, flow: dict[str, Any]) -> Verdict | None:  # pragma: no cover - stub
        return None


class MLTier(_ArtifactTier):
    """Tier 2 - supervised classifier (RandomForest/XGBoost on CIC-IDS2017 features).

    Phase 1b: map ``flow["features"]`` to the training feature vector, call
    ``predict_proba`` and return malicious/benign above a confidence threshold, otherwise
    None so the flow falls through to the anomaly tier.
    """

    artifact_name = "classifier.joblib"
    tier: TierName = "ml"


class AnomalyTier(_ArtifactTier):
    """Tier 3 - novelty detector (IsolationForest) for traffic unlike anything seen before.

    Phase 1b: score ``flow["features"]`` and return ``suspicious`` when the anomaly score
    exceeds the calibrated threshold, else None.
    """

    artifact_name = "anomaly.joblib"
    tier: TierName = "anomaly"


# --------------------------------------------------------------------------- engine
class DetectionEngine:
    def __init__(
        self,
        model_dir: str | None = None,
        rule_ttl: float = 30.0,
        scan_detector: PortScanDetector | None = None,
    ) -> None:
        self.rules = RuleTier(ttl=rule_ttl)
        self.scans = scan_detector or PortScanDetector()
        self.ml = MLTier(model_dir)
        self.anomaly = AnomalyTier(model_dir)

    def score(
        self,
        session: Session,
        user_id: uuid.UUID,
        agent_id: uuid.UUID,
        flow: dict[str, Any],
    ) -> Verdict:
        verdict = self.rules.evaluate(session, user_id, flow)
        if verdict is not None:
            return verdict
        for tier in (
            lambda f: self.scans.observe(agent_id, f),
            self.ml.predict,
            self.anomaly.predict,
        ):
            verdict = tier(flow)
            if verdict is not None:
                return verdict
        return UNKNOWN
