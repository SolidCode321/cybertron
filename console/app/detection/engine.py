"""Tiered detection engine (runs on the console, inside the worker).

Tier 1  rules    - (a) user + global ``Rule`` rows: deny = final malicious verdict; allow =
                       "marked as fine" (alerts suppressed, the flow is still scored),
                   (b) port-scan heuristics over an in-memory sliding window per agent,
Tier 1b behaviour - brute force, beaconing, DNS tunnelling, exfiltration over time windows
                   (``app.detection.behaviour``); they observe every flow and only ever
                   replace a weaker verdict.
Tier 2  ml       - supervised family classifier (``classifier.joblib``).
Tier 3  anomaly  - the device's own baseline once it has one (``device_baselines``,
                   Phase 1c-c, method M2: unusual shape *or* a never-seen service),
                   otherwise the global novelty detector (``anomaly.joblib``).

Cascade (docs/CONTRACT.md, Phase 1b + round-3 CT3-01): deny rules and scan heuristics are
final. Flows they do not decide are scored by Tier 2 then Tier 3 *in one vectorised call per
batch*; if nothing fires the flow is ``benign`` with confidence p(BENIGN), or ``unknown`` when no
model is loaded. A matching allow rule no longer skips any tier: the flow keeps its real verdict
with ``allowed=True`` and never raises an alert. Deny beats allow (a known-bad address can't be
silenced). Alerts are aggregated by :class:`AlertAggregator` (v2: repeats count as occurrences
of the existing alert; anomaly-tier alerts need >= 2 flagged flows within 5 min to open).
Every window uses the console's receive time, not ``flow_start_ms``.
"""

from __future__ import annotations

import ipaddress
import logging
import time
import uuid
import weakref
from collections import OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.detection.baselines import ActiveBaseline, BaselineCache
from app.detection.behaviour import BehaviourDetectors, is_approximate, is_local
from app.detection.models import BENIGN, ModelBundle, load_models
from app.detection.verdict import TierName, Verdict, VerdictLabel
from app.models import Rule
from app.schemas import allow_rule_too_broad

log = logging.getLogger(__name__)

__all__ = [
    "AlertAggregator",
    "BehaviourDetectors",
    "DetectionEngine",
    "PortScanDetector",
    "TierName",
    "Verdict",
    "VerdictLabel",
]

# Tier-2 family -> alert kind (docs/CONTRACT.md, Phase 1c-a).
ML_FAMILY_KIND: dict[str, str] = {
    "PortScan": "port_scan",
    "DoS": "dos",
    "DDoS": "ddos",
    "BruteForce": "brute_force",
    "WebAttack": "web_attack",
    "Bot": "botnet",
}
KIND_RULE_DENY = "flagged_by_rule"
KIND_SCAN = {"vertical": "port_scan", "horizontal": "network_sweep"}
KIND_ANOMALY = "unusual_activity"


_PROTO_NAMES = {6: "TCP", 17: "UDP"}


def service_label(service: tuple[int, int]) -> str:
    """``(6, 3306)`` -> ``"TCP port 3306"`` (plain words for the new-service reason)."""
    proto, port = service
    if proto in _PROTO_NAMES:
        return f"{_PROTO_NAMES[proto]} port {port}"
    if proto == 1:
        return "ICMP"
    if proto == 58:
        return "ICMPv6"
    return f"IP protocol {proto}"


def _service_of(flow: dict[str, Any]) -> tuple[int, int] | None:
    try:
        return int(flow["protocol"]), min(int(flow["src_port"]), int(flow["dst_port"]))
    except (KeyError, TypeError, ValueError):
        return None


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
    agent_id: uuid.UUID | None = None  # None = every device of the user

    def applies_to(self, agent_id: uuid.UUID | None) -> bool:
        return self.agent_id is None or (agent_id is not None and self.agent_id == agent_id)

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
    return _CompiledRule(
        rule.action, rule.field, rule.value.strip(), rule.reason, network, rule.agent_id
    )


# Every RuleTier in this process, so the rules API can drop cached rules immediately.
_RULE_TIERS: weakref.WeakSet[RuleTier] = weakref.WeakSet()


def invalidate_rule_caches(user_id: uuid.UUID | None = None) -> None:
    """Drop cached rules for ``user_id`` (or everyone) in every engine of *this* process.

    The worker runs in a separate process and therefore picks rule changes up after the
    cache TTL (30 s by default).
    """
    for tier in list(_RULE_TIERS):
        tier.invalidate(user_id)


class RuleTier:
    """User and global allow/deny rules, cached per user for ``ttl`` seconds.

    Precedence (round 3, CT3-01): **deny beats allow**. Order: user deny > global deny >
    user allow > global allow. A deny is a final ``malicious`` verdict; an allow is only a
    marker (``Verdict.allowed``) - the engine still scores the flow with every other tier and
    merely suppresses the alert, so an allow rule can never blind detection or silence a
    known-bad address.

    Device scope: a user rule with ``agent_id`` set applies only to flows of that agent;
    ``agent_id`` NULL applies to all of the user's devices. The cache holds every enabled
    rule of the user (keyed by user) and the agent filter is applied per evaluation, so a
    device-scoped rule can never leak to another agent through the cache.
    """

    def __init__(self, ttl: float = 30.0, clock=time.monotonic) -> None:
        self.ttl = ttl
        self._clock = clock
        self._cache: dict[uuid.UUID, tuple[float, list[_CompiledRule], list[_CompiledRule]]] = {}
        _RULE_TIERS.add(self)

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
        usable = []
        for r in rows:
            # CT3-01 defence in depth: an over-broad allow rule stored before the API guardrail
            # existed (e.g. 0.0.0.0/0) is ignored rather than silencing everything.
            if r.action == "allow" and allow_rule_too_broad(r.field, r.value.strip()):
                log.warning("ignoring over-broad allow rule %s (%s=%s)", r.id, r.field, r.value)
                continue
            usable.append(r)
        user_rules = [_compile(r) for r in usable if r.user_id is not None]
        global_rules = [_compile(r) for r in usable if r.user_id is None]
        self._cache[user_id] = (now, user_rules, global_rules)
        return user_rules, global_rules

    def evaluate(
        self,
        session: Session,
        user_id: uuid.UUID,
        flow: dict[str, Any],
        agent_id: uuid.UUID | None = None,
    ) -> Verdict | None:
        """First matching rule for ``flow``; ``agent_id`` None matches only all-device rules.

        Returns a final ``malicious`` verdict for a deny rule, an ``allowed=True`` marker
        (``benign``, no alert) for an allow rule, or None.
        """
        if agent_id is not None and not isinstance(agent_id, uuid.UUID):
            agent_id = uuid.UUID(str(agent_id))
        user_rules, global_rules = self._rules_for(session, user_id)
        for action in ("deny", "allow"):
            for scope, rules in (("user", user_rules), ("global", global_rules)):
                for rule in rules:
                    if rule.action == action and rule.applies_to(agent_id) and rule.matches(flow):
                        desc = f"{scope} {action} rule {rule.field}={rule.value}"
                        if rule.reason:
                            desc += f": {rule.reason}"
                        if action == "allow":
                            return Verdict(
                                "benign", 1.0, f"Matched {desc}", "rules", alert=False, allowed=True
                            )
                        key = f"rule:{scope}:{rule.field}={rule.value}"
                        return Verdict(
                            "malicious",
                            1.0,
                            f"Matched {desc}",
                            "rules",
                            key=key,
                            kind=KIND_RULE_DENY,
                        )
        return None


# ---------------------------------------------------------------- Tier 1b: scan heuristics
class PortScanDetector:
    """Sliding-window port-scan heuristics, keyed per agent (state is in-memory, per worker).

    * vertical:   one src -> one dst touching > ``threshold`` distinct dst ports in ``window`` s
    * horizontal: one src hitting the same dst_port on > ``threshold`` distinct dst IPs
    Only TCP/UDP flows count; horizontal additionally only counts probe-sized flows and skips
    chatty discovery/infra ports (DNS, NTP, mDNS, SSDP...) to keep false positives down.
    Browsing is not a sweep: browsers open spare connections they never use, so an internet host
    the device looked up by name is skipped, and so is any web (80/443) one when the agent has no
    packet capture (its sizes are missing, not small). Hosts on the home network always count.
    Event time is the console's receive time (``now``, or ``clock()`` when not given), never the
    agent-reported ``flow_start_ms`` (DG-3): a forged timestamp cannot spread a scan out of the
    window. Keys and entries are bounded (``max_keys``, oldest key evicted first).
    """

    SCAN_PROTOCOLS = frozenset({6, 17})
    HORIZONTAL_IGNORED_PORTS = frozenset({53, 67, 68, 123, 137, 138, 1900, 5353, 5355})
    WEB_PORTS = frozenset({80, 443})
    PROBE_MAX_PACKETS = 4

    def __init__(
        self,
        threshold: int = 20,
        window_s: float = 60.0,
        cooldown_s: float = 300.0,
        clock=time.time,
        max_keys: int = 20_000,
    ) -> None:
        self.threshold = threshold
        self.window_s = window_s
        self.cooldown_s = cooldown_s
        self.clock = clock
        self.max_keys = max(1, max_keys)
        # Per window, at most this many items are kept (enough to count past the threshold).
        self.max_items = max(threshold * 4, 64)
        # key -> OrderedDict(item -> last seen ts), oldest first
        self._vertical: OrderedDict[tuple, OrderedDict] = OrderedDict()
        self._horizontal: OrderedDict[tuple, OrderedDict] = OrderedDict()
        self._last_alert: dict[tuple, float] = {}
        self._last_gc = 0.0

    def _touch(self, windows: OrderedDict, key: tuple, item: Any, ts: float, horizon: float) -> int:
        win = windows.get(key)
        if win is None:
            win = windows[key] = OrderedDict()
            while len(windows) > self.max_keys:
                windows.popitem(last=False)
        else:
            windows.move_to_end(key)
        win[item] = max(ts, win.get(item, ts))
        win.move_to_end(item)
        while win:
            first_item, first_ts = next(iter(win.items()))
            if first_ts >= horizon and len(win) <= self.max_items:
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
        return Verdict(
            "suspicious",
            confidence,
            reason,
            "rules",
            alert=fresh,
            key=KIND_SCAN[kind],
            kind=KIND_SCAN[kind],
            group=(src,),
            cooldown_s=self.cooldown_s,
        )

    def observe(
        self, agent_id: uuid.UUID | str, flow: dict[str, Any], now: float | None = None
    ) -> Verdict | None:
        try:
            proto = int(flow.get("protocol", -1))
            src, dst = str(flow["src_ip"]), str(flow["dst_ip"])
            dport = int(flow["dst_port"])
        except (KeyError, TypeError, ValueError):
            return None
        ts = self.clock() if now is None else float(now)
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
        browsing = not is_local(dst) and (
            bool(flow.get("requested_server_name"))
            or (dport in self.WEB_PORTS and is_approximate(flow))
        )
        if (
            packets <= self.PROBE_MAX_PACKETS
            and dport not in self.HORIZONTAL_IGNORED_PORTS
            and not browsing
        ):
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


# ---------------------------------------------------------------- Tier 2/3: model tiers
class ModelTiers:
    """Vectorised Tier 2 (classifier) + Tier 3 (anomaly) over a batch of flows.

    Inputs are built only with ``cybertron_ml.features.from_flow_records``. Column ``i`` of
    ``predict_proba`` is ``card["classes"][i]``; ``score_samples`` is higher = more normal.
    """

    def __init__(self, bundle: ModelBundle) -> None:
        self.bundle = bundle

    @property
    def enabled(self) -> bool:
        return self.bundle.loaded

    def _matrix(self, flows: Sequence[dict[str, Any]]):
        from cybertron_ml.features import from_flow_records  # noqa: PLC0415

        return from_flow_records(flows)

    def _proba(self, X):  # noqa: N803 - ML convention
        b = self.bundle
        if b.classifier is None:
            return None
        try:
            proba = b.classifier.predict_proba(X)
            if proba.shape != (X.shape[0], len(b.classes)):
                want = (X.shape[0], len(b.classes))
                raise ValueError(f"predict_proba shape {proba.shape}, expected {want}")
            return proba
        except Exception:  # noqa: BLE001 - a broken model must not stop ingestion
            log.exception("Tier 2 classifier failed on a batch of %d flows", X.shape[0])
            return None

    def _baseline_scores(self, baseline: ActiveBaseline, X):  # noqa: N803
        try:
            scores = baseline.model.score_samples(X)
            if len(scores) != X.shape[0]:
                raise ValueError(f"score_samples returned {len(scores)} scores for {X.shape[0]}")
            return scores
        except Exception:  # noqa: BLE001 - fall back to the global model
            log.exception("device baseline of agent %s failed on a batch", baseline.agent_id)
            return None

    def _anomaly_scores(self, X):  # noqa: N803
        if self.bundle.anomaly is None:
            return None
        try:
            scores = self.bundle.anomaly.score_samples(X)
            if len(scores) != X.shape[0]:
                raise ValueError(f"score_samples returned {len(scores)} scores for {X.shape[0]}")
            return scores
        except Exception:  # noqa: BLE001
            log.exception("Tier 3 anomaly model failed on a batch of %d flows", X.shape[0])
            return None

    def predict(
        self, flows: Sequence[dict[str, Any]], baseline: ActiveBaseline | None = None
    ) -> list[Verdict]:
        """One verdict per flow (``UNKNOWN`` where no model produced anything).

        ``baseline`` (the flows' device baseline, all flows of one agent) replaces the global
        anomaly model for Tier 3 when given.
        """
        n = len(flows)
        if n == 0:
            return []
        if not self.enabled and baseline is None:
            return [UNKNOWN] * n
        try:
            X = self._matrix(flows)  # noqa: N806
        except Exception:  # noqa: BLE001
            log.exception("feature extraction failed for a batch of %d flows", n)
            return [UNKNOWN] * n
        b = self.bundle
        proba = self._proba(X)
        scores = self._baseline_scores(baseline, X) if baseline is not None else None
        # Seen-services novelty (M2): only with an active device baseline that has the set.
        services: list[tuple[int, int] | None] = [None] * n
        novel = [False] * n
        if scores is not None:
            assert baseline is not None
            t_anom: float | None = baseline.threshold
            unusual, usual = "Unusual for this device", "Normal for this device"
            if baseline.services is not None:
                services = [_service_of(f) for f in flows]
                novel = [k is not None and k not in baseline.services for k in services]
        else:
            scores = self._anomaly_scores(X)
            t_anom = b.thresholds.get("anomaly_score")
            unusual = "Anomaly: unlike normal traffic"
            usual = "Anomaly: consistent with normal traffic"
        t_mal = b.thresholds.get("malicious", 1.0)
        t_sus = b.thresholds.get("suspicious", 1.0)

        out: list[Verdict] = []
        for i in range(n):
            p_benign: float | None = None
            if proba is not None:
                row = proba[i]
                top = int(row.argmax())
                cls, p = b.classes[top], float(row[top])
                p_benign = float(row[b.benign_index]) if b.benign_index is not None else None
                kind = ML_FAMILY_KIND.get(cls)
                if cls != BENIGN and p >= t_mal:
                    out.append(
                        Verdict("malicious", p, f"ML: {cls} (p={p:.2f})", "ml", key=cls, kind=kind)
                    )
                    continue
                if cls != BENIGN and p >= t_sus:
                    out.append(
                        Verdict(
                            "suspicious",
                            p,
                            f"ML: possible {cls} (p={p:.2f})",
                            "ml",
                            key=cls,
                            kind=kind,
                        )
                    )
                    continue
            if scores is not None and t_anom is not None:
                score = float(scores[i])
                if score < t_anom or novel[i]:
                    if score < t_anom:
                        # Confidence grows with the distance below the threshold (0.5 .. 0.99).
                        conf = min(0.99, 0.5 + (t_anom - score))
                        reason = f"{unusual} (score={score:.2f})"
                        if novel[i]:
                            reason += "; new service"
                    else:
                        svc = services[i]
                        assert svc is not None
                        conf = 0.5
                        reason = f"First time this device used {service_label(svc)}"
                    out.append(
                        Verdict(
                            "suspicious",
                            round(conf, 4),
                            reason,
                            "anomaly",
                            key="anomaly",
                            kind=KIND_ANOMALY,
                        )
                    )
                    continue
                if p_benign is None:
                    out.append(
                        Verdict(
                            "benign",
                            0.5,
                            f"{usual} (score={score:.2f})",
                            "anomaly",
                        )
                    )
                    continue
            if p_benign is not None:
                out.append(Verdict("benign", p_benign, f"ML: benign (p={p_benign:.2f})", "ml"))
            else:
                out.append(UNKNOWN)
        return out


# --------------------------------------------------------------------- alert aggregation
@dataclass
class _AlertSlot:
    last: float  # receive time of the latest occurrence
    window: float
    alert_id: uuid.UUID | None = None


class AlertAggregator:
    """Alert aggregation v2 (docs/CONTRACT.md, DG-2): one alert per ongoing activity.

    Aggregation key (always includes the alert ``kind``, so a different kind from the same
    source always gets its own alert - a noisy anomaly can't hide a later brute force):

    * detectors that define a ``group`` (scan heuristics, behaviour detectors):
      ``(agent, tier, kind, group)`` with the detector's own ``cooldown_s``;
    * anomaly tier: ``(agent, src_ip, tier, kind)`` - coarse per-source grouping - with
      ``anomaly_window_s``;
    * everything else (deny rules, Tier 2): ``(agent, src_ip, dst_ip, tier, kind, key)`` with
      ``window_s``.

    :meth:`admit` returns True for a new alert, False for a repeat. A repeat is any hit within
    the window of the key's *previous occurrence* (a sliding window), so an attack that keeps
    going stays one alert whose ``occurrences`` keep counting; the worker learns which alert row
    to update through :meth:`bind` / :meth:`alert_id`. Time is the console's receive time
    (DG-3). At most ``max_keys`` keys are kept (least recently seen evicted first).

    **Anomaly alert gate** (M2): an anomaly-tier verdict opens a *new* alert only once
    ``anomaly_gate_flows`` flagged flows of its key arrived within ``anomaly_gate_s``; below
    that, :meth:`admit_status` returns ``"gated"`` (the flow keeps its verdict, no alert). Once
    open, repeats follow the normal sliding window. Other tiers are never gated.
    """

    def __init__(
        self,
        window_s: float = 300.0,
        anomaly_window_s: float = 900.0,
        max_keys: int = 100_000,
        clock=time.time,
        anomaly_gate_flows: int = 2,
        anomaly_gate_s: float = 300.0,
    ) -> None:
        self.window_s = window_s
        self.anomaly_window_s = anomaly_window_s
        self.max_keys = max(1, max_keys)
        self.clock = clock
        self.anomaly_gate_flows = max(1, int(anomaly_gate_flows))
        self.anomaly_gate_s = float(anomaly_gate_s)
        self._slots: OrderedDict[tuple, _AlertSlot] = OrderedDict()
        # Anomaly keys below the gate: receive times of their recent flagged flows.
        self._gate: OrderedDict[tuple, deque[float]] = OrderedDict()
        self._last_gc = 0.0

    def __len__(self) -> int:
        return len(self._slots)

    def key_for(self, agent_id: uuid.UUID | str, flow: dict[str, Any], v: Verdict) -> tuple:
        agent = str(agent_id)
        if v.group is not None:
            return (agent, v.tier, v.kind, *v.group)
        if v.tier == "anomaly":
            return (agent, flow.get("src_ip"), v.tier, v.kind)
        return (agent, flow.get("src_ip"), flow.get("dst_ip"), v.tier, v.kind, v.key)

    def window_for(self, v: Verdict) -> float:
        if v.cooldown_s is not None:
            return float(v.cooldown_s)
        return self.anomaly_window_s if v.tier == "anomaly" else self.window_s

    def _gc(self, now: float) -> None:
        if now - self._last_gc < self.window_s:
            return
        self._last_gc = now
        for k in [k for k, s in self._slots.items() if now - s.last >= s.window]:
            del self._slots[k]
        for k in [k for k, q in self._gate.items() if not q or now - q[-1] >= self.anomaly_gate_s]:
            del self._gate[k]

    def _gate_passes(self, k: tuple, ts: float) -> bool:
        """Record one flagged anomaly flow of ``k``; True once the gate is reached."""
        if self.anomaly_gate_flows <= 1:
            return True
        q = self._gate.get(k)
        if q is None:
            q = self._gate[k] = deque(maxlen=self.anomaly_gate_flows)
            while len(self._gate) > self.max_keys:
                self._gate.popitem(last=False)
        else:
            self._gate.move_to_end(k)
        q.append(ts)
        while q and ts - q[0] >= self.anomaly_gate_s:
            q.popleft()
        if len(q) >= self.anomaly_gate_flows:
            del self._gate[k]
            return True
        return False

    def admit_status(
        self,
        agent_id: uuid.UUID | str,
        flow: dict[str, Any],
        verdict: Verdict,
        now: float | None = None,
    ) -> str:
        """``"new"`` (raise an alert), ``"repeat"`` (count an occurrence of the open alert) or
        ``"gated"`` (anomaly tier below the gate: no alert yet). Records the flow either way."""
        ts = self.clock() if now is None else float(now)
        self._gc(ts)
        k = self.key_for(agent_id, flow, verdict)
        window = self.window_for(verdict)
        slot = self._slots.get(k)
        if slot is not None and ts - slot.last < slot.window:
            slot.last = max(slot.last, ts)
            slot.window = window
            self._slots.move_to_end(k)
            return "repeat"
        if verdict.tier == "anomaly" and not self._gate_passes(k, ts):
            return "gated"
        self._slots[k] = _AlertSlot(ts, window)
        self._slots.move_to_end(k)
        while len(self._slots) > self.max_keys:
            self._slots.popitem(last=False)
        return "new"

    def admit(
        self,
        agent_id: uuid.UUID | str,
        flow: dict[str, Any],
        verdict: Verdict,
        now: float | None = None,
    ) -> bool:
        """True if a new alert should be raised for this verdict (see :meth:`admit_status`)."""
        return self.admit_status(agent_id, flow, verdict, now) == "new"

    def bind(self, key: tuple | None, alert_id: uuid.UUID) -> None:
        """Remember which alert row holds the occurrences of ``key``."""
        if key is not None and (slot := self._slots.get(key)) is not None:
            slot.alert_id = alert_id

    def alert_id(self, key: tuple | None) -> uuid.UUID | None:
        slot = self._slots.get(key) if key is not None else None
        return slot.alert_id if slot is not None else None


# --------------------------------------------------------------------------- engine
ALERTING = frozenset({"malicious", "suspicious"})


_RANK = {"malicious": 2, "suspicious": 1}


def _stronger(b: Verdict, v: Verdict) -> bool:
    """Should behaviour verdict ``b`` replace ``v``? Never downgrades: only a higher verdict,
    or an equal one over a model-tier (ML/anomaly) verdict - the behaviour reason is the more
    specific explanation. Rule/scan verdicts of equal strength are kept."""
    rb, rv = _RANK.get(b.verdict, 0), _RANK.get(v.verdict, 0)
    return rb > rv or (rb == rv and rb > 0 and v.tier in ("ml", "anomaly"))


class DetectionEngine:
    def __init__(
        self,
        model_dir: str | None = None,
        rule_ttl: float = 30.0,
        scan_detector: PortScanDetector | None = None,
        models: ModelBundle | None = None,
        alert_window_s: float = 300.0,
        baselines: BaselineCache | None = None,
        behaviour: BehaviourDetectors | None = None,
        clock=time.time,
        anomaly_gate_flows: int = 2,
        anomaly_gate_s: float = 300.0,
    ) -> None:
        # ``clock`` = console receive time for every detection window (DG-3); injectable so
        # tests can move time without forging flow timestamps.
        self.clock = clock
        self.rules = RuleTier(ttl=rule_ttl)
        self.baselines = baselines if baselines is not None else BaselineCache()
        self.scans = scan_detector or PortScanDetector(clock=clock)
        self.behaviour = behaviour if behaviour is not None else BehaviourDetectors(clock=clock)
        self.models = models if models is not None else load_models(model_dir)
        self.model_tiers = ModelTiers(self.models)
        self.aggregator = AlertAggregator(
            window_s=alert_window_s,
            clock=clock,
            anomaly_gate_flows=anomaly_gate_flows,
            anomaly_gate_s=anomaly_gate_s,
        )

    def score_batch(
        self,
        session: Session,
        user_id: uuid.UUID,
        agent_id: uuid.UUID,
        flows: Sequence[dict[str, Any]],
        aggregate: bool = True,
    ) -> list[Verdict]:
        """Score a batch: Tier 1 per flow, then Tier 2/3 vectorised over the undecided rest.

        Cascade: deny rule (final) > scan heuristics (final) > Tier 2 > Tier 3. The behaviour
        detectors (Tier 1b) observe *every* flow - allow-listed and deny-listed ones included -
        and their verdict replaces the cascade's only when it is stronger (see ``_stronger``).

        With ``aggregate`` (the worker path) ``Verdict.alert`` / ``Verdict.repeat`` reflect
        alert aggregation v2 and the aggregation state is updated. Allow-listed flows keep
        their real verdict, are marked ``allowed`` and never alert (CT3-01). All windows use
        one receive time per batch (``self.clock()``).
        """
        now = self.clock()
        verdicts: list[Verdict | None] = [None] * len(flows)
        behaviour: list[Verdict | None] = [None] * len(flows)
        allowed = [False] * len(flows)
        pending: list[int] = []
        for i, flow in enumerate(flows):
            v = self.rules.evaluate(session, user_id, flow, agent_id)
            if v is not None and v.allowed:
                allowed[i] = True
                v = None
            b = behaviour[i] = self.behaviour.observe(agent_id, flow, now)
            if v is None:
                v = self.scans.observe(agent_id, flow, now)
            if v is None:
                pending.append(i)
            else:
                verdicts[i] = b if b is not None and _stronger(b, v) else v
        if pending:
            # All flows of a batch belong to one agent: one vectorised call with its baseline.
            baseline = self.baselines.get(session, agent_id)
            predicted = self.model_tiers.predict([flows[i] for i in pending], baseline)
            for i, v in zip(pending, predicted, strict=True):
                b = behaviour[i]
                verdicts[i] = b if b is not None and _stronger(b, v) else v

        out: list[Verdict] = []
        for flow, v, ok in zip(flows, verdicts, allowed, strict=True):
            assert v is not None
            if ok:
                # Marked as fine: keep the real verdict, never alert, and do not touch the
                # aggregation window (so alerts resume at once if the rule is removed).
                out.append(replace(v, alert=False, allowed=True))
                continue
            if aggregate and v.verdict in ALERTING:
                status = self.aggregator.admit_status(agent_id, flow, v, now)
                key = self.aggregator.key_for(agent_id, flow, v)
                v = replace(v, alert=status == "new", repeat=status == "repeat", alert_key=key)
            out.append(v)
        return out

    def score(
        self,
        session: Session,
        user_id: uuid.UUID,
        agent_id: uuid.UUID,
        flow: dict[str, Any],
    ) -> Verdict:
        """Score one flow (no alert aggregation; detector windows are still updated)."""
        return self.score_batch(session, user_id, agent_id, [flow], aggregate=False)[0]
