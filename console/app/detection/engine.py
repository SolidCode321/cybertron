"""Tiered detection engine (runs on the console, inside the worker).

Tier 1  rules    - (a) user + global ``Rule`` rows: deny = final malicious verdict; allow =
                       "marked as fine" (alerts suppressed, the flow is still scored),
                   (b) port-scan heuristics over an in-memory sliding window per agent.
Tier 2  ml       - supervised family classifier (``classifier.joblib``).
Tier 3  anomaly  - the device's own baseline once it has one (``device_baselines``,
                   Phase 1c-c), otherwise the global novelty detector (``anomaly.joblib``).

Cascade (docs/CONTRACT.md, Phase 1b + round-3 CT3-01): deny rules and scan heuristics are
final. Flows they do not decide are scored by Tier 2 then Tier 3 *in one vectorised call per
batch*; if nothing fires the flow is ``benign`` with confidence p(BENIGN), or ``unknown`` when no
model is loaded. A matching allow rule no longer skips any tier: the flow keeps its real verdict
with ``allowed=True`` and never raises an alert. Deny beats allow (a known-bad address can't be
silenced). Alerts are deduplicated by :class:`AlertAggregator`.
"""

from __future__ import annotations

import ipaddress
import logging
import time
import uuid
import weakref
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.detection.baselines import ActiveBaseline, BaselineCache
from app.detection.models import BENIGN, ModelBundle, load_models
from app.models import Rule
from app.schemas import allow_rule_too_broad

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
    # Alert-aggregation key (attack family or rule); None = not aggregated here (scan
    # heuristics keep their own cooldown, benign/unknown never alert).
    key: str | None = None
    # Machine-readable alert category for the dashboard (docs/CONTRACT.md, Phase 1c-a);
    # None for benign/unknown verdicts.
    kind: str | None = None
    # CT3-01: a user/global allow rule matched ("marked as fine"). The verdict is still the
    # real one from the other tiers, but no alert is raised.
    allowed: bool = False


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
        return Verdict("suspicious", confidence, reason, "rules", alert=fresh, kind=KIND_SCAN[kind])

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
        if scores is not None:
            assert baseline is not None
            t_anom: float | None = baseline.threshold
            unusual, usual = "Unusual for this device", "Normal for this device"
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
                if score < t_anom:
                    # Confidence grows with the distance below the threshold (0.5 .. 0.99).
                    conf = min(0.99, 0.5 + (t_anom - score))
                    out.append(
                        Verdict(
                            "suspicious",
                            round(conf, 4),
                            f"{unusual} (score={score:.2f})",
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
class AlertAggregator:
    """At most one alert per ``(agent, src_ip, dst_ip, tier, key)`` per ``window_s``.

    Anomaly-tier alerts are weak signals (fuzzy scores, ~1% false positives even in-domain),
    so they are grouped more coarsely: at most one per ``(agent, src_ip)`` per
    ``anomaly_window_s``, whatever the destination. Flows still keep their own verdicts.

    Event time is the flow's ``flow_start_ms`` (like the scan detector), so offline replays
    aggregate the same way as live traffic. Verdicts without a key bypass aggregation.
    """

    def __init__(self, window_s: float = 300.0, anomaly_window_s: float = 900.0) -> None:
        self.window_s = window_s
        self.anomaly_window_s = anomaly_window_s
        self._last: dict[tuple, float] = {}
        self._last_gc = 0.0

    def _gc(self, ts: float) -> None:
        horizon = max(self.window_s, self.anomaly_window_s)
        if ts - self._last_gc < self.window_s:
            return
        self._last_gc = ts
        for k in [k for k, t in self._last.items() if abs(ts - t) >= horizon]:
            del self._last[k]

    def admit(self, agent_id: uuid.UUID | str, flow: dict[str, Any], verdict: Verdict) -> bool:
        """True if an alert should be raised for this verdict (and records it)."""
        if verdict.key is None:
            return verdict.alert
        if not verdict.alert:
            return False
        try:
            ts = float(flow.get("flow_start_ms", 0)) / 1000.0
        except (TypeError, ValueError):
            ts = time.time()
        self._gc(ts)
        if verdict.tier == "anomaly":
            k = (str(agent_id), flow.get("src_ip"), "anomaly")
            window = self.anomaly_window_s
        else:
            k = (str(agent_id), flow.get("src_ip"), flow.get("dst_ip"), verdict.tier, verdict.key)
            window = self.window_s
        last = self._last.get(k)
        if last is not None and abs(ts - last) < window:
            return False
        self._last[k] = ts
        return True


# --------------------------------------------------------------------------- engine
ALERTING = frozenset({"malicious", "suspicious"})


class DetectionEngine:
    def __init__(
        self,
        model_dir: str | None = None,
        rule_ttl: float = 30.0,
        scan_detector: PortScanDetector | None = None,
        models: ModelBundle | None = None,
        alert_window_s: float = 300.0,
        baselines: BaselineCache | None = None,
    ) -> None:
        self.rules = RuleTier(ttl=rule_ttl)
        self.baselines = baselines if baselines is not None else BaselineCache()
        self.scans = scan_detector or PortScanDetector()
        self.models = models if models is not None else load_models(model_dir)
        self.model_tiers = ModelTiers(self.models)
        self.aggregator = AlertAggregator(window_s=alert_window_s)

    def score_batch(
        self,
        session: Session,
        user_id: uuid.UUID,
        agent_id: uuid.UUID,
        flows: Sequence[dict[str, Any]],
        aggregate: bool = True,
    ) -> list[Verdict]:
        """Score a batch: Tier 1 per flow, then Tier 2/3 vectorised over the undecided rest.

        With ``aggregate`` (the worker path) ``Verdict.alert`` already reflects alert
        deduplication and the aggregation window is updated. Allow-listed flows go through
        every tier like any other flow; their final verdict is marked ``allowed`` and never
        alerts (CT3-01).
        """
        verdicts: list[Verdict | None] = [None] * len(flows)
        allowed = [False] * len(flows)
        pending: list[int] = []
        for i, flow in enumerate(flows):
            v = self.rules.evaluate(session, user_id, flow, agent_id)
            if v is not None and v.allowed:
                allowed[i] = True
                v = None
            if v is None:
                v = self.scans.observe(agent_id, flow)
            if v is None:
                pending.append(i)
            else:
                verdicts[i] = v
        if pending:
            # All flows of a batch belong to one agent: one vectorised call with its baseline.
            baseline = self.baselines.get(session, agent_id)
            predicted = self.model_tiers.predict([flows[i] for i in pending], baseline)
            for i, v in zip(pending, predicted, strict=True):
                verdicts[i] = v

        out: list[Verdict] = []
        for flow, v, ok in zip(flows, verdicts, allowed, strict=True):
            assert v is not None
            if ok:
                # Marked as fine: keep the real verdict, never alert, and do not touch the
                # aggregation window (so alerts resume at once if the rule is removed).
                out.append(replace(v, alert=False, allowed=True))
                continue
            if aggregate and v.verdict in ALERTING:
                admitted = self.aggregator.admit(agent_id, flow, v)
                if admitted != v.alert:
                    v = replace(v, alert=admitted)
            out.append(v)
        return out

    def score(
        self,
        session: Session,
        user_id: uuid.UUID,
        agent_id: uuid.UUID,
        flow: dict[str, Any],
    ) -> Verdict:
        """Score one flow (no alert aggregation; the scan detector state is still updated)."""
        return self.score_batch(session, user_id, agent_id, [flow], aggregate=False)[0]
