"""The shared detection output ``{verdict, confidence, reason}`` (plus alert metadata)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

VerdictLabel = Literal["benign", "suspicious", "malicious", "unknown"]
TierName = Literal["rules", "ml", "anomaly"]


@dataclass(frozen=True)
class Verdict:
    verdict: VerdictLabel
    confidence: float
    reason: str
    tier: TierName | None = None
    # False when no *new* alert should be raised for this flow (already alerted within the
    # cooldown window, allow-listed, ...). See ``repeat`` for "counts towards an alert".
    alert: bool = True
    # Alert-aggregation key (attack family, rule or behaviour kind); None for benign/unknown.
    key: str | None = None
    # Machine-readable alert category for the dashboard (docs/CONTRACT.md, Phase 1c-a);
    # None for benign/unknown verdicts.
    kind: str | None = None
    # CT3-01: a user/global allow rule matched ("marked as fine"). The verdict is still the
    # real one from the other tiers, but no alert is raised.
    allowed: bool = False
    # Detector-defined identity of "the same ongoing activity" (e.g. (src, dst, port) for brute
    # force, (src,) for a scan). When set, alert aggregation uses it instead of (src, dst).
    group: tuple | None = None
    # Detector-specific alert cooldown (seconds of quiet before a new alert); None = default.
    cooldown_s: float | None = None
    # Set by the engine's alert aggregation (docs/CONTRACT.md, aggregation v2): the full
    # aggregation key, and ``repeat=True`` when this flow is a further occurrence of an alert
    # already raised for that key (the worker then updates that alert instead of adding one).
    alert_key: tuple | None = None
    repeat: bool = False
