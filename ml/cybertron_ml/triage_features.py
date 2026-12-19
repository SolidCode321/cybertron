"""L1 triage feature space shared by training and the console (docs/CONTRACT.md, Phase 4).

Stdlib only. ``triage_vector(incident)`` never raises; missing/malformed keys -> neutral defaults.

Incident dict (the console must build exactly this):
  alerts: list of {kind, tier, severity, confidence, created_ms, agent_id, detail}
          tier in rules|ml|anomaly|host_rules|host_ml|host_baseline
          severity: low|medium|high|critical
  attack: list of ATT&CK technique ids            tactics: list of tactic names in time order
  intel_hits: int                                 entities: {ips, domains, processes, files}
  novel_entities: int (entities unseen in the baseline)
  feedback_fp: int (times the user marked the same entity a false positive)
  agent_count: int                                duration_s: float
Tactic names: execution, persistence, privilege_escalation, defense_evasion, credential_access,
discovery, lateral_movement, collection, command_and_control, exfiltration, impact,
reconnaissance, initial_access.
"""

from __future__ import annotations

import math
from typing import Any

TRIAGE_FEATURE_VERSION = "1"

SEVERITIES = ["low", "medium", "high", "critical"]
TIERS = ["rules", "ml", "anomaly", "host_rules", "host_ml", "host_baseline"]
CHAIN = [
    "execution", "persistence", "privilege_escalation", "credential_access", "discovery",
    "lateral_movement", "command_and_control", "exfiltration", "impact",
]  # fmt: skip

TRIAGE_FEATURES: list[str] = (
    [f"sev_{s}" for s in SEVERITIES]
    + ["max_sev", "n_alerts"]
    + [f"tier_{t}" for t in TIERS]
    + ["distinct_kinds", "tactic_count"]
    + [f"tactic_{t}" for t in CHAIN]
    + ["intel_hits", "novel_entities", "feedback_fp", "log_duration_s", "agent_count"]
)


def _num(v: Any, default: float = 0.0) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    return f if math.isfinite(f) else default


def _lst(v: Any) -> list:
    return v if isinstance(v, list) else []


def _alerts(incident: Any) -> list[dict]:
    inc = incident if isinstance(incident, dict) else {}
    return [a for a in _lst(inc.get("alerts")) if isinstance(a, dict)]


def _sev(a: dict) -> int:
    s = a.get("severity")
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def triage_vector(incident: dict) -> list[float]:
    inc = incident if isinstance(incident, dict) else {}
    al = _alerts(inc)
    sev = [_sev(a) for a in al]
    tactics = {t for t in _lst(inc.get("tactics")) if isinstance(t, str)}
    return [
        *[float(sev.count(i)) for i in range(len(SEVERITIES))],
        float(max(sev, default=0)),
        float(len(al)),
        *[float(sum(a.get("tier") == t for a in al)) for t in TIERS],
        float(len({a.get("kind") for a in al})),
        float(len(tactics)),
        *[float(t in tactics) for t in CHAIN],
        max(_num(inc.get("intel_hits")), 0.0),
        max(_num(inc.get("novel_entities")), 0.0),
        max(_num(inc.get("feedback_fp")), 0.0),
        math.log1p(max(_num(inc.get("duration_s")), 0.0)),
        max(_num(inc.get("agent_count"), 1.0), 0.0),
    ]


PRIOR_CLOSE, PRIOR_ESCALATE = 0.25, 0.5


def triage_prior(incident: dict) -> float:
    """Rules-only P(attack): used when no trained model is available."""
    al = _alerts(incident)
    if not al:
        return 0.1
    top = max(_sev(a) for a in al)
    if not any(a.get("tier") in ("rules", "host_rules") for a in al):  # ml/anomaly/baseline only
        return 0.2 if top == 0 else 0.35
    tactics = {t for t in _lst((incident or {}).get("tactics")) if isinstance(t, str)}
    p = 0.6 + 0.1 * (top >= 2) + 0.1 * (len(tactics) >= 2)
    p += 0.1 * (_num((incident or {}).get("intel_hits")) > 0)
    p -= 0.2 * (_num((incident or {}).get("feedback_fp")) > 0)
    return min(max(p, 0.05), 0.95)
