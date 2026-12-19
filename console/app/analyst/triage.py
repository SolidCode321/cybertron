"""L1 triage: rules prior + optional gradient-boosting model (triage_model.joblib).

Input is the incident dict (docs/CONTRACT.md Phase 4 implementation notes). Output
``{verdict: true_positive|benign|uncertain, confidence, reasons[]}``; reasons are plain English.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.core.config import get_settings

log = logging.getLogger("cybertron.triage")

DECISIVE = {
    "host_reverse_shell", "host_download_exec", "host_miner", "host_service_shell",
    "host_shell_outbound",
}  # fmt: skip
WEAK = {"host_ml", "host_new_program", "unusual_activity"}
SEV = {"low": 0.2, "medium": 0.3, "high": 0.4, "critical": 0.5}
ESCALATE, AUTO_CLOSE, MIN_CLOSE_CONF = 0.6, 0.1, 0.9


def prior(d: dict[str, Any]) -> tuple[float, list[str]]:
    alerts = d.get("alerts") or []
    kinds = {a.get("kind") for a in alerts}
    reasons: list[str] = []
    s = max((SEV.get(a.get("severity"), 0.2) for a in alerts), default=0.0)
    if kinds and kinds <= WEAK:
        reasons.append("Only weak hints so far (a new or slightly odd program or behaviour).")
    else:
        if kinds & DECISIVE:
            s += 0.3
            reasons.append("A program behaved the way attackers' programs do.")
        if any(a.get("tier") == "host_rules" and a.get("severity") == "high" for a in alerts):
            s += 0.15
        n = len(d.get("tactics") or [])
        if n >= 2:
            s += 0.2 + (0.1 if n >= 3 else 0)
            reasons.append(f"{n} different steps of an attack were seen one after another.")
    if d.get("intel_hits"):
        s += 0.3
        reasons.append("An outside address involved is on a public list of known bad addresses.")
    if d.get("agent_count", 1) > 1:
        s += 0.05
    fp = d.get("feedback_fp", 0)
    if fp:
        strong = d.get("intel_hits") or kinds & DECISIVE
        s -= (0.1 if strong else 0.5) * min(fp, 2)
        reasons.append("You told us before that similar activity was fine.")
    return max(0.0, min(1.0, s)), reasons


class Model:
    def __init__(self, model_dir: str | Path | None) -> None:
        self.clf: Any = None
        self.vector: Any = None
        self.card: dict[str, Any] = {}
        base = Path(model_dir) if model_dir else None
        if base is None or not (base / "triage_model.joblib").is_file():
            return
        try:
            from cybertron_ml.triage_features import (  # noqa: PLC0415
                TRIAGE_FEATURE_VERSION,
                TRIAGE_FEATURES,
                triage_vector,
            )

            card = json.loads((base / "triage_card.json").read_text(encoding="utf-8"))
            if str(card.get("feature_version")) != str(TRIAGE_FEATURE_VERSION):
                raise ValueError("feature_version mismatch")
            if list(card.get("features") or []) != list(TRIAGE_FEATURES):
                raise ValueError("features differ from TRIAGE_FEATURES")
            import joblib  # noqa: PLC0415

            self.clf, self.card, self.vector = (
                joblib.load(base / "triage_model.joblib"),
                card,
                triage_vector,
            )
        except Exception as exc:  # noqa: BLE001 - never let a model stop triage
            self.clf = None
            log.info("triage model not used: %s", exc)

    def proba(self, d: dict[str, Any]) -> float:
        return float(self.clf.predict_proba([self.vector(d)])[0][1])


@lru_cache(maxsize=1)
def _model() -> Model:
    return Model(get_settings().model_dir)


def triage(d: dict[str, Any], model: Model | None = None) -> dict[str, Any]:
    model = model if model is not None else _model()
    p, reasons = prior(d)
    s, esc, close = p, ESCALATE, AUTO_CLOSE
    if model.clf is not None:
        try:
            s = 0.5 * p + 0.5 * model.proba(d)
            if p >= 0.8:
                s = max(s, p)  # a clear rule hit is never talked down by the model
            th = model.card.get("thresholds") or {}
            esc, close = float(th.get("escalate", esc)), float(th.get("auto_close_benign", close))
            reasons.append(
                "Our trained model agrees." if s >= esc else "Our trained model checked this too."
            )
        except Exception:  # noqa: BLE001
            log.exception("triage model failed; using rules only")
            s = p
    sev_high = any(a.get("severity") in ("high", "critical") for a in d.get("alerts") or [])
    if s >= esc:
        return {
            "verdict": "true_positive",
            "confidence": round(min(0.99, max(s, 0.5)), 3),
            "reasons": reasons,
        }
    if s <= close and not sev_high and not d.get("intel_hits") and (1 - s) >= MIN_CLOSE_CONF:
        return {"verdict": "benign", "confidence": round(1 - s, 3), "reasons": reasons}
    return {"verdict": "uncertain", "confidence": round(0.5, 3), "reasons": reasons}
