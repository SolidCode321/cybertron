"""Canonical feature space shared by training (CIC-IDS2017) and live scoring (agent FlowRecords).

This module is the single source of truth: ``ml/`` uses it to build training matrices from
CIC-IDS2017 CSVs, and the console uses it to turn live agent flows into model input. Both
paths go through the same feature list, units and derived-feature formulas.

Units (canonical = CICFlowMeter's):
  * durations / inter-arrival times: microseconds
  * packet sizes / byte counts: payload bytes (the agent runs nfstream with
    accounting_mode=3 so its sizes are payload sizes too)

Known domain gaps (documented in the benchmark report):
  * nfstream timestamps have millisecond resolution, CICFlowMeter microsecond.
  * Flag counters are computed by different implementations.
  * ``Destination Port`` is deliberately NOT a feature: on CIC-IDS2017 it is a shortcut
    (attacks target 21/22/80) that does not generalise; ports are the rules tier's job.

Only numpy is needed at import time; pandas is imported lazily for the training path.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any

FEATURE_VERSION = "1"

# (canonical name, CIC-IDS2017 column, agent FlowRecord key, scale agent->canonical)
# Agent keys are looked up first at the top level of the FlowRecord, then in rec["features"].
_US_PER_MS = 1000.0
BASE_FEATURES: list[tuple[str, str, str, float]] = [
    ("duration_us", "Flow Duration", "duration_ms", _US_PER_MS),
    ("protocol", "Protocol", "protocol", 1.0),
    ("fwd_packets", "Total Fwd Packets", "src2dst_packets", 1.0),
    ("bwd_packets", "Total Backward Packets", "dst2src_packets", 1.0),
    ("fwd_bytes", "Total Length of Fwd Packets", "src2dst_bytes", 1.0),
    ("bwd_bytes", "Total Length of Bwd Packets", "dst2src_bytes", 1.0),
    ("fwd_pkt_len_max", "Fwd Packet Length Max", "src2dst_max_ps", 1.0),
    ("fwd_pkt_len_min", "Fwd Packet Length Min", "src2dst_min_ps", 1.0),
    ("fwd_pkt_len_mean", "Fwd Packet Length Mean", "src2dst_mean_ps", 1.0),
    ("fwd_pkt_len_std", "Fwd Packet Length Std", "src2dst_stddev_ps", 1.0),
    ("bwd_pkt_len_max", "Bwd Packet Length Max", "dst2src_max_ps", 1.0),
    ("bwd_pkt_len_min", "Bwd Packet Length Min", "dst2src_min_ps", 1.0),
    ("bwd_pkt_len_mean", "Bwd Packet Length Mean", "dst2src_mean_ps", 1.0),
    ("bwd_pkt_len_std", "Bwd Packet Length Std", "dst2src_stddev_ps", 1.0),
    ("pkt_len_min", "Min Packet Length", "bidirectional_min_ps", 1.0),
    ("pkt_len_max", "Max Packet Length", "bidirectional_max_ps", 1.0),
    ("pkt_len_mean", "Packet Length Mean", "bidirectional_mean_ps", 1.0),
    ("pkt_len_std", "Packet Length Std", "bidirectional_stddev_ps", 1.0),
    ("flow_iat_mean", "Flow IAT Mean", "bidirectional_mean_piat_ms", _US_PER_MS),
    ("flow_iat_std", "Flow IAT Std", "bidirectional_stddev_piat_ms", _US_PER_MS),
    ("flow_iat_max", "Flow IAT Max", "bidirectional_max_piat_ms", _US_PER_MS),
    ("flow_iat_min", "Flow IAT Min", "bidirectional_min_piat_ms", _US_PER_MS),
    ("fwd_iat_mean", "Fwd IAT Mean", "src2dst_mean_piat_ms", _US_PER_MS),
    ("fwd_iat_std", "Fwd IAT Std", "src2dst_stddev_piat_ms", _US_PER_MS),
    ("fwd_iat_max", "Fwd IAT Max", "src2dst_max_piat_ms", _US_PER_MS),
    ("fwd_iat_min", "Fwd IAT Min", "src2dst_min_piat_ms", _US_PER_MS),
    ("bwd_iat_mean", "Bwd IAT Mean", "dst2src_mean_piat_ms", _US_PER_MS),
    ("bwd_iat_std", "Bwd IAT Std", "dst2src_stddev_piat_ms", _US_PER_MS),
    ("bwd_iat_max", "Bwd IAT Max", "dst2src_max_piat_ms", _US_PER_MS),
    ("bwd_iat_min", "Bwd IAT Min", "dst2src_min_piat_ms", _US_PER_MS),
    ("fin_count", "FIN Flag Count", "bidirectional_fin_packets", 1.0),
    ("syn_count", "SYN Flag Count", "bidirectional_syn_packets", 1.0),
    ("rst_count", "RST Flag Count", "bidirectional_rst_packets", 1.0),
    ("psh_count", "PSH Flag Count", "bidirectional_psh_packets", 1.0),
    ("ack_count", "ACK Flag Count", "bidirectional_ack_packets", 1.0),
    ("urg_count", "URG Flag Count", "bidirectional_urg_packets", 1.0),
]

# Derived features are computed from the canonical base values with the same formula in both
# domains (instead of trusting CIC's precomputed columns, which contain inf/NaN).
DERIVED_FEATURES: list[str] = [
    "total_packets",
    "total_bytes",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "down_up_ratio",
    "avg_packet_size",
]

FEATURES: list[str] = [b[0] for b in BASE_FEATURES] + DERIVED_FEATURES

# --- labels -------------------------------------------------------------------------------
# CIC-IDS2017 label -> attack family used by the supervised tier.
LABEL_FAMILY: dict[str, str] = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "Bot": "Bot",
    "Web Attack - Brute Force": "WebAttack",
    "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
}
# Too rare to learn (11 and 36 flows): held out of supervised training and used as the
# "novel attack" test set for the anomaly tier.
NOVEL_LABELS: frozenset[str] = frozenset({"Heartbleed", "Infiltration"})
FAMILIES: list[str] = sorted(set(LABEL_FAMILY.values()))


def normalize_label(raw: str) -> str:
    """Fix CIC-IDS2017's broken encoding ('Web Attack \\ufffd Brute Force') and whitespace."""
    s = str(raw).strip()
    for bad in ("�", "\x96", "–", "�"):
        s = s.replace(bad, "-")
    return " ".join(s.split())


# --- live path (console) ----------------------------------------------------------------------
def _get(rec: Mapping[str, Any], key: str) -> float | None:
    v = rec.get(key)
    if v is None:
        feats = rec.get("features") or {}
        v = feats.get(key)
    if v is None:
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _derive(base: dict[str, float]) -> dict[str, float]:
    pk = base["fwd_packets"] + base["bwd_packets"]
    by = base["fwd_bytes"] + base["bwd_bytes"]
    dur_s = base["duration_us"] / 1e6
    return {
        "total_packets": pk,
        "total_bytes": by,
        "flow_bytes_per_s": by / dur_s if dur_s > 0 else 0.0,
        "flow_packets_per_s": pk / dur_s if dur_s > 0 else 0.0,
        "down_up_ratio": (
            base["bwd_packets"] / base["fwd_packets"] if base["fwd_packets"] > 0 else 0.0
        ),
        "avg_packet_size": by / pk if pk > 0 else 0.0,
    }


def from_flow_record(rec: Mapping[str, Any]) -> list[float]:
    """Agent FlowRecord (docs/CONTRACT.md) -> canonical feature vector (len == len(FEATURES)).

    Missing values become 0.0. If duration_ms is absent it is computed from flow_end/start.
    """
    base: dict[str, float] = {}
    for name, _cic, key, scale in BASE_FEATURES:
        v = _get(rec, key)
        if v is None and name == "duration_us":
            s, e = _get(rec, "flow_start_ms"), _get(rec, "flow_end_ms")
            v = (e - s) if s is not None and e is not None else None
        base[name] = (v * scale) if v is not None else 0.0
    base.update(_derive(base))
    return [float(base[f]) for f in FEATURES]


def from_flow_records(recs: Iterable[Mapping[str, Any]]):
    """Batch version returning a float64 numpy array of shape (n, len(FEATURES))."""
    import numpy as np

    rows = [from_flow_record(r) for r in recs]
    return np.asarray(rows, dtype=np.float64).reshape(len(rows), len(FEATURES))


# --- training path (CIC-IDS2017) --------------------------------------------------------------
def from_cic_frame(df):
    """CIC-IDS2017 DataFrame (columns stripped of whitespace) -> canonical feature DataFrame.

    Non-finite values become 0. Raises KeyError if a required CIC column is missing.
    """
    import numpy as np
    import pandas as pd

    out = pd.DataFrame(index=df.index)
    for name, cic, _key, _scale in BASE_FEATURES:
        col = pd.to_numeric(df[cic], errors="coerce").astype("float64")
        out[name] = col.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    # Negative durations/IATs exist in CIC-IDS2017 (clock artefacts): clamp to 0.
    timing = ("duration", "flow_iat", "fwd_iat", "bwd_iat")
    for name in [f for f in out.columns if f.startswith(timing)]:
        out[name] = out[name].clip(lower=0.0)
    pk = out["fwd_packets"] + out["bwd_packets"]
    by = out["fwd_bytes"] + out["bwd_bytes"]
    dur_s = out["duration_us"] / 1e6
    with np.errstate(divide="ignore", invalid="ignore"):
        out["total_packets"] = pk
        out["total_bytes"] = by
        out["flow_bytes_per_s"] = np.where(dur_s > 0, by / dur_s, 0.0)
        out["flow_packets_per_s"] = np.where(dur_s > 0, pk / dur_s, 0.0)
        out["down_up_ratio"] = np.where(
            out["fwd_packets"] > 0, out["bwd_packets"] / out["fwd_packets"], 0.0
        )
        out["avg_packet_size"] = np.where(pk > 0, by / pk, 0.0)
    return out[FEATURES]
