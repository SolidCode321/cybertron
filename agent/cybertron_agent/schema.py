"""Map nfstream NFlow objects to the FlowRecord contract (docs/CONTRACT.md)."""

from __future__ import annotations

import math
from typing import Any

from cybertron_agent.dnsnames import fill_name

REQUIRED_FIELDS = (
    "flow_start_ms",
    "flow_end_ms",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "bidirectional_packets",
    "bidirectional_bytes",
)

# FlowRecord key -> NFlow attribute
_INT_FIELDS = {
    "flow_start_ms": "bidirectional_first_seen_ms",
    "flow_end_ms": "bidirectional_last_seen_ms",
    "src_port": "src_port",
    "dst_port": "dst_port",
    "protocol": "protocol",
    "ip_version": "ip_version",
    "bidirectional_packets": "bidirectional_packets",
    "bidirectional_bytes": "bidirectional_bytes",
    "src2dst_packets": "src2dst_packets",
    "src2dst_bytes": "src2dst_bytes",
    "dst2src_packets": "dst2src_packets",
    "dst2src_bytes": "dst2src_bytes",
    "duration_ms": "bidirectional_duration_ms",
}
_STR_FIELDS = {
    "src_ip": "src_ip",
    "dst_ip": "dst_ip",
    "src_mac": "src_mac",
    "application_name": "application_name",
    "requested_server_name": "requested_server_name",
}

_DIRECTIONS = ("bidirectional", "src2dst", "dst2src")
_STATS = ("min", "mean", "stddev", "max")
_FLAGS = ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin")

# Flat list of statistical feature names (only present when statistical_analysis=True).
FEATURE_NAMES: tuple[str, ...] = tuple(
    [f"{d}_{s}_{m}" for d in _DIRECTIONS for m in ("ps", "piat_ms") for s in _STATS]
    + [f"{d}_{f}_packets" for d in _DIRECTIONS for f in _FLAGS]
)


def _num(value: Any) -> float | int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or math.isinf(f):
        return None
    return f


def _to_int(value: Any) -> int | None:
    n = _num(value)
    return None if n is None else int(n)


def flow_to_record(flow: Any) -> dict | None:
    """Convert an nfstream NFlow (or any object with the same attributes) to a FlowRecord.

    Returns None if the flow lacks the required fields (e.g. non-IP traffic).
    Optional fields that are missing/None/empty are omitted.
    """
    rec: dict[str, Any] = {}
    for key, attr in _INT_FIELDS.items():
        v = _to_int(getattr(flow, attr, None))
        if v is not None:
            rec[key] = v
    for key, attr in _STR_FIELDS.items():
        v = getattr(flow, attr, None)
        if v is not None and str(v) != "":
            rec[key] = str(v)

    if any(k not in rec for k in REQUIRED_FIELDS):
        return None
    fill_name(rec, getattr(getattr(flow, "udps", None), "dns_name", None))

    features: dict[str, float | int] = {}
    for name in FEATURE_NAMES:
        v = _num(getattr(flow, name, None))
        if v is not None:
            features[name] = v
    if features:
        rec["features"] = features
    return rec


def validate_record(rec: dict) -> bool:
    """Lightweight sanity check used by tests and the synthetic generator."""
    return isinstance(rec, dict) and all(rec.get(k) is not None for k in REQUIRED_FIELDS)
