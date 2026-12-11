"""Offline research: lowering the false-alarm rate of the per-device anomaly baseline (Tier 3).

    python -m cybertron_ml.baseline_research --csv ml/data/live/aws-agent-1-flows.csv \
        --out ml/reports/

Input: one agent's ``flows`` table exported to CSV (columns of ``console/app/models/flow.py``;
``features`` as a JSON string). The CSV is private: this module only writes *aggregates*
(``baseline_research.json``) - never rows, addresses or server names.

Labels (docs/CONTRACT.md, Phase 1c-c):

* **attack**  = flows flagged by Tier 1 (``tier == "rules"``) - in the reference export a
  real nmap SYN scan. Used only to measure attack recall.
* **excluded** = any other flow flagged by Tier 1/2 (verdict not benign/unknown, tier not
  ``anomaly``) - not eligible for baseline training, not scored.
* **benign**  = everything else (incl. flows the *global* anomaly model flagged), i.e. exactly
  the console's eligible flows. "Benign" is an assumption, not ground truth.

Protocol: rolling-origin, time-ordered (by console receive time). Fold *i* trains on every
eligible flow received in ``[0, t_i)`` and tests on ``[t_i, t_i + step)`` - only the past is
ever used, like the console's periodic retraining. The first folds tune (candidate selection),
the last ``--holdout`` folds are reported as held-out. Attack recall is measured with a
baseline trained only on eligible flows received *before the scan started* (strict), and,
as a secondary number, with every fold's model (as if the same scan arrived in that window).

Model inputs are rebuilt exactly as the console does (``flow_row_to_record`` in
``console/app/baseline.py``, re-implemented here because ``ml/`` must not import the console)
and turned into the canonical feature vector by :func:`cybertron_ml.features.from_flow_records`.
"""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import math
import sys
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from cybertron_ml.features import FEATURES, from_flow_records

# Directional fields the console persists as columns (may be missing from older exports).
DIRECTIONAL = ("src2dst_packets", "src2dst_bytes", "dst2src_packets", "dst2src_bytes")
FLAG_KEYS = ("syn", "ack", "fin", "rst", "psh", "urg", "ece", "cwr")
WELL_KNOWN_PORTS = (22, 53, 67, 68, 80, 123, 443, 853)
CONTEXT_FEATURES = [
    "ctx_proto_tcp",
    "ctx_proto_udp",
    "ctx_proto_icmp",
    "ctx_inbound",
    "ctx_port_wellknown",
    "ctx_port_system",
    "ctx_port_registered",
    "ctx_port_ephemeral",
    "ctx_freq_service",
    "ctx_freq_remote",
    "ctx_freq_app",
    "ctx_freq_remote_service",
]


# ================================================================== loading / records
def _ms(ts: Any) -> int:
    import pandas as pd  # noqa: PLC0415

    return round(pd.Timestamp(ts).timestamp() * 1000)


def _flags(features: Mapping[str, Any], direction: str) -> int:
    """Lower bound on the packets of a direction from its TCP flag counters."""
    vals = [features.get(f"{direction}_{f}_packets") or 0 for f in FLAG_KEYS]
    return int(max(vals)) if vals else 0


def split_directions(
    packets: int, nbytes: int, features: Mapping[str, Any]
) -> tuple[int, int, int, int]:
    """Estimate ``(src2dst_packets, src2dst_bytes, dst2src_packets, dst2src_bytes)``.

    Needed only for exports that lack the directional columns. With payload-byte accounting
    ``bytes = n1*m1 + n2*m2`` and ``packets = n1 + n2`` (``m`` = per-direction mean payload
    size from ``features``), which is solved exactly when ``m1 != m2``. Otherwise (e.g. a
    zero-payload SYN scan) packets are split by the per-direction TCP flag lower bounds.
    """
    m1 = float(features.get("src2dst_mean_ps") or 0.0)
    m2 = float(features.get("dst2src_mean_ps") or 0.0)
    n1: int | None = None
    if abs(m1 - m2) > 1e-9:
        est = (nbytes - packets * m2) / (m1 - m2)
        if math.isfinite(est):
            n1 = int(min(max(round(est), 0), packets))
    if n1 is None:
        l1, l2 = _flags(features, "src2dst"), _flags(features, "dst2src")
        if l1 + l2 > 0:
            n1 = int(round(packets * l1 / (l1 + l2)))
        elif any(features.get(f"dst2src_{k}") for k in ("max_ps", "max_piat_ms", "mean_ps")):
            n1 = packets // 2
        else:  # no reply statistics at all: one-way flow
            n1 = packets
    n2 = packets - n1
    b1 = int(round(min(max(n1 * m1, 0.0), nbytes)))
    return n1, b1, n2, int(nbytes) - b1


def load_csv(path: str | Path):
    """Read a flows export (see :func:`load_csv_frame`)."""
    import pandas as pd  # noqa: PLC0415

    return load_csv_frame(pd.read_csv(path, low_memory=False))


def load_csv_frame(df):
    """Parse ``features``, sort by receive time, fill/estimate the directional columns."""
    import pandas as pd  # noqa: PLC0415

    df = df.copy()
    df["features"] = [
        json.loads(f) if isinstance(f, str) and f.strip() else None for f in df["features"]
    ]
    df["received_at"] = pd.to_datetime(df["received_at"], format="ISO8601", utc=True)
    df = df.sort_values(["received_at", "id"] if "id" in df else ["received_at"])
    df = df.reset_index(drop=True)
    for col in DIRECTIONAL:
        if col not in df.columns:
            df[col] = np.nan
    missing = df["src2dst_packets"].isna()
    if missing.any():
        est = [
            split_directions(int(p), int(b), f or {})
            for p, b, f in zip(
                df.loc[missing, "packets"],
                df.loc[missing, "bytes"],
                df.loc[missing, "features"],
                strict=True,
            )
        ]
        df.loc[missing, list(DIRECTIONAL)] = np.asarray(est, dtype=float)
    df["directional_estimated"] = missing
    return df


def flow_row_to_record(row: Mapping[str, Any]) -> dict[str, Any]:
    """Same as ``console/app/baseline.py:flow_row_to_record`` on a CSV row (a mapping)."""

    def val(key: str) -> Any:
        v = row.get(key)
        if v is None:
            return None
        if isinstance(v, float) and math.isnan(v):
            return None
        return v

    def as_int(key: str) -> int | None:
        v = val(key)
        return int(v) if v is not None else None

    feats = val("features")
    rec: dict[str, Any] = {
        "flow_start_ms": _ms(row["flow_start"]),
        "flow_end_ms": _ms(row["flow_end"]),
        "src_ip": val("src_ip"),
        "src_port": as_int("src_port"),
        "dst_ip": val("dst_ip"),
        "dst_port": as_int("dst_port"),
        "protocol": as_int("protocol"),
        "ip_version": as_int("ip_version"),
        "src_mac": val("src_mac"),
        "bidirectional_packets": as_int("packets"),
        "bidirectional_bytes": as_int("bytes"),
        "src2dst_packets": as_int("src2dst_packets"),
        "src2dst_bytes": as_int("src2dst_bytes"),
        "dst2src_packets": as_int("dst2src_packets"),
        "dst2src_bytes": as_int("dst2src_bytes"),
        "duration_ms": as_int("duration_ms"),
        "application_name": val("application"),
        "requested_server_name": val("server_name"),
        "features": dict(feats) if feats else None,
    }
    return {k: v for k, v in rec.items() if v is not None}


def frame_features(df) -> np.ndarray:
    """Canonical feature matrix of a flows frame, via the console path (record -> features)."""
    cols = [c for c in df.columns if c != "features"]
    records = [
        flow_row_to_record({**dict(zip(cols, vals, strict=True)), "features": f})
        for vals, f in zip(df[cols].itertuples(index=False, name=None), df["features"], strict=True)
    ]
    return from_flow_records(records)


def _vectorised_features(df) -> np.ndarray:
    """Independent re-implementation of the feature formulas (used only as a cross-check)."""
    from cybertron_ml.features import BASE_FEATURES  # noqa: PLC0415

    n = len(df)
    feats = list(df["features"])
    base: dict[str, np.ndarray] = {}
    for name, _cic, key, scale in BASE_FEATURES:
        if key in df.columns:
            v = df[key].astype(float).to_numpy()
        else:
            v = np.array([float((f or {}).get(key) or 0.0) for f in feats])
        base[name] = np.nan_to_num(v, nan=0.0) * scale
    pk = base["fwd_packets"] + base["bwd_packets"]
    by = base["fwd_bytes"] + base["bwd_bytes"]
    dur = base["duration_us"] / 1e6
    with np.errstate(divide="ignore", invalid="ignore"):
        base["total_packets"] = pk
        base["total_bytes"] = by
        base["flow_bytes_per_s"] = np.where(dur > 0, by / dur, 0.0)
        base["flow_packets_per_s"] = np.where(dur > 0, pk / dur, 0.0)
        base["down_up_ratio"] = np.where(
            base["fwd_packets"] > 0, base["bwd_packets"] / base["fwd_packets"], 0.0
        )
        base["avg_packet_size"] = np.where(pk > 0, by / pk, 0.0)
    return np.column_stack([base[f] for f in FEATURES]).reshape(n, len(FEATURES))


def verify_features(df, sample: int = 500, seed: int = 0) -> float:
    """Max abs difference between the console path and an independent formula on a sample."""
    rng = np.random.default_rng(seed)
    idx = np.sort(rng.choice(len(df), size=min(sample, len(df)), replace=False))
    sub = df.iloc[idx]
    a = frame_features(sub)
    b = _vectorised_features(sub.assign(protocol=sub["protocol"].astype(float)))
    return float(np.max(np.abs(a - b))) if len(sub) else 0.0


# ================================================================== labels / context
def label_flows(df) -> np.ndarray:
    """``attack`` (Tier 1), ``excluded`` (other Tier 1/2 flags) or ``benign`` (eligible)."""
    verdict = df["verdict"].fillna("unknown").astype(str).to_numpy()
    tier = df["tier"].fillna("").astype(str).to_numpy()
    eligible = np.isin(verdict, ("benign", "unknown")) | (tier == "anomaly")
    out = np.where(eligible, "benign", "excluded").astype(object)
    out[(~eligible) & (tier == "rules")] = "attack"
    return out


def relabel_attack_window(d: Data, margin_s: float = 30.0) -> int:
    """Eligible flows between the same (source, remote) pair as a Tier-1 attack burst, within
    ``margin_s`` of it, are part of that attack (they slipped through as anomaly-only or
    unflagged flows). Marks them ``attack``; returns how many were relabelled.
    """
    atk = d.label == "attack"
    if not atk.any():
        return 0
    pairs = set(zip(d.src_ip[atk], d.remote[atk], strict=True))
    lo, hi = d.t[atk].min() - margin_s, d.t[atk].max() + margin_s
    m = (
        (d.label == "benign")
        & (d.t >= lo)
        & (d.t <= hi)
        & np.array([p in pairs for p in zip(d.src_ip, d.remote, strict=True)], dtype=bool)
    )
    d.label[m] = "attack"
    return int(m.sum())


def device_ips(df) -> set[str]:
    """The agent's own addresses: the most frequent private address(es) on either side."""
    c: Counter[str] = Counter()
    for ip in list(df["src_ip"]) + list(df["dst_ip"]):
        try:
            if ipaddress.ip_address(ip).is_private:
                c[ip] += 1
        except ValueError:
            continue
    if not c:
        return set()
    top = c.most_common(1)[0][1]
    return {ip for ip, n in c.items() if n >= 0.2 * top}


@dataclass
class Data:
    """Everything a candidate needs, row-aligned with the flows frame."""

    X: np.ndarray  # canonical features (n, 42)
    hours: np.ndarray  # receive time, hours since the first flow
    t: np.ndarray  # receive time, epoch seconds
    label: np.ndarray
    protocol: np.ndarray
    dst_port: np.ndarray
    src_port: np.ndarray
    inbound: np.ndarray
    remote: np.ndarray
    app: np.ndarray
    src_ip: np.ndarray

    def take(self, idx: np.ndarray) -> Data:
        return Data(**{k: getattr(self, k)[idx] for k in self.__dataclass_fields__})

    def __len__(self) -> int:
        return len(self.X)


def build_data(df) -> Data:
    own = device_ips(df)
    t = np.array([ts.timestamp() for ts in df["received_at"]], dtype=float)
    src = df["src_ip"].astype(str).to_numpy()
    dst = df["dst_ip"].astype(str).to_numpy()
    inbound = np.array([d in own and s not in own for s, d in zip(src, dst, strict=True)])
    remote = np.where(np.isin(src, list(own)), dst, src)
    return Data(
        X=frame_features(df),
        hours=(t - t.min()) / 3600.0 if len(t) else t,
        t=t,
        label=label_flows(df),
        protocol=df["protocol"].astype(int).to_numpy(),
        dst_port=df["dst_port"].astype(int).to_numpy(),
        src_port=df["src_port"].astype(int).to_numpy(),
        inbound=inbound,
        remote=remote.astype(object),
        app=df["application"].fillna("").astype(str).to_numpy().astype(object),
        src_ip=src.astype(object),
    )


def service_keys(d: Data) -> list[tuple[int, int]]:
    """``(protocol, min(src_port, dst_port))``: the service a flow belongs to.

    The lower port is the service side; this is robust to nfstream taking the server as the
    initiator for connections it first sees mid-stream (src 22/443 -> dst ephemeral).
    """
    svc = np.minimum(d.src_port, d.dst_port)
    return list(zip(d.protocol.tolist(), svc.tolist(), strict=True))


class ContextEncoder:
    """Per-flow context features learned from the training window only (no leakage).

    Protocol / direction / port-bucket indicators plus ``log1p`` frequencies of the flow's
    service ``(protocol, dst_port)``, remote address, application and remote+service in the
    training window. Training rows use leave-one-out counts so that "first time seen" looks
    the same in training as at scoring time.
    """

    def fit(self, d: Data) -> ContextEncoder:
        self.counts = {k: Counter(self._keys(d, k)) for k in ("service", "remote", "app", "rs")}
        return self

    @staticmethod
    def _keys(d: Data, kind: str) -> list:
        if kind == "service":
            return service_keys(d)
        if kind == "remote":
            return list(d.remote)
        if kind == "app":
            return list(d.app)
        return [(r, *k) for r, k in zip(d.remote, service_keys(d), strict=True)]

    def transform(self, d: Data, loo: bool = False) -> np.ndarray:
        p, port = d.protocol, np.minimum(d.src_port, d.dst_port)
        cols = [
            p == 6,
            p == 17,
            (p == 1) | (p == 58),
            d.inbound,
            np.isin(port, WELL_KNOWN_PORTS),
            (port < 1024) & ~np.isin(port, WELL_KNOWN_PORTS),
            (port >= 1024) & (port < 49152),
            port >= 49152,
        ]
        out = [np.asarray(c, dtype=float) for c in cols]
        for kind in ("service", "remote", "app", "rs"):
            c = self.counts[kind]
            n = np.array([c.get(k, 0) for k in self._keys(d, kind)], dtype=float)
            if loo:
                n = np.maximum(n - 1.0, 0.0)
            out.append(np.log1p(n))
        return np.column_stack(out) if len(d) else np.zeros((0, len(CONTEXT_FEATURES)))


# ================================================================== detectors
class Scorer:
    """``fit(Z)`` / ``score(Z)`` with sklearn's convention: lower score = more unusual."""

    def fit(self, Z: np.ndarray) -> Scorer:  # noqa: N803
        raise NotImplementedError

    def score(self, Z: np.ndarray) -> np.ndarray:  # noqa: N803
        raise NotImplementedError

    def model(self) -> Any:
        return self


class IForestScorer(Scorer):
    def __init__(self, n_estimators: int = 100, max_samples: Any = "auto") -> None:
        self.n_estimators, self.max_samples = n_estimators, max_samples

    def fit(self, Z):  # noqa: N803
        from sklearn.ensemble import IsolationForest  # noqa: PLC0415

        self.m = IsolationForest(
            n_estimators=self.n_estimators, max_samples=self.max_samples, random_state=42
        ).fit(Z)
        return self

    def score(self, Z):  # noqa: N803
        return self.m.score_samples(Z)

    def model(self):
        return self.m


class RobustZScorer(Scorer):
    """``-RMS`` of robust z-scores (median / 1.4826*MAD, std fallback), clipped at 50."""

    def fit(self, Z):  # noqa: N803
        self.med = np.median(Z, axis=0)
        mad = 1.4826 * np.median(np.abs(Z - self.med), axis=0)
        sd = Z.std(axis=0)
        self.scale = np.where(mad > 1e-9, mad, np.where(sd > 1e-9, sd, 1.0))
        return self

    def score(self, Z):  # noqa: N803
        z = np.clip(np.abs(Z - self.med) / self.scale, 0, 50)
        return -np.sqrt(np.mean(z**2, axis=1))


class MahalanobisScorer(Scorer):
    """``-`` squared Mahalanobis distance with a Ledoit-Wolf shrunk covariance."""

    def fit(self, Z):  # noqa: N803
        from sklearn.covariance import LedoitWolf  # noqa: PLC0415

        self.mu, self.sd = Z.mean(axis=0), Z.std(axis=0)
        self.sd[self.sd < 1e-9] = 1.0
        self.m = LedoitWolf().fit((Z - self.mu) / self.sd)
        return self

    def score(self, Z):  # noqa: N803
        return -self.m.mahalanobis((Z - self.mu) / self.sd)


class LOFScorer(Scorer):
    def __init__(self, n_neighbors: int = 20) -> None:
        self.k = n_neighbors

    def fit(self, Z):  # noqa: N803
        from sklearn.neighbors import LocalOutlierFactor  # noqa: PLC0415

        self.mu, self.sd = Z.mean(axis=0), Z.std(axis=0)
        self.sd[self.sd < 1e-9] = 1.0
        self.m = LocalOutlierFactor(n_neighbors=self.k, novelty=True).fit((Z - self.mu) / self.sd)
        return self

    def score(self, Z):  # noqa: N803
        return self.m.score_samples((Z - self.mu) / self.sd)


SCORERS: dict[str, Callable[[], Scorer]] = {
    "iforest": IForestScorer,
    "iforest200": lambda: IForestScorer(200),
    "robust_z": RobustZScorer,
    "mahalanobis": MahalanobisScorer,
    "lof": LOFScorer,
}


# ================================================================== candidates
@dataclass(frozen=True)
class Spec:
    """One candidate configuration."""

    name: str
    detector: str = "iforest"  # key of SCORERS, or "A&B" for an agreement ensemble
    q: float = 0.01  # target flag quantile
    calib: str = "train"  # "train" (training-score quantile) or "val" (last val_frac slice)
    context: bool = False
    per_service: int = 0  # >0: own sub-baseline for services with >= this many train flows
    val_frac: float = 0.2
    novelty: bool = False  # also flag flows of a service never seen in the training window
    complexity: int = 0  # for "simplest method" selection
    note: str = ""


def _calib_split(n: int, calib: str, val_frac: float) -> tuple[np.ndarray, np.ndarray]:
    idx = np.arange(n)
    if calib == "train":
        return idx, idx
    k = int(round(n * (1.0 - val_frac)))
    k = min(max(k, 1), n - 1)
    return idx[:k], idx[k:]


class Baseline:
    """A fitted candidate: transforms, scorer(s), threshold(s)."""

    def __init__(self, spec: Spec) -> None:
        self.spec = spec

    # ---------------------------------------------------------- inputs
    def _inputs(self, d: Data, loo: bool) -> np.ndarray:
        Z = np.arcsinh(d.X)  # noqa: N806
        if self.spec.context:
            Z = np.hstack([Z, self.ctx.transform(d, loo=loo)])  # noqa: N806
        return Z

    def _make(self) -> list[Scorer]:
        return [SCORERS[k]() for k in self.spec.detector.split("&")]

    # ---------------------------------------------------------- fit
    def fit(self, d: Data) -> Baseline:
        self.services = set(service_keys(d)) if self.spec.novelty else set()
        if self.spec.detector == "none":
            self.scorers, self.thresholds, self.sub = [], [], {}
            return self
        fit_idx, cal_idx = _calib_split(len(d), self.spec.calib, self.spec.val_frac)
        fit_d = d.take(fit_idx)
        if self.spec.context:
            self.ctx = ContextEncoder().fit(fit_d)
        Zf = self._inputs(fit_d, loo=True)  # noqa: N806
        same = self.spec.calib == "train"
        Zc = Zf if same else self._inputs(d.take(cal_idx), loo=False)  # noqa: N806
        self.scorers = [s.fit(Zf) for s in self._make()]
        self.thresholds = [float(np.quantile(s.score(Zc), self.spec.q)) for s in self.scorers]
        # per-service sub-baselines
        self.sub: dict[tuple[int, int], tuple[list[Scorer], list[float]]] = {}
        if self.spec.per_service:
            svc_f = service_keys(fit_d)
            svc_c = np.array([hash(k) for k in service_keys(d.take(cal_idx))])
            for key, n in Counter(svc_f).items():
                if n < self.spec.per_service:
                    continue
                mf = np.array([k == key for k in svc_f])
                mc = svc_c == hash(key)
                if mc.sum() < 20:
                    continue
                sc = [s.fit(Zf[mf]) for s in self._make()]
                th = [float(np.quantile(s.score(Zc[mc]), self.spec.q)) for s in sc]
                self.sub[key] = (sc, th)
        return self

    # ---------------------------------------------------------- score
    def flags(self, d: Data) -> np.ndarray:
        if len(d) == 0:
            return np.zeros(0, dtype=bool)
        if self.spec.detector == "none":
            return self.novel(d)
        Z = self._inputs(d, loo=False)  # noqa: N806
        out = np.ones(len(d), dtype=bool)
        for s, th in zip(self.scorers, self.thresholds, strict=True):
            out &= s.score(Z) < th
        if self.sub:
            keys = service_keys(d)
            for key, (sc, th) in self.sub.items():
                m = np.array([k == key for k in keys])
                if not m.any():
                    continue
                f = np.ones(int(m.sum()), dtype=bool)
                for s, t in zip(sc, th, strict=True):
                    f &= s.score(Z[m]) < t
                out[m] = f
        if self.spec.novelty:
            out |= self.novel(d)
        return out

    def novel(self, d: Data) -> np.ndarray:
        """Flows of a service this device never used in the training window."""
        return np.array([k not in self.services for k in service_keys(d)], dtype=bool)

    def size_bytes(self) -> int:
        import joblib  # noqa: PLC0415

        obj = {
            "models": [s.model() for s in self.scorers],
            "thresholds": self.thresholds,
            "services": self.services,
            "ctx": getattr(self, "ctx", None),
            "sub": {k: ([s.model() for s in v[0]], v[1]) for k, v in self.sub.items()},
        }
        buf = io.BytesIO()
        joblib.dump(obj, buf, compress=3)
        return len(buf.getvalue())


def default_specs() -> list[Spec]:
    return [
        Spec("B0 current: IF100, q=1% train", complexity=0, note="console today"),
        Spec("T1 q=0.5% train", q=0.005, complexity=0),
        Spec("T2 q=0.25% train", q=0.0025, complexity=0),
        Spec("T3 q=1% val-slice", calib="val", complexity=1),
        Spec("T4 q=0.5% val-slice", q=0.005, calib="val", complexity=1),
        Spec("T5 q=0.25% val-slice", q=0.0025, calib="val", complexity=1),
        Spec("C1 ctx, q=1% train", context=True, complexity=2),
        Spec("C2 ctx, q=1% val-slice", context=True, calib="val", complexity=3),
        Spec("C3 ctx, q=0.5% val-slice", context=True, q=0.005, calib="val", complexity=3),
        Spec("C4 ctx, q=0.25% val-slice", context=True, q=0.0025, calib="val", complexity=3),
        Spec("S1 per-service(>=300), q=1% val", per_service=300, calib="val", complexity=4),
        Spec(
            "S2 per-service(>=300)+ctx, q=0.5% val",
            per_service=300,
            context=True,
            q=0.005,
            calib="val",
            complexity=5,
        ),
        Spec("N0 novel service only", detector="none", novelty=True, complexity=1),
        Spec("N1 IF q=1% train + novel service", novelty=True, complexity=1),
        Spec(
            "N2 IF q=0.5% val-slice + novel svc", q=0.005, calib="val", novelty=True, complexity=2
        ),  # fmt: skip
        Spec(
            "N3 IF q=0.25% val-slice + novel svc", q=0.0025, calib="val", novelty=True, complexity=2
        ),  # fmt: skip
        Spec(
            "N4 IF&LOF q=1% val + novel svc",
            detector="iforest&lof",
            calib="val",
            novelty=True,
            complexity=5,
        ),  # fmt: skip
        Spec(
            "M1 Mahal q=0.5% val + novel svc",
            detector="mahalanobis",
            q=0.005,
            calib="val",
            novelty=True,
            complexity=2,
        ),  # fmt: skip
        Spec(
            "M2 Mahal q=0.25% val + novel svc",
            detector="mahalanobis",
            q=0.0025,
            calib="val",
            novelty=True,
            complexity=2,
        ),  # fmt: skip
        Spec(
            "M3 Mahal q=0.1% val + novel svc",
            detector="mahalanobis",
            q=0.001,
            calib="val",
            novelty=True,
            complexity=2,
        ),  # fmt: skip
        Spec("D1 robust-z, q=1% val", detector="robust_z", calib="val", complexity=2),
        Spec("D2 Mahalanobis(LW), q=1% val", detector="mahalanobis", calib="val", complexity=2),
        Spec("D3 LOF(k=20), q=1% val", detector="lof", calib="val", complexity=3),
        Spec("D4 LOF(k=20)+ctx, q=1% val", detector="lof", context=True, calib="val", complexity=4),
        Spec("E1 IF&LOF agree, q=1% val", detector="iforest&lof", calib="val", complexity=4),
        Spec(
            "E2 IF&LOF agree +ctx, q=1% val",
            detector="iforest&lof",
            context=True,
            calib="val",
            complexity=5,
        ),
        Spec(
            "E3 IF&Mahal agree +ctx, q=1% val",
            detector="iforest&mahalanobis",
            context=True,
            calib="val",
            complexity=5,
        ),
    ]


# ================================================================== alert-level smoothing
def count_alerts(
    t: np.ndarray,
    key: Sequence[Any],
    flags: np.ndarray,
    k: int = 1,
    m_s: float = 300.0,
    window_s: float = 900.0,
) -> int:
    """Alerts the console would raise, with a k-of-m gate in front of its aggregation.

    Per ``key`` (the console's anomaly alert key is ``(agent, src_ip)``): a new alert opens
    when ``k`` flagged flows fall within ``m_s`` seconds and no alert of the key is active;
    an alert stays active while flagged flows keep arriving within ``window_s`` of the
    previous one (the console's sliding ``anomaly_window_s`` = 900 s).
    """
    order = np.argsort(t, kind="stable")
    recent: dict[Any, deque] = defaultdict(deque)
    last: dict[Any, float] = {}
    alerts = 0
    for i in order:
        if not flags[i]:
            continue
        ti, ki = float(t[i]), key[i]
        if ki in last and ti - last[ki] <= window_s:
            last[ki] = ti  # repeat of the active alert
            continue
        q = recent[ki]
        q.append(ti)
        while q and ti - q[0] > m_s:
            q.popleft()
        if len(q) >= k:
            alerts += 1
            last[ki] = ti
            q.clear()
    return alerts


# ================================================================== synthetic shape probe
def exfil_probe(d: Data, up: float = 50.0, slow: float = 5.0) -> Data:
    """Synthetic "exfiltration" variants of real flows: ``up`` x more uploaded packets/bytes
    over a ``slow`` x longer flow (same service, same remote, same packet sizes).

    Not an attack recording - a probe of whether a candidate still reacts to an unusual flow
    *shape* on a known service (the scan only tests novelty). Derived features recomputed.
    """
    i = {f: k for k, f in enumerate(FEATURES)}
    X = d.X.copy()  # noqa: N806
    X[:, i["fwd_packets"]] *= up
    X[:, i["fwd_bytes"]] *= up
    X[:, i["duration_us"]] *= slow
    pk = X[:, i["fwd_packets"]] + X[:, i["bwd_packets"]]
    by = X[:, i["fwd_bytes"]] + X[:, i["bwd_bytes"]]
    dur = X[:, i["duration_us"]] / 1e6
    with np.errstate(divide="ignore", invalid="ignore"):
        X[:, i["total_packets"]] = pk
        X[:, i["total_bytes"]] = by
        X[:, i["flow_bytes_per_s"]] = np.where(dur > 0, by / dur, 0.0)
        X[:, i["flow_packets_per_s"]] = np.where(dur > 0, pk / dur, 0.0)
        fwd = X[:, i["fwd_packets"]]
        X[:, i["down_up_ratio"]] = np.where(fwd > 0, X[:, i["bwd_packets"]] / fwd, 0.0)
        X[:, i["avg_packet_size"]] = np.where(pk > 0, by / pk, 0.0)
    out = d.take(np.arange(len(d)))
    out.X = X
    return out


# ================================================================== evaluation
@dataclass
class Fold:
    index: int
    t0: float  # hours
    t1: float
    role: str  # "tune" | "holdout"


def make_folds(hours_max: float, first: float, step: float, holdout: int) -> list[Fold]:
    starts = []
    t = first
    while t < hours_max:
        starts.append(t)
        t += step
    if len(starts) < 3:
        raise ValueError("need at least 3 folds: lower --first or --step")
    n = len(starts)
    return [
        Fold(i, s, s + step, "holdout" if i >= n - holdout else "tune")
        for i, s in enumerate(starts)
    ]


SMOOTHING = [(1, 300.0), (2, 300.0), (3, 300.0), (5, 600.0)]


@dataclass
class Result:
    spec: Spec
    fold_fp: list[float] = field(default_factory=list)
    fold_n: list[int] = field(default_factory=list)
    fold_recall: list[float] = field(default_factory=list)
    fold_alerts: dict[str, list[float]] = field(default_factory=dict)
    strict_recall: float | None = None
    strict_alert: dict[str, bool] = field(default_factory=dict)
    exfil_recall: dict[str, float] = field(default_factory=dict)
    train_s: float = 0.0
    size_kb: float = 0.0


def _mean_sd(xs: Sequence[float]) -> tuple[float, float]:
    if not xs:
        return float("nan"), float("nan")
    a = np.asarray(xs, dtype=float)
    return float(a.mean()), float(a.std(ddof=1)) if len(a) > 1 else 0.0


def evaluate(
    data: Data,
    specs: Iterable[Spec],
    folds: Sequence[Fold],
    min_train: int = 500,
    log: Callable[[str], None] = lambda s: None,
) -> tuple[list[Result], dict[str, Any]]:
    benign = data.label == "benign"
    attack = data.label == "attack"
    atk = data.take(np.flatnonzero(attack))
    scan_start = float(atk.hours.min()) if len(atk) else None
    pre = np.flatnonzero(benign & (data.hours < scan_start)) if scan_start is not None else None
    info: dict[str, Any] = {
        "n_flows": int(len(data)),
        "n_benign": int(benign.sum()),
        "n_attack": int(attack.sum()),
        "n_excluded": int((data.label == "excluded").sum()),
        "hours": round(float(data.hours.max()), 2),
        "scan_start_h": round(scan_start, 3) if scan_start is not None else None,
        "n_train_before_scan": int(len(pre)) if pre is not None else 0,
        "folds": [],
    }
    for f in folds:
        tr = np.flatnonzero(benign & (data.hours < f.t0))
        te = np.flatnonzero(benign & (data.hours >= f.t0) & (data.hours < f.t1))
        info["folds"].append(
            {
                "fold": f.index,
                "train_h": [0, f.t0],
                "test_h": [f.t0, f.t1],
                "role": f.role,
                "n_train": int(len(tr)),
                "n_test": int(len(te)),
            }  # fmt: skip
        )
    results = []
    for spec in specs:
        r = Result(spec)
        log(f"  {spec.name}")
        for f in folds:
            tr = np.flatnonzero(benign & (data.hours < f.t0))
            te = np.flatnonzero(benign & (data.hours >= f.t0) & (data.hours < f.t1))
            if len(tr) < min_train or len(te) == 0:
                continue
            started = time.monotonic()
            b = Baseline(spec).fit(data.take(tr))
            elapsed = time.monotonic() - started
            d_te = data.take(te)
            fl = b.flags(d_te)
            r.fold_fp.append(float(fl.mean()))
            r.fold_n.append(int(len(te)))
            if len(atk):
                r.fold_recall.append(float(b.flags(atk).mean()))
            test_hours = max(f.t1 - f.t0, 1e-9)
            for k, m in SMOOTHING:
                a = count_alerts(d_te.t, d_te.src_ip, fl, k, m)
                r.fold_alerts.setdefault(f"k{k}/m{int(m / 60)}", []).append(a * 24.0 / test_hours)
            if f is folds[-1]:
                r.train_s, r.size_kb = elapsed, b.size_bytes() / 1024
                tcp = d_te.take(np.flatnonzero((d_te.protocol == 6) & (d_te.X[:, 2] >= 3)))
                for up, slow in ((50.0, 5.0), (10.0, 2.0)):
                    if len(tcp):
                        fl_x = b.flags(exfil_probe(tcp, up, slow))
                        r.exfil_recall[f"x{int(up)}"] = float(fl_x.mean())
        if pre is not None and len(pre) >= min_train:
            b = Baseline(spec).fit(data.take(pre))
            fa = b.flags(atk)
            r.strict_recall = float(fa.mean())
            for k, m in SMOOTHING:
                r.strict_alert[f"k{k}/m{int(m / 60)}"] = (
                    count_alerts(atk.t, atk.src_ip, fa, k, m) > 0
                )
        results.append(r)
    return results, info


def global_reference(data: Data, folds: Sequence[Fold], model_dir: Path) -> dict[str, Any] | None:
    """Flag rates of the global CIC-IDS2017 anomaly model on the same test windows."""
    path, card = model_dir / "anomaly.joblib", model_dir / "model_card.json"
    if not path.exists() or not card.exists():
        return None
    import joblib  # noqa: PLC0415

    model = joblib.load(path)
    th = json.loads(card.read_text())["thresholds"]["anomaly_score"]
    benign = data.label == "benign"
    fps, roles = [], []
    for f in folds:
        te = np.flatnonzero(benign & (data.hours >= f.t0) & (data.hours < f.t1))
        if len(te):
            fps.append(float((model.score_samples(data.X[te]) < th).mean()))
            roles.append(f.role)
    atk = data.label == "attack"
    rec = float((model.score_samples(data.X[atk]) < th).mean()) if atk.any() else None
    return {"fold_fp": fps, "roles": roles, "recall": rec, "threshold": th}


def summarise(results: Sequence[Result], folds: Sequence[Fold]) -> list[dict[str, Any]]:
    roles = [f.role for f in folds]
    rows = []
    for r in results:
        # folds actually evaluated align with the tail of `folds` (early ones may be skipped)
        rr = roles[len(roles) - len(r.fold_fp) :]
        tune = [x for x, ro in zip(r.fold_fp, rr, strict=True) if ro == "tune"]
        hold = [x for x, ro in zip(r.fold_fp, rr, strict=True) if ro == "holdout"]
        recall_t = [x for x, ro in zip(r.fold_recall, rr, strict=True) if ro == "tune"]
        alerts = {}
        for key, vals in r.fold_alerts.items():
            alerts[key] = {
                "tune_per_day": _mean_sd(
                    [v for v, ro in zip(vals, rr, strict=True) if ro == "tune"]
                ),
                "holdout_per_day": _mean_sd(
                    [v for v, ro in zip(vals, rr, strict=True) if ro == "holdout"]
                ),
            }
        rows.append(
            {
                "name": r.spec.name,
                "complexity": r.spec.complexity,
                "detector": r.spec.detector,
                "q": r.spec.q,
                "tune_fp": _mean_sd(tune),
                "holdout_fp": _mean_sd(hold),
                "fold_fp": [round(x, 5) for x in r.fold_fp],
                "fold_recall": [round(x, 4) for x in r.fold_recall],
                "fold_recall_mean_sd": _mean_sd(r.fold_recall),
                "tune_recall": _mean_sd(recall_t),
                "strict_recall": r.strict_recall,
                "strict_alert": r.strict_alert,
                "exfil_probe_recall": r.exfil_recall,
                "alerts": alerts,
                "train_s": round(r.train_s, 3),
                "size_kb": round(r.size_kb, 1),
            }
        )
    return rows


def choose(rows: Sequence[Mapping[str, Any]], fp_max: float = 0.01, recall_min: float = 0.9):
    """Pick a candidate using the *tuning* folds only.

    Eligible: tuning FP mean < ``fp_max`` and attack recall >= ``recall_min`` (strict, pre-scan
    model), with a robustness margin (tuning mean + 2 sd < ``fp_max``). Among those: simplest
    first, then the largest quantile ``q`` (most sensitive, and a threshold estimated from
    more than a handful of validation scores), then the lower tuning FP. Candidates without a
    flow-shape detector (novelty only) are ablations: Tier 3 must keep scoring the shape of
    flows on known services, so they are never chosen. Returns ``(row, targets_met)``.
    """

    def recall(r):
        return r["strict_recall"] if r["strict_recall"] is not None else r["tune_recall"][0]

    shape = [r for r in rows if r.get("detector") != "none"] or list(rows)
    good = [
        r
        for r in shape
        if r["tune_fp"][0] < fp_max
        and r["tune_fp"][0] + 2 * r["tune_fp"][1] < fp_max
        and recall(r) >= recall_min
    ]
    if good:
        return min(good, key=lambda r: (r["complexity"], -r["q"], r["tune_fp"][0])), True
    return min(shape, key=lambda r: (r["tune_fp"][0], -recall(r))), False


# ================================================================== CLI
def _pct(ms: tuple[float, float]) -> str:
    m, s = ms
    return "n/a" if math.isnan(m) else f"{100 * m:.2f} ± {100 * s:.2f}%"


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m cybertron_ml.baseline_research")
    p.add_argument("--csv", required=True, help="flows export of one agent (private)")
    p.add_argument("--out", default="ml/reports/", help="directory for baseline_research.json")
    p.add_argument("--first", type=float, default=3.0, help="first fold origin (hours)")
    p.add_argument("--step", type=float, default=1.5, help="test window per fold (hours)")
    p.add_argument("--holdout", type=int, default=3, help="number of final held-out folds")
    p.add_argument(
        "--no-relabel", action="store_true", help="keep anomaly-only scan flows as benign"
    )
    p.add_argument("--model-dir", default=None, help="global model dir (default ml/artifacts)")
    args = p.parse_args(argv)

    def log(s: str) -> None:
        print(s, file=sys.stderr, flush=True)

    log("loading ...")
    df = load_csv(args.csv)
    data = build_data(df)
    diff = verify_features(df)
    log(f"feature cross-check max |diff| = {diff:g}")
    relabelled = 0 if args.no_relabel else relabel_attack_window(data)
    log(f"relabelled {relabelled} eligible flows inside the attack burst as attack")
    folds = make_folds(float(data.hours.max()), args.first, args.step, args.holdout)
    log("evaluating candidates ...")
    results, info = evaluate(data, default_specs(), folds, log=log)
    rows = summarise(results, folds)
    chosen, met = choose(rows)
    model_dir = Path(args.model_dir) if args.model_dir else Path(__file__).parents[1] / "artifacts"
    glob = global_reference(data, folds, model_dir)
    info.update(
        {
            "feature_crosscheck_max_abs_diff": diff,
            "relabelled_attack_flows": relabelled,
            "directional_estimated_fraction": round(float(df["directional_estimated"].mean()), 4),
            "global_model": glob,
            "candidates": rows,
            "chosen": chosen["name"],
            "targets_met_on_tuning": met,
        }
    )
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "baseline_research.json").write_text(json.dumps(info, indent=2, default=float))
    head = [("candidate", 42), ("tune FP", 16), ("held-out FP", 16), ("recall", 7),
            ("fold rec", 14), ("ex50", 6), ("ex10", 6), ("alerts/d k1", 12), ("k3/5m", 8),
            ("train s", 7), ("KB", 6)]  # fmt: skip
    print(" ".join(h.ljust(w) if k == 0 else h.rjust(w) for k, (h, w) in enumerate(head)))
    for r in rows:
        a1 = r["alerts"].get("k1/m5", {}).get("holdout_per_day", (float("nan"), 0))[0]
        a3 = r["alerts"].get("k3/m5", {}).get("holdout_per_day", (float("nan"), 0))[0]
        sr = r["strict_recall"]
        fr = r["fold_recall_mean_sd"]
        ex = r["exfil_probe_recall"]
        print(
            f"{r['name']:42s} {_pct(r['tune_fp']):>16s} {_pct(r['holdout_fp']):>16s} "
            f"{(sr if sr is not None else float('nan')):7.3f} "
            f"{fr[0]:6.3f}±{fr[1]:.3f} {ex.get('x50', float('nan')):6.3f} "
            f"{ex.get('x10', float('nan')):6.3f} "
            f"{a1:12.1f} {a3:8.1f} {r['train_s']:7.2f} "
            f"{r['size_kb']:6.0f}"
        )
    print(f"\nchosen: {chosen['name']} (targets met on tuning folds: {met})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
