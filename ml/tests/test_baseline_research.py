"""Tests for the per-device baseline research module (synthetic flows only, no private data)."""

from __future__ import annotations

import json

import numpy as np
import pandas as pd
import pytest

from cybertron_ml import baseline_research as br
from cybertron_ml.features import FEATURES, from_flow_records

DEVICE = "10.0.0.5"
T0 = pd.Timestamp("2026-01-01T00:00:00Z")


def _feats(m1: float, m2: float, syn1: int = 0, syn2: int = 0, ack1: int = 0, ack2: int = 0):
    return {
        "src2dst_mean_ps": m1,
        "dst2src_mean_ps": m2,
        "src2dst_max_ps": m1,
        "dst2src_max_ps": m2,
        "src2dst_syn_packets": syn1,
        "dst2src_syn_packets": syn2,
        "src2dst_ack_packets": ack1,
        "dst2src_ack_packets": ack2,
        "bidirectional_syn_packets": syn1 + syn2,
        "bidirectional_mean_ps": 0.0,
        "bidirectional_mean_piat_ms": 5.0,
    }


def make_flows(hours: float = 6.0, per_hour: int = 400, seed: int = 0, scan_at: float | None = 1.5):
    """Synthetic export: DNS/NTP/HTTPS from one device, optional outbound SYN scan burst."""
    rng = np.random.default_rng(seed)
    rows = []
    n = int(hours * per_hour)
    for i in range(n):
        t = T0 + pd.Timedelta(seconds=float(i * 3600.0 / per_hour + rng.uniform(0, 1)))
        kind = rng.choice(["dns", "ntp", "https"], p=[0.45, 0.35, 0.2])
        if kind == "dns":
            proto, dport, p1, p2, m1, m2, app = 17, 53, 1, 1, 40.0, rng.uniform(60, 200), "DNS"
        elif kind == "ntp":
            proto, dport, p1, p2, m1, m2, app = 17, 123, 1, 1, 48.0, 48.0, "NTP"
        else:
            p1, p2 = int(rng.integers(8, 20)), int(rng.integers(10, 40))
            proto, dport, m1, m2, app = 6, 443, rng.uniform(50, 300), rng.uniform(500, 1400), "TLS"
        f = _feats(m1, m2)
        if proto == 6:
            f.update(src2dst_syn_packets=1, dst2src_syn_packets=1, src2dst_ack_packets=p1 - 1)
        rows.append(
            dict(
                id=i,
                received_at=str(t),
                flow_start=str(t - pd.Timedelta(milliseconds=500)),
                flow_end=str(t - pd.Timedelta(milliseconds=100)),
                src_ip=DEVICE,
                src_port=int(rng.integers(32768, 60999)),
                dst_ip=f"198.51.100.{int(rng.integers(1, 20))}",
                dst_port=dport,
                protocol=proto,
                packets=p1 + p2,
                bytes=int(round(p1 * m1 + p2 * m2)),
                duration_ms=400,
                application=app,
                server_name="",
                verdict="benign",
                tier="ml",
                confidence=0.99,
                allowed_by_rule="f",
                features=json.dumps(f),
            )
        )
    if scan_at is not None:
        t = T0 + pd.Timedelta(hours=scan_at)
        for j, port in enumerate(range(1000, 1300)):
            ts = t + pd.Timedelta(milliseconds=j)
            rows.append(
                dict(
                    id=n + j,
                    received_at=str(ts),
                    flow_start=str(ts),
                    flow_end=str(ts),
                    src_ip=DEVICE,
                    src_port=51837,
                    dst_ip="203.0.113.7",
                    dst_port=port,
                    protocol=6,
                    packets=1,
                    bytes=0,
                    duration_ms=0,
                    application="Unknown",
                    server_name="",
                    # the first probes slip past Tier 1 as anomaly-only flags
                    verdict="suspicious",
                    tier="rules" if j >= 5 else "anomaly",
                    confidence=0.9,
                    allowed_by_rule="f",
                    features=json.dumps(_feats(0.0, 0.0, syn1=1)),
                )
            )
    return pd.DataFrame(rows)


@pytest.fixture
def flows_csv(tmp_path):
    p = tmp_path / "flows.csv"
    make_flows().to_csv(p, index=False)
    return p


# ------------------------------------------------------------------ reconstruction
def test_split_directions_exact_when_means_differ():
    f = _feats(40.0, 120.0)
    assert br.split_directions(5, 3 * 40 + 2 * 120, f) == (3, 120, 2, 240)


def test_split_directions_flag_fallback_for_zero_payload_syn():
    assert br.split_directions(1, 0, _feats(0.0, 0.0, syn1=1)) == (1, 0, 0, 0)
    # SYN / SYN-ACK / RST-like exchange: both directions have flags
    n1, _b1, n2, _b2 = br.split_directions(2, 0, _feats(0.0, 0.0, syn1=1, syn2=1, ack2=1))
    assert (n1, n2) == (1, 1)


def test_split_directions_udp_equal_means():
    assert br.split_directions(2, 96, _feats(48.0, 48.0)) == (1, 48, 1, 48)
    one_way = {"src2dst_mean_ps": 48.0}
    assert br.split_directions(1, 48, one_way) == (1, 48, 0, 0)


def test_flow_row_to_record_matches_console_semantics():
    row = {
        "flow_start": "2026-01-01T00:00:00Z",
        "flow_end": "2026-01-01T00:00:01.5Z",
        "src_ip": DEVICE,
        "src_port": 5000,
        "dst_ip": "198.51.100.1",
        "dst_port": 443,
        "protocol": 6,
        "ip_version": float("nan"),  # missing in the export -> omitted
        "packets": 10,
        "bytes": 1000,
        "src2dst_packets": 4.0,
        "src2dst_bytes": 300.0,
        "dst2src_packets": 6.0,
        "dst2src_bytes": 700.0,
        "duration_ms": 1500,
        "application": "TLS",
        "server_name": None,
        "features": {"src2dst_mean_ps": 75.0},
    }
    rec = br.flow_row_to_record(row)
    assert rec["flow_end_ms"] - rec["flow_start_ms"] == 1500
    assert rec["bidirectional_packets"] == 10 and rec["src2dst_packets"] == 4
    assert rec["application_name"] == "TLS"
    assert "ip_version" not in rec and "requested_server_name" not in rec
    assert rec["features"] == {"src2dst_mean_ps": 75.0}


def test_frame_features_equal_console_path(flows_csv):
    df = br.load_csv(flows_csv)
    X = br.frame_features(df)  # noqa: N806
    assert X.shape == (len(df), len(FEATURES))
    assert br.verify_features(df, sample=200) == 0.0
    rec = br.flow_row_to_record(df.iloc[0].to_dict())
    np.testing.assert_allclose(X[0], from_flow_records([rec])[0])


# ------------------------------------------------------------------ labels / context
def test_labels_relabel_and_device(flows_csv):
    df = br.load_csv(flows_csv)
    d = br.build_data(df)
    assert DEVICE in br.device_ips(df)
    assert (d.label == "attack").sum() == 295
    assert br.relabel_attack_window(d) == 5  # the anomaly-only probes of the same burst
    assert (d.label == "attack").sum() == 300


def test_service_key_uses_lower_port():
    d = br.build_data(br.load_csv_frame(make_flows(hours=0.1, scan_at=None)))
    keys = br.service_keys(d)
    assert set(keys) <= {(17, 53), (17, 123), (6, 443)}


def test_context_encoder_no_leakage_and_loo():
    d = br.build_data(br.load_csv_frame(make_flows(hours=1.0, scan_at=None)))
    enc = br.ContextEncoder().fit(d)
    loo = enc.transform(d, loo=True)
    full = enc.transform(d, loo=False)
    i = br.CONTEXT_FEATURES.index("ctx_freq_service")
    assert np.all(full[:, i] > loo[:, i])
    new = d.take(np.arange(3))
    new.dst_port = np.array([7777, 7777, 7777])
    new.src_port = np.array([50000, 50000, 50000])
    assert np.all(enc.transform(new)[:, i] == 0.0)


# ------------------------------------------------------------------ models
def _data(hours=6.0, scan_at=1.5, seed=0):
    d = br.build_data(br.load_csv_frame(make_flows(hours=hours, scan_at=scan_at, seed=seed)))
    br.relabel_attack_window(d)
    return d


def test_novelty_flags_unseen_service_only():
    d = _data()
    ben = d.take(np.flatnonzero(d.label == "benign"))
    atk = d.take(np.flatnonzero(d.label == "attack"))
    b = br.Baseline(br.Spec("n", detector="none", novelty=True)).fit(ben)
    assert b.flags(ben).sum() == 0
    assert b.flags(atk).mean() == 1.0


def test_val_calibration_uses_tail_of_training_window():
    fit_idx, cal_idx = br._calib_split(100, "val", 0.2)
    assert fit_idx.max() < cal_idx.min() and len(cal_idx) == 20
    same_fit, same_cal = br._calib_split(10, "train", 0.2)
    assert np.array_equal(same_fit, same_cal)


@pytest.mark.parametrize("det", ["iforest", "robust_z", "mahalanobis", "lof", "iforest&lof"])
def test_detectors_flag_rate_near_quantile(det):
    d = _data(scan_at=None)
    b = br.Baseline(br.Spec("x", detector=det, q=0.05)).fit(d)
    rate = b.flags(d).mean()
    assert rate <= 0.06


def test_mahalanobis_reacts_to_shape_change():
    d = _data(scan_at=None)
    tr, te = d.take(np.arange(1500)), d.take(np.arange(1500, len(d)))
    b = br.Baseline(br.Spec("m", detector="mahalanobis", q=0.0025, calib="val")).fit(tr)
    https = te.take(np.flatnonzero(te.protocol == 6))
    assert b.flags(br.exfil_probe(https)).mean() > 0.9
    assert b.flags(te).mean() < 0.02


def test_per_service_sub_baselines_and_size():
    d = _data(scan_at=None)
    b = br.Baseline(br.Spec("s", per_service=200, calib="val")).fit(d)
    assert set(b.sub) <= {(17, 53), (17, 123), (6, 443)} and b.sub
    assert b.flags(d).dtype == bool
    assert b.size_bytes() > 0


# ------------------------------------------------------------------ smoothing / folds
def test_count_alerts_k_of_m_and_sliding_window():
    t = np.array([0.0, 10.0, 20.0, 2000.0, 5000.0, 5100.0])
    key = ["a"] * 6
    flags = np.ones(6, dtype=bool)
    assert br.count_alerts(t, key, flags, k=1) == 3  # 0-20 one alert, 2000, 5000-5100
    assert br.count_alerts(t, key, flags, k=3, m_s=60) == 1  # only the 3-burst
    assert br.count_alerts(t, key, flags, k=2, m_s=300) == 2
    assert br.count_alerts(t, ["a", "b"] * 3, flags, k=1) == 5
    assert br.count_alerts(t, key, np.zeros(6, dtype=bool)) == 0


def test_make_folds_roles_and_minimum():
    folds = br.make_folds(13.3, 3.0, 1.5, 3)
    assert len(folds) == 7 and [f.role for f in folds][-3:] == ["holdout"] * 3
    assert all(a.t1 == b.t0 for a, b in zip(folds, folds[1:], strict=False))
    with pytest.raises(ValueError):
        br.make_folds(4.0, 3.0, 1.5, 1)


def test_evaluate_is_time_ordered_and_choose():
    d = _data()
    folds = br.make_folds(float(d.hours.max()), 2.5, 1.0, 1)
    specs = [
        br.Spec("B0"),
        br.Spec("N0", detector="none", novelty=True, complexity=1),
        br.Spec("M2", detector="mahalanobis", q=0.0025, calib="val", novelty=True, complexity=2),
    ]
    results, info = br.evaluate(d, specs, folds, min_train=200)
    for f in info["folds"]:
        assert f["train_h"][1] == f["test_h"][0]
    assert info["n_train_before_scan"] > 0
    rows = br.summarise(results, folds)
    by = {r["name"]: r for r in rows}
    assert by["M2"]["strict_recall"] == 1.0
    chosen, met = br.choose(rows)
    assert chosen["name"] != "N0"  # novelty-only is an ablation
    assert met == (chosen["name"] == "M2") or chosen["name"] == "B0"


def test_cli_writes_aggregates_only(flows_csv, tmp_path, capsys):
    out = tmp_path / "out"
    rc = br.main(["--csv", str(flows_csv), "--out", str(out), "--first", "2.5", "--step", "1",
                  "--holdout", "1", "--model-dir", str(tmp_path / "none")])  # fmt: skip
    assert rc == 0
    text = (out / "baseline_research.json").read_text()
    res = json.loads(text)
    assert res["chosen"] and res["relabelled_attack_flows"] == 5
    assert DEVICE not in text and "198.51.100" not in text and "203.0.113" not in text
    assert "chosen:" in capsys.readouterr().out
