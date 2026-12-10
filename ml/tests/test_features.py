import math

import numpy as np
import pandas as pd
import pytest

from cybertron_ml.evaluate import canonical_to_flow_record
from cybertron_ml.features import (
    BASE_FEATURES,
    FEATURES,
    from_cic_frame,
    from_flow_record,
    from_flow_records,
    normalize_label,
)

from .conftest import make_cic_raw


@pytest.mark.parametrize(
    "raw",
    ["Web Attack \x96 Brute Force", "Web Attack � Brute Force", " Web Attack – Brute  Force "],
)
def test_normalize_label_broken_dash(raw):
    assert normalize_label(raw) == "Web Attack - Brute Force"


def test_normalize_label_plain():
    assert normalize_label(" BENIGN ") == "BENIGN"
    assert normalize_label("DoS Hulk") == "DoS Hulk"


def _stripped_raw():
    df = make_cic_raw()
    df.columns = [c.strip() for c in df.columns]
    return df.loc[:, ~df.columns.duplicated()]


def test_from_cic_frame_shape_and_finite():
    df = _stripped_raw()
    X = from_cic_frame(df)
    assert list(X.columns) == FEATURES
    assert X.shape == (len(df), 42)
    assert np.isfinite(X.to_numpy()).all()
    assert (X["flow_iat_min"] >= 0).all()  # negative IAT clamped


def test_from_cic_frame_handles_inf_nan_in_base_columns():
    df = _stripped_raw().head(3).copy()
    df["Flow IAT Mean"] = [np.inf, np.nan, "x"]
    X = from_cic_frame(df)
    assert (X["flow_iat_mean"] == 0).all()


def test_from_cic_frame_derived_formulas():
    df = _stripped_raw().head(50)
    X = from_cic_frame(df)
    pk = df["Total Fwd Packets"] + df["Total Backward Packets"]
    by = df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"]
    dur = df["Flow Duration"] / 1e6
    np.testing.assert_allclose(X["total_packets"], pk)
    np.testing.assert_allclose(X["total_bytes"], by)
    np.testing.assert_allclose(X["flow_bytes_per_s"], by / dur)
    np.testing.assert_allclose(X["flow_packets_per_s"], pk / dur)
    np.testing.assert_allclose(
        X["down_up_ratio"], df["Total Backward Packets"] / df["Total Fwd Packets"]
    )
    np.testing.assert_allclose(X["avg_packet_size"], by / pk)


def test_zero_duration_and_zero_packets():
    row = dict.fromkeys([c for _n, c, _k, _s in BASE_FEATURES], 0.0)
    X = from_cic_frame(pd.DataFrame([row]))
    assert (X.to_numpy() == 0).all()
    assert from_flow_record({}) == [0.0] * len(FEATURES)


def test_flow_record_matches_cic_for_equivalent_flow():
    """An nfstream FlowRecord (ms) and a CIC row (us) for the same flow give the same vector."""
    cic = {
        "Flow Duration": 2_500_000,  # us
        "Protocol": 6,
        "Total Fwd Packets": 6,
        "Total Backward Packets": 4,
        "Total Length of Fwd Packets": 600,
        "Total Length of Bwd Packets": 3200,
        "Fwd Packet Length Max": 200,
        "Fwd Packet Length Min": 0,
        "Fwd Packet Length Mean": 100,
        "Fwd Packet Length Std": 50.5,
        "Bwd Packet Length Max": 1460,
        "Bwd Packet Length Min": 0,
        "Bwd Packet Length Mean": 800,
        "Bwd Packet Length Std": 600.25,
        "Min Packet Length": 0,
        "Max Packet Length": 1460,
        "Packet Length Mean": 380,
        "Packet Length Std": 400.0,
        "Flow IAT Mean": 277_000,
        "Flow IAT Std": 10_000,
        "Flow IAT Max": 900_000,
        "Flow IAT Min": 1_000,
        "Fwd IAT Mean": 500_000,
        "Fwd IAT Std": 20_000,
        "Fwd IAT Max": 1_000_000,
        "Fwd IAT Min": 2_000,
        "Bwd IAT Mean": 600_000,
        "Bwd IAT Std": 30_000,
        "Bwd IAT Max": 1_200_000,
        "Bwd IAT Min": 3_000,
        "FIN Flag Count": 1,
        "SYN Flag Count": 1,
        "RST Flag Count": 0,
        "PSH Flag Count": 3,
        "ACK Flag Count": 9,
        "URG Flag Count": 0,
    }
    rec = {
        "flow_start_ms": 1_000_000,
        "flow_end_ms": 1_002_500,
        "src_ip": "10.0.0.2",
        "src_port": 5000,
        "dst_ip": "10.0.0.1",
        "dst_port": 443,
        "protocol": 6,
        "bidirectional_packets": 10,
        "bidirectional_bytes": 3800,
        "src2dst_packets": 6,
        "dst2src_packets": 4,
        "src2dst_bytes": 600,
        "dst2src_bytes": 3200,
        "duration_ms": 2500,
        "features": {
            "src2dst_max_ps": 200, "src2dst_min_ps": 0, "src2dst_mean_ps": 100,
            "src2dst_stddev_ps": 50.5, "dst2src_max_ps": 1460, "dst2src_min_ps": 0,
            "dst2src_mean_ps": 800, "dst2src_stddev_ps": 600.25, "bidirectional_min_ps": 0,
            "bidirectional_max_ps": 1460, "bidirectional_mean_ps": 380,
            "bidirectional_stddev_ps": 400.0,
            "bidirectional_mean_piat_ms": 277, "bidirectional_stddev_piat_ms": 10,
            "bidirectional_max_piat_ms": 900, "bidirectional_min_piat_ms": 1,
            "src2dst_mean_piat_ms": 500, "src2dst_stddev_piat_ms": 20,
            "src2dst_max_piat_ms": 1000, "src2dst_min_piat_ms": 2,
            "dst2src_mean_piat_ms": 600, "dst2src_stddev_piat_ms": 30,
            "dst2src_max_piat_ms": 1200, "dst2src_min_piat_ms": 3,
            "bidirectional_fin_packets": 1, "bidirectional_syn_packets": 1,
            "bidirectional_rst_packets": 0, "bidirectional_psh_packets": 3,
            "bidirectional_ack_packets": 9, "bidirectional_urg_packets": 0,
        },
    }  # fmt: skip
    a = from_cic_frame(pd.DataFrame([cic])).to_numpy()[0]
    b = np.array(from_flow_record(rec))
    np.testing.assert_allclose(a, b, rtol=1e-12)
    assert b[FEATURES.index("flow_bytes_per_s")] == pytest.approx(3800 / 2.5)


def test_flow_record_duration_fallback_from_timestamps():
    v = from_flow_record({"flow_start_ms": 10, "flow_end_ms": 30})
    assert v[FEATURES.index("duration_us")] == 20_000.0


def test_canonical_to_flow_record_roundtrip():
    X = from_cic_frame(_stripped_raw()).to_numpy()[:40]
    back = from_flow_records([canonical_to_flow_record(r) for r in X])
    assert back.shape == X.shape
    np.testing.assert_allclose(back, X, rtol=1e-9)
    assert all(math.isfinite(v) for v in back.ravel())
