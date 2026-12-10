"""Tiny synthetic CIC-IDS2017-like fixtures (no real dataset needed)."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from cybertron_ml.features import BASE_FEATURES

# raw CIC labels (incl. the broken latin-1 dash) -> rows
SYNTH_LABELS = {
    "BENIGN": 400,
    "DoS Hulk": 80,
    "DDoS": 80,
    "PortScan": 80,
    "FTP-Patator": 80,
    "Bot": 80,
    "Web Attack \x96 Brute Force": 80,
    "Infiltration": 5,
    "Heartbleed": 3,
}
INT_COLS = {
    "Protocol",
    "Total Fwd Packets",
    "Total Backward Packets",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
}


def make_cic_raw(seed: int = 0) -> pd.DataFrame:
    """CIC-like frame with the original (space-prefixed) column names and raw labels."""
    rng = np.random.default_rng(seed)
    frames = []
    for k, (label, n) in enumerate(SYNTH_LABELS.items()):
        lrng = np.random.default_rng(1000 + k)
        cols = {}
        for _name, cic, _key, _scale in BASE_FEATURES:
            if cic == "Protocol":
                cols[cic] = np.full(n, 6 if k % 3 else 17)
                continue
            center = lrng.uniform(1, 1000) * (10 ** lrng.integers(0, 4))
            v = center * rng.lognormal(0, 0.15, n)
            cols[cic] = np.round(v) if cic in INT_COLS else v
        df = pd.DataFrame(cols)
        df["Label"] = label
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    # quirks: exact duplicates, inf/NaN in a rate column, negative IAT
    df = pd.concat([df, df.iloc[:20]], ignore_index=True)
    df["Flow Bytes/s"] = 1.0
    df.loc[0, "Flow Bytes/s"] = np.inf
    df.loc[1, "Flow Bytes/s"] = np.nan
    df.loc[2, "Flow IAT Min"] = -5.0
    n = len(df)
    df["Source IP"] = "192.168.10.5"
    df["Source Port"] = rng.integers(1024, 65535, n)
    df["Destination IP"] = "192.168.10.50"
    df["Destination Port"] = 80
    df["Timestamp"] = "5/7/2017 8:55"
    df["Fwd Header Length"] = 20
    # column names as in the real CSVs: leading spaces, duplicated Fwd Header Length
    df.columns = [" " + c if c != "Label" else " Label" for c in df.columns]
    df["Fwd Header Length"] = 20
    return df


def write_cic_csvs(dest, seed: int = 0, n_files: int = 2, empty_rows: int = 7):
    dest.mkdir(parents=True, exist_ok=True)
    df = make_cic_raw(seed).sample(frac=1.0, random_state=seed)
    parts = np.array_split(np.arange(len(df)), n_files)
    for i, idx in enumerate(parts):
        p = dest / f"Day{i}-WorkingHours.pcap_ISCX.csv"
        df.iloc[idx].to_csv(p, index=False, encoding="latin-1")
        if i == n_files - 1:
            with open(p, "a", encoding="latin-1") as fh:
                fh.write(("," * (df.shape[1] - 1) + "\n") * empty_rows)
    return dest


@pytest.fixture
def cic_dir(tmp_path):
    root = tmp_path / "data"
    write_cic_csvs(root / "TrafficLabelling")
    return root
