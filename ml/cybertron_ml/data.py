"""CIC-IDS2017 (TrafficLabelling CSVs) loading, cleaning, deduplication and splitting.

Only the columns needed for the canonical feature space (``features.BASE_FEATURES``) plus a
few metadata columns (IPs, ports, timestamp) are read. Metadata is kept for analysis only and
is never used as a model feature.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

from cybertron_ml.features import (
    BASE_FEATURES,
    FEATURES,
    LABEL_FAMILY,
    NOVEL_LABELS,
    from_cic_frame,
    normalize_label,
)

log = logging.getLogger(__name__)

META_COLUMNS = ["Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp"]
FEATURE_CIC_COLUMNS = [cic for _n, cic, _k, _s in BASE_FEATURES]
WANTED_COLUMNS = set(FEATURE_CIC_COLUMNS) | set(META_COLUMNS) | {"Label"}


def find_csv_dir(data_dir: str | Path) -> Path:
    """Accept ``ml/data`` (containing ``TrafficLabelling/``) or the CSV directory itself."""
    d = Path(data_dir)
    if (d / "TrafficLabelling").is_dir():
        d = d / "TrafficLabelling"
    if not any(d.glob("*.csv")):
        raise FileNotFoundError(f"no CIC-IDS2017 TrafficLabelling CSVs found under {data_dir}")
    return d


def _read_one(path: Path) -> tuple[pd.DataFrame, dict]:
    df = pd.read_csv(
        path,
        encoding="latin-1",
        low_memory=False,
        usecols=lambda c: c.strip() in WANTED_COLUMNS,
    )
    df.columns = [c.strip() for c in df.columns]
    raw = len(df)
    # Thursday-Morning-WebAttacks has ~288k fully empty trailing rows (",,,,").
    df = df.dropna(subset=["Label"])
    df = df[df["Label"].astype(str).str.strip() != ""]
    stats = {"file": path.name, "rows_raw": raw, "rows_empty_dropped": raw - len(df)}
    return df, stats


def _cache_key(files: list[Path]) -> str:
    h = hashlib.sha256()
    for f in files:
        st = f.stat()
        h.update(f"{f.name}:{st.st_size}:{int(st.st_mtime)}".encode())
    h.update(",".join(FEATURE_CIC_COLUMNS + META_COLUMNS).encode())
    return h.hexdigest()[:16]


def load_cic(data_dir: str | Path, cache: bool = True) -> pd.DataFrame:
    """Load all TrafficLabelling CSVs into one cleaned DataFrame.

    Columns: the CIC feature columns needed by ``from_cic_frame``, ``META_COLUMNS``,
    ``label`` (normalized), ``family`` (attack family, NaN for novel labels), ``novel`` (bool),
    ``source_file``. ``df.attrs["load_stats"]`` holds per-file raw / dropped counts.

    A joblib cache is written to ``<data_dir>/cache/`` (keyed on file names/sizes/mtimes).
    """
    csv_dir = find_csv_dir(data_dir)
    files = sorted(csv_dir.glob("*.csv"))
    cache_path = None
    if cache:
        import joblib

        cache_dir = csv_dir.parent / "cache"
        cache_path = cache_dir / f"cic_{_cache_key(files)}.joblib"
        if cache_path.exists():
            log.info("loading cached dataset %s", cache_path)
            df = joblib.load(cache_path)
            return df

    frames, stats = [], []
    for f in files:
        log.info("reading %s", f.name)
        df, st = _read_one(f)
        df["source_file"] = f.name
        frames.append(df)
        stats.append(st)
    df = pd.concat(frames, ignore_index=True)
    del frames
    df["label"] = df.pop("Label").map(normalize_label)
    unknown = set(df["label"].unique()) - set(LABEL_FAMILY) - set(NOVEL_LABELS)
    if unknown:
        raise ValueError(f"unknown CIC-IDS2017 labels: {sorted(unknown)}")
    df["novel"] = df["label"].isin(NOVEL_LABELS)
    df["family"] = df["label"].map(LABEL_FAMILY)
    for c in FEATURE_CIC_COLUMNS:
        df[c] = pd.to_numeric(df[c], errors="coerce").astype("float64")
    df.attrs["load_stats"] = stats

    if cache_path is not None:
        import joblib

        cache_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(df, cache_path, compress=0)
    return df


def _row_hash(X: pd.DataFrame) -> np.ndarray:
    return pd.util.hash_pandas_object(X, index=False).to_numpy()


def deduplicate(X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series, dict]:
    """Drop exact duplicate (features, label) rows, then drop every feature vector that occurs
    with more than one label (irreducible label noise). Index is preserved so callers can
    re-align metadata. Returns ``(X, y, stats)``.
    """
    n0 = len(X)
    h = _row_hash(X)
    hy = pd.util.hash_pandas_object(y.astype(str), index=False).to_numpy()
    key = pd.DataFrame({"h": h, "hy": hy}, index=X.index)
    exact = key.duplicated(keep="first").to_numpy()
    X1, y1, key1 = X.loc[~exact], y.loc[~exact], key.loc[~exact]
    # After exact dedup, a feature hash that still repeats must carry different labels.
    conflict = key1["h"].duplicated(keep=False).to_numpy()
    n_conflict_vectors = int(key1.loc[conflict, "h"].nunique())
    X2, y2 = X1.loc[~conflict], y1.loc[~conflict]
    stats = {
        "rows_in": n0,
        "exact_duplicates_dropped": int(exact.sum()),
        "conflicting_label_rows_dropped": int(conflict.sum()),
        "conflicting_feature_vectors": n_conflict_vectors,
        "rows_out": len(X2),
    }
    log.info("dedup: %s", stats)
    return X2, y2, stats


@dataclass
class Prepared:
    """Train/val/test (deduplicated, stratified) + held-out novel set, plus dataset stats."""

    X_train: np.ndarray
    y_train: np.ndarray
    X_val: np.ndarray
    y_val: np.ndarray
    X_test: np.ndarray
    y_test: np.ndarray
    X_novel: np.ndarray
    novel_labels: np.ndarray
    stats: dict = field(default_factory=dict)


def _stratified_sample(df: pd.DataFrame, frac: float, seed: int, min_rows: int = 60):
    parts = []
    for _lab, g in df.groupby("label", sort=True):
        n = max(min(len(g), min_rows), int(round(len(g) * frac)))
        parts.append(g.sample(n=n, random_state=seed))
    return pd.concat(parts).sort_index()


def prepare(
    data_dir: str | Path | None = None,
    *,
    df: pd.DataFrame | None = None,
    seed: int = 42,
    sample_frac: float | None = None,
    cache: bool = True,
) -> Prepared:
    """Load -> features -> hold out novel labels -> dedup -> stratified 70/15/15 split.

    Deterministic for a given (dataset, seed, sample_frac), so ``evaluate`` can rebuild the
    exact test set that ``train`` used.
    """
    from sklearn.model_selection import train_test_split

    if df is None:
        df = load_cic(data_dir, cache=cache)
    stats: dict = {"files": df.attrs.get("load_stats", [])}
    stats["rows_loaded"] = len(df)
    stats["label_counts_raw"] = {k: int(v) for k, v in df["label"].value_counts().items()}
    if sample_frac is not None and sample_frac < 1.0:
        df = _stratified_sample(df, sample_frac, seed)
        stats["sample_frac"] = sample_frac
        stats["rows_after_sampling"] = len(df)

    novel = df[df["novel"]]
    known = df[~df["novel"]]
    X_novel = from_cic_frame(novel).to_numpy(dtype=np.float64)
    stats["novel_rows"] = len(novel)
    stats["novel_unique_rows"] = int(pd.DataFrame(X_novel).drop_duplicates().shape[0])
    stats["novel_label_counts"] = {k: int(v) for k, v in novel["label"].value_counts().items()}

    X = from_cic_frame(known)
    y = known["family"].astype(str)
    stats["family_counts_before_dedup"] = {k: int(v) for k, v in y.value_counts().items()}
    X, y, dstats = deduplicate(X, y)
    stats["dedup"] = dstats
    stats["family_counts_after_dedup"] = {k: int(v) for k, v in y.value_counts().items()}
    stats["label_counts_after_dedup"] = {
        k: int(v) for k, v in known.loc[y.index, "label"].value_counts().items()
    }

    Xa = X.to_numpy(dtype=np.float64)
    ya = y.to_numpy(dtype=object).astype(str)
    del X, y
    X_tr, X_tmp, y_tr, y_tmp = train_test_split(
        Xa, ya, test_size=0.30, stratify=ya, random_state=seed
    )
    X_va, X_te, y_va, y_te = train_test_split(
        X_tmp, y_tmp, test_size=0.50, stratify=y_tmp, random_state=seed
    )
    stats["split_sizes"] = {"train": len(y_tr), "val": len(y_va), "test": len(y_te)}
    stats["split_family_counts"] = {
        name: {k: int(v) for k, v in zip(*np.unique(arr, return_counts=True), strict=True)}
        for name, arr in (("train", y_tr), ("val", y_va), ("test", y_te))
    }
    assert X_tr.shape[1] == len(FEATURES)
    return Prepared(
        X_train=X_tr,
        y_train=y_tr,
        X_val=X_va,
        y_val=y_va,
        X_test=X_te,
        y_test=y_te,
        X_novel=X_novel,
        novel_labels=novel["label"].to_numpy(dtype=object).astype(str),
        stats=stats,
    )
