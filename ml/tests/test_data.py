import numpy as np
import pandas as pd

from cybertron_ml.data import deduplicate, load_cic, prepare
from cybertron_ml.features import FEATURES

from .conftest import SYNTH_LABELS


def test_load_cic_cleans(cic_dir):
    df = load_cic(cic_dir, cache=False)
    assert len(df) == sum(SYNTH_LABELS.values()) + 20  # empty rows dropped, dupes kept
    assert "Web Attack - Brute Force" in set(df["label"])
    assert df.loc[df["label"] == "FTP-Patator", "family"].eq("BruteForce").all()
    assert df["novel"].sum() == 8
    assert df.loc[df["novel"], "family"].isna().all()
    assert "Destination Port" in df.columns  # kept for analysis
    assert sum(s["rows_empty_dropped"] for s in df.attrs["load_stats"]) == 7


def test_load_cic_cache(cic_dir):
    a = load_cic(cic_dir, cache=True)
    b = load_cic(cic_dir, cache=True)
    assert list((cic_dir / "cache").glob("*.joblib"))
    pd.testing.assert_frame_equal(a, b)


def test_deduplicate_exact_and_conflicts():
    X = pd.DataFrame(
        [[1.0, 2.0], [1.0, 2.0], [1.0, 2.0], [3.0, 4.0], [3.0, 4.0], [5.0, 6.0]],
        columns=["a", "b"],
    )
    y = pd.Series(["BENIGN", "BENIGN", "BENIGN", "DoS", "BENIGN", "DoS"])
    X2, y2, st = deduplicate(X, y)
    # [1,2] kept once; [3,4] has conflicting labels -> both dropped; [5,6] kept
    assert st["exact_duplicates_dropped"] == 2
    assert st["conflicting_label_rows_dropped"] == 2
    assert st["conflicting_feature_vectors"] == 1
    assert st["rows_out"] == 2
    assert sorted(map(tuple, X2.to_numpy())) == [(1.0, 2.0), (5.0, 6.0)]
    assert list(y2) == ["BENIGN", "DoS"]


def test_prepare_split_and_novel_holdout(cic_dir):
    p = prepare(cic_dir, seed=1, cache=False)
    n = len(p.y_train) + len(p.y_val) + len(p.y_test)
    assert p.stats["dedup"]["rows_out"] == n
    assert p.X_train.shape[1] == len(FEATURES)
    assert len(p.X_novel) == 8
    assert set(p.novel_labels) == {"Heartbleed", "Infiltration"}
    assert "Heartbleed" not in set(p.y_train)
    assert abs(len(p.y_test) / n - 0.15) < 0.02
    # deterministic
    q = prepare(cic_dir, seed=1, cache=False)
    np.testing.assert_array_equal(p.X_test, q.X_test)
