import csv
import json
import random
import sys
from pathlib import Path

import pytest

from cybertron_ml import train_triage as tt
from cybertron_ml.triage_features import TRIAGE_FEATURES, triage_prior, triage_vector

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmark"))
from triage_eval import evaluate, wilson  # noqa: E402


def test_vector_defaults_never_raise():
    for bad in (
        {},
        None,
        {"alerts": "x", "tactics": 3},
        {"alerts": [None, {"severity": 7}], "duration_s": "n"},
    ):
        v = triage_vector(bad)
        assert len(v) == len(TRIAGE_FEATURES)
    assert triage_vector({})[-1] == 1.0  # agent_count default


def test_vector_values():
    inc = tt.make_incident(
        [
            {"created_ms": 2000, "kind": "host_miner", "tier": "host_rules", "severity": "high"},
            {"created_ms": 1000, "kind": "host_ml", "tier": "host_ml", "severity": "medium"},
        ]
    )
    v = dict(zip(TRIAGE_FEATURES, triage_vector(inc), strict=True))
    assert v["max_sev"] == 2 and v["tier_host_ml"] == 1 and v["tactic_impact"] == 1
    assert (
        triage_prior(inc)
        > 0.5
        > triage_prior({"alerts": [{"tier": "host_ml", "severity": "medium"}]})
    )


def _fixture(tmp_path, n_groups=6):
    rows, alerts = [], []
    for g in range(n_groups):
        for atk in (1, 0):
            t = 1_000_000 + (g * 2 + (1 - atk)) * 200_000
            rows.append(
                {
                    "scenario": f"{'atk' if atk else 'ben'}{g}",
                    "label": atk,
                    "expected": "any",
                    "start_ms": t,
                    "end_ms": t + 5000,
                    "repeat": 1,
                }
            )
            kind, tier, sev = (
                ("host_miner", "host_rules", "high") if atk else ("host_ml", "host_ml", "medium")
            )
            alerts += [
                {"created_ms": t + 3000, "kind": kind, "tier": tier, "severity": sev},
                {
                    "created_ms": t + 4000,
                    "kind": "host_ml",
                    "tier": "host_ml",
                    "severity": "medium",
                },
            ]
    rows.append(
        {"scenario": "quiet", "label": 0, "expected": "-", "start_ms": 5, "end_ms": 6, "repeat": 1}
    )
    log, al = tmp_path / "log.csv", tmp_path / "a.jsonl"
    with open(log, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    al.write_text("".join(json.dumps(a) + "\n" for a in alerts))
    return str(log), str(al)


def test_build_incidents(tmp_path):
    items, quiet = tt.build_incidents(*_fixture(tmp_path))
    assert len(items) == 12 and quiet == 1
    assert sum(i["label"] for i in items) == 6
    assert items[0]["incident"]["tactics"] == ["impact"] or items[0]["incident"]["tactics"] == []


def test_train_end_to_end_and_eval(tmp_path, monkeypatch, capsys):
    log, al = _fixture(tmp_path)
    monkeypatch.setattr(sys, "argv", ["x", "--run", log, al, "--out", str(tmp_path / "m")])
    tt.main()
    card = json.loads((tmp_path / "m" / "triage_card.json").read_text())
    assert card["feature_version"] and card["features"] == TRIAGE_FEATURES
    assert card["metrics"]["attacks_auto_closed"] == 0
    assert (tmp_path / "m" / "triage_model.joblib").exists()
    items, _ = tt.build_incidents(log, al)
    r = evaluate(items, triage_prior, 0.25, 0.5)
    assert r["attack"][0] == 6 and r["attack"][2] == 0


def test_augment_keeps_label_semantics():
    it = {
        "incident": tt.make_incident(
            [
                {"created_ms": 1, "kind": "host_ml", "tier": "host_ml", "severity": "medium"},
                {"created_ms": 2, "kind": "host_miner", "tier": "host_rules", "severity": "high"},
            ]
        ),
        "label": 1,
        "group": "g",
    }
    for a in tt.augment([it], random.Random(0))[1:]:
        assert any(x["tier"] == "host_rules" for x in a["incident"]["alerts"])


def test_wilson():
    assert wilson(0, 0) == (0.0, 1.0)
    lo, hi = wilson(10, 10)
    assert hi == pytest.approx(1.0) and 0.69 < lo < 0.73
