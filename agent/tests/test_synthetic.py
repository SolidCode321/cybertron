import json

from cybertron_agent.schema import validate_record
from cybertron_agent.synthetic import generate, scan_burst


def _virtual(n, **kw):
    return list(generate(rate=10, seed=42, sleep=None, limit=n, **kw))


def test_records_valid_and_json_serialisable():
    recs = _virtual(300, scan_every_s=10)
    assert len(recs) == 300
    for r in recs:
        assert validate_record(r)
        assert r["flow_end_ms"] >= r["flow_start_ms"]
        assert all(isinstance(v, (int, float)) for v in r["features"].values())
        json.dumps(r)


def test_contains_scan_burst():
    recs = _virtual(300, scan_every_s=10)
    by_pair = {}
    for r in recs:
        by_pair.setdefault((r["src_ip"], r["dst_ip"]), set()).add(r["dst_port"])
    assert max(len(p) for p in by_pair.values()) >= 30


def test_scan_burst_shape():
    import random

    burst = scan_burst(random.Random(1), 1_700_000_000_000, 30)
    assert len(burst) == 30
    assert len({r["src_ip"] for r in burst}) == 1
    assert len({r["dst_ip"] for r in burst}) == 1
    assert len({r["dst_port"] for r in burst}) == 30


def test_deterministic_with_seed():
    a = list(generate(rate=10, seed=7, sleep=None, limit=50, clock=lambda: 1000.0))
    b = list(generate(rate=10, seed=7, sleep=None, limit=50, clock=lambda: 1000.0))
    assert a == b


def test_benign_mix_has_dns_and_https():
    recs = _virtual(200, scan_every_s=1e9)
    ports = {r["dst_port"] for r in recs}
    assert 53 in ports and 443 in ports
