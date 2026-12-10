from types import SimpleNamespace

from cybertron_agent.schema import REQUIRED_FIELDS, flow_to_record


def _flow(**over):
    base = dict(
        bidirectional_first_seen_ms=1733800000000,
        bidirectional_last_seen_ms=1733800001234,
        src_ip="192.168.1.10",
        src_port=51544,
        dst_ip="93.184.216.34",
        dst_port=443,
        protocol=6,
        ip_version=4,
        src_mac="aa:bb:cc:dd:ee:ff",
        bidirectional_packets=12,
        bidirectional_bytes=4200,
        src2dst_packets=6,
        src2dst_bytes=900,
        dst2src_packets=6,
        dst2src_bytes=3300,
        bidirectional_duration_ms=1234,
        application_name="TLS.Google",
        requested_server_name="example.com",
    )
    base.update(over)
    return SimpleNamespace(**base)


def test_basic_mapping_without_stats():
    rec = flow_to_record(_flow())
    assert rec == {
        "flow_start_ms": 1733800000000,
        "flow_end_ms": 1733800001234,
        "src_ip": "192.168.1.10",
        "src_port": 51544,
        "dst_ip": "93.184.216.34",
        "dst_port": 443,
        "protocol": 6,
        "ip_version": 4,
        "src_mac": "aa:bb:cc:dd:ee:ff",
        "bidirectional_packets": 12,
        "bidirectional_bytes": 4200,
        "src2dst_packets": 6,
        "src2dst_bytes": 900,
        "dst2src_packets": 6,
        "dst2src_bytes": 3300,
        "duration_ms": 1234,
        "application_name": "TLS.Google",
        "requested_server_name": "example.com",
    }
    assert "features" not in rec


def test_statistical_features():
    rec = flow_to_record(
        _flow(
            bidirectional_mean_ps=350.0,
            src2dst_max_ps=1500,
            dst2src_stddev_piat_ms=12.5,
            bidirectional_syn_packets=2,
            bidirectional_rst_packets=0,
            bidirectional_min_piat_ms=float("nan"),
        )
    )
    f = rec["features"]
    assert f["bidirectional_mean_ps"] == 350.0
    assert f["src2dst_max_ps"] == 1500
    assert f["dst2src_stddev_piat_ms"] == 12.5
    assert f["bidirectional_syn_packets"] == 2
    assert f["bidirectional_rst_packets"] == 0
    assert "bidirectional_min_piat_ms" not in f  # NaN skipped
    assert all(isinstance(v, (int, float)) for v in f.values())


def test_optional_none_and_empty_omitted():
    rec = flow_to_record(_flow(src_mac=None, requested_server_name="", application_name=None))
    for k in ("src_mac", "requested_server_name", "application_name"):
        assert k not in rec
    for k in REQUIRED_FIELDS:
        assert k in rec


def test_missing_required_returns_none():
    assert flow_to_record(_flow(src_ip=None)) is None
    assert flow_to_record(SimpleNamespace()) is None
