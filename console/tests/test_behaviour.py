"""Tier 1b behaviour detectors, receive-time windows (DG-3) and alert aggregation v2 (DG-2).

Every detector fires on a synthetic attack sequence and stays quiet on its benign look-alike.
Time is always the console receive time, moved with an injected clock.
"""

import random
import string
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy import select as sa_select

from app.core.config import Settings, get_settings
from app.detection.behaviour import (
    BehaviourConfig,
    BehaviourDetectors,
    BoundedKeys,
    registrable_domain,
    shannon_entropy,
)
from app.detection.engine import AlertAggregator, DetectionEngine, PortScanDetector, Verdict
from app.models import Alert, Flow, Rule
from app.schemas import FlowRecord
from app.worker import process_message
from tests.conftest import make_flow
from tests.test_ml_engine import FakeClock, _msg, fake_bundle, tenant  # noqa: F401 - fixture

AGENT = "agent-1"
T0 = 1_800_000_000.0
VICTIM = "10.77.0.10"
ATTACKER = "10.77.1.5"
CONSOLE_DIR = Path(__file__).resolve().parent.parent


def _det(**overrides) -> BehaviourDetectors:
    return BehaviourDetectors(BehaviourConfig(**overrides))


def _ssh(i: int, packets: int = 22, **kw) -> dict:
    """One failed SSH login session (completed handshake, payload both ways, one attempt)."""
    flow = make_flow(
        src_ip=ATTACKER,
        src_port=40000 + i,
        dst_ip=VICTIM,
        dst_port=22,
        protocol=6,
        bidirectional_packets=packets,
        bidirectional_bytes=packets * 120,
        src2dst_packets=packets // 2,
        dst2src_packets=packets - packets // 2,
        src2dst_bytes=packets * 50,
        dst2src_bytes=packets * 70,
        duration_ms=300,
        requested_server_name=None,
    )
    flow.update(kw)
    return flow


def _conn(dst: str, dport: int, sport: int, start_s: float, proto: int = 6, **kw) -> dict:
    flow = make_flow(
        src_ip="192.168.1.10",
        src_port=sport,
        dst_ip=dst,
        dst_port=dport,
        protocol=proto,
        flow_start_ms=int(start_s * 1000),
        flow_end_ms=int(start_s * 1000) + 200,
        bidirectional_packets=10,
        bidirectional_bytes=1500,
        src2dst_bytes=700,
        dst2src_bytes=800,
        requested_server_name=None,
    )
    flow.update(kw)
    return flow


def _dns(name: str, i: int = 0, resolver: str = "192.168.1.1") -> dict:
    return make_flow(
        src_ip="192.168.1.10",
        src_port=50000 + i % 10000,
        dst_ip=resolver,
        dst_port=53,
        protocol=17,
        bidirectional_packets=2,
        bidirectional_bytes=180,
        requested_server_name=name,
        application_name="DNS",
    )


def _rand_label(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


# ------------------------------------------------------------------------- brute force
def test_brute_force_fires_with_plain_reason():
    det = _det()
    hits = [det.observe(AGENT, _ssh(i), now=T0 + i * 3.5) for i in range(34)]
    assert all(v is None for v in hits[:9])
    v = hits[-1]
    assert v is not None and (v.verdict, v.kind, v.tier) == ("suspicious", "brute_force", "rules")
    assert v.reason == (
        f"Password guessing: 34 login attempts from {ATTACKER} to {VICTIM}:22 (SSH) in 2 min"
    )
    assert v.group == (ATTACKER, VICTIM, 22) and v.cooldown_s == 600


def _rdp_no_sizes(i, **kw):
    """What a Windows agent without packet capture reported for a real attack (2026-12-22)."""
    base = dict(
        src_ip="203.0.113.50", src_port=28000 + i, dst_ip=VICTIM, dst_port=3389,
        requested_server_name=None, capture="conntable", duration_ms=20_053,
        bidirectional_packets=5, bidirectional_bytes=0,
        src2dst_packets=1, src2dst_bytes=0, dst2src_packets=4, dst2src_bytes=0,
    )  # fmt: skip
    # Through the schema: it used to drop ``capture``, so the rule never saw it.
    return FlowRecord.model_validate(make_flow(**(base | kw))).model_dump(exclude_none=True)


def test_brute_force_seen_without_packet_capture():
    det = _det()
    hits = [det.observe(AGENT, _rdp_no_sizes(i), now=T0 + i) for i in range(50)]
    assert all(v is None for v in hits[:9])
    assert (hits[9].verdict, hits[9].kind) == ("suspicious", "brute_force")
    assert hits[49].verdict == "malicious"
    assert hits[49].reason == (
        f"Possible password guessing: 50 connections from 203.0.113.50 to {VICTIM}:3389 "
        "(Remote Desktop) in 2 min"
    )


@pytest.mark.parametrize(
    "kw",
    [
        {"capture": None},  # real packet capture: no data means no login exchange
        {"capture": "wfp", "blocked": True},  # the firewall refused it
        {"dst_ip": "93.184.216.34", "dst_port": 993},  # a mail app and its cloud server
    ],
)
def test_no_size_connections_that_are_not_login_attempts(kw):
    det = _det()
    hits = [det.observe(AGENT, _rdp_no_sizes(i, **kw), now=T0 + i) for i in range(60)]
    assert not [v for v in hits if v is not None and v.kind == "brute_force"]


def test_brute_force_malicious_above_high_threshold():
    det = _det()
    hits = [det.observe(AGENT, _ssh(i), now=T0 + i) for i in range(50)]
    assert hits[48].verdict == "suspicious" and hits[49].verdict == "malicious"


def test_five_ssh_logins_are_not_brute_force():
    det = _det()
    # 5 real logins in 2 min (some are real sessions with many packets)
    hits = [det.observe(AGENT, _ssh(i, packets=8 + i * 20), now=T0 + i * 25) for i in range(5)]
    assert hits == [None] * 5


def test_brute_force_needs_small_flows_and_window():
    det = _det()
    # Big flows are working sessions, not failed attempts.
    assert all(det.observe(AGENT, _ssh(i, packets=400), now=T0 + i) is None for i in range(40))
    # Slow guessing: 30 attempts, one per 20 s -> never 10 within 120 s.
    assert all(det.observe(AGENT, _ssh(i), now=T0 + 1000 + i * 20) is None for i in range(30))
    # Not an auth port.
    flows = [_ssh(i, dst_port=8080) for i in range(30)]
    assert all(det.observe(AGENT, f, now=T0 + 2000) is None for f in flows)


# --------------------------------------------------------------------------- beaconing
def test_beacon_every_60s_fires_botnet():
    rng = random.Random(1)  # noqa: S311 - deterministic test data
    det = _det()
    out = []
    for i in range(10):
        t = T0 + i * 60 + rng.uniform(-2, 2)
        out.append(det.observe(AGENT, _conn("203.0.113.7", 443, 41000 + i, t), now=t + 20))
    assert all(v is None for v in out[:5])  # need >= 6 connections
    v = out[-1]
    assert v is not None and (v.verdict, v.kind) == ("suspicious", "botnet")
    assert "203.0.113.7:443 10 times, about every 60 s" in v.reason


def test_beacon_malicious_after_many_regular_checkins():
    det = _det()
    out = [
        det.observe(AGENT, _conn("203.0.113.7", 8443, 41000 + i, T0 + i * 30), now=T0 + i * 30)
        for i in range(20)
    ]
    assert out[18].verdict == "suspicious" and out[19].verdict == "malicious"


def test_beacon_needs_three_minutes():
    det = _det()
    # 10 connections 5 s apart: regular, but only 45 s of history -> not yet a beacon
    out = [
        det.observe(AGENT, _conn("203.0.113.7", 443, 41000 + i, T0 + i * 5), now=T0 + i * 5)
        for i in range(10)
    ]
    assert out == [None] * 10


def test_ntp_every_64s_is_not_a_beacon():
    det = _det()
    out = [
        det.observe(AGENT, _conn("162.159.200.1", 123, 123, T0 + i * 64, proto=17), now=T0 + i * 64)
        for i in range(40)
    ]
    assert out == [None] * 40


def test_periodic_update_check_with_jitter_is_not_a_beacon():
    # "every 15 min" implemented as sleep(15 min + random 0..5 min): median > 15 min.
    rng = random.Random(7)  # noqa: S311 - deterministic test data
    det = _det()
    t, out = T0, []
    for i in range(12):
        out.append(det.observe(AGENT, _conn("151.101.1.1", 443, 42000 + i, t), now=t + 5))
        t += 900 + rng.uniform(0, 300)
    assert out == [None] * 12


def test_dns_to_resolvers_and_reexported_connections_are_not_beacons():
    det = _det()
    out = []
    for i in range(12):
        t = T0 + i * 30
        out.append(det.observe(AGENT, _conn("192.168.1.1", 53, 50000 + i, t, proto=17), now=t))
        out.append(det.observe(AGENT, _conn("8.8.8.8", 53, 51000 + i, t, proto=17), now=t))
        out.append(det.observe(AGENT, _conn("239.255.255.250", 1900, 52000 + i, t), now=t))
        # one long-lived connection exported every 120 s (same source port): not new ones
        out.append(
            det.observe(AGENT, _conn("203.0.113.9", 443, 55555, T0 + i * 120), now=T0 + i * 120)
        )
    assert out == [None] * 48


def test_beacon_spacing_ignores_flow_times_far_from_receipt():
    det = _det()
    # Received 60 s apart but claiming wildly scattered start times: the receive time is used.
    out = []
    for i in range(10):
        now = T0 + i * 60
        forged = _conn("203.0.113.7", 443, 41000 + i, T0 - 86_400 * (i + 1) * 3)
        out.append(det.observe(AGENT, forged, now=now))
    assert out[-1] is not None and out[-1].kind == "botnet"


# ---------------------------------------------------------------------- DNS tunnelling
def test_registrable_domain_and_entropy():
    assert registrable_domain("a.b.evil.example.com") == "example.com"
    assert registrable_domain("x.y.bbc.co.uk") == "bbc.co.uk"
    assert registrable_domain("localhost") is None
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0


def test_dns_tunnel_many_subnames_fires():
    rng = random.Random(3)  # noqa: S311 - deterministic test data
    det = _det()
    out = []
    for i in range(40):
        name = f"{_rand_label(rng, 12)}.t.tunnel-c2.net"
        out.append(det.observe(AGENT, _dns(name, i), now=T0 + i * 2))
    assert all(v is None for v in out[:29])
    v = out[29]
    assert v is not None and (v.verdict, v.kind) == ("suspicious", "dns_tunnel")
    assert "30 different names under tunnel-c2.net" in v.reason
    assert v.group == ("192.168.1.10", "tunnel-c2.net")


def test_dns_tunnel_long_random_labels_fire_early_and_escalate():
    rng = random.Random(4)  # noqa: S311 - deterministic test data
    det = _det()
    out = []
    for i in range(110):
        name = f"{_rand_label(rng, 40)}.{_rand_label(rng, 8)}.exfil.example.org"
        out.append(det.observe(AGENT, _dns(name, i), now=T0 + i * 0.5))
    assert out[8] is None and out[9] is not None  # 10 long random names suffice
    assert "long random-looking names" in out[9].reason
    assert out[29].verdict == "malicious"  # many AND long-random
    assert out[-1].verdict == "malicious"


def test_heavy_browsing_is_not_dns_tunnel():
    rng = random.Random(5)  # noqa: S311 - deterministic test data
    det = _det()
    sites = [f"site{i}.com" for i in range(150)]
    subs = ["www", "cdn", "static", "img", "api", "fonts", "m"]
    out = []
    for i in range(600):  # 600 lookups in 2 min across 150 sites, a few names each
        name = f"{rng.choice(subs)}.{rng.choice(sites)}"
        out.append(det.observe(AGENT, _dns(name, i), now=T0 + i * 0.2))
    # plus reverse lookups and repeated names of one busy site
    for i in range(80):
        out.append(det.observe(AGENT, _dns(f"{i}.1.168.192.in-addr.arpa", i), now=T0 + 120))
        out.append(det.observe(AGENT, _dns("www.example.com", i), now=T0 + 120))
    assert all(v is None for v in out)


# ----------------------------------------------------------------------- exfiltration
def _upload(dst: str, up: int, down: int, sport: int, **kw) -> dict:
    return make_flow(
        src_ip="192.168.1.10",
        src_port=sport,
        dst_ip=dst,
        dst_port=443,
        protocol=6,
        bidirectional_packets=max(10, up // 1400),
        bidirectional_bytes=up + down,
        src2dst_bytes=up,
        dst2src_bytes=down,
        requested_server_name=None,
        **kw,
    )


def test_exfiltration_to_new_host_fires_and_escalates():
    det = _det()
    out = [
        det.observe(AGENT, _upload("45.33.20.20", 6_000_000, 100_000, 43000 + i), now=T0 + i * 20)
        for i in range(40)
    ]
    assert all(v is None for v in out[:8])  # 54 MB only after 9 flows
    v = out[8]
    assert v is not None and (v.verdict, v.kind) == ("suspicious", "exfiltration")
    assert v.reason.startswith("Large upload: 192.168.1.10 sent 54 MB to 45.33.20.20")
    # keeps counting after the destination became "familiar" through the upload itself
    assert out[-1] is not None and out[-1].verdict == "malicious"  # >= 200 MB in 10 min


def test_cloud_backup_to_familiar_host_does_not_alert():
    """Decision: a backup service the device already talked to (in the 24 h before the upload
    window) is familiar and does not alert; a first-ever upload to a new host does."""
    det = _det()
    backup = "34.120.10.10"
    # the backup client talks to its service during the day (small API calls)
    det.observe(AGENT, _upload(backup, 20_000, 40_000, 44000), now=T0)
    det.observe(AGENT, _upload(backup, 20_000, 40_000, 44001), now=T0 + 3600)
    # nightly backup: 60 MB in ~5 min, download only acknowledgements (ratio ~40)
    rng = random.Random(9)  # noqa: S311 - deterministic test data
    t, out = T0 + 7200, []
    for i in range(20):
        out.append(det.observe(AGENT, _upload(backup, 3_000_000, 75_000, 44100 + i), now=t))
        t += rng.uniform(3, 25)
    assert out == [None] * 20


def test_sync_with_comparable_download_does_not_alert():
    det = _det()
    out = [
        det.observe(AGENT, _upload("52.10.10.10", 3_000_000, 2_000_000, 45000 + i), now=T0 + i)
        for i in range(40)
    ]
    assert out == [None] * 40


def test_exfil_private_destinations_excluded_unless_configured():
    out = [
        _det().observe(AGENT, _upload("10.77.0.99", 60_000_000, 10_000, 46000), now=T0),
        _det().observe(AGENT, _upload("fd00::5", 60_000_000, 10_000, 46000), now=T0),
    ]
    assert out == [None, None]
    lab = BehaviourConfig.from_settings(Settings(detect_local_networks="10.77.0.0/24"))
    v = BehaviourDetectors(lab).observe(
        AGENT, _upload("10.77.5.99", 60_000_000, 10_000, 46000), now=T0
    )
    assert v is not None and v.kind == "exfiltration"
    v = BehaviourDetectors(lab).observe(
        AGENT, _upload("10.77.0.99", 60_000_000, 10_000, 46000), now=T0
    )
    assert v is None


# -------------------------------------------------------------- config / memory caps
def test_thresholds_from_env(monkeypatch):
    monkeypatch.setenv("BRUTEFORCE_MIN_ATTEMPTS", "3")
    monkeypatch.setenv("BRUTEFORCE_PORTS", "2222")
    monkeypatch.setenv("DNS_TUNNEL_MIN_NAMES", "5")
    monkeypatch.setenv("EXFIL_MIN_BYTES", "1000")
    monkeypatch.setenv("BEACON_MAX_CV", "0.5")
    monkeypatch.setenv("DETECT_LOCAL_NETWORKS", "10.0.0.0/8, 192.168.0.0/16")
    get_settings.cache_clear()
    try:
        cfg = BehaviourConfig.from_settings()
    finally:
        get_settings.cache_clear()
    assert cfg.bruteforce_min_attempts == 3 and cfg.bruteforce_ports == frozenset({2222})
    assert cfg.dns_tunnel_min_names == 5 and cfg.exfil_min_bytes == 1000
    assert cfg.beacon_max_cv == 0.5 and len(cfg.local_networks) == 2
    det = BehaviourDetectors(cfg)
    hits = [det.observe(AGENT, _ssh(i, dst_port=2222), now=T0 + i) for i in range(3)]
    assert hits[1] is None and hits[2] is not None and hits[2].kind == "brute_force"
    monkeypatch.undo()
    assert BehaviourConfig.from_settings(Settings()) == BehaviourConfig()  # contract defaults


def test_memory_caps_evict_oldest():
    keys = BoundedKeys(max_keys=5)
    for i in range(20):
        keys.touch(i, float(i), list)
    assert len(keys) == 5 and keys.evicted == 15 and 0 not in keys and 19 in keys
    keys.gc(horizon=17.5)
    assert len(keys) == 2

    det = _det(max_keys=50, max_events=16)
    for i in range(500):  # 500 different attacker addresses
        det.observe(AGENT, _ssh(i, src_ip=f"10.9.{i // 250}.{i % 250}"), now=T0)
    for i in range(500):  # 500 distinct DNS names under one domain
        det.observe(AGENT, _dns(f"n{i}.big.example", i), now=T0)
    assert len(det.brute.keys) == 50 and det.brute.keys.evicted == 450
    names = det.dns.keys.peek((AGENT, "192.168.1.10", "big.example"))
    assert len(names) <= det.dns.max_events <= 128  # capped (>= malicious threshold + 1)
    for d in det.detectors:
        assert len(d.keys) <= 50

    scans = PortScanDetector(max_keys=10)
    for i in range(100):
        scans.observe(AGENT, make_flow(dst_ip=f"10.0.{i}.1", dst_port=i + 1), now=T0)
    assert len(scans._vertical) <= 10

    agg = AlertAggregator(max_keys=10)
    v = Verdict("suspicious", 0.7, "x", "ml", key="DoS", kind="dos")
    for i in range(100):
        agg.admit(AGENT, {"src_ip": f"10.0.0.{i}", "dst_ip": "1.1.1.1"}, v, now=T0)
    assert len(agg) == 10


def test_idle_keys_are_garbage_collected():
    det = _det()
    for i in range(5):
        det.observe(AGENT, _ssh(i, src_ip=f"10.9.9.{i}"), now=T0)
    det.observe(AGENT, _ssh(99, src_ip="10.9.8.1"), now=T0 + 3600)
    assert len(det.brute.keys) == 1


# ------------------------------------------------------------ receive time (DG-3)
def test_receive_time_windows_ignore_forged_flow_start(db, tenant):  # noqa: F811
    user, agent = tenant
    clock = FakeClock(T0)
    engine = DetectionEngine(clock=clock)
    # A real port scan whose flow_start_ms values are spread over years (forged).
    scan = [
        make_flow(
            src_ip="10.0.0.66",
            dst_ip="192.168.1.10",
            dst_port=1000 + i,
            flow_start_ms=946_700_000_000 + i * 86_400_000 * 7,
            flow_end_ms=946_700_000_000 + i * 86_400_000 * 7 + 5,
            bidirectional_packets=2,
        )
        for i in range(25)
    ]
    process_message(db, engine, _msg(user, agent, scan))
    alerts = db.scalars(sa_select(Alert)).all()
    assert [a.kind for a in alerts] == ["port_scan"]

    # Brute force with forged timestamps far apart is still 12 attempts in the window.
    attempts = [_ssh(i, flow_start_ms=946_700_000_000 + i * 3_600_000) for i in range(12)]
    process_message(db, engine, _msg(user, agent, attempts))
    assert {a.kind for a in db.scalars(sa_select(Alert)).all()} == {"port_scan", "brute_force"}

    # ... and claiming the attempts all happened in the same second does not help when they
    # really arrive 30 s apart (only 4 per 2-min window).
    clock.advance(3600)
    for i in range(12):
        clock.advance(30)
        flow = _ssh(i, src_ip="10.77.1.6", flow_start_ms=1_733_800_000_000)
        process_message(db, engine, _msg(user, agent, [flow]))
    late = sa_select(Alert).where(Alert.src_ip == "10.77.1.6", Alert.kind == "brute_force")
    assert db.scalar(late) is None


# ------------------------------------------------------- engine + aggregation v2
def test_brute_force_alert_counts_occurrences(db, tenant):  # noqa: F811
    user, agent = tenant
    clock = FakeClock(T0)
    engine = DetectionEngine(clock=clock)
    for batch in range(4):  # 4 batches of 10 attempts, 10 s apart
        flows = [_ssh(batch * 10 + i) for i in range(10)]
        process_message(db, engine, _msg(user, agent, flows))
        clock.advance(10)
    alerts = db.scalars(sa_select(Alert)).all()
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.kind, a.tier, a.severity, a.dst_port) == ("brute_force", "rules", "medium", 22)
    assert a.occurrences == 31  # alerted on the 10th attempt, then 30 more
    assert a.last_seen_at is not None and a.reason.startswith("Password guessing: 10 login")

    # escalation to malicious (>= 50 in 2 min) keeps the same alert, raises its severity
    process_message(db, engine, _msg(user, agent, [_ssh(100 + i) for i in range(10)]))
    alerts = db.scalars(sa_select(Alert)).all()
    assert len(alerts) == 1 and alerts[0].severity == "high" and alerts[0].verdict == "malicious"
    assert alerts[0].occurrences == 41 and "50 login attempts" in alerts[0].reason

    flows = db.scalars(sa_select(Flow).where(Flow.verdict != "unknown")).all()
    assert len(flows) == 41  # every attempt from the 10th on is labelled


def test_anomaly_noise_cannot_mask_a_later_brute_force(db, tenant):  # noqa: F811
    user, agent = tenant
    clock = FakeClock(T0)
    # every flow looks anomalous (score below the -0.5 threshold), classifier says benign
    engine = DetectionEngine(models=fake_bundle([[1.0, 0.0, 0.0]], anomaly_score=-0.9), clock=clock)
    noise = [_ssh(i, dst_port=8000 + i) for i in range(5)]
    process_message(db, engine, _msg(user, agent, noise))
    clock.advance(60)
    process_message(db, engine, _msg(user, agent, [_ssh(100 + i) for i in range(15)]))
    alerts = db.scalars(sa_select(Alert).order_by(Alert.created_at)).all()
    kinds = sorted(a.kind for a in alerts)
    assert kinds == ["brute_force", "unusual_activity"]
    anomaly = next(a for a in alerts if a.kind == "unusual_activity")
    # the per-source group; the first noise flow only arms the anomaly alert gate (2 in 5 min)
    assert anomaly.severity == "low" and anomaly.occurrences == 5 - 1 + 9


def test_different_kind_same_source_gets_its_own_alert():
    agg = AlertAggregator()
    flow = {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.10"}
    dos = Verdict("malicious", 0.9, "ML: DoS", "ml", key="DoS", kind="dos")
    brute = Verdict("malicious", 0.9, "ML: BruteForce", "ml", key="BruteForce", kind="brute_force")
    assert agg.admit(AGENT, flow, dos, now=T0)
    assert not agg.admit(AGENT, flow, dos, now=T0 + 1)
    assert agg.admit(AGENT, flow, brute, now=T0 + 2)
    # sliding window: an ongoing activity stays one alert for as long as it keeps going
    assert not any(agg.admit(AGENT, flow, dos, now=T0 + i * 200) for i in range(1, 20))
    assert agg.admit(AGENT, flow, dos, now=T0 + 19 * 200 + 301)


def test_behaviour_never_downgrades_and_allowed_flows_still_counted(db, tenant):  # noqa: F811
    user, agent = tenant
    clock = FakeClock(T0)
    # Deny rule (final malicious) stays the verdict even when brute force fires.
    db.add(Rule(user_id=user.id, action="deny", field="src_ip", value=ATTACKER))
    allow = Rule(user_id=user.id, action="allow", field="src_ip", value="10.77.1.7")
    db.add(allow)
    db.commit()
    engine = DetectionEngine(clock=clock)
    verdicts = engine.score_batch(db, user.id, agent.id, [_ssh(i) for i in range(12)])
    assert {(v.verdict, v.kind) for v in verdicts} == {("malicious", "flagged_by_rule")}

    # Allow-listed attacker: the detector still sees every attempt, but nothing alerts.
    flows = [_ssh(i, src_ip="10.77.1.7") for i in range(12)]
    r = process_message(db, engine, _msg(user, agent, flows))
    assert r["alerts"] == 0
    labelled = db.scalars(sa_select(Flow).where(Flow.src_ip == "10.77.1.7")).all()
    assert {(f.verdict, f.allowed_by_rule) for f in labelled[-3:]} == {("suspicious", True)}
    # Rule removed: the very next attempt alerts (the window already holds 12 attempts).
    db.delete(allow)
    db.commit()
    engine.rules.invalidate(user.id)
    clock.advance(5)
    r = process_message(db, engine, _msg(user, agent, [_ssh(50, src_ip="10.77.1.7")]))
    assert r["alerts"] == 1

    # ML malicious beats a merely suspicious behaviour hit; behaviour beats a weaker ML hit.
    ml = DetectionEngine(models=fake_bundle([[0.0, 0.95, 0.05]]), clock=clock)
    out = ml.score_batch(db, user.id, agent.id, [_ssh(i, src_ip="10.77.1.8") for i in range(12)])
    assert {(v.tier, v.kind) for v in out} == {("ml", "dos")}
    weak = DetectionEngine(models=fake_bundle([[0.3, 0.65, 0.05]]), clock=clock)
    out = weak.score_batch(db, user.id, agent.id, [_ssh(i, src_ip="10.77.1.9") for i in range(12)])
    assert out[-1].kind == "brute_force" and out[0].kind == "dos"


def test_missing_alert_row_gets_a_fresh_alert(db, tenant):  # noqa: F811
    user, agent = tenant
    clock = FakeClock(T0)
    engine = DetectionEngine(clock=clock)
    process_message(db, engine, _msg(user, agent, [_ssh(i) for i in range(10)]))
    db.query(Alert).delete()
    db.commit()
    r = process_message(db, engine, _msg(user, agent, [_ssh(20)]))
    assert r["alerts"] == 1 and db.scalar(sa_select(Alert)).occurrences == 1


def test_alerts_api_returns_occurrences(client, user_headers, agent_creds, session_factory):
    from app.models import Agent

    with session_factory() as s:
        agent = s.get(Agent, uuid.UUID(agent_creds["agent_id"]))
        engine = DetectionEngine(clock=FakeClock(T0))
        user = type("U", (), {"id": agent.user_id})
        process_message(s, engine, _msg(user, agent, [_ssh(i) for i in range(14)]))
    r = client.get("/api/v1/alerts", headers=user_headers)
    assert r.status_code == 200
    (a,) = r.json()
    assert a["kind"] == "brute_force" and a["occurrences"] == 5
    assert datetime.fromisoformat(a["last_seen_at"]).tzinfo is not None


# --------------------------------------------------------------------- migration 0007
def test_migration_0007_upgrade_backfill_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'm7.db'}"
    cfg = Config(str(CONSOLE_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "0006_allow_semantics")
    eng = create_engine(url)
    uid, aid, alert_id = uuid.uuid4().hex, uuid.uuid4().hex, uuid.uuid4().hex
    created = datetime(2026, 12, 1, 12, 0, tzinfo=UTC).isoformat(sep=" ")
    with eng.begin() as c:
        c.execute(
            text(
                "INSERT INTO users (id, email, password_hash, created_at) "
                "VALUES (:id, 'm@x.io', 'x', :c)"
            ),
            {"id": uid, "c": created},
        )
        c.execute(
            text(
                "INSERT INTO agents (id, user_id, name, key_hash, key_prefix, created_at) "
                "VALUES (:id, :u, 'a', 'h', 'ctk_x', :c)"
            ),
            {"id": aid, "u": uid, "c": created},
        )
        c.execute(
            text(
                "INSERT INTO alerts (id, user_id, agent_id, created_at, severity, verdict, "
                "confidence, tier, reason, status) VALUES (:id, :u, :a, :c, 'high', "
                "'malicious', 0.9, 'ml', 'r', 'open')"
            ),
            {"id": alert_id, "u": uid, "a": aid, "c": created},
        )
    command.upgrade(cfg, "0007_alert_occurrences")
    cols = {c["name"] for c in inspect(eng).get_columns("alerts")}
    assert {"occurrences", "last_seen_at"} <= cols
    with eng.connect() as c:
        occ, last, made = c.execute(
            text("SELECT occurrences, last_seen_at, created_at FROM alerts")
        ).one()
    assert occ == 1 and last == made
    command.downgrade(cfg, "0006_allow_semantics")
    cols = {c["name"] for c in inspect(eng).get_columns("alerts")}
    assert "occurrences" not in cols and "last_seen_at" not in cols
    eng.dispose()


@pytest.mark.parametrize("n", [1, 2])
def test_flow_view_tolerates_partial_records(n):
    det = _det()
    flow = {"src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "dst_port": 22}
    if n == 2:
        flow = {"src_ip": "1.2.3.4"}
    assert det.observe(AGENT, flow, now=T0) is None
