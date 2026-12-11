"""Tuning round 1 of the behaviour detectors (docs/CONTRACT.md "Tuning round 1").

* brute force estimates *login attempts* (several per reused connection), only from completed
  login exchanges of a login-sized session;
* a flood / DoS detector (connection flood, SYN flood) -> ``dos``;
* a service-probe detector for small service/version scans -> ``port_scan``.

Each attack shape fires and its benign look-alike stays quiet. Flow shapes mirror what nfstream
reports (payload byte counts, ``accounting_mode=3``) for the lab's dev variants.
"""

import uuid

from app.detection.behaviour import (
    LOGIN_PROFILES,
    SSH_PROFILE,
    BehaviourConfig,
    BehaviourDetectors,
)
from app.detection.engine import AlertAggregator, DetectionEngine, PortScanDetector
from app.models import Alert
from app.worker import process_message
from tests.conftest import make_flow
from tests.test_ml_engine import FakeClock, _msg, tenant  # noqa: F401 - fixture

AGENT = "agent-1"
T0 = 1_800_000_000.0
VICTIM = "10.77.0.10"
ATTACKER = "10.77.1.5"
CLIENT = "10.77.0.20"


def _det(**overrides) -> BehaviourDetectors:
    return BehaviourDetectors(BehaviourConfig(**overrides))


def _tcp(
    sport: int,
    dport: int,
    *,
    up_pkts: int,
    down_pkts: int,
    up: int,
    down: int,
    dur_ms: int = 50,
    src: str = ATTACKER,
    dst: str = VICTIM,
) -> dict:
    return make_flow(
        src_ip=src,
        src_port=sport,
        dst_ip=dst,
        dst_port=dport,
        protocol=6,
        bidirectional_packets=up_pkts + down_pkts,
        bidirectional_bytes=up + down,
        src2dst_packets=up_pkts,
        dst2src_packets=down_pkts,
        src2dst_bytes=up,
        dst2src_bytes=down,
        duration_ms=dur_ms,
        requested_server_name=None,
    )


def _hydra_ssh(i: int, src: str = ATTACKER) -> dict:
    """hydra on SSH: 3 failed passwords on one connection, ~10 s (PAM delays each failure)."""
    return _tcp(43000 + i, 22, up_pkts=14, down_pkts=16, up=1355, down=1931, dur_ms=10_500, src=src)


def _hydra_ftp(i: int) -> dict:
    """hydra on FTP (vsftpd, max_login_fails=3): 3 USER/PASS pairs per connection, ~10 s."""
    return _tcp(41000 + i, 21, up_pkts=17, down_pkts=16, up=96, down=188, dur_ms=9_650)


def _syn(i: int, dport: int = 22, src: str = ATTACKER) -> dict:
    """hping3 -S: SYN, SYN-ACK, RST from the spoofing host - no payload."""
    return _tcp(1000 + i, dport, up_pkts=2, down_pkts=1, up=0, down=0, dur_ms=0, src=src)


# ------------------------------------------------------------------- brute force (attempts)
def test_login_profile_estimates_attempts_per_connection():
    assert SSH_PROFILE.attempts(10) == 1 and SSH_PROFILE.attempts(14) == 3
    assert SSH_PROFILE.attempts(40) == SSH_PROFILE.max_attempts == 6
    ftp = LOGIN_PROFILES[21]
    assert ftp.attempts(9) == 1 and ftp.attempts(17) == 3
    assert all(LOGIN_PROFILES[p] is ftp for p in (21, 23, 25, 110, 143, 587))


def test_hydra_reusing_connections_is_counted_in_attempts():
    # 9 connections x 3 guesses in ~60 s: 9 connections alone were under the old threshold of 10.
    det = _det()
    hits = [det.observe(AGENT, _hydra_ssh(i), now=T0 + i * 7) for i in range(9)]
    assert hits[2] is None  # 9 attempts over 3 connections: not yet
    v = hits[3]
    assert v is not None and (v.kind, v.verdict, v.tier) == ("brute_force", "suspicious", "rules")
    assert v.reason == (
        f"Password guessing: about 12 login attempts from {ATTACKER} to {VICTIM}:22 (SSH) "
        "over 4 connections in 2 min"
    )
    assert "27 login attempts" in hits[-1].reason


def test_ftp_brute_force_sessions_above_old_packet_cap_count():
    # 33-packet FTP sessions were above the old fixed 30-packet cap and never counted.
    det = _det()
    hits = [det.observe(AGENT, _hydra_ftp(i), now=T0 + i * 2.5) for i in range(17)]
    assert hits[2] is None and hits[3] is not None and hits[3].kind == "brute_force"
    assert "(FTP)" in hits[3].reason
    assert hits[-1].verdict == "malicious"  # 51 attempts


def test_extra_attempts_must_be_paid_in_time():
    # Same packet counts as 3 failed guesses, but finished in 40 ms: a successful login that ran
    # a few commands (servers delay failed logins by >= 1 s). Counts as one attempt.
    det = _det()
    fast = _tcp(50000, 21, up_pkts=17, down_pkts=18, up=104, down=457, dur_ms=40)
    assert det.brute.session_attempts(det_view(fast)) == 1
    assert det.brute.session_attempts(det_view(_hydra_ftp(0))) == 3


def det_view(flow: dict):
    from app.detection.behaviour import _view  # noqa: PLC0415

    return _view(AGENT, flow)


def test_syn_flood_on_ssh_is_dos_not_brute_force():
    det = _det()
    hits = [det.observe(AGENT, _syn(i), now=T0 + i * 0.01) for i in range(300)]
    kinds = {v.kind for v in hits if v is not None}
    assert kinds == {"dos"}
    assert det.brute.keys.peek((AGENT, ATTACKER, VICTIM, 22)) is None


def test_benign_ftp_and_ssh_logins_stay_quiet():
    det = _det()
    # 8 successful FTP sessions in ~60 s (login, LIST, RETR, QUIT: 17 client packets, ~35 ms)
    ftp = [
        _tcp(51000 + i, 21, up_pkts=17, down_pkts=18, up=104, down=457, dur_ms=35, src=CLIENT)
        for i in range(8)
    ]
    assert all(det.observe(AGENT, f, now=T0 + i * 7) is None for i, f in enumerate(ftp))
    # 5 scripted admin SSH logins in 2 min running commands (21 client packets): working sessions
    ssh = [
        _tcp(52000 + i, 22, up_pkts=21, down_pkts=21, up=3421, down=3863, dur_ms=250, src=CLIENT)
        for i in range(5)
    ]
    assert all(det.observe(AGENT, f, now=T0 + 100 + i * 25) is None for i, f in enumerate(ssh))
    # 9 quick key-based logins (16 client packets, 300 ms) in 2 min: one attempt each
    quick = [
        _tcp(53000 + i, 22, up_pkts=16, down_pkts=15, up=2900, down=3100, dur_ms=300, src=CLIENT)
        for i in range(9)
    ]
    assert all(det.observe(AGENT, f, now=T0 + 300 + i * 12) is None for i, f in enumerate(quick))


def test_long_interactive_ssh_session_is_quiet():
    det = _det()
    # One interactive session re-exported every 120 s for an hour (nfstream active timeout).
    for k in range(30):
        f = _tcp(54000, 22, up_pkts=900, down_pkts=1100, up=60_000, down=400_000, dur_ms=120_000)
        assert det.observe(AGENT, f, now=T0 + k * 120) is None


def test_brute_force_needs_several_sessions():
    # Two long failed sessions with 6 guesses each = 12 attempts but only 2 connections.
    det = _det()
    flows = [
        _tcp(55000 + i, 22, up_pkts=20, down_pkts=22, up=2000, down=2600, dur_ms=15_000)
        for i in range(2)
    ]
    assert all(det.observe(AGENT, f, now=T0 + i) is None for i, f in enumerate(flows))
    third = _tcp(55010, 22, up_pkts=20, down_pkts=22, up=2000, down=2600, dur_ms=15_000)
    assert det.observe(AGENT, third, now=T0 + 5).kind == "brute_force"


def test_one_way_or_unknown_payload_is_not_a_login():
    det = _det()
    # SYN-ACK then the client sends but the server never answers: no completed exchange.
    flows = [_tcp(56000 + i, 22, up_pkts=4, down_pkts=2, up=40, down=0) for i in range(30)]
    assert all(det.observe(AGENT, f, now=T0 + i) is None for i, f in enumerate(flows))
    # Agent without directional byte counts: cannot verify a login exchange.
    bare = [
        make_flow(
            src_ip=ATTACKER,
            src_port=57000 + i,
            dst_ip=VICTIM,
            dst_port=22,
            bidirectional_packets=20,
            bidirectional_bytes=2000,
            requested_server_name=None,
        )
        for i in range(30)
    ]
    assert all(det.observe(AGENT, f, now=T0 + 100 + i) is None for i, f in enumerate(bare))


# --------------------------------------------------------------------------- flood / DoS
def _http(i: int, src: str = ATTACKER, dst: str = VICTIM, dport: int = 80) -> dict:
    """One short HTTP request on its own connection (no keep-alive)."""
    return _tcp(20000 + i % 40000, dport, up_pkts=6, down_pkts=4, up=74, down=522, src=src, dst=dst)


def test_http_connection_flood_is_dos_and_escalates():
    det = _det()
    hits = [det.observe(AGENT, _http(i), now=T0 + i * 0.01) for i in range(1000)]
    assert hits[198] is None
    v = hits[199]
    assert v is not None and (v.kind, v.verdict, v.tier) == ("dos", "suspicious", "rules")
    assert (
        v.reason
        == f"Connection flood: {ATTACKER} opened 200 TCP connections to {VICTIM}:80 in 30 s"
    )
    assert v.group == (ATTACKER, VICTIM, 80) and v.cooldown_s == 600
    assert hits[-1].verdict == "malicious"


def test_sustained_flood_fires_and_slow_traffic_does_not():
    det = _det()
    # ~10 new connections/s keeps 300 in any 30 s window
    out = [det.observe(AGENT, _http(i), now=T0 + i * 0.1) for i in range(400)]
    assert any(v is not None and v.kind == "dos" for v in out)
    # 5 connections/s for 2 min (an API poller / health checker): 150 per 30 s -> quiet
    slow = [det.observe(AGENT, _http(i, src=CLIENT), now=T0 + 1000 + i * 0.2) for i in range(600)]
    assert all(v is None for v in slow)


def test_syn_flood_reason_and_half_open_threshold():
    det = _det()
    hits = [det.observe(AGENT, _syn(i, dport=80), now=T0 + i * 0.002) for i in range(100)]
    assert hits[98] is None and hits[99] is not None
    assert hits[99].reason.startswith(f"SYN flood: {ATTACKER} opened 100 half-open connections")


def test_benign_browsing_cdn_and_dns_volume_are_not_floods():
    det = _det()
    t = T0
    # heavy browsing: 60 sites x 8 connections each within 30 s
    for site in range(60):
        for c in range(8):
            f = _http(site * 8 + c, src=CLIENT, dst=f"203.0.{site}.10", dport=443)
            assert det.observe(AGENT, f, now=t) is None
            t += 0.05
    # CDN: 400 objects over 6 keep-alive connections -> 6 (big) flows
    for c in range(6):
        f = _tcp(
            60000 + c,
            443,
            up_pkts=900,
            down_pkts=3000,
            up=90_000,
            down=4_000_000,
            src=CLIENT,
            dst="198.51.100.7",
        )
        assert det.observe(AGENT, f, now=t + c) is None
    # 400 DNS queries in 30 s to the home resolver (one flow each) are not counted
    for i in range(400):
        f = make_flow(
            src_ip=CLIENT,
            src_port=30000 + i,
            dst_ip="10.77.0.254",
            dst_port=53,
            protocol=17,
            bidirectional_packets=2,
            requested_server_name=f"n{i}.example.com",
        )
        assert det.flood.observe(det_view(f), t + 10 + i * 0.05) is None


def test_flood_memory_is_bucketed():
    det = _det()
    for i in range(5000):
        det.observe(AGENT, _http(i), now=T0 + i * 0.01)
    buckets = det.flood.keys.peek((AGENT, ATTACKER, VICTIM, 80, 6))
    assert len(buckets) <= 32


# ------------------------------------------------------------------------- service probe
def _nmap_sv(src: str = ATTACKER) -> list[dict]:
    """nmap -sV on 7 ports: half-open SYN probes on each, banner grabs and HTTP probes on the
    open ones (21, 22, 80), refusals on the closed ones."""
    flows = []
    sport = 61000
    for port in (80, 3306, 25, 21, 22, 8080, 443):  # SYN discovery: SYN, SYN-ACK/RST
        flows.append(_tcp(sport, port, up_pkts=2, down_pkts=1, up=0, down=0, src=src))
        sport += 1
    flows.append(_tcp(sport, 21, up_pkts=5, down_pkts=3, up=0, down=20, src=src))
    flows.append(_tcp(sport + 1, 22, up_pkts=5, down_pkts=3, up=0, down=43, src=src))
    for k in range(4):
        flows.append(_tcp(sport + 2 + k, 80, up_pkts=5, down_pkts=5, up=158, down=321, src=src))
    return flows


def test_service_version_scan_is_a_port_scan():
    det = _det()
    hits = [det.observe(AGENT, f, now=T0 + i * 0.3) for i, f in enumerate(_nmap_sv())]
    fired = [v for v in hits if v is not None]
    assert fired and {v.kind for v in fired} == {"port_scan"}
    v = fired[0]
    assert v.group == (ATTACKER,) and v.tier == "rules" and v.cooldown_s == 300
    assert v.reason.startswith(f"Service probe: {ATTACKER} checked 6 ports on {VICTIM}")


def test_service_probe_shares_the_scan_alert_group():
    """A probe hit and a vertical-scan hit from one source are one ongoing scan alert."""
    det = _det()
    probe = [v for f in _nmap_sv() if (v := det.observe(AGENT, f, now=T0)) is not None][0]
    scans = PortScanDetector(threshold=3)
    scan = None
    for p in range(1, 6):
        scan = scans.observe(AGENT, _syn(p, dport=p), now=T0) or scan
    assert scan is not None
    agg = AlertAggregator()
    assert agg.key_for(AGENT, {}, probe) == agg.key_for(AGENT, {}, scan)


def test_nas_and_passive_ftp_are_not_service_probes():
    det = _det()
    t = T0
    # Windows PC using a NAS: SMB 445 (+139 refused), web UI 80 -> 5000/5001, HTTPS 443.
    nas = [
        _tcp(1, 139, up_pkts=2, down_pkts=1, up=0, down=0, src=CLIENT),
        _tcp(2, 445, up_pkts=400, down_pkts=600, up=40_000, down=900_000, src=CLIENT),
        _tcp(3, 80, up_pkts=4, down_pkts=3, up=300, down=400, src=CLIENT),
        _tcp(4, 5000, up_pkts=4, down_pkts=3, up=310, down=420, src=CLIENT),
        _tcp(5, 5001, up_pkts=60, down_pkts=80, up=9_000, down=250_000, src=CLIENT),
        _tcp(6, 443, up_pkts=40, down_pkts=50, up=5_000, down=80_000, src=CLIENT),
        _tcp(7, 8200, up_pkts=5, down_pkts=4, up=200, down=900, src=CLIENT),  # DLNA
    ]
    assert all(det.observe(AGENT, f, now=t + i) is None for i, f in enumerate(nas))
    # Passive FTP: one data connection per LIST/RETR on changing high ports, some carry no data
    # (empty listing) but complete the handshake (6 packets) - never "half-open".
    for k in range(12):
        port = 30000 + k
        f = (
            _tcp(40000 + k, port, up_pkts=3, down_pkts=3, up=0, down=0, src="10.77.0.21")
            if k % 2
            else _tcp(40000 + k, port, up_pkts=4, down_pkts=4, up=0, down=807, src="10.77.0.21")
        )
        assert det.observe(AGENT, f, now=t + 10 + k) is None


def test_probe_ignores_udp_and_old_ports():
    det = _det()
    # UDP probes are the vertical/UDP-scan heuristic's job
    for p in range(10):
        f = make_flow(
            src_ip=ATTACKER,
            dst_ip=VICTIM,
            dst_port=1000 + p,
            protocol=17,
            bidirectional_packets=1,
            bidirectional_bytes=0,
            requested_server_name=None,
        )
        assert det.probe.observe(det_view(f), T0) is None
    # Ports probed more than a minute apart never add up
    flows = _nmap_sv()
    assert all(det.observe(AGENT, f, now=T0 + i * 15) is None for i, f in enumerate(flows[:7]))


# ----------------------------------------------------------------------------- end to end
def test_worker_raises_dos_and_scan_alerts(db, tenant):  # noqa: F811
    user, agent = tenant
    clock = FakeClock(T0)
    engine = DetectionEngine(clock=clock)
    process_message(db, engine, _msg(user, agent, [_http(i) for i in range(250)]))
    clock.t += 5
    process_message(db, engine, _msg(user, agent, _nmap_sv(src="10.77.1.9")))
    alerts = {(a.kind, a.src_ip): a for a in db.query(Alert).all()}
    assert ("dos", ATTACKER) in alerts and ("port_scan", "10.77.1.9") in alerts
    assert alerts[("dos", ATTACKER)].occurrences >= 1
    assert all(isinstance(a.id, uuid.UUID) for a in alerts.values())
