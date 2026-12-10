import logging
import time

from cybertron_agent import __version__
from cybertron_agent.heartbeat import Heartbeat, send_heartbeat
from tests.conftest import FakeResponse


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def _ips():
    return ["192.168.1.20", "2001:db8::10"]


def test_payload_and_headers(fake_session):
    fake_session.responses = [FakeResponse(200, {"ok": True})]
    assert send_heartbeat(
        fake_session, "https://c.example/", "ctk_k", verify_tls=False, ips_provider=_ips
    )
    call = fake_session.calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "https://c.example/api/v1/agents/heartbeat"
    assert call["headers"]["Authorization"] == "Bearer ctk_k"
    assert call["headers"]["User-Agent"] == f"cybertron-agent/{__version__}"
    assert call["verify"] is False
    body = call["json"]
    assert body["ips"] == _ips() and body["agent_version"] == __version__
    assert body["hostname"] and body["os"]


def test_404_tolerated_quietly(fake_session, caplog):
    caplog.set_level(logging.DEBUG)
    fake_session.responses = [FakeResponse(404)]
    assert send_heartbeat(fake_session, "http://c", "k", ips_provider=_ips) is False
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_401_and_network_errors_warn(fake_session, conn_error, caplog):
    fake_session.responses = [FakeResponse(401), conn_error, FakeResponse(500)]
    for _ in range(3):
        assert send_heartbeat(fake_session, "http://c", "k", ips_provider=_ips) is False
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 3 and "agent key rejected" in warnings[0]


def test_periodic_scheduling_with_clock(fake_session):
    clock = Clock()
    hb = Heartbeat(
        "http://c", "k", session=fake_session, interval_s=600, clock=clock, ips_provider=_ips
    )
    assert hb.tick() is True  # immediately at start
    assert hb.tick() is False
    clock.t += 599
    assert hb.tick() is False
    clock.t += 1
    assert hb.tick() is True
    assert len(fake_session.calls) == 2


def test_thread_sends_at_start_repeats_and_stops(fake_session):
    hb = Heartbeat("http://c", "k", session=fake_session, interval_s=0.05, ips_provider=_ips)
    hb.start()
    deadline = time.monotonic() + 3
    while len(fake_session.calls) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    t0 = time.monotonic()
    hb.stop()
    assert time.monotonic() - t0 < 1
    assert not hb._thread.is_alive()
    n = len(fake_session.calls)
    assert n >= 3
    time.sleep(0.15)
    assert len(fake_session.calls) == n


def test_stop_is_prompt_with_long_interval(fake_session):
    hb = Heartbeat("http://c", "k", session=fake_session, interval_s=600, ips_provider=_ips)
    hb.start()
    deadline = time.monotonic() + 3
    while not fake_session.calls and time.monotonic() < deadline:
        time.sleep(0.01)
    t0 = time.monotonic()
    hb.stop()
    assert time.monotonic() - t0 < 1 and not hb._thread.is_alive()
    assert len(fake_session.calls) == 1
