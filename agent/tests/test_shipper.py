import pytest

from cybertron_agent import __version__
from cybertron_agent.buffer import FlowBuffer
from cybertron_agent.shipper import Outcome, Shipper
from tests.conftest import FakeResponse


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def setup(tmp_path, fake_session):
    buf = FlowBuffer(str(tmp_path / "b.db"))
    buf.put_many([{"i": i} for i in range(7)])
    clock = Clock()
    sh = Shipper(
        buf,
        "https://console.example/",
        "ctk_secret",
        batch_size=5,
        session=fake_session,
        clock=clock,
        rand=lambda: 0.5,
    )
    return buf, sh, fake_session, clock


def test_2xx_deletes_and_sends_contract_request(setup):
    buf, sh, sess, _ = setup
    sess.responses = [FakeResponse(202, {"accepted": 5})]
    assert sh.send_batch() is Outcome.OK
    assert buf.count() == 2
    call = sess.calls[0]
    assert call["url"] == "https://console.example/api/v1/ingest/batch"
    assert call["headers"]["Authorization"] == "Bearer ctk_secret"
    assert call["headers"]["User-Agent"] == f"cybertron-agent/{__version__}"
    assert call["timeout"] == 15 and call["verify"] is True
    assert call["json"] == {"flows": [{"i": i} for i in range(5)]}


def test_drain_empties_buffer(setup):
    buf, sh, sess, _ = setup
    sess.responses = [FakeResponse(202), FakeResponse(202)]
    assert sh.drain() is Outcome.EMPTY
    assert buf.count() == 0 and sh.shipped_total == 7


def test_422_drops_batch(setup):
    buf, sh, sess, _ = setup
    sess.responses = [FakeResponse(422, text="bad")]
    assert sh.send_batch() is Outcome.DROPPED
    assert buf.count() == 2 and sh.dropped_total == 5
    assert not sh.in_backoff()


def test_503_keeps_and_backs_off_exponentially(setup):
    buf, sh, sess, clock = setup
    sess.responses = [FakeResponse(503), FakeResponse(503), FakeResponse(503)]
    assert sh.send_batch() is Outcome.RETRY
    assert buf.count() == 7
    assert sh.in_backoff()
    assert sh.backoff_until - clock.t == pytest.approx(1.0)
    assert sh.drain() is Outcome.EMPTY  # still in backoff: no request made
    assert len(sess.calls) == 1
    clock.t = sh.backoff_until
    assert sh.send_batch() is Outcome.RETRY
    assert sh.backoff_until - clock.t == pytest.approx(2.0)
    clock.t = sh.backoff_until
    sh.send_batch()
    assert sh.backoff_until - clock.t == pytest.approx(4.0)


def test_backoff_capped(setup):
    _, sh, sess, clock = setup
    sess.responses = [FakeResponse(500)] * 20
    for _ in range(20):
        clock.t = sh.backoff_until
        sh.send_batch()
    assert sh.backoff_until - clock.t <= 300.0


def test_connection_error_keeps(setup, conn_error):
    buf, sh, sess, _ = setup
    sess.responses = [conn_error]
    assert sh.send_batch() is Outcome.RETRY
    assert buf.count() == 7 and sh.in_backoff()


def test_401_keeps_and_long_backoff(setup, caplog):
    buf, sh, sess, clock = setup
    sess.responses = [FakeResponse(401)]
    assert sh.send_batch() is Outcome.AUTH
    assert buf.count() == 7
    assert sh.backoff_until - clock.t == pytest.approx(300.0)
    assert any("agent key rejected (revoked?)" in m for m in caplog.messages)


def test_success_resets_backoff(setup):
    _, sh, sess, clock = setup
    sess.responses = [FakeResponse(503), FakeResponse(202), FakeResponse(503)]
    sh.send_batch()
    clock.t = sh.backoff_until
    sh.send_batch()
    assert not sh.in_backoff()
    sh.send_batch()
    assert sh.backoff_until - clock.t == pytest.approx(1.0)


def test_thread_start_stop_final_flush(tmp_path, fake_session):
    buf = FlowBuffer(str(tmp_path / "b.db"))
    sh = Shipper(buf, "http://c", "k", batch_size=500, flush_interval_s=60, session=fake_session)
    sh.start()
    buf.put_many([{"i": i} for i in range(3)])
    sh.stop()
    assert buf.count() == 0
    assert len(fake_session.calls) >= 1
