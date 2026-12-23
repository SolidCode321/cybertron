import os
import struct
import sys
import time

import psutil
import pytest

from cybertron_agent import execwatch, filewatch, procmon
from cybertron_agent.buffer import FlowBuffer
from cybertron_agent.platforms import current
from cybertron_agent.procmon import ProcMon, SockTable, build_event, mask_cmdline
from cybertron_agent.shipper import Outcome, Shipper
from tests.conftest import FakeResponse


@pytest.mark.parametrize(
    "raw,secret",
    [
        ("mysql --password=hunter2 -h x", "hunter2"),
        ("tool --password hunter2", "hunter2"),
        ("curl -H 'Authorization: Bearer abc123xyz' u", "abc123xyz"),
        ("curl https://bob:s3cr3t@host/x", "s3cr3t"),
        ("env API_KEY=k9k9k9 run", "k9k9k9"),
    ],
)
def test_mask(raw, secret):
    out = mask_cmdline(raw)
    assert secret not in out and "***" in out


def test_mask_keeps_plain_and_truncates():
    assert mask_cmdline("ls -la /tmp") == "ls -la /tmp"
    assert len(mask_cmdline("a" * 5000)) == 1024


def test_build_event_fields():
    ev = build_event(
        __import__("psutil").Process(os.getpid()), "poll", [{"x": i} for i in range(30)]
    )
    assert ev["kind"] == "process" and ev["pid"] == os.getpid()
    assert ev["name"] and ev["argc"] >= 1 and len(ev["connections"]) == 20
    assert len(ev["parent_chain"]) <= 4 and len(ev["open_files"]) <= 20


def test_no_resend_when_unchanged():
    got = []
    mon = ProcMon(lambda evs: got.extend(evs), SockTable())
    mon.own = -1  # include this test process
    mon.poll()
    first = len(got)
    assert any(e["pid"] == os.getpid() for e in got)
    got.clear()
    mon.poll()
    assert not any(e["pid"] == os.getpid() for e in got) and first > 0


def test_own_pid_excluded():
    got = []
    ProcMon(lambda evs: got.extend(evs), SockTable()).poll()
    assert all(e["pid"] != os.getpid() for e in got)


def test_exec_event():
    got = []
    mon = ProcMon(lambda evs: got.extend(evs), SockTable())
    mon.own = -1
    ev = mon.observe_exec(os.getpid())
    assert ev["source"] == "exec" and got == [ev]


def test_file_changes(tmp_path):
    d = tmp_path / "cron"
    d.mkdir()
    (d / "a").write_text("one")
    (d / "b").write_text("bee")
    got = []
    fw = filewatch.FileWatch(
        got.extend, persistence=(str(d),), credentials=(), tmp=(), system_bin=()
    )
    assert fw.scan() == []  # silent baseline
    (d / "c").write_text("new")
    (d / "a").write_text("changed!")
    (d / "b").chmod(0o755 if os.name == "posix" else 0o444)  # Windows: read-only bit only
    os.remove(d / "b") if False else None
    evs = {(os.path.basename(e["path"]), e["change"]) for e in fw.scan()}
    assert evs == {("c", "created"), ("a", "modified"), ("b", "mode")}
    os.remove(d / "c")
    ev = fw.scan()[0]
    assert (ev["change"], ev["category"]) == ("deleted", "persistence")
    assert fw.scan() == []


def test_tmp_exec_only_executables(tmp_path):
    fw = filewatch.FileWatch(
        lambda e: None, persistence=(), credentials=(), system_bin=(), tmp=(str(tmp_path),)
    )
    fw.scan()
    (tmp_path / "plain").write_text("x")
    elf = tmp_path / "elf"
    elf.write_bytes(current.EXEC_MAGIC[0] + b"\0" * 8)  # ELF / Mach-O / MZ per OS
    evs = fw.scan()
    assert [os.path.basename(e["path"]) for e in evs] == ["elf"]
    assert evs[0]["category"] == "tmp_exec" and len(evs[0]["sha256"]) == 64


def test_netlink_parse():
    def msg(what, pid):
        ev = struct.pack("=IIQII", what, 0, 0, pid, pid)
        cn = struct.pack("=IIIIHH", 1, 1, 0, 0, len(ev), 0) + ev
        return struct.pack("=IHHII", 16 + len(cn), 3, 0, 0, 0) + cn

    buf = msg(2, 4242) + msg(1, 7) + msg(2, 99)
    assert execwatch.parse_exec_pids(buf) == [4242, 99]
    assert execwatch.parse_exec_pids(b"\x01\x02") == []
    assert len(execwatch.subscribe_msg(1)) == 16 + 20 + 4


@pytest.mark.skipif(sys.platform == "linux", reason="needs a non-Linux socket stack")
def test_execwatch_unavailable_off_linux():
    assert execwatch.ExecWatch(lambda p: None).start() is False


def test_host_404_disables(tmp_path, fake_session):
    buf = FlowBuffer(str(tmp_path / "h.db"))
    buf.put_many([{"kind": "process"}] * 3)
    sh = Shipper(
        buf,
        "https://c/",
        "k",
        path="/api/v1/ingest/host",
        key="events",
        disable_on_404=True,
        session=fake_session,
    )
    fake_session.responses = [FakeResponse(404, {})]
    assert sh.send_batch() is Outcome.DROPPED and sh.disabled
    assert fake_session.calls[0]["url"] == "https://c/api/v1/ingest/host"
    assert "events" in fake_session.calls[0]["json"]
    assert sh.drain() is Outcome.EMPTY and len(fake_session.calls) == 1


def test_host_batch_size_cap(tmp_path, fake_session):
    buf = FlowBuffer(str(tmp_path / "h.db"))
    buf.put_many([{"p": "x" * 1000}] * 10)
    sh = Shipper(buf, "https://c/", "k", key="events", max_bytes=3500, session=fake_session)
    sh.send_batch()
    assert len(fake_session.calls[0]["json"]["events"]) == 3


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads anyway")
def test_file_watch_folder_becoming_readable_is_baseline(tmp_path):
    """macOS: granting Full Disk Access suddenly reveals protected folders; their files are
    not new. Losing access again does not report them deleted."""
    locked = tmp_path / "btm"
    locked.mkdir()
    (locked / "BackgroundItems-v18.btm").write_text("x")
    got = []
    fw = filewatch.FileWatch(got.extend, persistence=(str(locked),), credentials=(), tmp=(),
                             system_bin=())  # fmt: skip
    locked.chmod(0)
    try:
        assert fw.scan() == []  # baseline while blind
        locked.chmod(0o755)
        assert fw.scan() == []  # now readable: baseline, no "created"
        (locked / "evil.plist").write_text("y")
        assert [e["change"] for e in fw.scan()] == ["created"]  # real changes still reported
        locked.chmod(0)
        assert fw.scan() == []  # access lost: no "deleted"
    finally:
        locked.chmod(0o755)


def test_windows_never_asks_for_open_files(monkeypatch):
    """That call froze the whole Windows agent for minutes ("Not checking in")."""

    def boom(self):
        raise AssertionError("open_files called on Windows")

    monkeypatch.setattr(psutil.Process, "open_files", boom)
    monkeypatch.setattr(sys, "platform", "win32")
    assert procmon.open_files(psutil.Process()) == []
    assert filewatch.FileWatch._owner("C:/x") == {}


@pytest.mark.parametrize("arg", ["a" * 32000, "-" * 32000, "--" + "key" * 10000])
def test_masking_a_very_long_command_is_fast(arg):
    """An encoded PowerShell command this long froze the agent for minutes."""
    t = time.perf_counter()
    out = mask_cmdline(f"powershell --token hunter2 {arg}")
    assert time.perf_counter() - t < 2 and "hunter2" not in out and len(out) == 1024
