"""Real agent against a fake console, on the machine running the tests (CI: Linux, macOS,
Windows). Opt in with CYBERTRON_IT=1. With admin/root it also runs every response action
against the real OS firewall/filesystem and checks the result there; unprivileged runs cover
enrollment, heartbeat, host telemetry, flows and kill_process of our own child.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import psutil
import pytest

from cybertron_agent.platforms import current as P
from cybertron_agent.platforms import darwin, windows
from tests.integration.fake_console import serve

pytestmark = pytest.mark.skipif(os.environ.get("CYBERTRON_IT") != "1", reason="CYBERTRON_IT=1")
ADMIN = (os.name == "nt") or os.geteuid() == 0
# 1.2.3.4 is a global unicast address the safety checks allow (TEST-NET ranges are refused).
BLOCK_IP = "1.2.3.4"


def _wait(fn, timeout: float, what: str, every: float = 1.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        got = fn()
        if got:
            return got
        time.sleep(every)
    raise AssertionError(f"timed out after {timeout:.0f}s waiting for {what}")


def _firewall_has(ip: str) -> bool:
    if sys.platform == "darwin":
        return ip in darwin.blocked()
    if sys.platform == "win32":
        return windows.is_blocked(ip)
    r = subprocess.run(["nft", "list", "set", "inet", "cybertron", "block4"],
                       capture_output=True, text=True, check=False)  # fmt: skip
    return ip in r.stdout


def _firewall_cleanup() -> None:
    with contextlib.suppress(Exception):
        if sys.platform == "darwin":
            subprocess.run(["pfctl", "-a", darwin.ANCHOR, "-F", "all"], capture_output=True)
        elif sys.platform == "win32":
            rule = f"name={windows.RULE_PREFIX}{BLOCK_IP}"
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", rule])
        else:
            subprocess.run(["nft", "delete", "table", "inet", "cybertron"], capture_output=True)


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("it")
    srv, state = serve()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    cfg = tmp / "agent.json"
    py = sys.executable
    r = subprocess.run(
        [py, "-m", "cybertron_agent", "enroll", "--console", url, "--token", "cte_it",
         "--name", "it-agent", "--config", str(cfg)],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    data = json.loads(cfg.read_text())
    data.update(buffer_path=str(tmp / "buffer.db"), idle_timeout_s=5, flush_interval_s=2)
    cfg.write_text(json.dumps(data))
    log = open(tmp / "agent.log", "w")  # noqa: SIM115
    agent = subprocess.Popen(
        [py, "-m", "cybertron_agent", "-v", "run", "--config", str(cfg)],
        stdout=log, stderr=subprocess.STDOUT,
    )  # fmt: skip

    def get(path="/_test/state"):
        with urllib.request.urlopen(url + path, timeout=10) as resp:
            return json.loads(resp.read())

    def act(kind, **params):
        req = urllib.request.Request(
            url + "/_test/actions", data=json.dumps({"kind": kind, "params": params}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )  # fmt: skip
        with urllib.request.urlopen(req, timeout=10) as resp:
            aid = json.loads(resp.read())["id"]
        return _wait(lambda: get()["results"].get(aid), 60, f"result of {kind}")

    ns = type("Live", (), {"url": url, "state": get, "act": act, "agent": agent, "tmp": tmp})
    try:
        _wait(lambda: len(get()["heartbeats"]) >= 2, 60, "heartbeat from the running agent")
        yield ns
    finally:
        agent.terminate()
        try:
            agent.wait(30)
        except subprocess.TimeoutExpired:
            agent.kill()
        log.close()
        print((tmp / "agent.log").read_text()[-6000:])
        _firewall_cleanup()
        if ADMIN:
            for p in ("quarantine", "blocks.json", "pf.token"):
                path = os.path.join(P.STATE_DIR, p)
                with contextlib.suppress(OSError):
                    shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
        srv.shutdown()


def test_enroll_and_heartbeat(live):
    st = live.state()
    assert st["enrolls"][0]["name"] == "it-agent" and st["enrolls"][0]["agent_version"] == "0.6.0"
    hb = st["heartbeats"][-1]
    assert hb["hostname"] and hb["os"] and hb["agent_version"] == "0.6.0"
    assert isinstance(hb["ips"], list) and hb["ips"], "heartbeat should report local IPs"


def test_host_telemetry_process_and_exec(live):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        ev = _wait(
            lambda: next((e for e in live.state()["host"]
                          if e["kind"] == "process" and e["pid"] == child.pid), None),
            60, "process event for a freshly started process",
        )  # fmt: skip
        assert ev["source"] == "exec", ev  # kernel feed (Linux) / pid watcher (macOS, Windows)
        assert ev["ppid"] == os.getpid() and ev["name"] and ev["start_ms"] > 0
        assert ev["parent_chain"] and ev["cmdline"].count("sleep") == 1
    finally:
        child.kill()
    _wait(lambda: sum(e["kind"] == "process" for e in live.state()["host"]) > 5, 30, "5 s poll")
    st = live.state()
    assert not st["errors"], st["errors"]


def test_file_event_on_watched_tmp(live):
    d = windows.SYSTEMROOT + "\\Temp" if os.name == "nt" else "/tmp"
    if not os.access(d, os.W_OK):
        pytest.skip(f"{d} not writable")
    path = os.path.join(d, f"ct-it-{os.getpid()}{'.exe' if os.name == 'nt' else ''}")
    time.sleep(5)  # let the silent baseline finish first
    with open(path, "wb") as f:
        f.write(P.EXEC_MAGIC[0] + b"\0" * 64)
    os.chmod(path, 0o755)
    real = os.path.realpath(path).lower()
    try:
        ev = _wait(
            lambda: next((e for e in live.state()["host"] if e["kind"] == "file"
                          and os.path.realpath(e["path"]).lower() == real), None),
            100, "file event for a new executable in the temp dir", every=2,
        )  # fmt: skip
        assert (
            ev["change"] == "created" and ev["category"] == "tmp_exec" and len(ev["sha256"]) == 64
        )
    finally:
        os.unlink(path)


def test_flows_arrive_with_contract_schema(live):
    # Hold a real TCP connection open across several 1 s samples (conntable fallback) and long
    # enough for nfstream to export it after idle_timeout.
    s = socket.create_connection(("example.com", 80), timeout=10)
    sport = s.getsockname()[1]
    try:
        time.sleep(3)
        s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        while s.recv(65536):
            pass
        time.sleep(2)
    finally:
        s.close()
    flow = _wait(
        lambda: next((f for f in live.state()["flows"]
                      if f["dst_port"] == 80 and f["src_port"] == sport), None),
        180, "our flow to port 80", every=3,
    )  # fmt: skip
    assert flow["protocol"] == 6 and flow["flow_end_ms"] >= flow["flow_start_ms"]
    st = live.state()
    assert not st["errors"], st["errors"]
    if flow.get("capture") == "conntable":  # fallback: attribution is exact
        assert flow["process"]["pid"] == os.getpid()
        if sys.platform == "win32" and ADMIN:  # TCP extended statistics
            assert flow["dst2src_bytes"] > 0 and flow["bidirectional_packets"] > 0, flow
    else:
        assert flow["bidirectional_packets"] > 0 and flow.get("features")


def test_kill_process(live):
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    sms = int(psutil.Process(p.pid).create_time() * 1000)
    res = live.act("kill_process", pid=p.pid, start_ms=sms)
    assert res["status"] == "done", res
    assert p.wait(10) is not None
    assert live.act("kill_process", pid=1, start_ms=0)["status"] == "refused"
    assert live.act("kill_process", pid=live.agent.pid, start_ms=0)["status"] == "refused"


@pytest.mark.skipif(not ADMIN, reason="needs root/admin")
def test_block_unblock_and_expiry_in_real_firewall(live):
    _firewall_cleanup()
    res = live.act("block_ip", ip=BLOCK_IP, ttl_s=3600)
    assert res["status"] == "done", res
    assert _firewall_has(BLOCK_IP), "block not found in the OS firewall"
    res = live.act("unblock_ip", ip=BLOCK_IP)
    assert res["status"] == "done", res
    assert not _firewall_has(BLOCK_IP), "block still present after unblock"
    for unsafe in ("127.0.0.1", "192.168.1.1", "100.64.0.1", "8.8.8.8x"):
        assert live.act("block_ip", ip=unsafe, ttl_s=60)["status"] == "refused"
    assert live.act("block_ip", ip=BLOCK_IP, ttl_s=15)["status"] == "done"
    assert _firewall_has(BLOCK_IP)
    _wait(lambda: not _firewall_has(BLOCK_IP), 90, "the block to expire", every=3)


@pytest.mark.skipif(not ADMIN, reason="needs root/admin")
def test_quarantine_restore_real_file(live):
    base = os.environ.get("TEMP", tempfile.gettempdir()) if os.name == "nt" else "/tmp"
    d = tempfile.mkdtemp(prefix="ct-it-", dir=base)
    try:
        f = os.path.join(d, "dropper.sh")
        with open(f, "w") as fh:
            fh.write("#!/bin/sh\necho evil\n")
        res = live.act("quarantine_file", path=f)
        assert res["status"] == "done", res
        assert not os.path.exists(f)
        sha = res["detail"].split()[-1]
        blob = os.path.join(P.STATE_DIR, "quarantine", sha)
        assert os.path.isfile(blob) and os.path.isfile(blob + ".json")
        if os.name == "posix":
            assert os.stat(blob).st_mode & 0o777 == 0
        res = live.act("restore_file", sha256=sha)
        assert res["status"] == "done", res
        with open(f) as fh:
            assert "echo evil" in fh.read()
        assert not os.path.exists(blob)
        own = os.path.join(P.STATE_DIR, "agent-own-file")
        assert live.act("quarantine_file", path=own)["status"] == "refused"
    finally:
        shutil.rmtree(d, ignore_errors=True)
