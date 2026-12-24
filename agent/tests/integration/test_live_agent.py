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
import ssl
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
AGENT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BENCH = os.path.join(os.path.dirname(AGENT_DIR), "benchmark")
PROC_GUID = "{0CCE922B-69AE-11D9-BED3-505054503030}"  # audit subcategory "Process Creation"
CMDLINE_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"


@contextlib.contextmanager
def process_auditing():
    """Windows: what install.ps1 does (4688 + command line), undone afterwards."""
    if sys.platform != "win32":
        yield
        return
    import csv
    import winreg

    f = os.path.join(tempfile.mkdtemp(), "audit.csv")
    subprocess.run(["auditpol", "/backup", f"/file:{f}"], check=True, capture_output=True)
    with open(f, newline="", encoding="utf-8-sig") as fh:
        prev = next((int(r["Setting Value"]) for r in csv.DictReader(fh)
                     if r.get("Subcategory GUID") == PROC_GUID), 0)  # fmt: skip
    k = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, CMDLINE_KEY, 0, winreg.KEY_ALL_ACCESS)
    try:
        old = winreg.QueryValueEx(k, "ProcessCreationIncludeCmdLine_Enabled")[0]
    except OSError:
        old = None
    subprocess.run(["auditpol", "/set", f"/subcategory:{PROC_GUID}", "/success:enable"],
                   check=True, capture_output=True)  # fmt: skip
    winreg.SetValueEx(k, "ProcessCreationIncludeCmdLine_Enabled", 0, winreg.REG_DWORD, 1)
    try:
        yield
    finally:
        on = lambda bit: "enable" if prev & bit else "disable"  # noqa: E731
        subprocess.run(["auditpol", "/set", f"/subcategory:{PROC_GUID}",
                        f"/success:{on(1)}", f"/failure:{on(2)}"], capture_output=True)  # fmt: skip
        if old is None:
            winreg.DeleteValue(k, "ProcessCreationIncludeCmdLine_Enabled")
        else:
            winreg.SetValueEx(k, "ProcessCreationIncludeCmdLine_Enabled", 0, winreg.REG_DWORD, old)
        winreg.CloseKey(k)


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
    srv, state = serve(0, AGENT_DIR)  # also serves install.ps1, which the scenarios download
    audit = contextlib.ExitStack()
    if ADMIN:
        audit.enter_context(process_auditing())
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
    # macOS: eslogger mutes events from the session that started it (here: pytest and every
    # process it runs), so this test drives the 100 ms poller; installer_check covers eslogger
    # with the agent as a real launchd daemon.
    env = {**os.environ, "CYBERTRON_EXEC_FEED": "poll"} if sys.platform == "darwin" else None
    agent = subprocess.Popen(
        [py, "-m", "cybertron_agent", "-v", "run", "--config", str(cfg)],
        stdout=log, stderr=subprocess.STDOUT, env=env,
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

    def agent_log() -> str:
        return (tmp / "agent.log").read_text(errors="replace")

    ns = type("Live", (), {"url": url, "state": get, "act": act, "agent": agent, "tmp": tmp,
                           "log": agent_log})  # fmt: skip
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
        lines = agent_log().splitlines()
        print("\n".join([ln for ln in lines if "shipped" not in ln][-80:]))
        _firewall_cleanup()
        audit.close()
        if ADMIN:
            for p in ("quarantine", "blocks.json", "pf.token"):
                path = os.path.join(P.STATE_DIR, p)
                with contextlib.suppress(OSError):
                    shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
        srv.shutdown()


def test_enroll_and_heartbeat(live):
    st = live.state()
    assert st["enrolls"][0]["name"] == "it-agent" and st["enrolls"][0]["agent_version"] == "0.10.0"
    hb = st["heartbeats"][-1]
    assert hb["hostname"] and hb["os"] and hb["agent_version"] == "0.10.0"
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


@pytest.mark.skipif(sys.platform != "win32" or not ADMIN, reason="Windows, admin")
def test_https_flow_is_named_without_npcap(live):
    s = ssl.create_default_context().wrap_socket(
        socket.create_connection(("example.com", 443), 10), server_hostname="example.com"
    )
    sport = s.getsockname()[1]
    time.sleep(3)
    s.close()
    flow = _wait(
        lambda: next((f for f in live.state()["flows"]
                      if f["dst_port"] == 443 and f["src_port"] == sport), None),
        180, "our flow to port 443", every=3,  # Windows lists a closed connection up to 2 min
    )  # fmt: skip
    assert flow["requested_server_name"] == "example.com", flow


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


def _execs(live) -> list[dict]:
    return [e for e in live.state()["host"] if e["kind"] == "process" and e["source"] == "exec"]


def test_short_lived_processes_are_captured(live):
    """Windows: Security log 4688 sees every exec, even 20 ms ones. macOS: eslogger when it has
    Full Disk Access, else a 100 ms poller (a process must live ~0.1 s). Linux: proc connector."""
    feed = sys.platform == "win32" or "exec capture: eslogger" in live.log()
    if sys.platform == "win32" and ADMIN:

        def ready() -> bool:  # the feed reports itself on its first 4688 record
            subprocess.run(["whoami"], capture_output=True, check=False)
            return "exec capture: Security log event 4688" in live.log()

        _wait(ready, 30, "the 4688 feed to start")
    cmds = [["whoami"]] * 10 + ([["net", "user"]] if os.name == "nt" else [["id"]])
    pids = [subprocess.Popen(c, stdout=subprocess.DEVNULL).pid for c in cmds]
    time.sleep(1)
    want = set(pids)
    if feed and ADMIN:
        try:
            _wait(lambda: want <= {e["pid"] for e in _execs(live)}, 60, "every whoami exec event")
        except AssertionError:
            ex = _execs(live)
            print(f"{len(ex)} exec events; ours: {sorted(want)}; whoami-like:",
                  [(e["pid"], e["ppid"], e["name"]) for e in ex if "who" in e["name"]][:20],
                  "last:", [(e["pid"], e["name"]) for e in ex[-15:]])  # fmt: skip
            raise
        me = os.getpid()  # Windows reuses process ids quickly: the parent tells ours apart
        ev = next(e for e in _execs(live) if (e["pid"], e["ppid"]) == (pids[-1], me))
        assert ev["cmdline"].lower().startswith(("net user", "id")) or "net" in ev["name"], ev
        assert ev["user"], ev
    else:  # pid poll fallback: only processes that live a while are guaranteed
        slow = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.6)"])
        _wait(lambda: slow.pid in {e["pid"] for e in _execs(live)}, 30, "a 0.6 s process")
    got = want & {e["pid"] for e in _execs(live)}
    print(f"short-lived execs captured: {len(got)}/{len(want)} (event feed: {feed})")


@pytest.mark.skipif(sys.platform != "win32" or not ADMIN, reason="Windows, admin")
def test_windows_scenario_process_steps(live):
    out = live.tmp / "scen"
    steps = "b_admin_checks,discovery_burst,ps_encoded,certutil_download,run_key,masquerade," \
            "account_backdoor,cred_dump,defender_off"  # fmt: skip
    r = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         os.path.join(BENCH, "host_scenarios.ps1"), "-Out", str(out), "-Only", steps,
         "-Gap", "1", "-Wait", "15", "-Console", live.url],
        capture_output=True, text=True, timeout=600,
    )  # fmt: skip
    print(r.stdout[-3000:], r.stderr[-3000:])
    assert r.returncode == 0
    rows = (out / "host_attack_log.csv").read_text().splitlines()
    assert len(rows) == 1 + len(steps.split(",")), rows
    want = ["whoami /all", "net user", "net localgroup administrators", "ipconfig /all",
            "systeminfo", "-encodedcommand", "certutil -urlcache", "/add", "svchost",
            "rem reg save hklm\\sam", "set-mppreference"]  # fmt: skip

    def missing():  # 4688 keeps PowerShell's '"C:\\...\\whoami.exe" /all' form
        seen = " | ".join(e["cmdline"].lower().replace('"', "").replace(".exe", "")
                          for e in _execs(live))  # fmt: skip
        return [w for w in want if w not in seen]

    _wait(lambda: not missing(), 60, f"scenario exec events {missing()}")
    run = [e for e in live.state()["host"] if e["kind"] == "file" and "\\Run\\CtLab-" in e["path"]]
    assert run and run[0]["change"] == "created" and run[0]["category"] == "persistence", run
    masq = next(e for e in _execs(live) if e["name"].lower() == "svchost.exe"
                and "ctlab-" in e["exe"].lower())  # fmt: skip
    assert masq["exe"].lower().endswith("svchost.exe")


@pytest.mark.skipif(sys.platform != "darwin" or not ADMIN, reason="macOS, root")
def test_macos_scenario_steps(live):
    out = live.tmp / "scen"
    steps = "launch_agent,sip_tcc_off,curl_sh,gatekeeper_off,admin_user"
    r = subprocess.run(
        ["bash", os.path.join(BENCH, "host_scenarios_macos.sh"), "--out", str(out),
         "--only", steps, "--gap", "1", "--wait", "35"],
        capture_output=True, text=True, timeout=600,
    )  # fmt: skip
    print(r.stdout[-3000:], r.stderr[-3000:])
    assert r.returncode == 0
    assert len((out / "host_attack_log.csv").read_text().splitlines()) == 1 + 5

    def found():
        host = live.state()["host"]
        names = {e["name"] for e in host if e["kind"] == "process"}
        plist = any(e["kind"] == "file" and "/com.ctlab." in e["path"] for e in host)
        return plist and {"csrutil", "tccutil", "spctl", "dscl"} <= names

    _wait(found, 90, "LaunchAgent file event and the 1 s probe processes")
