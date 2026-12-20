"""macOS / Windows platform layer, the conntable flow fallback and the pid watcher.

Everything is mocked at the subprocess boundary, so these run on every OS. The real firewall,
launchd and scheduled-task paths are exercised by tests/integration (CI on each OS)."""

import os
import subprocess
import sys
import time
from types import SimpleNamespace

import psutil
import pytest

from cybertron_agent import connflows, execwatch, respond
from cybertron_agent.platforms import common, darwin, windows
from cybertron_agent.schema import validate_record


class FakeRun:
    """Stand-in for platforms.common.run: answers by the first matching argv prefix."""

    def __init__(self, answers=None):
        self.calls, self.answers = [], answers or {}

    def __call__(self, cmd, stdin=None, timeout=15):
        self.calls.append((cmd, stdin))
        for prefix, (rc, out, err) in self.answers.items():
            if " ".join(cmd).startswith(prefix):
                return SimpleNamespace(returncode=rc, stdout=out, stderr=err)
        return SimpleNamespace(returncode=0, stdout="", stderr="")


# ---------------------------------------------------------------- ledger
def test_ledger(tmp_path):
    led = common.BlockLedger(str(tmp_path / "s" / "blocks.json"))
    assert led.load() == {} and led.expired() == []
    led.add("1.2.3.4", 60)
    led.add("5.6.7.8", 1)
    assert set(led.load()) == {"1.2.3.4", "5.6.7.8"}
    assert led.expired(time.time() + 2) == ["5.6.7.8"]
    assert led.remove("5.6.7.8") is False and led.remove("1.2.3.4") is True
    (tmp_path / "s" / "blocks.json").write_text("garbage")
    assert led.load() == {}


# ---------------------------------------------------------------- macOS
def test_darwin_gateways_and_dns(monkeypatch, tmp_path):
    fake = FakeRun(
        {
            "route -n get -inet6": (0, "   gateway: fe80::1%en0\n", ""),
            "route -n get default": (0, "  route to: default\n    gateway: 192.168.1.1\n", ""),
            "scutil --dns": (0, "resolver #1\n  nameserver[0] : 9.9.9.9\n  nameserver[1] : "
                                "2620:fe::fe\n", ""),
        }
    )  # fmt: skip
    monkeypatch.setattr(darwin, "run", fake)
    assert darwin.gateways() == {"192.168.1.1", "fe80::1"}
    assert {"9.9.9.9", "2620:fe::fe"} <= darwin.nameservers()


def test_darwin_block_unblock_pf(monkeypatch, tmp_path):
    fake = FakeRun(
        {
            "pfctl -sr": (0, "", ""),  # pf never loaded -> load the stock pf.conf
            "pfctl -s info": (0, "Status: Disabled\n", ""),
            "pfctl -E": (0, "", "pf enabled\nToken : 1234567\n"),
        }
    )
    monkeypatch.setattr(darwin, "run", fake)
    monkeypatch.setattr(darwin, "LEDGER", common.BlockLedger(str(tmp_path / "b.json")))
    monkeypatch.setattr(darwin, "TOKEN_FILE", str(tmp_path / "pf.token"))
    monkeypatch.setattr(darwin, "STATE_DIR", str(tmp_path))
    darwin.block("1.2.3.4", 60)
    argv = [c for c, _ in fake.calls]
    assert ["pfctl", "-f", "/etc/pf.conf"] in argv
    anchor = next(s for c, s in fake.calls if c == ["pfctl", "-a", darwin.ANCHOR, "-f", "-"])
    assert "<cybertron_block>" in anchor and "table" not in anchor  # reload keeps entries
    assert ["pfctl", "-a", darwin.ANCHOR, "-t", "cybertron_block", "-T", "add", "1.2.3.4"] in argv
    assert (tmp_path / "pf.token").read_text() == "1234567"
    darwin.unblock("1.2.3.4")
    argv = [c for c, _ in fake.calls]
    assert [
        "pfctl",
        "-a",
        darwin.ANCHOR,
        "-t",
        "cybertron_block",
        "-T",
        "delete",
        "1.2.3.4",
    ] in argv
    assert argv[-1] == ["pfctl", "-X", "1234567"] and not (tmp_path / "pf.token").exists()


def test_darwin_pf_failure_raises_and_expiry(monkeypatch, tmp_path):
    monkeypatch.setattr(darwin, "LEDGER", common.BlockLedger(str(tmp_path / "b.json")))
    monkeypatch.setattr(darwin, "TOKEN_FILE", str(tmp_path / "pf.token"))
    monkeypatch.setattr(darwin, "run", FakeRun({"pfctl -sr": (0, "anchor x", ""),
                                                "pfctl -a": (1, "", "boom")}))  # fmt: skip
    with pytest.raises(RuntimeError, match="boom"):
        darwin.block("1.2.3.4", 60)
    fake = FakeRun({"pfctl -s info": (0, "Status: Enabled", "")})
    monkeypatch.setattr(darwin, "run", fake)
    darwin.block("1.2.3.4", 1)
    darwin.LEDGER.add("1.2.3.4", -1)
    darwin.expire_blocks()
    assert fake.calls[-1][0][-2:] == ["delete", "1.2.3.4"] and darwin.LEDGER.load() == {}


def test_darwin_protected_process():
    sys_proc = SimpleNamespace(
        exe=lambda: "/System/Library/CoreServices/loginwindow", name=lambda: "x"
    )
    assert darwin.protected_process(sys_proc)
    assert darwin.protected_process(SimpleNamespace(exe=lambda: "", name=lambda: "launchd"))
    assert not darwin.protected_process(SimpleNamespace(exe=lambda: "/tmp/m", name=lambda: "m"))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX path syntax")
def test_darwin_paths_are_case_insensitive(monkeypatch):
    monkeypatch.setattr(respond, "P", darwin)
    for name in ("ALLOWED_ROOTS", "ALLOWED_PREFIXES", "DENIED_ROOTS"):
        monkeypatch.setattr(respond, name, getattr(darwin, name))
    monkeypatch.setattr(respond.os.path, "realpath", lambda p: p)
    with pytest.raises(respond.Refused, match="protected"):
        respond._checked_path("/OPT/CyberTron/venv/bin/python")
    with pytest.raises(respond.Refused, match="protected"):
        respond._checked_path("/Library/LaunchDaemons/com.cybertron.agent.plist")
    assert respond._checked_path("/Library/LaunchAgents/evil.plist")
    assert respond._checked_path("/Users/bob/Downloads/x.dmg")
    with pytest.raises(respond.Refused):
        respond._checked_path("/private/etc/hosts")


# ---------------------------------------------------------------- Windows
@pytest.mark.parametrize(
    "path,ok",
    [
        (r"C:\Users\bob\AppData\Local\Temp\evil.exe", True),
        (r"c:\Program Files\x y\z.txt", True),
        (r"C:\Users\bob\..\x", False),
        (r"C:\Users\bob\x.exe.", False),
        (r"C:\Users\bob\x.exe ", False),
        (r"C:\Users\bob\x.txt:hidden", False),
        (r"\\server\share\x", False),
        (r"\\?\C:\x", False),
        ("C:/Users/x", False),
        ("/etc/passwd", False),
        ("C:\\" + "a" * 5000 + ".", False),  # no catastrophic backtracking
    ],
)
def test_windows_valid_path(path, ok):
    assert windows.valid_path(path) is ok


def test_windows_protected_process():
    assert windows.protected_process(SimpleNamespace(pid=4, name=lambda: "System"))
    assert windows.protected_process(SimpleNamespace(pid=600, name=lambda: "LSASS.EXE"))
    assert not windows.protected_process(SimpleNamespace(pid=900, name=lambda: "evil.exe"))


def test_windows_netcfg(monkeypatch):
    fake = FakeRun({"powershell": (0, "192.168.1.1\n::\nfe80::1%12\n8.8.8.8\n\n", "")})
    monkeypatch.setattr(windows, "run", fake)
    monkeypatch.setattr(windows, "_net_cache", (float("-inf"), set()))
    assert windows.gateways() == {"192.168.1.1", "::", "fe80::1", "8.8.8.8"}
    assert windows.nameservers() == windows.gateways() and len(fake.calls) == 1  # cached
    monkeypatch.setattr(windows, "_net_cache", (float("-inf"), set()))
    monkeypatch.setattr(windows, "run", FakeRun({"powershell": (1, "", "no cmdlet")}))
    with pytest.raises(RuntimeError):  # fail closed: block_ip reports failed
        windows.gateways()


def test_windows_block_unblock_netsh(monkeypatch, tmp_path):
    fake = FakeRun()
    monkeypatch.setattr(windows, "run", fake)
    monkeypatch.setattr(windows, "LEDGER", common.BlockLedger(str(tmp_path / "b.json")))
    windows.block("1.2.3.4", 60)
    argv = [c for c, _ in fake.calls]
    base = ["netsh", "advfirewall", "firewall"]
    assert argv[0] == [*base, "delete", "rule", "name=CyberTron-block-1.2.3.4"]
    rule = ["action=block", "remoteip=1.2.3.4", "enable=yes", "profile=any"]
    for d in ("out", "in"):
        assert [*base, "add", "rule", "name=CyberTron-block-1.2.3.4", f"dir={d}", *rule] in argv
    assert "1.2.3.4" in windows.LEDGER.load()
    windows.unblock("1.2.3.4")
    assert fake.calls[-1][0] == [*base, "delete", "rule", "name=CyberTron-block-1.2.3.4"]
    assert windows.LEDGER.load() == {}
    monkeypatch.setattr(windows, "run", FakeRun({"netsh advfirewall firewall add": (1, "x", "")}))
    with pytest.raises(RuntimeError):
        windows.block("1.2.3.4", 60)


def test_windows_default_interface_without_npcap(monkeypatch):
    monkeypatch.setattr(windows.os.path, "isdir", lambda p: False)
    assert windows.default_interface() is None


def test_respond_dispatches_to_platform(monkeypatch):
    seen = []
    fake = SimpleNamespace(
        block=lambda ip, ttl: seen.append(("block", ip, ttl)),
        unblock=lambda ip: seen.append(("unblock", ip)),
        gateways=lambda: {"192.168.1.1"},
        nameservers=lambda: {"1.1.1.1"},
    )
    monkeypatch.setattr(respond, "IS_LINUX", False)
    monkeypatch.setattr(respond, "P", fake)
    monkeypatch.setattr(respond, "_console_ips", lambda url: {"203.0.113.9"})
    assert (
        respond.block_ip({"ip": "1.2.3.4", "ttl_s": 30}, "https://c") == "blocked 1.2.3.4 for 30s"
    )
    respond.unblock_ip({"ip": "1.2.3.4"}, "https://c")
    with pytest.raises(respond.Refused):  # platform DNS list is protected
        respond.block_ip({"ip": "1.1.1.1", "ttl_s": 30}, "https://c")
    assert seen == [("block", "1.2.3.4", 30), ("unblock", "1.2.3.4")]


# ---------------------------------------------------------------- conntable flows
def _drive(snaps, stats=None, active=120):
    it = iter(snaps)

    def snap():
        try:
            return next(it)
        except StopIteration:
            raise KeyboardInterrupt from None

    out = []
    gen = connflows.conntable_flows(active, sample_s=0, snap=snap, stats=stats or False)
    try:
        for rec in gen:
            out.append(rec)
    except KeyboardInterrupt:
        pass
    return out


def test_conntable_flow_lifecycle_and_direction():
    me = os.getpid()
    out_conn = (6, "192.168.1.5", 50000, "93.184.216.34", 443, "ESTABLISHED", me)
    in_conn = (6, "::ffff:192.168.1.5", 22, "::ffff:198.51.100.7", 40000, "ESTABLISHED", 0)

    class Stats:
        def read(self, *k):
            return {"packets_out": 10, "bytes_out": 500, "packets_in": 12, "bytes_in": 9000}

        def forget(self, k):
            pass

    recs = _drive([([out_conn, in_conn], {22}), ([out_conn], {22}), ([], set())], Stats())
    assert len(recs) == 2 and all(validate_record(r) for r in recs)
    inbound = next(r for r in recs if r["dst_port"] == 22)
    assert inbound["src_ip"] == "198.51.100.7" and inbound["dst_ip"] == "192.168.1.5"
    assert inbound["src2dst_bytes"] == 9000 and inbound["dst2src_bytes"] == 500
    outbound = next(r for r in recs if r["dst_port"] == 443)
    assert outbound["src_ip"] == "192.168.1.5" and outbound["bidirectional_packets"] == 22
    assert outbound["process"]["pid"] == me and outbound["capture"] == "conntable"
    assert outbound["protocol"] == 6 and outbound["ip_version"] == 4


def test_conntable_without_stats_and_active_timeout():
    c = (6, "10.0.0.2", 1234, "1.1.1.1", 443, "ESTABLISHED", None)
    recs = _drive([([c], set())] * 3, active=0)  # every sample re-exports
    assert len(recs) == 3 and recs[0]["bidirectional_bytes"] == 0 and "process" not in recs[0]


def test_conntable_real_snapshot_skips_loopback():
    rows, _ = connflows.snapshot()  # whatever this machine has; must not raise
    assert all(not connflows._loopback(r[3]) for r in rows)


# ---------------------------------------------------------------- pid watcher
def test_pidwatch_sees_new_process():
    got = []
    w = execwatch.PidWatch(got.append, interval=0.05)
    assert w.start()
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3)"])
    try:
        deadline = time.time() + 5
        while p.pid not in got and time.time() < deadline:
            time.sleep(0.05)
        assert p.pid in got
    finally:
        w.stop()
        p.kill()
        p.wait()
    assert psutil.pid_exists(os.getpid())


@pytest.mark.skipif(sys.platform != "win32", reason="Windows path semantics")
def test_windows_quarantine_roots_match_console(monkeypatch):
    """Same list as console check_path: users, ProgramData, Temp, task files; not Program Files."""
    monkeypatch.setattr(respond, "P", windows)
    for name in ("ALLOWED_ROOTS", "ALLOWED_PREFIXES", "DENIED_ROOTS"):
        monkeypatch.setattr(respond, name, getattr(windows, name))
    root = windows.SYSTEMROOT
    for ok in (rf"{root}\Temp\x.exe", rf"{root}\System32\Tasks\Updater",
               rf"{windows.PROGRAMDATA}\evil\x.exe"):  # fmt: skip
        assert respond._checked_path(ok)
    for bad in (rf"{windows.PROGRAMFILES}\App\app.exe", rf"{root}\System32\cmd.exe",
                rf"{windows.STATE_DIR}\agent.json", rf"{root}\explorer.exe"):  # fmt: skip
        with pytest.raises(respond.Refused):
            respond._checked_path(bad)


def _wfp_ev(blocked=False, inbound=False, src="10.0.0.5", sport=50000, dst="203.0.113.9",
            dport=443, proto=6, ts=0, pid=0):  # fmt: skip
    return dict(record=1, blocked=blocked, inbound=inbound, proto=proto, src=src, sport=sport,
                dst=dst, dport=dport, pid=pid, app="svchost.exe", ts_ms=ts)  # fmt: skip


def test_conntable_adds_firewall_log_flows():
    table = (6, "10.0.0.5", 50001, "198.51.100.1", 443, "ESTABLISHED", None)

    class Feed:
        batches = [
            [
                _wfp_ev(sport=50001, dst="198.51.100.1"),  # also in the table: not repeated
                _wfp_ev(proto=17, sport=53000, dport=53),  # UDP the table never shows
                _wfp_ev(blocked=True, inbound=True, sport=445, dst="192.0.2.66", dport=40000),
                _wfp_ev(blocked=True, inbound=True, sport=445, dst="192.0.2.66", dport=40000),
                _wfp_ev(src="127.0.0.1", dst="127.0.0.1"),  # loopback: skipped
            ]
        ]

        def drain(self):
            return self.batches.pop(0) if self.batches else []

    snaps = iter([([table], set()), ([table], set()), ([], set())])

    def snap():
        try:
            return next(snaps)
        except StopIteration:
            raise KeyboardInterrupt from None

    out = []
    gen = connflows.conntable_flows(
        sample_s=0, snap=snap, stats=False, wfp=Feed(), local=lambda: {"10.0.0.5"}
    )
    try:
        for rec in gen:
            out.append(rec)
    except KeyboardInterrupt:
        pass
    wfp_recs = [r for r in out if r["capture"] == "wfp"]
    assert len(wfp_recs) == 2 and all(validate_record(r) for r in out)
    udp = next(r for r in wfp_recs if r["protocol"] == 17)
    assert udp["src_ip"] == "10.0.0.5" and udp["dst_port"] == 53 and udp["bidirectional_bytes"] == 0
    probe = next(r for r in wfp_recs if r.get("blocked"))
    assert (probe["src_ip"], probe["dst_ip"], probe["dst_port"]) == ("192.0.2.66", "10.0.0.5", 445)
    assert probe["src2dst_packets"] == 1 and probe["dst2src_packets"] == 0
    assert sum(r["capture"] == "conntable" for r in out) == 1


def test_wfp_key_uses_local_addresses():
    ev = _wfp_ev(src="203.0.113.9", sport=443, dst="10.0.0.5", dport=50000)
    assert connflows.wfp_key(ev, {"10.0.0.5"}) == (6, "10.0.0.5", 50000, "203.0.113.9", 443)
    assert connflows.wfp_key(_wfp_ev(), set())[1] == "10.0.0.5"  # default: Source is local
