import json
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import psutil
import pytest

from cybertron_agent import respond
from cybertron_agent.procmon import exe_sha256, start_ms
from cybertron_agent.respond import Refused, Responder


@pytest.fixture
def roots(tmp_path, monkeypatch):
    allowed = tmp_path.resolve() / "allowed"
    allowed.mkdir()
    monkeypatch.setattr(respond, "ALLOWED_ROOTS", (str(allowed),))
    monkeypatch.setattr(respond, "ALLOWED_PREFIXES", ())
    monkeypatch.setattr(respond, "DENIED_ROOTS", (str(allowed / "protected"),))
    monkeypatch.setattr(respond, "QUARANTINE_DIR", tmp_path / "q")
    return allowed


@pytest.fixture
def linux(monkeypatch):
    """Run the Linux code paths (nftables, resolv.conf, contract roots) on any OS."""
    from cybertron_agent.platforms import linux as lx

    monkeypatch.setattr(respond, "IS_LINUX", True)
    monkeypatch.setattr(respond, "P", lx)
    for name in ("ALLOWED_ROOTS", "ALLOWED_PREFIXES", "DENIED_ROOTS"):
        monkeypatch.setattr(respond, name, getattr(lx, name))


# ---- files
def test_quarantine_restore_roundtrip(roots):
    f = roots / "evil.sh"
    f.write_text("payload")
    os.chmod(f, 0o754)
    msg = respond.quarantine_file({"path": str(f)})
    assert not f.exists()
    sha = msg.split()[-1]
    blob = respond.QUARANTINE_DIR / sha
    assert os.name != "posix" or oct(blob.stat().st_mode & 0o777) == "0o0"
    meta = json.loads((respond.QUARANTINE_DIR / f"{sha}.json").read_text())
    assert (
        meta["orig_path"] == str(f)
        and (os.name != "posix" or meta["mode"] == 0o754)
        and {"uid", "gid", "mtime", "ts"} <= set(meta)
    )
    respond.restore_file({"sha256": sha})
    assert f.read_text() == "payload"
    assert os.name != "posix" or f.stat().st_mode & 0o777 == 0o754
    assert not blob.exists()


def test_restore_refuses_overwrite(roots):
    f = roots / "a"
    f.write_text("x")
    sha = respond.quarantine_file({"path": str(f)}).split()[-1]
    f.write_text("new")
    with pytest.raises(Refused, match="exists"):
        respond.restore_file({"sha256": sha})
    assert f.read_text() == "new"


@pytest.mark.parametrize("bad", [None, 5, "rel/path", "", "/", "a\0b", "/etc/passwd"])
def test_quarantine_bad_paths(roots, bad):
    with pytest.raises(Refused):
        respond.quarantine_file({"path": bad})


def test_quarantine_dotdot_and_symlink_escape(roots, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("s")
    with pytest.raises(Refused):
        respond.quarantine_file({"path": str(roots / ".." / "outside.txt")})
    (roots / "lnk").symlink_to(outside)  # leaf symlink
    with pytest.raises(Refused):
        respond.quarantine_file({"path": str(roots / "lnk")})
    (roots / "dlnk").symlink_to(tmp_path)  # symlinked directory out of the root
    with pytest.raises(Refused):
        respond.quarantine_file({"path": str(roots / "dlnk" / "outside.txt")})
    assert outside.exists()


def test_quarantine_protected_dir_and_nonregular(roots):
    (roots / "protected").mkdir()
    (roots / "protected" / "x").write_text("x")
    with pytest.raises(Refused, match="protected"):
        respond.quarantine_file({"path": str(roots / "protected" / "x")})
    (roots / "d").mkdir()
    with pytest.raises(Refused):
        respond.quarantine_file({"path": str(roots / "d")})


def test_restore_bad_sha_and_unknown(roots):
    for sha in ("../x", "A" * 64, None):
        with pytest.raises(Refused):
            respond.restore_file({"sha256": sha})
    with pytest.raises(Refused, match="record"):
        respond.restore_file({"sha256": "a" * 64})


# ---- processes
def test_kill_refusals():
    me = os.getpid()
    for pid in (0, 1, 2, -5, 10**9, True, "5", me, os.getppid()):
        with pytest.raises(Refused):
            respond.kill_process({"pid": pid, "start_ms": 0})


def test_kill_start_ms_mismatch_and_success():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        sms = start_ms(psutil.Process(p.pid))
        with pytest.raises(Refused, match="start_ms"):
            respond.kill_process({"pid": p.pid, "start_ms": sms + 5000})
        assert p.poll() is None
        respond.kill_process({"pid": p.pid, "start_ms": sms + 500})
        assert not psutil.pid_exists(p.pid) or p.poll() is not None
    finally:
        p.kill()


def test_kill_missing_process():
    assert "gone" in respond.kill_process({"pid": 4000000, "start_ms": 1})


# ---- network
@pytest.fixture
def net(monkeypatch):
    calls = []

    def fake(cmd, **kw):
        calls.append((cmd, kw.get("input")))
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    monkeypatch.setattr(respond.subprocess, "run", fake)
    monkeypatch.setattr(respond, "_gateways", lambda: {"192.168.1.1"})
    monkeypatch.setattr(respond, "_nameservers", lambda: {"8.8.8.8"})
    monkeypatch.setattr(respond, "_console_ips", lambda url: {"203.0.113.9"})
    return calls


@pytest.mark.parametrize(
    "ip",
    ["127.0.0.1", "10.0.0.1", "192.168.5.5", "169.254.1.1", "224.0.0.1", "::1", "fe80::1",
     "0.0.0.0", "::ffff:10.0.0.1", "8.8.8.8", "203.0.113.9", "nope", "1.2.3.4; drop", None, 5],
)  # fmt: skip
def test_block_refuses_unsafe_ips(net, ip):
    with pytest.raises(Refused):
        respond.block_ip({"ip": ip, "ttl_s": 60}, "https://c.example")
    assert net == []


@pytest.mark.parametrize("ttl", [0, -1, 604801, "60", True, None])
def test_block_bad_ttl(net, ttl):
    with pytest.raises(Refused):
        respond.block_ip({"ip": "1.2.3.4", "ttl_s": ttl}, "https://c.example")


def test_block_unblock_nft_commands(linux, net):
    respond.block_ip({"ip": "1.2.3.4", "ttl_s": 3600}, "https://c.example")
    (c1, script), (c2, _) = net
    assert c1 == ["nft", "-f", "-"] and "table inet cybertron" in script and "@block4" in script
    assert c2 == [
        "nft",
        "add",
        "element",
        "inet",
        "cybertron",
        "block4",
        "{ 1.2.3.4 timeout 3600s }",
    ]
    respond.block_ip({"ip": "2606:4700::1111", "ttl_s": 60}, "https://c.example")
    assert net[-1][0][5] == "block6"
    respond.unblock_ip({"ip": "1.2.3.4"}, "https://c.example")
    assert net[-1][0] == ["nft", "delete", "element", "inet", "cybertron", "block4", "{ 1.2.3.4 }"]


def test_console_unresolvable_fails_closed(monkeypatch):
    def boom(*a, **k):
        raise OSError

    monkeypatch.setattr(respond.socket, "getaddrinfo", boom)
    with pytest.raises(Refused):
        respond._console_ips("https://c.example")


# ---- poller
class Resp:
    def __init__(self, code, body=None):
        self.status_code, self._b = code, body

    def json(self):
        return self._b


class Sess:
    def __init__(self, get):
        self.get, self.posts = get, []

    def request(self, method, url, **kw):
        if method == "GET":
            return self.get
        self.posts.append((url, kw["json"], kw["headers"]["Authorization"]))
        return Resp(200)


def test_poll_404_disables():
    r = Responder("https://c", "k", session=Sess(Resp(404)))
    assert r.poll_once() == 0 and r.disabled


def test_poll_reports_results(roots):
    f = roots / "m"
    f.write_text("x")
    acts = [
        {"id": 1, "kind": "quarantine_file", "params": {"path": str(f)}},
        {"id": "b-2", "kind": "quarantine_file", "params": {"path": "/etc/passwd"}},
        {"id": "c3", "kind": "format_disk", "params": {}},
        {"id": "../x", "kind": "block_ip", "params": {}},  # bad id: skipped
        {"id": "d4", "kind": "block_ip", "params": "str"},
    ]
    s = Sess(Resp(200, {"actions": acts}))
    assert Responder("https://c", "KEY", session=s).poll_once() == 4
    got = {u.split("/")[-2]: j["status"] for u, j, a in s.posts}
    assert got == {"1": "done", "b-2": "refused", "c3": "refused", "d4": "refused"}
    assert s.posts[0][2] == "Bearer KEY" and not f.exists()


def test_disabled_reports_refused():
    s = Sess(
        Resp(
            200,
            {"actions": [{"id": "x", "kind": "kill_process", "params": {"pid": 5, "start_ms": 1}}]},
        )
    )
    Responder("https://c", "k", enabled=False, session=s).poll_once()
    assert s.posts[0][1]["status"] == "refused" and "disabled" in s.posts[0][1]["detail"]


def test_failure_reported_as_failed(monkeypatch):
    monkeypatch.setattr(respond, "kill_process", lambda p: 1 / 0)
    r = Responder("https://c", "k")
    assert r.execute({"kind": "kill_process", "params": {}})[0] == "failed"


def test_garbage_response_ignored():
    assert Responder("https://c", "k", session=Sess(Resp(200, ["x"]))).poll_once() == 0
    assert Responder("https://c", "k", session=Sess(Resp(500))).poll_once() == 0


# ---- exe hash
def test_exe_sha256_cached_and_size_cap(tmp_path, monkeypatch):
    f = tmp_path / "bin"
    f.write_bytes(b"abc")
    h = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert exe_sha256(str(f)) == h and exe_sha256(str(f)) == h
    from cybertron_agent import procmon

    monkeypatch.setattr(procmon, "MAX_HASH_BYTES", 2)
    f.write_bytes(b"abcdef")
    assert exe_sha256(str(f)) is None
    assert exe_sha256(str(tmp_path / "missing")) is None
    assert time.time()


# ---- security round 4
@pytest.mark.parametrize("ip", ["100.64.1.1", "100.100.100.100"])
def test_ct4_06_cgnat_never_blocked(net, ip):
    with pytest.raises(Refused):
        respond.block_ip({"ip": ip, "ttl_s": 60}, "https://c.example")
    assert net == []


def test_ct4_06_upstream_dns_behind_resolved_is_protected(linux, tmp_path, monkeypatch):
    stub, up = tmp_path / "stub", tmp_path / "up"
    stub.write_text("nameserver 127.0.0.53\n")
    up.write_text("# resolved\nnameserver 9.9.9.10\n")
    monkeypatch.setattr(respond, "RESOLV_FILES", (str(stub), str(up), str(tmp_path / "none")))
    assert respond._nameservers() == {"127.0.0.53", "9.9.9.10"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX path syntax")
@pytest.mark.parametrize(
    "path", ["/etc/crontab", "/etc/cronjunk", "/etc/systemd/system.conf", "/etc/systemd/systemd-x"]
)
def test_ct4_07_etc_prefixes_need_a_separator(linux, monkeypatch, path):
    monkeypatch.setattr(respond.os.path, "realpath", lambda p: p)  # macOS: /etc -> /private/etc
    with pytest.raises(Refused):
        respond._checked_path(path)
    for ok in ("/etc/cron.d/x", "/etc/systemd/system/x.service"):
        assert respond._checked_path(ok) == ok
