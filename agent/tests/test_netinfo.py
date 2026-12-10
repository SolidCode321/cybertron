import json
import subprocess

from cybertron_agent import netinfo

IP_JSON = json.dumps(
    [
        {
            "ifname": "lo",
            "addr_info": [
                {"family": "inet", "local": "127.0.0.1", "scope": "host"},
                {"family": "inet6", "local": "::1", "scope": "host"},
            ],
        },
        {
            "ifname": "eth0",
            "addr_info": [
                {"family": "inet6", "local": "2001:db8::10", "scope": "global"},
                {"family": "inet6", "local": "fe80::1", "scope": "link"},
                {"family": "inet", "local": "192.168.1.20", "scope": "global"},
                {"family": "inet", "local": "169.254.3.4", "scope": "link"},
            ],
        },
        {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "172.17.0.1"}]},
        {"ifname": "dup", "addr_info": [{"family": "inet", "local": "192.168.1.20"}]},
        {"ifname": "down"},
    ]
)

IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether aa:bb:cc:dd:ee:ff
\tinet6 fe80::abcd%en0 prefixlen 64 secured scopeid 0x4
\tinet 10.0.0.5 netmask 0xffffff00 broadcast 10.0.0.255
\tinet6 2001:db8::5 prefixlen 64 autoconf secured
"""


class _Res:
    def __init__(self, out, rc=0):
        self.stdout = out
        self.returncode = rc


def _fake_tools(monkeypatch, outputs):
    monkeypatch.setattr(
        netinfo.shutil, "which", lambda name: f"/bin/{name}" if name in outputs else None
    )

    def run(cmd, **kw):
        out = outputs[cmd[0]]
        if isinstance(out, Exception):
            raise out
        return _Res(out)

    monkeypatch.setattr(netinfo.subprocess, "run", run)


def test_ip_json_keeps_only_global(monkeypatch):
    _fake_tools(monkeypatch, {"ip": IP_JSON})
    assert netinfo.local_ips() == ["192.168.1.20", "172.17.0.1", "2001:db8::10"]


def test_ifconfig_parsing(monkeypatch):
    _fake_tools(monkeypatch, {"ifconfig": IFCONFIG})
    assert netinfo.local_ips() == ["10.0.0.5", "2001:db8::5"]


def test_filter_rules_and_cap():
    raw = ["224.0.0.1", "0.0.0.0", "::", "ff02::1", "::ffff:10.1.1.1", "bogus", "fe80::2%eth0"]
    raw += [f"10.9.0.{i}" for i in range(1, 50)]
    out = netinfo.filter_ips(raw)
    assert out[0] == "10.1.1.1"
    assert len(out) == netinfo.MAX_IPS
    assert all(
        not ip.startswith(("224.", "ff02", "fe80")) and ip not in ("0.0.0.0", "::") for ip in out
    )


def test_bad_ip_output_falls_back_to_sockets(monkeypatch):
    _fake_tools(monkeypatch, {"ip": "not json", "ifconfig": subprocess.TimeoutExpired("x", 1)})
    monkeypatch.setattr(netinfo, "_from_sockets", lambda: ["127.0.0.1", "192.0.2.7"])
    monkeypatch.setattr(
        netinfo, "_SOURCES", (netinfo._from_ip_cmd, netinfo._from_ifconfig, netinfo._from_sockets)
    )
    assert netinfo.local_ips() == ["192.0.2.7"]


def test_total_failure_returns_empty(monkeypatch):
    def boom():
        raise RuntimeError("no")

    monkeypatch.setattr(netinfo, "_SOURCES", (boom, lambda: ["127.0.0.1", "fe80::1"]))
    assert netinfo.local_ips() == []
