"""Real install -> running service -> uninstall, against the fake console (root/admin only).

    cd agent && sudo python -m tests.integration.installer_check     # macOS / Linux
    cd agent; python -m tests.integration.installer_check            # Windows (admin)

Serves this checkout's agent tarball + installers like the console does, runs the one-line
installer, waits for data from the *installed service* (host events are only sent by `run`),
checks the service manager, then uninstalls and checks that nothing is left behind.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

from tests.integration.fake_console import serve

AGENT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SKIP = {".venv", "tests", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"}


def build_dist(dest: str) -> None:
    def keep(ti: tarfile.TarInfo):
        parts = set(ti.name.split("/"))
        return None if parts & SKIP or ti.name.endswith((".pyc", ".db")) else ti

    with tarfile.open(os.path.join(dest, "cybertron-agent.tar.gz"), "w:gz") as tf:
        tf.add(AGENT_DIR, arcname="agent", filter=keep)
    for f in ("install.sh", "install.ps1"):
        shutil.copy(os.path.join(AGENT_DIR, f), dest)
    # Not the installed version, so running the updater must reinstall (same tarball).
    with open(os.path.join(dest, "agent-version.txt"), "w") as f:
        f.write("0.0.1\n")


def sh(cmd: list[str], timeout: int = 900) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    r = subprocess.run(cmd, timeout=timeout, check=False, capture_output=True, text=True)
    print(r.stdout[-4000:], r.stderr[-4000:], flush=True)
    return r


def installer(url: str, *args: str) -> list[str]:
    if os.name == "nt":
        ps = f"& ([scriptblock]::Create((irm {url}/install.ps1))) {' '.join(args)}"
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps]
    return ["bash", "-c", f"curl -fsSL {url}/install.sh | bash -s -- {' '.join(args)}"]


def service_running() -> bool:
    if os.name == "nt":
        r = sh(["powershell", "-NoProfile", "-Command", "(Get-ScheduledTask CyberTronAgent).State"])
        return r.stdout.strip() == "Running"
    if sys.platform == "darwin":
        return "state = running" in sh(["launchctl", "print", "system/com.cybertron.agent"]).stdout
    return sh(["systemctl", "is-active", "cybertron-agent"]).stdout.strip() == "active"


def updater_installed() -> bool:
    if os.name == "nt":
        ps = "Get-ScheduledTask CyberTronUpdate"
        return sh(["powershell", "-NoProfile", "-Command", ps]).returncode == 0
    if sys.platform == "darwin":
        return sh(["launchctl", "print", "system/com.cybertron.agent.update"]).returncode == 0
    r = sh(["systemctl", "is-enabled", "cybertron-agent-update.timer"])
    return r.stdout.strip() == "enabled"


def run_updater() -> tuple[int, str]:
    """Run the installed updater directly (as root/admin) and return (exit code, its log)."""
    if os.name == "nt":
        script = os.path.join(os.environ["PROGRAMFILES"], "CyberTron", "update.ps1")
        r = sh(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        log = os.path.join(os.environ["PROGRAMDATA"], "CyberTron", "update.log")
        with open(log, errors="replace") as f:
            return r.returncode, f.read()
    r = sh(["bash", "/opt/cybertron/update.sh"])
    return r.returncode, r.stdout + r.stderr


def leftovers() -> list[str]:
    if os.name == "nt":
        paths = [os.path.join(os.environ["PROGRAMFILES"], "CyberTron"),
                 os.path.join(os.environ["PROGRAMDATA"], "CyberTron")]  # fmt: skip
        ps = (
            "Get-ScheduledTask CyberTronAgent -EA SilentlyContinue; "
            "Get-ScheduledTask CyberTronUpdate -EA SilentlyContinue; "
            "Get-NetFirewallRule -DisplayName CyberTron-block-* -EA SilentlyContinue"
        )
        r = sh(["powershell", "-NoProfile", "-Command", ps])
        extra = [r.stdout.strip()] if r.stdout.strip() else []
    else:
        paths = ["/opt/cybertron", "/etc/cybertron", "/var/lib/cybertron",
                 "/Library/LaunchDaemons/com.cybertron.agent.plist",
                 "/Library/LaunchDaemons/com.cybertron.agent.update.plist",
                 "/etc/systemd/system/cybertron-agent-update.service",
                 "/etc/systemd/system/cybertron-agent-update.timer"]  # fmt: skip
        extra = []
    return [p for p in paths if os.path.exists(p)] + extra


WFP_GUID = "{0CCE9226-69AE-11D9-BED3-505054503030}"  # Filtering Platform Connection


def proc_audit() -> tuple[int, int | None, int]:
    """Windows: (auditpol "Setting Value" of Process Creation, cmdline registry value,
    "Setting Value" of Filtering Platform Connection)."""
    import csv
    import winreg

    from tests.integration.test_live_agent import CMDLINE_KEY, PROC_GUID

    f = os.path.join(tempfile.mkdtemp(), "a.csv")
    subprocess.run(["auditpol", "/backup", f"/file:{f}"], check=True, capture_output=True)
    with open(f, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))

    def setting(guid: str) -> int:
        return next((int(r["Setting Value"]) for r in rows if r.get("Subcategory GUID") == guid), 0)

    val, wfp = setting(PROC_GUID), setting(WFP_GUID)
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, CMDLINE_KEY) as k:
            cmd = winreg.QueryValueEx(k, "ProcessCreationIncludeCmdLine_Enabled")[0]
    except OSError:
        cmd = None
    return val, cmd, wfp


def mac_exec_feed(state) -> None:
    """The launchd agent uses eslogger when it may (Full Disk Access): then a 5 ms `whoami`
    must arrive; else the 100 ms poller is in charge and only the outcome is printed."""
    time.sleep(10)
    with open("/var/log/cybertron-agent.log", errors="replace") as f:
        es = "exec capture: eslogger" in f.read()
    pids = []
    for _ in range(10):
        pids.append(subprocess.Popen(["/usr/bin/whoami"], stdout=subprocess.DEVNULL).pid)
        time.sleep(0.5)
    deadline = time.time() + (60 if es else 15)
    got: set[int] = set()
    while time.time() < deadline and len(got) < len(pids):
        got = {e.get("pid") for e in list(state.host) if e.get("source") == "exec"} & set(pids)
        time.sleep(2)
    print(f"macOS exec feed: {'eslogger' if es else 'pid poller'}, whoami captured "
          f"{len(got)}/{len(pids)}")  # fmt: skip
    assert not es or len(got) == len(pids), "eslogger is running but missed short processes"


def win_conn_feed(state, url: str) -> None:
    """Without Npcap the service must report a one-datagram UDP exchange (which the connection
    table never shows) from the firewall log, and say so in its heartbeat."""
    import socket

    deadline = time.time() + 120
    while time.time() < deadline and not any(
        f.get("capture") == "wfp" and f.get("dst_port") == 9 for f in list(state.flows)
    ):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"ct", ("192.0.2.1", 9))  # TEST-NET-1 discard port
        time.sleep(3)
    assert any(
        f.get("capture") == "wfp" and f.get("dst_port") == 9 for f in list(state.flows)
    ), "installed service did not report a UDP flow from the firewall log"
    deadline = time.time() + 90
    cap = {}
    while time.time() < deadline and cap.get("flows") != "conntable+firewall_log":
        with urllib.request.urlopen(url + "/_test/state") as resp:
            cap = (json.loads(resp.read())["heartbeats"] or [{}])[-1].get("capture") or {}
        time.sleep(3)
    assert cap.get("flows") == "conntable+firewall_log", f"heartbeat capture: {cap}"
    assert cap.get("exec") == "audit_log", f"heartbeat capture: {cap}"
    print(f"OK: firewall-log flows seen, heartbeat capture {cap}")


def main() -> int:
    before = proc_audit() if os.name == "nt" else None
    dist = tempfile.mkdtemp(prefix="ct-dist-")
    build_dist(dist)
    srv, state = serve(0, dist)
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        flag = (lambda n: f"-{n.title()}") if os.name == "nt" else (lambda n: f"--{n}")
        r = sh(installer(url, flag("console"), url, flag("token"), "cte_ci", flag("name"), "ci"))
        assert r.returncode == 0, "installer failed"
        assert state.enrolls and state.enrolls[0]["name"] == "ci", state.enrolls
        deadline = time.time() + 120
        while time.time() < deadline and not state.host:
            time.sleep(2)
        assert state.host, "no host events from the installed service"
        assert not state.errors, state.errors
        assert service_running(), "service is not running"
        with urllib.request.urlopen(url + "/_test/state") as resp:
            hb = json.loads(resp.read())["heartbeats"][-1]
        print(f"OK: service running, {len(state.host)} host events, agent {hb['agent_version']}")
        if os.name == "nt":
            # desktop/windows/Program.cs decides "protected" by this process name.
            ps = "Get-Process cybertron-agent"
            assert sh(["powershell", "-NoProfile", "-Command", ps]).returncode == 0, "process name"
            val, cmd, wfp = proc_audit()
            assert val & 1 and cmd == 1, f"install.ps1 did not enable 4688 auditing: {val} {cmd}"
            assert wfp == 3, f"install.ps1 did not enable the firewall connection log: {wfp}"
            deadline = time.time() + 90
            while time.time() < deadline and not any(
                e.get("source") == "exec" and e.get("name", "").lower() == "whoami.exe"
                for e in list(state.host)
            ):
                subprocess.run(["whoami"], capture_output=True, check=False)
                time.sleep(2)
            assert any(
                e.get("name", "").lower() == "whoami.exe" for e in list(state.host)
            ), "installed service did not report a 20 ms whoami (4688 feed)"
            print("OK: process auditing on, whoami seen by the installed service")
            win_conn_feed(state, url)
        if sys.platform == "darwin":
            mac_exec_feed(state)
        # Upgrade in place (no token) while the service runs: it must come back up.
        r = sh(installer(url, flag("console"), url))
        assert r.returncode == 0, "upgrade in place failed"
        deadline = time.time() + 30
        while time.time() < deadline and not service_running():
            time.sleep(2)
        assert service_running(), "service is not running after the upgrade"
        print("OK: upgrade in place, service running")
        assert updater_installed(), "auto-update job is not installed"
        # The console serves another version: the updater must re-run the installer.
        code, out = run_updater()
        assert code == 0 and "updated to 0.0.1" in out, f"updater did not update: {code} {out}"
        deadline = time.time() + 30
        while time.time() < deadline and not service_running():
            time.sleep(2)
        assert service_running(), "service is not running after the auto-update"
        print("OK: auto-update job installed, updater reinstalled, service running")
        r = sh(installer(url, flag("uninstall")))
        assert r.returncode == 0, "uninstall failed"
        assert state.unenrolled, "uninstall did not remove the device from the console"
        time.sleep(3)
        left = leftovers()
        assert not left, f"left behind after uninstall: {left}"
        if os.name == "nt":
            assert proc_audit() == before, f"auditing not restored: {proc_audit()} != {before}"
            print(f"OK: process auditing restored to {before}")
        print("OK: uninstall removed everything")
        return 0
    finally:
        srv.shutdown()
        shutil.rmtree(dist, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
