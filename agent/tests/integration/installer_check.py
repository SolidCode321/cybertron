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


def leftovers() -> list[str]:
    if os.name == "nt":
        paths = [os.path.join(os.environ["PROGRAMFILES"], "CyberTron"),
                 os.path.join(os.environ["PROGRAMDATA"], "CyberTron")]  # fmt: skip
        ps = (
            "Get-ScheduledTask CyberTronAgent -EA SilentlyContinue; "
            "Get-NetFirewallRule -DisplayName CyberTron-block-* -EA SilentlyContinue"
        )
        r = sh(["powershell", "-NoProfile", "-Command", ps])
        extra = [r.stdout.strip()] if r.stdout.strip() else []
    else:
        paths = ["/opt/cybertron", "/etc/cybertron", "/var/lib/cybertron",
                 "/Library/LaunchDaemons/com.cybertron.agent.plist"]  # fmt: skip
        extra = []
    return [p for p in paths if os.path.exists(p)] + extra


def main() -> int:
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
        r = sh(installer(url, flag("uninstall")))
        assert r.returncode == 0, "uninstall failed"
        time.sleep(3)
        left = leftovers()
        assert not left, f"left behind after uninstall: {left}"
        print("OK: uninstall removed everything")
        return 0
    finally:
        srv.shutdown()
        shutil.rmtree(dist, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
