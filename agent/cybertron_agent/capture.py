"""Live flow capture via nfstream (imported lazily so the rest of the agent works without it).

Off Linux, if nfstream cannot capture (Windows without Npcap, macOS libpcap errors) the agent
falls back to connection-table flows (connflows.py) instead of stopping."""

from __future__ import annotations

import logging
import platform
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

from cybertron_agent.dnsnames import DnsCachePoller, NameMap, make_plugin
from cybertron_agent.heartbeat import CAPTURE
from cybertron_agent.schema import flow_to_record

log = logging.getLogger(__name__)


class CaptureUnavailable(RuntimeError):
    """nfstream (or libpcap) is not installed."""


def _linux_default_interface(route_file: str = "/proc/net/route") -> str | None:
    try:
        lines = Path(route_file).read_text().splitlines()[1:]
    except OSError:
        return None
    best: tuple[int, str] | None = None
    for line in lines:
        parts = line.split()
        if len(parts) < 8:
            continue
        iface, dest, flags, metric = parts[0], parts[1], parts[3], parts[6]
        try:
            up = int(flags, 16) & 0x1
            m = int(metric)
        except ValueError:
            continue
        if dest == "00000000" and up and (best is None or m < best[0]):
            best = (m, iface)
    return best[1] if best else None


def _macos_default_interface() -> str | None:
    try:
        out = subprocess.run(
            ["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("interface:"):
            return line.split(":", 1)[1].strip() or None
    return None


def default_interface() -> str | None:
    """Best-effort detection of the interface holding the default route."""
    system = platform.system()
    if system == "Linux":
        return _linux_default_interface()
    if system == "Darwin":
        return _macos_default_interface()
    if system == "Windows":
        from cybertron_agent.platforms.windows import default_interface as win

        return win()
    return None


def _import_streamer():
    try:
        from nfstream import NFStreamer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise CaptureUnavailable(
            "nfstream is not installed. Install the capture extra: "
            "pip install 'cybertron-agent[capture]' (needs libpcap), "
            "or use 'cybertron-agent run --synthetic' for testing."
        ) from exc
    return NFStreamer


def capture_flows(
    interface: str | None, idle_timeout: int = 15, active_timeout: int = 120
) -> Iterator[dict]:
    """Yield FlowRecord dicts from live traffic on ``interface`` (auto-detected if None)."""
    if sys.platform.startswith("linux"):
        yield from _nfstream_flows(interface, idle_timeout, active_timeout)
        return
    try:
        yield from _nfstream_flows(interface, idle_timeout, active_timeout)
        return
    except Exception as exc:
        log.warning(
            "packet capture unavailable (%s); using connection-table flows instead "
            "(approximate, see README)",
            exc,
        )
    from cybertron_agent.connflows import conntable_flows

    CAPTURE["flows"] = "conntable"
    wfp = names = None
    if sys.platform == "win32":
        names = NameMap(size=16384)  # holds connections as well as addresses
        DnsCachePoller(names).start()
        from cybertron_agent.winevents import ConnAuditWatch
        from cybertron_agent.winsni import SniWatch

        SniWatch(names).start()

        wfp = ConnAuditWatch(on_working=lambda: CAPTURE.update(flows="conntable+firewall_log"))
        if not wfp.start():
            wfp = None
    yield from conntable_flows(active_timeout, wfp=wfp, names=names)


def _nfstream_flows(interface: str | None, idle_timeout: int, active_timeout: int):
    iface = interface or default_interface()
    if not iface:
        raise CaptureUnavailable(
            "could not determine a capture interface; pass --interface or set 'interface' "
            "in the config"
        )
    NFStreamer = _import_streamer()
    log.info("starting nfstream capture on %s", iface)
    CAPTURE["flows"] = "packets"
    streamer = NFStreamer(
        source=iface,
        statistical_analysis=True,
        idle_timeout=idle_timeout,
        active_timeout=active_timeout,
        promiscuous_mode=True,
        # Payload-only sizes (3 = transport payload) to match CICFlowMeter, which the models
        # are trained on. See ml/cybertron_ml/features.py.
        accounting_mode=3,
        udps=make_plugin(NameMap()),
        # One meter process: plugin state lives per meter, and a DNS reply and the connection
        # that follows it must hit the same NameMap (flows are hashed across meters).
        n_meters=1,
    )
    for flow in streamer:
        rec = flow_to_record(flow)
        if rec is not None:
            yield rec
