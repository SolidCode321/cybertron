"""cybertron-agent command line: enroll | unenroll | run | status."""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import platform
import signal
import socket
import sys
import threading
from pathlib import Path

import requests

from cybertron_agent import __version__
from cybertron_agent.buffer import FlowBuffer
from cybertron_agent.config import (
    AgentConfig,
    load_config,
    resolve_config_path,
    save_config,
)
from cybertron_agent.heartbeat import Heartbeat, send_heartbeat
from cybertron_agent.host import HostPipeline
from cybertron_agent.netinfo import local_ips
from cybertron_agent.shipper import USER_AGENT, Shipper, make_session

log = logging.getLogger("cybertron_agent")

ENROLL_PATH = "/api/v1/agents/enroll"
UNENROLL_PATH = "/api/v1/agents/unenroll"
HEALTH_PATH = "/api/v1/health"


def _setup_logging(verbose: bool, log_file: str | None = None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file:  # Windows scheduled task / macOS launchd: no journald to catch stderr
        from logging.handlers import RotatingFileHandler

        handlers = [RotatingFileHandler(log_file, maxBytes=5_000_000, backupCount=2)]
    logging.basicConfig(
        handlers=handlers,
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s"
        if log_file
        else "%(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)


def _maybe_disable_tls_warnings(verify: bool) -> None:
    if not verify:
        try:
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:  # pragma: no cover
            pass


# --------------------------------------------------------------------------- enroll
def cmd_enroll(args: argparse.Namespace) -> int:
    console = args.console.rstrip("/")
    if not console.startswith(("http://", "https://")):
        print("error: --console must start with http:// or https://", file=sys.stderr)
        return 2
    verify = not args.insecure
    _maybe_disable_tls_warnings(verify)
    hostname = socket.gethostname()
    body = {
        "token": args.token,
        "name": args.name or hostname,
        "hostname": hostname,
        "os": platform.platform(),
        "agent_version": __version__,
    }
    session = make_session()
    try:
        resp = session.post(
            console + ENROLL_PATH,
            json=body,
            headers={"User-Agent": USER_AGENT},
            timeout=15,
            verify=verify,
        )
    except requests.RequestException as exc:
        print(f"error: could not reach console at {console}: {exc}", file=sys.stderr)
        return 1

    if resp.status_code == 401:
        print(
            "error: enrollment token rejected (invalid, already used, or expired). "
            "Generate a new one in the console.",
            file=sys.stderr,
        )
        return 1
    if resp.status_code not in (200, 201):
        print(
            f"error: enrollment failed: HTTP {resp.status_code}: {resp.text[:300]}",
            file=sys.stderr,
        )
        return 1
    try:
        data = resp.json()
        agent_id = str(data["agent_id"])
        api_key = str(data["api_key"])
    except (ValueError, KeyError, TypeError):
        print("error: unexpected enrollment response from console", file=sys.stderr)
        return 1

    path = resolve_config_path(args.config)
    # Keep tuning knobs from a previous config (re-enrollment), replace identity.
    cfg_kwargs: dict = {}
    try:
        old = load_config(path)
        cfg_kwargs = {
            k: v
            for k, v in old.to_dict().items()
            if k not in ("console_url", "api_key", "agent_id", "interface", "verify_tls")
        }
    except (FileNotFoundError, ValueError, OSError):
        pass
    cfg = AgentConfig(
        console_url=console,
        api_key=api_key,
        agent_id=agent_id,
        interface=args.interface,
        verify_tls=verify,
        **cfg_kwargs,
    )
    try:
        save_config(cfg, path)
    except OSError as exc:
        print(f"error: cannot write config {path}: {exc}", file=sys.stderr)
        return 1
    print(f"Enrolled as agent {agent_id}")
    print(f"Config written to {path}")
    # Report IPs right away so the dashboard shows them before the service starts.
    send_heartbeat(session, console, api_key, verify_tls=verify)
    return 0


def cmd_unenroll(args: argparse.Namespace) -> int:
    """Tell the console this device is gone (run by the uninstallers, which ignore failures)."""
    try:
        cfg = load_config(resolve_config_path(args.config))
        _maybe_disable_tls_warnings(cfg.verify_tls)
        resp = make_session().post(
            cfg.console_url + UNENROLL_PATH,
            headers={"Authorization": f"Bearer {cfg.api_key}", "User-Agent": USER_AGENT},
            timeout=10,
            verify=cfg.verify_tls,
        )
    except (ValueError, OSError) as exc:  # requests' errors are OSErrors
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if resp.status_code not in (204, 401):  # 401: already removed in the dashboard
        print(f"error: HTTP {resp.status_code}", file=sys.stderr)
        return 1
    print("Device removed from the console")
    return 0


# --------------------------------------------------------------------------- run
class _Shutdown(BaseException):  # never swallowed by a generic "except Exception"
    pass


def cmd_run(args: argparse.Namespace) -> int:
    path = resolve_config_path(args.config)
    try:
        cfg = load_config(path)
    except (FileNotFoundError, ValueError, OSError) as exc:
        log.error("%s", exc)
        return 1
    _maybe_disable_tls_warnings(cfg.verify_tls)
    interface = args.interface or cfg.interface

    if args.synthetic:
        from cybertron_agent.synthetic import generate

        source = generate(rate=args.rate, seed=args.seed)
        log.info("synthetic mode: generating ~%.1f flows/s", args.rate)
    else:
        from cybertron_agent.capture import CaptureUnavailable, capture_flows

        try:
            # Lazy generator: nfstream itself starts (and can take ~1 min) on first iteration,
            # which happens inside the main loop *after* the shipper is running, so any
            # backlog from a previous run is shipped immediately.
            source = capture_flows(
                interface, idle_timeout=cfg.idle_timeout_s, active_timeout=cfg.active_timeout_s
            )
        except CaptureUnavailable as exc:
            log.error("%s", exc)
            return 1
        log.info(
            "starting capture on %s (first flows appear after nfstream warm-up)",
            interface or "auto-detected interface",
        )

    console_endpoints = _console_endpoints(cfg.console_url)

    try:
        buffer = FlowBuffer(cfg.buffer_path, max_rows=cfg.max_buffer_rows)
    except Exception as exc:
        log.error("cannot open buffer %s: %s", cfg.buffer_path, exc)
        return 1
    shipper = Shipper(
        buffer,
        cfg.console_url,
        cfg.api_key,
        batch_size=cfg.batch_size,
        flush_interval_s=cfg.flush_interval_s,
        verify_tls=cfg.verify_tls,
    )
    heartbeat = Heartbeat(
        cfg.console_url, cfg.api_key, verify_tls=cfg.verify_tls, session=shipper.session
    )

    host = None
    if cfg.host_monitoring and not args.no_host:
        try:
            host = HostPipeline(
                cfg, session=shipper.session, synthetic=args.synthetic, seed=args.seed
            )
        except Exception as exc:
            log.error("host monitoring disabled: %s", exc)

    from cybertron_agent.respond import Responder

    responder = Responder(
        cfg.console_url,
        cfg.api_key,
        enabled=cfg.response_actions and not args.no_response,
        verify_tls=cfg.verify_tls,
        session=shipper.session,
    )

    stopping = threading.Event()
    main_pid = os.getpid()

    def _on_signal(signum, _frame):
        if os.getpid() != main_pid:
            # nfstream meter processes are forked after this handler is installed and inherit
            # it; let them die the default way when nfstream terminates them.
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)
            return
        if stopping.is_set():
            return
        stopping.set()
        log.info("received signal %d, shutting down", signum)
        raise _Shutdown()

    old_handlers = {s: signal.signal(s, _on_signal) for s in (signal.SIGTERM, signal.SIGINT)}
    log.info(
        "cybertron-agent %s running: agent_id=%s console=%s buffered=%d",
        __version__,
        cfg.agent_id,
        cfg.console_url,
        buffer.count(),
    )
    shipper.start()
    responder.start()
    heartbeat.start()
    if host:
        host.start()
    produced = 0
    skipped_self = 0
    rc = 0
    try:
        for rec in source:
            if rec is None:
                continue
            if _is_console_traffic(rec, console_endpoints):
                # Our own uploads to the console: shipping them would create a feedback loop.
                skipped_self += 1
                continue
            if host and not args.synthetic:
                host.annotate(rec)
            buffer.put(rec)
            produced += 1
            if produced % 50 == 0:
                shipper.notify()
            if stopping.is_set():
                break
    except (_Shutdown, KeyboardInterrupt):
        pass
    except Exception as exc:
        if args.synthetic:
            log.exception("flow source failed")
        else:  # e.g. permission denied opening the interface
            log.error(
                "capture failed: %s (needs root or CAP_NET_RAW+CAP_NET_ADMIN; check --interface)",
                exc,
            )
        rc = 1
    finally:
        for s, h in old_handlers.items():
            signal.signal(s, h)
        close = getattr(source, "close", None)
        if close:
            with contextlib.suppress(Exception):
                close()
        heartbeat.stop()
        responder.stop()
        if host:
            host.stop()
        shipper.stop(final_flush=True)
        log.info(
            "stopped: produced=%d skipped_self=%d shipped=%d dropped=%d buffered=%d",
            produced,
            skipped_self,
            shipper.shipped_total,
            shipper.dropped_total,
            buffer.count(),
        )
        buffer.close()
    return rc


def _console_endpoints(console_url: str) -> set[tuple[str, int]]:
    """(ip, port) pairs of the console, used to drop the agent's own upload traffic."""
    from urllib.parse import urlsplit

    parts = urlsplit(console_url)
    host = parts.hostname
    if not host:
        return set()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        log.warning("could not resolve console host %s (%s); not filtering self-traffic", host, exc)
        return set()
    return {(info[4][0], port) for info in infos}


def _is_console_traffic(rec: dict, endpoints: set[tuple[str, int]]) -> bool:
    if not endpoints:
        return False
    return (rec.get("dst_ip"), rec.get("dst_port")) in endpoints or (
        rec.get("src_ip"),
        rec.get("src_port"),
    ) in endpoints


# --------------------------------------------------------------------------- status
def cmd_status(args: argparse.Namespace) -> int:
    path = resolve_config_path(args.config)
    try:
        cfg = load_config(path)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _maybe_disable_tls_warnings(cfg.verify_tls)
    print(f"config:     {path}")
    print(f"console:    {cfg.console_url}")
    print(f"agent_id:   {cfg.agent_id}")
    iface = cfg.interface
    if not iface:
        from cybertron_agent.capture import default_interface

        iface = f"auto ({default_interface() or 'not detected'})"
    print(f"interface:  {iface}")
    ips = local_ips()
    print(f"local IPs:  {', '.join(ips) if ips else 'none detected'}")
    if Path(cfg.buffer_path).exists():
        try:
            buf = FlowBuffer(cfg.buffer_path, max_rows=cfg.max_buffer_rows)
            print(f"buffered:   {buf.count()} flow(s) in {cfg.buffer_path}")
            buf.close()
        except Exception as exc:
            print(f"buffered:   unreadable ({exc})")
    else:
        print(f"buffered:   0 (no buffer at {cfg.buffer_path})")

    session = make_session()
    try:
        resp = session.get(cfg.console_url + HEALTH_PATH, timeout=10, verify=cfg.verify_tls)
        ok = resp.status_code == 200
        print(f"console health: {'ok' if ok else 'DEGRADED'} (HTTP {resp.status_code})")
        return 0 if ok else 1
    except requests.RequestException as exc:
        print(f"console health: UNREACHABLE ({exc.__class__.__name__}: {exc})")
        return 1


# --------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cybertron-agent",
        description="CyberTron endpoint agent - captures flow metadata and ships it to the "
        "CyberTron console (detection-only).",
    )
    p.add_argument("--version", action="version", version=f"cybertron-agent {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("--log-file", help="log to this file (rotated at 5 MB) instead of stderr")
    sub = p.add_subparsers(dest="command", required=True)

    e = sub.add_parser("enroll", help="enroll this device with a console enrollment token")
    e.add_argument("--console", required=True, help="console base URL, e.g. https://host")
    e.add_argument("--token", required=True, help="enrollment token (cte_...)")
    e.add_argument("--name", help="display name (default: hostname)")
    e.add_argument("--interface", help="capture interface (default: auto-detect)")
    e.add_argument(
        "--config", help="config path (default: $CYBERTRON_CONFIG or " "/etc/cybertron/agent.json)"
    )
    e.add_argument(
        "--insecure", action="store_true", help="skip TLS certificate verification (testing only)"
    )
    e.set_defaults(func=cmd_enroll)

    u = sub.add_parser("unenroll", help="remove this device from the console (used on uninstall)")
    u.add_argument("--config", help="config path")
    u.set_defaults(func=cmd_unenroll)

    r = sub.add_parser("run", help="capture flows and ship them to the console")
    r.add_argument("--config", help="config path")
    r.add_argument(
        "--synthetic",
        action="store_true",
        help="generate synthetic flows instead of capturing (no root/nfstream)",
    )
    r.add_argument("--interface", help="override capture interface")
    r.add_argument(
        "--rate", type=float, default=20.0, help="synthetic flows per second (default 20)"
    )
    r.add_argument("--seed", type=int, default=None, help="synthetic RNG seed")
    r.add_argument("--no-host", action="store_true", help="disable process/file telemetry")
    r.add_argument("--no-response", action="store_true", help="refuse one-click response actions")
    r.set_defaults(func=cmd_run)

    s = sub.add_parser("status", help="show config, buffer size and console health")
    s.add_argument("--config", help="config path")
    s.set_defaults(func=cmd_status)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose, args.log_file)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
