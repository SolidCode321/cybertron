"""Minimal CyberTron console for agent integration tests (stdlib only).

Implements the agent-facing endpoints of docs/CONTRACT.md: enroll, ingest/batch, ingest/host,
heartbeat, agent/actions (+ result), health, /install.sh, /install.ps1 and the agent tarball.
Records are validated against the contract (422 like the real console). Test control:
``POST /_test/actions {kind, params}`` queues an action, ``GET /_test/state`` dumps everything.

    python fake_console.py --port 8765 --dist DIR      # standalone (installer tests)
"""

from __future__ import annotations

import argparse
import ipaddress
import itertools
import json
import math
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = "ctk_integration_test_key"
AGENT_ID = "00000000-0000-4000-8000-000000000001"
_FLOW_REQ = ("flow_start_ms", "flow_end_ms", "src_ip", "src_port", "dst_ip", "dst_port",
             "protocol", "bidirectional_packets", "bidirectional_bytes")  # fmt: skip
_FLOW_INT = ("ip_version", "src2dst_packets", "src2dst_bytes", "dst2src_packets",
             "dst2src_bytes", "duration_ms")  # fmt: skip
_STR_MAX = {"name": 64, "exe": 512, "cmdline": 1024, "cwd": 512, "user": 64, "parent_name": 64,
            "parent_exe": 512, "path": 512, "sha256": 64, "mode": 64, "by_name": 64}  # fmt: skip
_INT_RANGE = {"pid": (0, 2**31), "ppid": (0, 2**31), "start_ms": (0, 2**53), "argc": (0, 100_000),
              "uid": (-1, 2**32), "threads": (0, 10**7), "num_fds": (0, 10**7),
              "children": (0, 10**7), "size": (0, 2**53), "by_pid": (0, 2**31)}  # fmt: skip


def _int(v, lo, hi) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def flow_errors(r) -> list[str]:
    if not isinstance(r, dict):
        return ["not an object"]
    errs = [f"missing {k}" for k in _FLOW_REQ if r.get(k) is None]
    now = int(time.time() * 1000)
    for k in ("flow_start_ms", "flow_end_ms"):
        if k in r and not _int(r[k], 946684800000, now + 86400000):
            errs.append(f"bad {k}")
    for k in ("src_port", "dst_port"):
        if k in r and not _int(r[k], 0, 65535):
            errs.append(f"bad {k}")
    if "protocol" in r and not _int(r["protocol"], 0, 255):
        errs.append("bad protocol")
    for k in ("bidirectional_packets", "bidirectional_bytes", *_FLOW_INT):
        if k in r and not _int(r[k], 0, 2**53 - 1):
            errs.append(f"bad {k}")
    for k in ("src_ip", "dst_ip"):
        try:
            ipaddress.ip_address(r.get(k))
        except ValueError:
            errs.append(f"bad {k}")
    feats = r.get("features", {})
    if (
        not isinstance(feats, dict)
        or len(feats) > 256
        or not all(isinstance(v, (int, float)) and math.isfinite(v) for v in feats.values())
    ):
        errs.append("bad features")
    p = r.get("process")
    if p is not None and not (isinstance(p, dict) and _int(p.get("pid"), 0, 2**31)):
        errs.append("bad process")
    return errs


def host_errors(e) -> list[str]:
    if not isinstance(e, dict):
        return ["not an object"]
    errs = []
    if not _int(e.get("ts_ms"), 0, 2**53):
        errs.append("bad ts_ms")
    kind = e.get("kind")
    if kind not in ("process", "file"):
        return [*errs, f"bad kind {kind!r}"]
    need = ("pid", "ppid", "name") if kind == "process" else ("path", "change", "category")
    errs += [f"missing {k}" for k in need if e.get(k) is None]
    if e.get("source") not in (None, "exec", "poll"):
        errs.append("bad source")
    if e.get("change") not in (None, "created", "modified", "deleted", "mode"):
        errs.append("bad change")
    if e.get("category") not in (None, "persistence", "credentials", "tmp_exec", "system_bin"):
        errs.append("bad category")
    for k, n in _STR_MAX.items():
        if e.get(k) is not None and not (isinstance(e[k], str) and len(e[k]) <= n):
            errs.append(f"bad {k}")
    for k, (lo, hi) in _INT_RANGE.items():
        if e.get(k) is not None and not _int(e[k], lo, hi):
            errs.append(f"bad {k}")
    for k, n, m in (("parent_chain", 8, 64), ("open_files", 20, 512)):
        v = e.get(k)
        if v is not None and not (
            isinstance(v, list)
            and len(v) <= n
            and all(isinstance(x, str) and len(x) <= m for x in v)
        ):
            errs.append(f"bad {k}")
    c = e.get("connections")
    if c is not None and not (isinstance(c, list) and len(c) <= 20):
        errs.append("bad connections")
    return errs


class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.enrolls: list[dict] = []
        self.heartbeats: list[dict] = []
        self.flows: list[dict] = []
        self.host: list[dict] = []
        self.errors: list[str] = []
        self.pending: list[dict] = []
        self.results: dict[str, dict] = {}
        self.unenrolled = False
        self.ids = itertools.count(1)

    def dump(self) -> dict:
        with self.lock:
            return {
                "enrolls": self.enrolls,
                "heartbeats": self.heartbeats,
                "flows": self.flows[-5000:],
                "host": self.host[-20000:],
                "errors": self.errors[-100:],
                "pending": self.pending,
                "results": self.results,
            }


def make_handler(state: State, dist: str | None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _json(self, code: int, body) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                return json.loads(self.rfile.read(n) or b"null")
            except ValueError:
                return None

        def _authed(self) -> bool:
            if self.headers.get("Authorization") == f"Bearer {API_KEY}":
                return True
            self._json(401, {"detail": "bad key"})
            return False

        def do_GET(self):  # noqa: N802
            if self.path == "/api/v1/health":
                return self._json(200, {"status": "ok", "db": True, "redis": True})
            if self.path == "/_test/state":
                return self._json(200, state.dump())
            if self.path == "/api/v1/agent/actions":
                if not self._authed():
                    return None
                with state.lock:
                    acts, state.pending = state.pending, []
                return self._json(200, {"actions": acts})
            files = {"/install.sh": "install.sh", "/install.ps1": "install.ps1",
                     "/downloads/cybertron-agent.tar.gz": "cybertron-agent.tar.gz",
                     "/downloads/agent-version.txt": "agent-version.txt"}  # fmt: skip
            if dist and self.path in files:
                p = os.path.join(dist, files[self.path])
                if os.path.isfile(p):
                    with open(p, "rb") as f:
                        data = f.read()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return None
            return self._json(404, {"detail": "not found"})

        def do_POST(self):  # noqa: N802
            body = self._body()
            if self.path == "/_test/actions":
                aid = f"a{next(state.ids)}"
                with state.lock:
                    state.pending.append({"id": aid, **body})
                return self._json(201, {"id": aid})
            if self.path == "/api/v1/agents/enroll":
                if not (isinstance(body, dict) and str(body.get("token", "")).startswith("cte_")):
                    return self._json(401, {"detail": "bad token"})
                with state.lock:
                    state.enrolls.append(body)
                return self._json(201, {"agent_id": AGENT_ID, "api_key": API_KEY,
                                        "ingest_url": "http://x/api/v1/ingest/batch"})  # fmt: skip
            if not self._authed():
                return None
            if self.path == "/api/v1/agents/heartbeat":
                with state.lock:
                    state.heartbeats.append({**(body or {}), "_ts": time.time()})
                return self._json(200, {"ok": True})
            if self.path == "/api/v1/agents/unenroll":
                state.unenrolled = True
                self.send_response(204)
                self.end_headers()
                return None
            for path, key, check, store in (
                ("/api/v1/ingest/batch", "flows", flow_errors, state.flows),
                ("/api/v1/ingest/host", "events", host_errors, state.host),
            ):
                if self.path == path:
                    items = body.get(key) if isinstance(body, dict) else None
                    if not isinstance(items, list) or not items:
                        return self._json(422, {"detail": f"{key} must be a non-empty list"})
                    errs = [f"{key}[{i}]: {e}" for i, it in enumerate(items) for e in check(it)]
                    with state.lock:
                        if errs:
                            state.errors += errs[:20]
                            return self._json(422, {"detail": errs[:20]})
                        store.extend(items)
                    return self._json(202, {"accepted": len(items)})
            if self.path.startswith("/api/v1/agent/actions/") and self.path.endswith("/result"):
                aid = self.path.split("/")[-2]
                with state.lock:
                    state.results[aid] = body
                return self._json(200, {"ok": True})
            return self._json(404, {"detail": "not found"})

    return H


def serve(port: int = 0, dist: str | None = None) -> tuple[ThreadingHTTPServer, State]:
    state = State()
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state, dist))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, state


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--dist")
    a = ap.parse_args()
    srv, _ = serve(a.port, a.dist)
    print(f"fake console on http://127.0.0.1:{srv.server_address[1]}", flush=True)
    threading.Event().wait()
