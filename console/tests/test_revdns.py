"""Reverse-DNS helper: cache, public-IP filter, and a hard deadline on slow lookups."""

import time

from app.core import revdns


def setup_function():
    revdns._CACHE.clear()


def test_resolve_caches_and_skips_private():
    calls = []

    def fake(ip):
        calls.append(ip)
        return {"8.8.8.8": "dns.google"}.get(ip)

    out = revdns.resolve(["8.8.8.8", "10.0.0.1", "127.0.0.1", "8.8.8.8"], lookup=fake)
    assert out == {"8.8.8.8": "dns.google"}
    assert calls == ["8.8.8.8"]  # private/loopback skipped, duplicate de-duped
    revdns.resolve(["8.8.8.8"], lookup=fake)
    assert calls == ["8.8.8.8"]  # second call served from cache


def test_resolve_returns_within_deadline_when_lookup_hangs():
    def slow(ip):
        time.sleep(5)
        return "late.example"

    start = time.monotonic()
    out = revdns.resolve(["1.2.3.4"], deadline_s=0.3, lookup=slow)
    assert time.monotonic() - start < 2.0  # abandoned the hung thread
    assert out == {}
    assert "1.2.3.4" not in revdns._CACHE  # timed-out lookup not cached, can retry
