"""CT2-05 (security round 2): the agent must not ship a requests release with known CVEs
(PYSEC-2026-1872, fixed in 2.32.4; PYSEC-2026-2275, fixed in 2.33.0). CI also runs pip-audit."""

import requests

MIN_SAFE_REQUESTS = (2, 33, 0)


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split(".")[:3] if p.isdigit())


def test_requests_is_patched():
    assert _version(requests.__version__) >= MIN_SAFE_REQUESTS, requests.__version__
