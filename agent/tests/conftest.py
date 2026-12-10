from __future__ import annotations

from dataclasses import dataclass, field

import pytest
import requests


@dataclass
class FakeResponse:
    status_code: int
    payload: dict | None = None
    text: str = ""

    def json(self):
        if self.payload is None:
            raise ValueError("no json")
        return self.payload


@dataclass
class FakeSession:
    """Stand-in for requests.Session: returns queued responses / raises queued exceptions."""

    responses: list = field(default_factory=list)
    calls: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)

    def _next(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, **kw})
        item = self.responses.pop(0) if self.responses else FakeResponse(202, {"accepted": 0})
        if isinstance(item, Exception):
            raise item
        return item

    def post(self, url, **kw):
        return self._next("POST", url, **kw)

    def get(self, url, **kw):
        return self._next("GET", url, **kw)


@pytest.fixture
def fake_session():
    return FakeSession()


@pytest.fixture
def conn_error():
    return requests.ConnectionError("refused")
