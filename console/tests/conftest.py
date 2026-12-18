import os

os.environ.setdefault("ENV", "dev")
os.environ.setdefault("SECRET_KEY", "test-secret-key-0123456789abcdef0123456789abcdef")
os.environ.setdefault("PUBLIC_URL", "https://console.test/")
os.environ.setdefault("DATABASE_URL", "sqlite://")

from collections.abc import Iterator  # noqa: E402

import fakeredis  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.db import Base, get_db  # noqa: E402
from app.ingest.stream import get_redis  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture
def engine():
    eng = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session_factory(engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture
def db(session_factory) -> Iterator[Session]:
    with session_factory() as s:
        yield s


@pytest.fixture
def redis_client():
    return fakeredis.FakeRedis(decode_responses=True)


@pytest.fixture
def client(session_factory, redis_client) -> Iterator[TestClient]:
    def _get_db():
        s = session_factory()
        try:
            yield s
        except Exception:
            s.rollback()  # mirror app.core.db.get_db (CT2-01)
            raise
        finally:
            s.close()

    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[get_redis] = lambda: redis_client
    # Peer = loopback, i.e. a trusted proxy (TRUSTED_PROXIES), so tests can set the client
    # address with X-Forwarded-For like Caddy does.
    with TestClient(app, client=("127.0.0.1", 50000)) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def settings():
    return get_settings()


# ------------------------------------------------------------------ helpers
TEST_PASSWORD = "Tr0ub4dor-cyber-2026"  # noqa: S105 - satisfies the CT-04 password policy


def register_and_login(client: TestClient, email: str, password: str = TEST_PASSWORD) -> dict:
    r = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def enroll_agent(client: TestClient, headers: dict, name: str = "laptop") -> dict:
    r = client.post("/api/v1/agents/enrollment-tokens", json={}, headers=headers)
    assert r.status_code == 201, r.text
    token = r.json()["token"]
    r = client.post("/api/v1/agents/enroll", json={"token": token, "name": name})
    assert r.status_code == 201, r.text
    return r.json()


def make_flow(**overrides) -> dict:
    flow = {
        "flow_start_ms": 1_733_800_000_000,
        "flow_end_ms": 1_733_800_001_234,
        "src_ip": "192.168.1.10",
        "src_port": 51544,
        "dst_ip": "93.184.216.34",
        "dst_port": 443,
        "protocol": 6,
        "bidirectional_packets": 12,
        "bidirectional_bytes": 4200,
        "requested_server_name": "example.com",
        "features": {"bidirectional_mean_ps": 350.0},
    }
    flow.update(overrides)
    return flow


@pytest.fixture
def user_headers(client) -> dict:
    return register_and_login(client, "alice@example.com")


@pytest.fixture
def agent_creds(client, user_headers) -> dict:
    return enroll_agent(client, user_headers)


# ------------------------------------------------------------------ Phase 2 (SaaS) helpers
@pytest.fixture(autouse=True)
def outbox():
    from app.core import mailer

    mailer.OUTBOX.clear()
    yield mailer.OUTBOX
    mailer.OUTBOX.clear()


def mailed_secret(outbox, to: str, param: str) -> str:
    """The ``?<param>=`` value from the newest email sent to ``to``."""
    import re

    for msg in reversed(outbox):
        if msg["To"] == to:
            found = re.search(rf"[?&]{param}=([A-Za-z0-9_\-]+)", msg.get_content())
            if found:
                return found.group(1)
    raise AssertionError(f"no email to {to} with {param}=")


def set_plan(db, email: str, plan: str) -> None:
    from sqlalchemy import update

    from app.models import User

    db.execute(update(User).where(User.email == email).values(plan=plan))
    db.commit()
