"""Idempotent demo data: ``python -m app.seed``.

Creates the demo user (``SEED_EMAIL`` / ``SEED_PASSWORD``) and a few example global deny
rules. Re-running never duplicates rows and never resets an existing password.
"""

import logging
import os
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_sessionmaker
from app.core.security import hash_password
from app.models import Rule, User

log = logging.getLogger("cybertron.seed")

DEFAULT_EMAIL = "demo@cybertron.local"
DEFAULT_PASSWORD = "cybertron-demo"  # noqa: S105 - documented demo credential

# Global (user_id NULL) deny rules. Values are documentation/test addresses and names so the
# demo can trigger a deterministic "malicious" alert without touching real infrastructure.
GLOBAL_DENY_RULES = [
    ("dst_ip", "203.0.113.66", "Demo blocklisted host (RFC 5737 TEST-NET-3)"),
    ("server_name", "malware.testcategory.com", "Known malware test domain"),
    ("dst_port", "4444", "Default Metasploit reverse-shell port"),
]


def seed(session: Session, email: str, password: str) -> dict[str, int]:
    created = {"users": 0, "rules": 0}
    email = email.strip().lower()
    if session.scalar(select(User).where(User.email == email)) is None:
        session.add(
            User(
                email=email,
                password_hash=hash_password(password),
                email_verified_at=datetime.now(UTC),  # demo account: no inbox to verify from
            )
        )
        created["users"] += 1
    for field, value, reason in GLOBAL_DENY_RULES:
        exists = session.scalar(
            select(Rule.id).where(
                Rule.user_id.is_(None),
                Rule.action == "deny",
                Rule.field == field,
                Rule.value == value,
            )
        )
        if exists is None:
            session.add(
                Rule(
                    user_id=None,
                    action="deny",
                    field=field,
                    value=value,
                    reason=reason,
                    source="manual",
                    enabled=True,
                )
            )
            created["rules"] += 1
    session.commit()
    return created


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    email = os.environ.get("SEED_EMAIL") or DEFAULT_EMAIL
    password = os.environ.get("SEED_PASSWORD") or DEFAULT_PASSWORD
    with get_sessionmaker()() as session:
        created = seed(session, email, password)
    log.info("seed complete for %s: %s", email, created)


if __name__ == "__main__":
    main()
