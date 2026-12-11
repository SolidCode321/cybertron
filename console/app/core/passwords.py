"""Password policy for new accounts (docs/CONTRACT.md "Password policy", CT-04).

Rules, checked in this order; the first failure is returned as a stable error code that the
API sends as ``422 {"detail": "<code>"}`` and the dashboard maps to plain words:

* ``password_too_short``  fewer than ``MIN_LENGTH`` (10) characters;
* ``password_too_long``   more than ``MAX_LENGTH`` (256) characters;
* ``password_is_email``   equal to the email address or its local part (case-insensitive);
* ``password_too_common`` on the bundled deny-list ``common_passwords.txt`` (case-insensitive).

The deny-list ships with the code (no download at runtime) and is loaded once per process.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

MIN_LENGTH = 10
MAX_LENGTH = 256
_LIST_FILE = Path(__file__).with_name("common_passwords.txt")


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    lines = _LIST_FILE.read_text(encoding="utf-8").splitlines()
    return frozenset(ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#"))


def password_problem(password: str, email: str) -> str | None:
    """Return the first violated rule's code, or None if the password is acceptable."""
    if len(password) < MIN_LENGTH:
        return "password_too_short"
    if len(password) > MAX_LENGTH:
        return "password_too_long"
    folded = password.strip().lower()
    email = email.strip().lower()
    if folded in {email, email.split("@", 1)[0]}:
        return "password_is_email"
    if folded in common_passwords():
        return "password_too_common"
    return None
