"""Operator CLI: ``python -m app.admin promote <email>`` makes an account an admin."""

import sys

from sqlalchemy import update

from app.core.db import get_sessionmaker
from app.models import User


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "promote":
        print("usage: python -m app.admin promote <email>", file=sys.stderr)
        return 2
    email = argv[1].strip().lower()
    with get_sessionmaker()() as db:
        found = db.execute(update(User).where(User.email == email).values(is_admin=True)).rowcount
        db.commit()
    if not found:
        print(f"no account with email {email}", file=sys.stderr)
        return 1
    print(f"{email} is now an admin")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
