"""Plans (docs/CONTRACT.md "Plans"): the single source of truth. Showcase only, no billing."""

from datetime import UTC, datetime, timedelta

PLANS: dict[str, dict] = {
    "free": {"devices": 2, "history_days": 7, "members": 0, "webhooks": False, "price": "€0"},
    "home": {
        "devices": 5,
        "history_days": 90,
        "members": 2,
        "webhooks": False,
        "price": "€4 / month",
    },
    "family": {
        "devices": 15,
        "history_days": 365,
        "members": 5,
        "webhooks": True,
        "price": "€9 / month",
    },
}


def limits(plan: str) -> dict:
    return PLANS.get(plan, PLANS["free"])


def history_cutoff(plan: str, now: datetime | None = None) -> datetime:
    """Oldest timestamp a household on ``plan`` may see."""
    return (now or datetime.now(UTC)) - timedelta(days=limits(plan)["history_days"])
