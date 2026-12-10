from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session

from app.core.db import Base
from app.models import Rule, User
from app.seed import seed

CONSOLE_DIR = Path(__file__).resolve().parent.parent


def test_alembic_upgrade_head_matches_models(tmp_path):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    cfg = Config(str(CONSOLE_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "head")

    engine = create_engine(url)
    tables = set(inspect(engine).get_table_names())
    assert {"users", "agents", "enrollment_tokens", "flows", "alerts", "rules"} <= tables
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], diff

    command.downgrade(cfg, "base")
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    engine.dispose()


def test_seed_is_idempotent(db: Session):
    first = seed(db, "Demo@Cybertron.local", "cybertron-demo")
    second = seed(db, "demo@cybertron.local", "other-password")
    assert first["users"] == 1 and first["rules"] >= 1
    assert second == {"users": 0, "rules": 0}
    assert len(db.scalars(select(User)).all()) == 1
    assert all(r.user_id is None for r in db.scalars(select(Rule)).all())
