"""Tests use their own database on the same local server, never the real one."""
import os
import sys
from pathlib import Path

import psycopg
import pytest
from sqlalchemy.engine import make_url

sys.path.insert(0, str(Path(__file__).parents[1]))
from pg.config import settings  # noqa: E402

url = make_url(settings.database_url)
TEST_DB = f"{os.environ.get('PG_TEST_PREFIX', 'pg_test')}_{os.environ.get('PYTEST_XDIST_WORKER', 'main')}"  # another checkout needs another prefix
settings.signing_key = settings.log_url = ""  # the tests that need them set them
settings.trace_url = ""  # tests never write to the real trace viewer
settings.database_url = url.set(database=TEST_DB).render_as_string(hide_password=False)
os.environ["PG_DATABASE_URL"] = settings.database_url


@pytest.fixture(scope="session", autouse=True)
def database():
    from alembic import command
    from alembic.config import Config
    admin = url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False)
    with psycopg.connect(admin, autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)")
        c.execute(f"CREATE DATABASE {TEST_DB}")
    cfg = Config(str(Path(__file__).parents[1] / "alembic.ini"))
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


@pytest.fixture(autouse=True)
def evidence_dir(tmp_path):
    settings.evidence_dir = tmp_path / "evidence"


@pytest.fixture
def target():
    import uuid
    from sqlalchemy import update
    from pg.db import Session
    from pg.models import Project, Run, Target
    with Session.begin() as db:
        db.execute(update(Run).where(Run.status.in_(("queued", "running"))).values(status="cancelled"))
        p = Project(name=uuid.uuid4().hex)
        db.add(p)
        db.flush()
        t = Target(project_id=p.id, name=uuid.uuid4().hex, kind="fake", base_url="http://127.0.0.1:1",
                   model="m", version="1", approved=True)
        db.add(t)
    return t
