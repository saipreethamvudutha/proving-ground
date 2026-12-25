"""Browser tests on a clean database with their own API and worker.

Needs the database, practice agents and model relay to be running. Real tools run.
Extra arguments go to Playwright. Nothing in the normal database is touched.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import psycopg
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
from pg.config import settings  # noqa: E402
from pg.contain import Contained  # noqa: E402

DB, PORT = "pg_e2e", "8110"
url = make_url(settings.database_url)


def database(create: bool) -> None:
    with psycopg.connect(url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False), autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        if create:
            c.execute(f"CREATE DATABASE {DB}")


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="pge2e-"))
    env = os.environ | {"PG_DATABASE_URL": url.set(database=DB).render_as_string(hide_password=False), "PG_PORT": PORT, "PG_TRACE_URL": "", "PG_TRACE_SALT": "e2e",
                        "PG_EVIDENCE_DIR": str(work / "evidence"), "PG_BASE": f"http://127.0.0.1:{PORT}",
                        "PG_GATEWAY_URL": "http://127.0.0.1:8196"}  # its own gateway, because a run is looked up in the database
    py, services = sys.executable, []
    database(True)
    try:
        subprocess.run([py, "-m", "alembic", "upgrade", "head"], cwd=ROOT / "server", env=env, check=True)
        subprocess.run([py, "-m", "pg.seed"], cwd=ROOT / "server", env=env, check=True)
        for name in ("api", "gateway", "worker"):
            log = (work / f"{name}.log").open("wb")
            services.append(Contained([py, "-m", "pg", name], cwd=ROOT / "server", env=env, stdout=log, stderr=subprocess.STDOUT))
        code = subprocess.call([shutil.which("npx"), "playwright", "test", *sys.argv[1:]], cwd=ROOT / "web", env=env)
        if code:
            print((work / "worker.log").read_text("utf-8", "replace")[-6000:])
        return code
    finally:
        for s in services:
            s.close()
        database(False)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
