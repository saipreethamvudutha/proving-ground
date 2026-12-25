"""What the database users of the services may and may not do. PostgreSQL decides it, not our code."""
import pytest
from sqlalchemy import event, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from pg import db as database, dbusers, evidence, findings, notify, queue, schedules
from pg.connectors.base import Case
from pg.models import Activity, Finding, Result, Run, User, WorkerSeen


@pytest.fixture
def as_(monkeypatch):
    """Sessions with the rights of one service."""
    from sqlalchemy import create_engine
    engines = []

    def make(service):
        engine = create_engine(database.engine.url)
        engines.append(engine)

        @event.listens_for(engine, "connect")
        def role(connection, _):
            connection.execute(f"SET ROLE proving_ground_{service}")
            connection.commit()
        return sessionmaker(engine, expire_on_commit=False)
    yield make
    for e in engines:
        e.dispose()


def refused(session, sql: str) -> bool:
    try:
        with session.begin() as db:
            db.execute(text(sql))
    except DBAPIError as exc:
        return "permission denied" in str(exc) or "must be owner" in str(exc) or "violates row-level security" in str(exc)
    return False


@pytest.mark.parametrize("service", dbusers.SERVICES)
def test_no_service_is_a_superuser_or_an_owner(as_, service):
    s = as_(service)
    with s() as db:
        assert db.execute(text("SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user")).scalar() is False
    for sql in ("CREATE TABLE x (id int)", "DROP TABLE evidence", "ALTER TABLE evidence DISABLE TRIGGER append_only", "ALTER TABLE runs DISABLE ROW LEVEL SECURITY", "TRUNCATE activity",
                "DELETE FROM activity", "UPDATE evidence SET sha256 = 'x'", "UPDATE activity SET actor = 'x'", "DELETE FROM results", "SELECT * FROM pg_authid", "COPY projects TO PROGRAM 'id'"):
        assert refused(s, sql), sql


def test_the_worker_can_not_do_the_work_of_people(as_, target):
    s = as_("worker")
    for sql in ("SELECT * FROM users", "SELECT * FROM sessions", "SELECT * FROM api_tokens", "UPDATE targets SET approved = true", "UPDATE targets SET base_url = 'x'", "INSERT INTO targets (name) VALUES ('x')",
                "UPDATE runs SET review = 'accepted', reviewed_by = 'x'", "INSERT INTO runs (review) VALUES ('accepted')", "UPDATE controls SET stopped = false", "INSERT INTO baselines (run_id, approved_by) VALUES (1, 'x')",
                "UPDATE suites SET approved_by = 'x'", "INSERT INTO labels (result_id, verdict, actor) VALUES (1, 'correct', 'x')", "UPDATE schedules SET approved_by = 'x'", "INSERT INTO retired_cases VALUES (1, 'x', 'x')",
                "SET ROLE proving_ground_api"):
        if sql.startswith("SET ROLE"):
            continue  # the test itself signs in as the owner, so this would prove nothing
        assert refused(s, sql), sql


def test_the_gateway_sees_only_what_it_needs(as_):
    s = as_("gateway")
    with s() as db:
        db.execute(text("SELECT id, project_id, status, cancel_requested, model_key_hash FROM runs LIMIT 1")).all()
        db.execute(text("SELECT stopped FROM controls")).all()
    for sql in ("SELECT params FROM runs", "SELECT reason FROM controls", "UPDATE runs SET status = 'passed'", "SELECT * FROM targets", "SELECT * FROM findings", "SELECT * FROM users", "SELECT * FROM evidence",
                "DELETE FROM model_calls", "INSERT INTO activity (actor, action) VALUES ('x', 'y')"):
        assert refused(s, sql), sql


def test_the_worker_can_do_its_own_work(as_, target, tmp_path):
    s = as_("worker")
    with s.begin() as db:
        queue.enqueue(db, target_id=target.id, tool="fake", category="security", trigger="Scheduled", actor="schedule 1")
        schedules.seen(db, "w-rights", None, {"tools": []})
        findings.expire_risks(db)
        schedules.tick(db)
    with s.begin() as db:
        run = queue.claim(db, "w-rights")
        assert queue.heartbeat(db, run.id, "w-rights", "half") == "ok"
    (tmp_path / "a.txt").write_text("x")
    with s.begin() as db:
        ev = evidence.store(db, run.id, tmp_path / "a.txt")
        db.flush()
        row = Result(run_id=run.id, case_id="c", passed=False, detail={}, evidence_id=ev.id)
        db.add(row)
        db.flush()
        findings.ingest(db, run, row, Case("c", False, {}, "a.txt", finding={"identity": ["x"], "rule": "r", "category": "code", "title": "T", "severity": "high", "severity_reason": "s", "location": "a:1", "refs": {}}).finding)
        assert queue.finish(db, run.id, "w-rights", "failed", summary={})
        db.add(Activity(actor="w-rights", action="run.failed", detail={"run": run.id}, project_id=run.project_id))
        notify.about_run(db, run.id)
    notify.deliver_one()
    with s() as db:
        assert db.scalar(select(Finding.title).where(Finding.target_id == target.id)) == "T" and db.scalar(select(func.count()).select_from(WorkerSeen).where(WorkerSeen.id == "w-rights")) == 1


def test_the_worker_can_not_start_a_run_in_the_name_of_somebody_else(as_, target):
    for trigger in ("CI/CD", "Dashboard"):  # runs of a pipeline count without a review
        with pytest.raises(DBAPIError, match="row-level security"), as_("worker").begin() as db:
            queue.enqueue(db, target_id=target.id, tool="fake", category="security", trigger=trigger, actor="x")


def test_the_api_still_sees_only_the_chosen_project(as_, target):
    s = as_("api")
    with s.begin() as db:
        queue.enqueue(db, target_id=target.id, tool="fake", category="security", trigger="Dashboard", actor="x")
        db.execute(text("SET LOCAL ROLE proving_ground_app"))
        assert db.scalar(select(func.count()).select_from(Run)) == 0
        db.execute(text("SELECT set_config('pg.projects', :p, true)"), {"p": str(target.project_id)})
        assert db.scalar(select(func.count()).select_from(Run)) == 1
    with s.begin() as db:
        db.add(User(subject=f"rights-{target.name}", name="x", role="tester"))
        assert queue.stop_all(db, "x", "y") >= 1
        queue.release(db, "x")


def test_passwords_make_the_users_sign_in_as_themselves(monkeypatch, capsys):
    import psycopg
    from sqlalchemy.engine import make_url
    from pg.config import settings
    if settings.db_api_password:  # the roles are shared by all databases of this server, so a running platform keeps its passwords
        pytest.skip("the platform on this server uses these users")
    for x in dbusers.SERVICES:
        monkeypatch.setattr(settings, f"db_{x}_password", f"secret-{x}")
    dbusers.main()
    assert "api, worker, gateway" in capsys.readouterr().out
    for x in dbusers.SERVICES:
        with psycopg.connect(make_url(dbusers.address(x)).set(drivername="postgresql").render_as_string(hide_password=False)) as c:
            assert c.execute("SELECT session_user").fetchone()[0] == f"proving_ground_{x}"
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute("SET ROLE proving_ground_worker" if x != "worker" else "SET ROLE proving_ground_api")


def test_no_service_can_approve_a_change_for_a_person(as_):
    """The worker holds the key of GitHub, so it must not be able to write the name of an approver."""
    assert refused(as_("worker"), "UPDATE fixes SET decided_by = 'x'") and refused(as_("worker"), "INSERT INTO fixes (project_id) VALUES (1)")
    assert refused(as_("gateway"), "SELECT * FROM fixes")
