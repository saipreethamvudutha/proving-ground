"""Sign-on, roles, project separation, schedules, emergency stop, reviews, messages and reports."""
import csv
import hashlib
import io
import json
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select, text, update

from fake_tool import FakeTool
from pg import api, auth, gate, notify, queue, reports, schedules
from pg.config import settings
from pg.db import Session, engine
from pg.models import (Activity, Control, Evidence, Finding, FindingSource, Member, MissedRun, Outbox, Project, RegressionCase, Result, Run, Schedule, SignIn, Target, User)

H = {"X-PG-Request": "1"}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
WRONG = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def answer(self, code, value):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def issuer(monkeypatch):
    """A stand-in for Keycloak that signs what the test tells it to."""
    say = SimpleNamespace(claims={}, key=KEY, form=None)

    class Provider(Quiet):
        def do_GET(self):
            url = f"http://127.0.0.1:{self.server.server_port}"
            if self.path == "/keys":
                return self.answer(200, {"keys": [json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())) | {"kid": "k", "use": "sig", "alg": "RS256"}]})
            self.answer(200, {"issuer": url, "authorization_endpoint": f"{url}/auth", "token_endpoint": f"{url}/token", "jwks_uri": f"{url}/keys", "end_session_endpoint": f"{url}/end"})

        def do_POST(self):
            say.form = parse_qs(self.body().decode())
            now = int(time.time())
            claims = {"iss": f"http://127.0.0.1:{self.server.server_port}", "aud": "proving-ground", "sub": "s1", "iat": now, "exp": now + 60} | say.claims
            self.answer(200, {"id_token": jwt.encode(claims, say.key, "RS256", headers={"kid": "k"})})
    server = serve(Provider)
    monkeypatch.setattr(settings, "oidc_issuer", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setattr(settings, "oidc_client_secret", "s")
    yield say
    server.shutdown()


def sign_in(issuer, sub="s1", roles=("tester",), **claims):
    client = TestClient(api.app, follow_redirects=False)
    q = parse_qs(urlsplit(client.get("/auth/login").headers["location"]).query)
    issuer.claims = {"sub": sub, "roles": list(roles), "name": f"Person {sub}", "nonce": q["nonce"][0]} | claims
    r = client.get(f"/auth/callback?state={q['state'][0]}&code=c")
    return client, r, q


def test_sign_in_uses_pkce_and_works_once(issuer):
    client, r, q = sign_in(issuer)
    assert r.status_code == 307 and client.get("/api/me").json()["role"] == "tester"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    challenge = auth.base64.urlsafe_b64encode(hashlib.sha256(issuer.form["code_verifier"][0].encode()).digest()).rstrip(b"=").decode()
    assert q["code_challenge"] == [challenge] and q["code_challenge_method"] == ["S256"]
    assert client.get(f"/auth/callback?state={q['state'][0]}&code=c").status_code == 400
    with Session() as db:  # the database holds only a hash of the cookie
        assert client.cookies["pg_session"] not in list(db.scalars(select(SignIn.hash)))
    assert client.post("/auth/logout", headers=H).json()["next"].startswith(settings.oidc_issuer)
    assert client.get("/api/me").status_code == 401


@pytest.mark.parametrize("claims,code", [({"nonce": "other"}, 401), ({"aud": "someone-else"}, 401), ({"iss": "http://evil.test"}, 401), ({"exp": 1}, 401), ({"roles": []}, 403),
                                         ({"roles": "admin"}, 403), ({"roles": ["superuser"]}, 403)])
def test_a_bad_identity_is_refused(issuer, claims, code):
    client, r, _ = sign_in(issuer, **claims)
    assert r.status_code == code and client.get("/api/runs").status_code == 401


def test_a_forged_signature_and_a_foreign_browser_are_refused(issuer):
    issuer.key = WRONG
    assert sign_in(issuer)[1].status_code == 401
    issuer.key = KEY
    a, b = TestClient(api.app, follow_redirects=False), TestClient(api.app, follow_redirects=False)
    state = parse_qs(urlsplit(a.get("/auth/login").headers["location"]).query)["state"][0]
    assert b.get(f"/auth/callback?state={state}&code=c").status_code == 400  # the sign-in started in another browser


def test_the_server_does_not_start_open_to_the_network(monkeypatch):
    auth.check_settings()
    monkeypatch.setattr(settings, "host", "0.0.0.0")
    with pytest.raises(SystemExit):
        auth.check_settings()
    monkeypatch.setattr(settings, "oidc_issuer", "https://id.example")
    monkeypatch.setattr(settings, "oidc_client_secret", "s")
    monkeypatch.setattr(settings, "public_url", "http://pg.example")
    with pytest.raises(SystemExit):
        auth.check_settings()


def paths_of(app):
    """Every route, also those of included routers."""
    for path, ops in app.openapi()["paths"].items():
        for method in ops:
            yield method.upper(), path.replace("{", "").replace("}", "")


def test_nobody_gets_in_without_signing_in(issuer):
    client = TestClient(api.app)
    open_routes = {("GET", "/api/health"), ("GET", "/api/ready"), ("GET", "/auth/login"), ("GET", "/auth/callback"), ("POST", "/auth/logout")}
    seen = 0
    for method, path in paths_of(api.app):
        if (method, path) not in open_routes:
            for name in ("run_id", "finding_id", "evidence_id", "result_id", "target_id", "schedule_id", "message_id", "user_id", "token_id", "project_id", "suite_id", "row_id"):
                path = path.replace(name, "1")
            assert client.request(method, path, headers=H).status_code == 401, (method, path)
            seen += 1
    assert seen > 45
    assert client.get("/openapi.json").status_code == client.get("/docs").status_code == 401
    assert client.get("/api/runs", headers={"Authorization": "Bearer pgt_wrong"}).status_code == 401


def test_an_auditor_cannot_change_anything(issuer):
    client = sign_in(issuer, "auditor", ["auditor"])[0]
    for method, path in paths_of(api.app):
        if method != "GET" and not path.startswith("/auth/"):
            for name in ("run_id", "finding_id", "evidence_id", "result_id", "target_id", "schedule_id", "message_id", "user_id", "token_id", "project_id", "suite_id", "row_id"):
                path = path.replace(name, "1")
            assert client.request(method, path, headers=H, json={}).status_code == 403, (method, path)
    assert client.get("/api/users").status_code == 403


ROLE_OF = {"/api/runs": "tester", "/api/import/sarif": "tester", "/api/import/traffic": "tester", "/api/baselines": "reviewer", "/api/stop": "reviewer", "/api/schedules": "reviewer", "/api/release": "admin", "/api/projects": "admin",
           "/api/targets": "admin", "/api/tokens": "admin", "/api/integrations/test": "admin", "/api/runs/1/review": "reviewer", "/api/results/1/label": "reviewer", "/api/users/1": "admin", "/api/own-suites": "reviewer", "/api/own-suites/1/approve": "reviewer", "/api/regressions/1/retire": "reviewer", "/api/findings/1/rate": "reviewer", "/api/projects/1": "admin"}


@pytest.mark.parametrize("role", ["tester", "reviewer", "admin"])
def test_each_role_reaches_exactly_its_routes(issuer, role):
    client = sign_in(issuer, f"r-{role}", [role])[0]
    for path, needs in ROLE_OF.items():
        refused = client.post(path, headers=H, content=b"{").status_code == 403
        assert refused == (auth.ROLES.index(role) < auth.ROLES.index(needs)), (role, path)


@pytest.fixture
def two(target, issuer, monkeypatch):
    """Two projects with the same kind of data, and one tester who belongs only to the first."""
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    with Session.begin() as db:
        p = Project(name=target.name + "-other")
        db.add(p)
        db.flush()
        other = Target(project_id=p.id, name=target.name + "-other", kind="fake", base_url="http://127.0.0.1:1", model="m", version="1", approved=True)
        db.add(other)
        db.flush()
        ids = {}
        for t in (target, other):
            r = Run(project_id=t.project_id, target_id=t.id, tool="fake", category="security", trigger="Scheduled", status="failed", params={}, summary={"total": 1}, timeout_s=1, memory_mb=1, max_attempts=1,
                    finished_at=func.now())
            db.add(r)
            db.flush()
            path = settings.evidence_dir / str(r.id)
            path.mkdir(parents=True)
            (path / "x").write_text(f"secret of {t.id}")
            ev = Evidence(run_id=r.id, name="x", path=f"{r.id}/x", sha256=hashlib.sha256(f"secret of {t.id}".encode()).hexdigest(), size=11)
            db.add(ev)
            db.flush()
            res = Result(run_id=r.id, case_id="c", passed=False, detail={"input": "q"}, evidence_id=ev.id)
            f = Finding(project_id=t.project_id, target_id=t.id, key=t.name, title=f"Problem {t.name}", category="web", severity="high", status="New", owner="o", due_at=func.now(), location="a.py:3")
            db.add_all([res, f])
            db.flush()
            db.add_all([FindingSource(finding_id=f.id, run_id=r.id, result_id=res.id, tool="fake", rule="r1"), Activity(actor="x", action="run.failed", detail={"run": r.id}, project_id=t.project_id)])
            s = Schedule(project_id=t.project_id, target_id=t.id, tool="fake", params={}, hour=3, minute=0, next_at=datetime.now(timezone.utc) + timedelta(days=1), created_by="x")
            db.add(s)
            db.flush()
            ids[t.id] = SimpleNamespace(target=t.id, project=t.project_id, run=r.id, evidence=ev.id, result=res.id, finding=f.id, schedule=s.id, name=t.name)
    return ids[target.id], ids[other.id]


def join(client, project_id):
    with Session.begin() as db:
        db.add(Member(user_id=db.scalar(select(User.id).where(User.subject == f"{settings.oidc_issuer}#{client.sub}")), project_id=project_id))


def person(issuer, role, project_id, sub=None):
    sub = sub or f"{role}-{project_id}"
    client = sign_in(issuer, sub, [role])[0]
    client.sub = sub
    if role != "admin":
        join(client, project_id)
    return client


def test_people_never_see_another_project(two, issuer):
    mine, other = two
    for role in ("auditor", "tester", "reviewer"):
        c = person(issuer, role, mine.project)
        for path in ("/api/runs/{0.run}", "/api/evidence/{0.evidence}", "/api/findings/{0.finding}", "/api/reports/runs/{0.run}.zip"):
            assert c.get(path.format(mine)).status_code == 200, path
            assert c.get(path.format(other)).status_code == 404, path
        for path in ("/api/runs?limit=200", "/api/findings", "/api/targets", "/api/schedules", "/api/activity", "/api/overview", "/api/status", "/api/reports/findings.csv", "/api/reports/findings.sarif",
                     "/api/coverage", "/api/scorecard", "/api/attack-paths", "/api/baselines", "/api/regressions", "/api/missed", "/api/outbox"):
            r = c.get(path)
            assert r.status_code == 200 and other.name not in r.text, path
        assert mine.name in c.get("/api/findings").text and [p["id"] for p in c.get("/api/me").json()["projects"]] == [mine.project]
        # Choosing a foreign project shows nothing, instead of widening the view.
        assert c.get("/api/findings", headers={"X-PG-Project": str(other.project)}).json() == []
        assert {t["id"] for t in c.get("/api/findings/summary").json()["targets"]} == {mine.target}
        assert c.get("/api/findings/summary", headers={"X-PG-Project": str(other.project)}).json()["views"]["all"] == 0
    for path, body in (("/api/runs", {"target_id": other.target, "tool": "fake"}), ("/api/runs/{0.run}/cancel", {}), ("/api/findings/{0.finding}/move", {"to": "Confirmed"}), ("/api/findings/{0.finding}/retest", {}),
                       ("/api/runs/{0.run}/review", {"verdict": "accepted"}), ("/api/results/{0.result}/label", {"verdict": "correct"}), ("/api/baselines", {"run_id": other.run}),
                       ("/api/schedules", {"target_id": other.target, "tool": "fake", "hour": 1}), ("/api/schedules/{0.schedule}", {"enabled": False}), ("/api/findings/{0.finding}/ticket", {"channel": "jira"})):
        assert c.post(path.format(other), json=body, headers=H).status_code == 404, path
    assert c.post(f"/api/import/sarif?target_id={other.target}", content=b"{}", headers=H).status_code == 404


def test_the_database_itself_hides_other_projects(two):
    mine, other = two
    with Session.begin() as db:
        auth.scoped(db, auth.Who("x", "tester", (mine.project,)))
        for model, own in ((Run, mine.run), (Finding, mine.finding), (Evidence, mine.evidence), (Result, mine.result), (Target, mine.target)):
            assert set(db.scalars(select(model.id))) == {own}
        assert db.execute(update(Run).where(Run.id == other.run).values(error="x")).rowcount == 0
    for sql in (f"INSERT INTO labels (result_id, verdict, actor) VALUES ({other.result}, 'correct', 'x')", f"UPDATE runs SET project_id = {other.project} WHERE id = {mine.run}",
                "SELECT * FROM users", "SELECT * FROM sessions", "SELECT * FROM api_tokens", "UPDATE controls SET stopped = false", "DELETE FROM runs"):
        with pytest.raises(Exception, match="row-level security|permission denied"), Session.begin() as db:
            auth.scoped(db, auth.Who("x", "tester", (mine.project,)))
            db.execute(text(sql))
    with Session.begin() as db:
        auth.scoped(db, auth.Who("x", "tester", ()))
        assert db.scalar(select(func.count()).select_from(Run)) == 0
    with Session.begin() as db:  # the limited role ends with its transaction
        assert db.scalar(text("SELECT current_user")) != "proving_ground_app"


def test_every_table_with_project_data_is_protected():
    free = {"alembic_version", "users", "sessions", "logins", "members", "api_tokens", "controls", "workers", "activity_unsent", "log_stream"}  # the last two hold numbers of entries, not the entries
    with Session() as db:
        rows = db.execute(text("SELECT relname, relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace WHERE nspname = 'public' AND relkind = 'r'")).all()
    assert {n for n, on in rows if not on} == free


def test_ci_token_belongs_to_one_project_and_can_be_revoked(two, issuer):
    mine, other = two
    admin = person(issuer, "admin", 0)
    secret = admin.post("/api/tokens", json={"name": "ci", "project_id": mine.project}, headers=H).json()["token"]
    assert secret not in admin.get("/api/tokens").text
    ci, auth_h = TestClient(api.app), H | {"Authorization": f"Bearer {secret}"}
    r = ci.post("/api/runs", json={"target_id": mine.target, "tool": "fake"}, headers=auth_h)
    assert ci.get(f"/api/runs/{r.json()['id']}", headers=auth_h).json()["trigger"] == "CI/CD"
    assert ci.post("/api/runs", json={"target_id": other.target, "tool": "fake"}, headers=auth_h).status_code == 404
    assert ci.post("/api/stop", json={"reason": "abc"}, headers=auth_h).status_code == 403
    token = next(t for t in admin.get("/api/tokens").json() if t["name"] == "ci" and t["project_id"] == mine.project)
    assert admin.post(f"/api/tokens/{token['id']}/revoke", headers=H).status_code == 200
    assert ci.get("/api/runs", headers=auth_h).status_code == 401


def test_switching_a_person_off_ends_their_session(two, issuer):
    c, admin = person(issuer, "tester", two[0].project), person(issuer, "admin", 0)
    uid = next(u["id"] for u in admin.get("/api/users").json() if u["name"] == f"Person {c.sub}")
    assert admin.post(f"/api/users/{uid}", json={"disabled": True, "projects": [two[0].project]}, headers=H).status_code == 200
    assert c.get("/api/runs").status_code == 401 and sign_in(issuer, c.sub, ["tester"])[1].status_code == 403


def test_a_run_started_by_hand_needs_another_person(two, issuer):
    mine = two[0]
    a, b = person(issuer, "reviewer", mine.project, "ann"), person(issuer, "reviewer", mine.project, "bob")
    run = a.post("/api/runs", json={"target_id": mine.target, "tool": "fake"}, headers=H).json()["id"]
    ask = lambda c, **body: c.post(f"/api/runs/{run}/review", json={"verdict": "accepted"} | body, headers=H).status_code  # noqa: E731
    assert ask(b) == 409  # not finished
    with Session.begin() as db:
        db.execute(update(Run).where(Run.id == run).values(status="passed"))
    with Session() as db:
        assert gate.counts_as_evidence(db.get(Run, run)) == (False, "Started by hand and not reviewed yet")
    assert ask(a) == 409 and ask(b, verdict="rejected") == 422 and ask(b) == 200 and ask(b, verdict="rejected", note="x") == 409
    with Session.begin() as db:
        r = db.get(Run, run)
        assert gate.counts_as_evidence(r)[0]
        r.trigger = "Tool UI"
        assert not gate.counts_as_evidence(r)[0]
        db.rollback()


def test_gate_waits_for_the_review_of_a_run_started_by_hand(target):
    from test_evals import suite_run
    ok = {c: (5, 5, "1") for c in "abc"}
    suite_run(target, "passed", ok, "security")
    run = suite_run(target, "passed", ok, trigger="Dashboard")
    look = lambda: TestClient(api.app).get(f"/api/gate/{target.id}")  # noqa: E731
    assert look().status_code == 409  # the fake target is not an agent
    with Session.begin() as db:
        db.get(Target, target.id).kind = "agent"
    assert "has not been reviewed" in look().json()["eval"]["reasons"][0] and look().json()["security"]["passed"]
    assert TestClient(api.app).post(f"/api/runs/{run}/review", json={"verdict": "accepted"}, headers=H).status_code == 200
    assert look().json()["passed"]


# Schedules

UTC = timezone.utc


def test_next_time_daily_and_weekly():
    now = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)  # a Thursday
    assert schedules.following(None, 10, 0, now) == datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
    assert schedules.following(None, 10, 1, now) == datetime(2026, 12, 24, 10, 1, tzinfo=UTC)
    assert schedules.following(3, 9, 0, now) == datetime(2026, 12, 31, 9, 0, tzinfo=UTC)
    assert schedules.following(0, 0, 0, now) == datetime(2026, 12, 28, tzinfo=UTC)


@pytest.fixture
def plan(target, monkeypatch):
    monkeypatch.setitem(schedules.CONNECTORS, "fake", FakeTool())
    due = datetime(2026, 12, 20, 3, 0, tzinfo=UTC)
    with Session.begin() as db:
        db.execute(update(Schedule).values(enabled=False))
        s = Schedule(project_id=target.project_id, target_id=target.id, tool="fake", params={}, hour=3, minute=0, next_at=due, created_by="x", approved_by="y")
        db.add(s)
    return s.id, due


def tick(now):
    with Session.begin() as db:
        return schedules.tick(db, now)


def misses(schedule_id):
    with Session() as db:
        return [m.reason for m in db.scalars(select(MissedRun).where(MissedRun.schedule_id == schedule_id).order_by(MissedRun.due_at))]


def test_a_due_run_starts_once_and_a_skipped_one_is_recorded(plan):
    sid, due = plan
    started = tick(due + timedelta(minutes=1))
    assert len(started) == 1 and tick(due + timedelta(minutes=2)) == [] and misses(sid) == []
    with Session() as db:
        assert db.get(Run, started[0]).trigger == "Scheduled"
    assert tick(due + timedelta(days=1, minutes=1)) == [] and misses(sid) == ["The run before it had not finished"]
    with Session.begin() as db:
        db.execute(update(Run).values(status="passed"))
    assert tick(due + timedelta(days=4, hours=5)) == []  # days 2, 3 and 4 passed while no worker ran
    assert misses(sid)[1:] == ["No worker was running"] * 3


def test_a_refused_plan_is_a_missed_run(plan, target):
    sid, due = plan
    with Session.begin() as db:
        db.get(Target, target.id).approved = False
    assert tick(due) == [] and "approved list" in misses(sid)[0]


def test_two_workers_start_a_plan_only_once(plan):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(4) as pool:
        assert sum(len(x) for x in pool.map(lambda _: tick(plan[1]), range(8))) == 1


# Emergency stop and limits

def test_emergency_stop_ends_everything_and_blocks_new_runs(target, monkeypatch, plan):
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    c, body = TestClient(api.app), {"target_id": target.id, "tool": "fake"}
    waiting = [c.post("/api/runs", json=body, headers=H).json()["id"] for _ in range(2)]
    with Session.begin() as db:
        running = queue.claim(db, "w").id
    try:
        assert c.post("/api/stop", json={"reason": "wrong target"}, headers=H).json()["stopped"] >= 2
        assert c.get("/api/me").json()["stopped"]["reason"] == "wrong target"
        r = c.post("/api/runs", json=body, headers=H)
        assert r.status_code == 409 and "wrong target" in r.json()["detail"]
        assert tick(plan[1]) == [] and "stopped" in misses(plan[0])[0]
        with Session.begin() as db:
            assert queue.claim(db, "w2") is None and queue.heartbeat(db, running, "w", "") == "cancel"
            assert db.get(Run, (set(waiting) - {running}).pop()).status == "cancelled"
    finally:
        assert c.post("/api/release", headers=H).status_code == 200
    assert c.post("/api/runs", json=body, headers=H).status_code == 202


def test_each_target_has_an_hourly_limit(target, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    with Session.begin() as db:
        db.get(Target, target.id).max_runs_per_hour = 3
    ask = lambda _: TestClient(api.app).post("/api/runs", json={"target_id": target.id, "tool": "fake"}, headers=H).status_code  # noqa: E731
    with ThreadPoolExecutor(6) as pool:
        assert sorted(pool.map(ask, range(8))) == [202] * 3 + [409] * 5


def test_withdrawing_approval_ends_what_is_going_on(target, monkeypatch):
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    c = TestClient(api.app)
    run = c.post("/api/runs", json={"target_id": target.id, "tool": "fake"}, headers=H).json()["id"]
    assert c.post(f"/api/targets/{target.id}", json={"approved": False}, headers=H).json()["cancelled"] == 1
    assert c.get(f"/api/runs/{run}").json()["status"] == "cancelled"


def test_new_target_is_not_approved_and_its_address_is_checked(target):
    c, body = TestClient(api.app), {"project_id": target.project_id, "name": target.name + "n", "kind": "agent", "base_url": "http://127.0.0.1:9", "version": "1"}
    for bad in ("file:///etc/passwd", "http://user:pw@x", "ftp://x", "http://x?token=1"):
        assert c.post("/api/targets", json=body | {"base_url": bad}, headers=H).status_code == 422
    assert c.post("/api/targets", json=body | {"kind": "code", "base_url": "data/samples/../../server"}, headers=H).status_code == 422
    tid = c.post("/api/targets", json=body, headers=H).json()["id"]
    assert not next(t for t in c.get("/api/targets").json() if t["id"] == tid)["approved"]
    assert c.post("/api/targets", json=body, headers=H).status_code == 409


# Messages to other systems, against local stand-ins

@pytest.fixture
def outside(monkeypatch):
    got = SimpleNamespace(calls=[], code=200)

    class Service(Quiet):
        def do_POST(self):
            got.calls.append((self.path, self.headers.get("Authorization"), json.loads(self.body())))
            if got.code == 0:
                return self.connection.close()
            self.answer(got.code, {"key": "PG-1", "html_url": "https://github.example/i/1"})
    server = serve(Service)
    url = f"http://127.0.0.1:{server.server_port}"
    for k, v in {"slack_webhook": f"{url}/hook", "jira_url": url, "jira_user": "u", "jira_token": "jira-secret", "jira_project": "PG", "github_api": url, "github_repo": "o/r", "github_token": "gh-secret"}.items():
        monkeypatch.setattr(settings, k, v)
    with Session.begin() as db:
        db.execute(update(Outbox).values(state="sent"))
    yield got
    server.shutdown()


def flush():
    for _ in range(20):
        if not notify.deliver_one():
            return


def put(target, *channels, subject="Hello", body="There"):
    with Session.begin() as db:
        assert notify.post(db, target.project_id, subject, body, to=channels) == len(channels)


def last():
    with Session() as db:
        return db.scalar(select(Outbox).order_by(Outbox.id.desc()).limit(1))


def test_each_service_gets_its_own_format(target, outside):
    put(target, "slack", "jira", "github", subject="[high] <!channel> @everyone [x](http://evil)")
    flush()
    by = {p: (a, b) for p, a, b in outside.calls}
    assert set(by) == {"/hook", "/rest/api/3/issue", "/repos/o/r/issues"}
    assert "<!channel>" not in by["/hook"][1]["text"] and "@everyone" not in by["/repos/o/r/issues"][1]["title"] and "](" not in by["/repos/o/r/issues"][1]["title"]
    assert by["/rest/api/3/issue"][1]["fields"]["project"] == {"key": "PG"} and by["/repos/o/r/issues"][0] == "Bearer gh-secret"
    with Session() as db:
        rows = db.scalars(select(Outbox).order_by(Outbox.id.desc()).limit(3)).all()
    assert {m.state for m in rows} == {"sent"} and any(m.link.endswith("/browse/PG-1") for m in rows)


@pytest.mark.parametrize("code,state", [(429, "waiting"), (500, "unknown"), (0, "unknown"), (401, "failed"), (302, "failed")])
def test_a_ticket_is_never_created_twice_by_itself(target, outside, code, state):
    outside.code = code
    put(target, "jira")
    flush()
    m = last()
    assert m.state == state and len(outside.calls) == 1 and "secret" not in m.error
    assert (m.next_at > datetime.now(UTC) + timedelta(seconds=10)) == (state == "waiting")


def test_a_closed_port_is_tried_again_later(target, outside, monkeypatch):
    monkeypatch.setattr(settings, "slack_webhook", "http://127.0.0.1:9/x")
    put(target, "slack")
    flush()
    assert last().state == "waiting" and last().attempts == 1


def test_email_reaches_a_mail_server(target, monkeypatch):
    import socket
    box, listener = [], socket.create_server(("127.0.0.1", 0))

    def mail():
        c, _ = listener.accept()
        f = c.makefile("rwb")
        say = lambda x: (f.write(x + b"\r\n"), f.flush())  # noqa: E731
        say(b"220 test")
        data = False
        for line in f:
            box.append(line)
            if data:
                if line == b".\r\n":
                    data = False
                    say(b"250 ok")
            elif line.upper().startswith(b"DATA"):
                data = True
                say(b"354 go")
            elif line.upper().startswith(b"QUIT"):
                say(b"221 bye")
                return
            else:
                say(b"250 ok")
    threading.Thread(target=mail, daemon=True).start()
    for k, v in {"smtp_host": "127.0.0.1", "smtp_port": listener.getsockname()[1], "smtp_tls": False, "mail_from": "pg@example.test", "mail_to": "team@example.test"}.items():
        monkeypatch.setattr(settings, k, v)
    with Session.begin() as db:
        db.execute(update(Outbox).values(state="sent"))
    put(target, "email", subject="Two\r\nBcc: evil@example.test", body="New finding")
    flush()
    assert last().state == "sent" and b"New finding\r\n" in box and not any(x.lower().startswith(b"bcc") for x in box)


def test_a_finding_gets_one_ticket(two, issuer, outside):
    c, path = person(issuer, "tester", two[0].project), f"/api/findings/{two[0].finding}/ticket"
    assert c.post(path, json={"channel": "jira"}, headers=H).status_code == 202 and c.post(path, json={"channel": "jira"}, headers=H).status_code == 409
    flush()
    assert c.get(f"/api/outbox?finding_id={two[0].finding}").json()[0]["link"].endswith("PG-1") and len(outside.calls) == 1


# Reports

def test_sarif_survives_a_round_trip(two, issuer):
    mine = two[0]
    c = person(issuer, "tester", mine.project)
    with Session.begin() as db:
        t = Target(project_id=mine.project, name=mine.name + "-copy", kind="fake", base_url="http://x", model="", version="1", approved=True)
        db.add(t)
    first = c.get(f"/api/reports/findings.sarif?target_id={mine.target}")
    r = c.post(f"/api/import/sarif?target_id={t.id}", content=first.content, headers=H)
    assert r.status_code == 201 and r.json()["results"] == 1
    pick = lambda s: [(x["ruleId"], x["level"], x["message"], x["locations"], x["properties"]["severity"]) for x in s["runs"][0]["results"]]  # noqa: E731
    again = c.get(f"/api/reports/findings.sarif?target_id={t.id}").json()
    assert pick(again) == pick(first.json()) and pick(again)[0][3][0]["physicalLocation"]["region"]["startLine"] == 3
    c.post(f"/api/import/sarif?target_id={t.id}", content=first.content, headers=H)  # the same file again adds no finding
    assert len(c.get(f"/api/findings?target_id={t.id}").json()) == 1
    run = c.get(f"/api/runs/{r.json()['id']}").json()
    assert run["trigger"] == "Dashboard" and run["evidence"][0]["sha256"] == hashlib.sha256(first.content).hexdigest()


@pytest.mark.parametrize("bad", [b"", b"[]", b"{}", b'{"version":"2.1.0","runs":[]}', b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}}}]}', b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[7]}]}',
                                 b"[" * 100_000, b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"locations":[{"physicalLocation":"x"}]}]}]}'])
def test_broken_sarif_is_refused(target, bad):
    assert TestClient(api.app).post(f"/api/import/sarif?target_id={target.id}", content=bad, headers=H).status_code == 422


def test_foreign_sarif_uses_the_level_of_its_rule(target):
    data = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other", "rules": [{"id": "R", "shortDescription": {"text": "Bad thing"}, "defaultConfiguration": {"level": "error"}, "properties": {"tags": ["external/cwe/cwe-079"]}}]}},
                                         "results": [{"ruleId": "R", "message": {"text": "m\x00"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.js"}, "region": {"startLine": 5}}}]},
                                                     {"ruleId": "R", "message": {"text": "ok"}, "kind": "pass"}]}]}
    f, = reports.read_sarif(data)
    assert (f["severity"], f["title"], f["cwe"], f["line"]) == ("high", "Bad thing", ["CWE-79"], 5)


def test_csv_cannot_start_a_formula(two, issuer):
    with Session.begin() as db:
        db.get(Finding, two[0].finding).title = '=HYPERLINK("http://evil","x")'
    rows = list(csv.reader(io.StringIO(person(issuer, "auditor", two[0].project).get("/api/reports/findings.csv").content.decode("utf-8-sig"))))
    assert rows[1][3].startswith("'=") and rows[0][3] == "title"


def test_pdf_handles_odd_text(two, issuer):
    with Session.begin() as db:
        db.get(Finding, two[0].finding).title = "名前 \x07 " + "long " * 55
    r = person(issuer, "auditor", two[0].project).get("/api/reports/findings.pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")


def test_evidence_package_can_be_checked_without_the_platform(two, issuer):
    mine = two[0]
    c = person(issuer, "auditor", mine.project)
    z = zipfile.ZipFile(io.BytesIO(c.get("/api/reports/evidence.zip").content))
    sums = dict(reversed(line.split("  ", 1)) for line in z.read("SHA256SUMS").decode().splitlines())
    assert set(sums) == set(z.namelist()) - {"SHA256SUMS"} and all(hashlib.sha256(z.read(n)).hexdigest() == h for n, h in sums.items())
    m = json.loads(z.read("manifest.json"))
    assert [r["run"] for r in m["runs"]] == [mine.run] and all("Confirm" in x["note"] for x in m["suggested_controls"])
    with Session() as db:
        (settings.evidence_dir / db.get(Evidence, mine.evidence).path).write_text("changed")
    z = zipfile.ZipFile(io.BytesIO(c.get(f"/api/reports/runs/{mine.run}.zip").content))
    assert "CHANGED" in json.loads(z.read("manifest.json"))["runs"][0]["files"][0]["state"] and len(z.namelist()) == 2


def test_the_hidden_test_set_stays_out_of_packages(two, issuer):
    with Session.begin() as db:
        db.get(Run, two[0].run).params = {"suite": "holdout"}
    z = zipfile.ZipFile(io.BytesIO(person(issuer, "admin", 0).get(f"/api/reports/runs/{two[0].run}.zip").content))
    assert z.namelist() == ["manifest.json", "SHA256SUMS"] and b"secret of" not in z.read("manifest.json")


def test_a_regression_test_of_one_project_does_not_run_in_another(two):
    from pg.connectors.promptfoo import load_suite, suite_version
    mine, other = two
    before = suite_version("quality", other.project)
    with Session.begin() as db:
        db.add(RegressionCase(project_id=mine.project, suite="quality", case_id="only-mine", spec={"ask": "a", "check": "true", "group": "g"}, result_id=mine.result, created_by="x"))
    assert suite_version("quality", other.project) == before != suite_version("quality", mine.project)
    assert "only-mine" in [c["id"] for c in load_suite("quality", mine.project)["cases"]]


def test_large_requests_are_refused():
    assert TestClient(api.app).post("/api/runs", content=b"x" * 1_100_000, headers=H).status_code == 413


def test_there_is_one_emergency_switch():
    with pytest.raises(Exception, match="ck_controls_one"), Session.begin() as db:
        db.add(Control(id=2, stopped=False))


# Problems found by the independent review

@pytest.fixture
def live(monkeypatch):
    """The API behind a real web server, because a test client hides what happens after the answer."""
    import uvicorn
    server = uvicorn.Server(uvicorn.Config(api.app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        assert thread.is_alive(), "the API refused to start"
        time.sleep(0.02)
    yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    server.should_exit = True


def test_done_is_only_said_after_it_was_saved(target, live, monkeypatch):
    import httpx
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    with httpx.Client(base_url=live, headers=H) as c:
        for _ in range(30):
            run = c.post("/api/runs", json={"target_id": target.id, "tool": "fake"}).json()["id"]
            assert c.get(f"/api/runs/{run}").status_code == 200
        with Session() as db:
            before = db.scalar(select(func.count()).select_from(Run))
        monkeypatch.setattr(auth, "identify", lambda request: auth.LOCAL)

        def refuse(conn):
            raise RuntimeError("disk full")
        event.listen(engine, "commit", refuse)
        try:
            assert c.post("/api/runs", json={"target_id": target.id, "tool": "fake"}).status_code == 500
        finally:
            event.remove(engine, "commit", refuse)
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(Run)) == before


def test_many_people_at_once_do_not_lock_up_the_command_center(target):
    from concurrent.futures import ThreadPoolExecutor
    from test_evals import suite_run
    suite_run(target, "passed", {c: (5, 5, "1") for c in "abc"})
    with Session.begin() as db:
        db.get(Target, target.id).kind = "agent"
    with TestClient(api.app) as c, ThreadPoolExecutor(60) as pool:
        began = time.monotonic()
        assert {r.status_code for r in pool.map(lambda _: c.get(f"/api/gate/{target.id}"), range(300))} == {200}
    assert time.monotonic() - began < 25  # waiting for a connection gives up after 30 seconds


def test_an_export_of_two_projects_is_logged_in_both(two, issuer):
    c = person(issuer, "auditor", two[0].project)
    join(c, two[1].project)
    assert c.get("/api/reports/evidence.zip").status_code == 200
    with Session() as db:
        assert set(db.scalars(select(Activity.project_id).where(Activity.action == "evidence.exported", Activity.project_id.in_((two[0].project, two[1].project))))) == {two[0].project, two[1].project}


def test_plans_start_while_a_long_run_goes_on(target, monkeypatch, plan):
    from pg.worker import Worker
    with Session.begin() as db:
        db.get(Schedule, plan[0]).next_at = datetime.now(UTC)
    w, busy, done = Worker({"fake": FakeTool()}, "house"), threading.Event(), threading.Event()

    def long_run():
        w.current = 7
        busy.set()
        done.wait(15)
    monkeypatch.setattr(w, "run_once", long_run)
    monkeypatch.setattr(w, "sweep", lambda: None)
    t = threading.Thread(target=w.forever, daemon=True)
    t.start()
    try:
        assert busy.wait(5)
        for _ in range(100):
            with Session() as db:
                if run := db.scalar(select(Run).where(Run.schedule_id == plan[0])):
                    break
            time.sleep(0.05)
        assert run is not None and misses(plan[0]) == []
    finally:
        w.stop.set()
        done.set()
        t.join(5)


def test_a_long_pause_gives_one_message_and_no_endless_list(plan, target, outside):
    with Session.begin() as db:
        db.get(Schedule, plan[0]).next_at = plan[1] - timedelta(days=200)
        before = db.scalar(select(func.max(Outbox.id))) or 0
    tick(plan[1] + timedelta(hours=3))
    assert 55 < len(misses(plan[0])) < 64
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(Outbox).where(Outbox.id > before, Outbox.channel == "slack")) <= 2


def test_a_plan_needs_a_second_person(two, issuer):
    mine = two[0]
    a, b = person(issuer, "reviewer", mine.project, "ann2"), person(issuer, "reviewer", mine.project, "bob2")
    s = a.post("/api/schedules", json={"target_id": mine.target, "tool": "fake", "hour": 1}, headers=H).json()["id"]
    row = lambda c: next(x for x in c.get("/api/schedules").json() if x["id"] == s)  # noqa: E731
    assert not row(a)["enabled"] and row(a)["mine"] and not row(b)["mine"]
    assert a.post(f"/api/schedules/{s}", json={"enabled": True}, headers=H).status_code == 409
    assert b.post(f"/api/schedules/{s}", json={"enabled": True}, headers=H).status_code == 200 and row(a)["approved_by"] == "Person bob2"


def test_a_baseline_needs_counted_evidence_from_somebody_else(target, issuer):
    from test_evals import suite_run
    run = suite_run(target, "passed", {c: (5, 5, "1") for c in "abc"}, trigger="Dashboard")
    a, b = person(issuer, "reviewer", target.project_id, "ann3"), person(issuer, "reviewer", target.project_id, "bob3")
    with Session.begin() as db:
        db.get(Run, run).requested_by_id = db.scalar(select(User.id).where(User.subject.endswith("#ann3")))
    ask = lambda c: c.post("/api/baselines", json={"run_id": run}, headers=H).status_code  # noqa: E731
    assert ask(b) == 409
    assert b.post(f"/api/runs/{run}/review", json={"verdict": "accepted"}, headers=H).status_code == 200
    assert ask(a) == 409 and ask(b) == 201
    with Session.begin() as db:
        r = db.get(Run, run)
        assert gate.baseline_for(db, r).id == run
        r.review = "rejected"
        db.flush()
        assert gate.baseline_for(db, r) is None


def test_the_stop_also_ends_a_run_that_is_being_queued(target):
    ready, go, out = threading.Event(), threading.Event(), {}

    def slow():
        with Session.begin() as db:
            out["run"] = queue.enqueue(db, target_id=target.id, tool="fake", category="security", trigger="Dashboard", actor="x").id
            ready.set()
            go.wait(5)

    def stop():
        with Session.begin() as db:
            queue.stop_all(db, "x", "now")
    a, b = threading.Thread(target=slow), threading.Thread(target=stop)
    try:
        a.start()
        ready.wait(5)
        b.start()
        time.sleep(0.3)
        assert b.is_alive()  # it waits for the other one
        go.set()
        a.join(5), b.join(5)
        with Session() as db:
            assert db.get(Run, out["run"]).status == "cancelled"
    finally:
        with Session.begin() as db:
            queue.release(db, "x")


def test_losing_all_roles_ends_older_sessions(issuer):
    old = sign_in(issuer, "leaver", ["admin"])[0]
    assert old.get("/api/users").status_code == 200
    assert sign_in(issuer, "leaver", [])[1].status_code == 403 and old.get("/api/users").status_code == 401


def test_tokens_end_with_the_account_that_made_them(two, issuer):
    maker, admin = person(issuer, "admin", 0, "maker"), person(issuer, "admin", 0)
    secret = maker.post("/api/tokens", json={"name": "t", "project_id": two[0].project}, headers=H).json()["token"]
    use = lambda: TestClient(api.app).get("/api/runs", headers={"Authorization": f"Bearer {secret}"}).status_code  # noqa: E731
    uid = next(u["id"] for u in admin.get("/api/users").json() if u["name"] == "Person maker")
    assert use() == 200 and admin.post(f"/api/users/{uid}", json={"disabled": True, "projects": []}, headers=H).json()["tokens_revoked"] == 1 and use() == 401


def test_an_import_is_reviewed_and_does_not_use_up_the_limit(target):
    c, body = TestClient(api.app), json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]})
    with Session.begin() as db:
        db.get(Target, target.id).max_runs_per_hour = 1
    run = c.post(f"/api/import/sarif?target_id={target.id}", content=body, headers=H).json()["id"]
    with Session.begin() as db:
        r = db.get(Run, run)
        r.trigger = "CI/CD"
        assert gate.counts_as_evidence(r) == (False, "Imported from a file and not reviewed yet")
        queue.enqueue(db, target_id=target.id, tool="fake", category="security", trigger="Dashboard", actor="x")


def test_our_own_export_adds_nothing_to_the_same_target(two, issuer):
    c = person(issuer, "tester", two[0].project)
    data = c.get(f"/api/reports/findings.sarif?target_id={two[0].target}").content
    assert c.post(f"/api/import/sarif?target_id={two[0].target}", content=data, headers=H).status_code == 201
    assert len(c.get(f"/api/findings?target_id={two[0].target}").json()) == 1


def test_only_an_administrator_attacks_production(two, issuer):
    with Session.begin() as db:
        db.get(Target, two[0].target).environment = "production"
    body = {"target_id": two[0].target, "tool": "fake"}
    assert person(issuer, "reviewer", two[0].project).post("/api/runs", json=body, headers=H).status_code == 403
    assert person(issuer, "admin", 0).post("/api/runs", json=body, headers=H).status_code == 202


@pytest.mark.parametrize("rcpt,quits,state", [(b"450 later", b"221 bye", "waiting"), (b"550 no such person", b"221 bye", "failed"), (b"250 ok", b"421 busy", "sent")])
def test_mail_server_answers_are_understood(target, monkeypatch, rcpt, quits, state):
    import socket
    listener = socket.create_server(("127.0.0.1", 0))

    def mail():
        c, _ = listener.accept()
        f, data = c.makefile("rwb"), False
        say = lambda x: (f.write(x + b"\r\n"), f.flush())  # noqa: E731
        say(b"220 test")
        for line in f:
            word = line[:4].upper()
            if data:
                data = line != b".\r\n"
                if not data:
                    say(b"250 ok")
            elif word == b"DATA":
                data = True
                say(b"354 go")
            else:
                say(rcpt if word == b"RCPT" else quits if word == b"QUIT" else b"250 ok")
    threading.Thread(target=mail, daemon=True).start()
    for k, v in {"smtp_host": "127.0.0.1", "smtp_port": listener.getsockname()[1], "smtp_tls": False, "mail_from": "pg@example.test", "mail_to": "team@example.test"}.items():
        monkeypatch.setattr(settings, k, v)
    with Session.begin() as db:
        db.execute(update(Outbox).values(state="sent"))
    put(target, "email")
    flush()
    assert last().state == state


def test_messages_keep_file_names_and_our_link_only():
    link = f"{settings.public_url}/#/finding/3"
    out = notify.plain(f"src/my_file.py:3 see http://evil.test and www.evil.test or other/repo#12 _now_\n{link}")
    assert "my_file.py:3" in out and "://evil" not in out and "www.evil" not in out and "#12" not in out and out.splitlines()[1] == link


def test_a_token_does_not_replace_the_second_person(two, issuer):
    maker, other = person(issuer, "admin", 0, "token-maker"), person(issuer, "admin", 0)
    secret = maker.post("/api/tokens", json={"name": "self", "project_id": two[0].project}, headers=H).json()["token"]
    run = TestClient(api.app).post("/api/runs", json={"target_id": two[0].target, "tool": "fake"}, headers=H | {"Authorization": f"Bearer {secret}"}).json()["id"]
    with Session.begin() as db:
        db.execute(update(Run).where(Run.id == run).values(status="passed", params={"suite": "quality"}, tool="promptfoo", summary={"cases": {"a": {"passed": 5, "total": 5, "ok": True}}}))
    ask = lambda c: c.post("/api/baselines", json={"run_id": run, "note": "good"}, headers=H).status_code  # noqa: E731
    assert ask(maker) == 409 and ask(other) == 201


def test_the_api_of_a_server_asks_the_workers(two, issuer, monkeypatch):
    from pg import notify, report, schedules
    from pg.models import WorkerSeen
    monkeypatch.setattr(settings, "runs_tools", False)
    monkeypatch.setattr(FakeTool, "health", lambda self: pytest.fail("the API of a server must not start a tool"))
    c = person(issuer, "tester", two[0].project)
    start = lambda: c.post("/api/runs", json={"target_id": two[0].target, "tool": "fake"}, headers=H)  # noqa: E731
    with Session.begin() as db:
        db.execute(WorkerSeen.__table__.delete())
    assert start().status_code == 409 and "No worker" in start().json()["detail"]
    told = {"tools": {"fake": {"installed": True, "version": "9", "message": ""}}, "channels": {"jira": True}}
    with Session.begin() as db:
        schedules.seen(db, "w", None, told)
        schedules.seen(db, "w", 5)  # a later sign of life keeps the report
    assert start().status_code == 202
    assert next(t for t in c.get("/api/tools").json() if t["name"] == "fake")["version"] == "9"
    assert c.get("/api/system").json()["channels"] == {"slack": False, "email": False, "jira": True, "github": False, "webhook": False}
    assert c.post(f"/api/findings/{two[0].finding}/ticket", json={"channel": "jira"}, headers=H).status_code == 202
    with Session.begin() as db:
        assert report.channels(db)["jira"] and not notify.channels()["jira"]
        db.execute(WorkerSeen.__table__.delete())


def test_settled_findings_stay_settled_in_sarif(target):
    from pg.models import Finding
    c = TestClient(api.app)
    states = {"Closed fixed": ("Closed", "fixed"), "Retested": ("Retested", ""), "Not an issue": ("Closed", "not an issue"), "Live": ("Confirmed", "")}
    with Session.begin() as db:
        proof = Run(project_id=target.project_id, target_id=target.id, tool="fake", category="security", trigger="CI/CD", status="passed", params={}, summary={}, timeout_s=1, memory_mb=1, max_attempts=1)
        db.add(proof)
        db.flush()
        for name, (status, resolution) in states.items():
            db.add(Finding(project_id=target.project_id, target_id=target.id, key=name.ljust(64, "x"), title=name, category="code", severity="high", severity_reason="", location="a.py:1", refs={},
                           status=status, resolution=resolution, retest_run_id=proof.id if resolution == "fixed" or status == "Retested" else None, owner="o", due_at=text("now()")))
    data = c.get(f"/api/reports/findings.sarif?target_id={target.id}").json()
    kind = {r["message"]["text"]: (r.get("baselineState"), bool(r.get("suppressions"))) for r in data["runs"][0]["results"]}
    assert kind == {"Closed fixed": ("absent", False), "Retested": ("absent", False), "Not an issue": (None, True), "Live": (None, False)}
    r = c.post(f"/api/import/sarif?target_id={target.id}", content=json.dumps(data), headers=H).json()
    assert r["results"] == 1
    with Session() as db:
        assert {f.title: f.status for f in db.scalars(select(Finding).where(Finding.target_id == target.id))} == {k: s for k, (s, _) in states.items()}


def test_an_unfinished_scan_is_not_imported_as_clean(target):
    body = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "invocations": [{"executionSuccessful": False}], "results": []}]}
    r = TestClient(api.app).post(f"/api/import/sarif?target_id={target.id}", json=body, headers=H)
    assert r.status_code == 422 and "did not finish" in r.json()["detail"]
