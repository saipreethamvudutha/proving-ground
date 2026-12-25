"""Signed evidence, the log for another system, and the limits of a run."""
import hashlib
import hmac
import json
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import delete, func, select, text, update

from pg import api, evidence, report, signing, stream
from pg.config import ROOT, Settings, settings
from pg.db import Session
from pg.models import Activity, ActivityUnsent, LogStream, ModelCall, Run
from pg.sandbox import Denied, Rules
from test_gateway import ask, door, model, reason  # noqa: F401
from test_queue import add, get, worker

KEY = "k" * 43


@pytest.fixture
def signed(monkeypatch):
    monkeypatch.setattr(settings, "signing_key", KEY)


@pytest.fixture
def package(signed, target, tmp_path):
    """A real package of a finished run, and the public key."""
    with Session.begin() as db:
        run = Run(project_id=target.project_id, target_id=target.id, tool="fake", category="security", trigger="Dashboard", timeout_s=1, memory_mb=1, max_attempts=1, status="passed", summary={"passed": 1, "total": 1})
        db.add(run)
        db.flush()
        (tmp_path / "raw.txt").write_text("what the tool saw")
        evidence.store(db, run.id, tmp_path / "raw.txt")
    with TestClient(api.app, base_url="http://127.0.0.1:8100") as c:
        zipped, pem = c.get(f"/api/reports/runs/{run.id}.zip"), c.get("/api/reports/signing-key.pem")
        assert c.get("/api/system").json()["signing_key"] == signing.fingerprint()
    assert zipped.status_code == pem.status_code == 200 and b"PRIVATE" not in pem.content and KEY.encode() not in zipped.content
    (tmp_path / "p.zip").write_bytes(zipped.content)
    (tmp_path / "key.pem").write_bytes(pem.content)
    return tmp_path


def check(folder, name="p.zip", key="key.pem"):
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/check_evidence.py"), name, *(["--key", key] if key else [])], cwd=folder, capture_output=True, text=True)
    assert r.returncode in (0, 1, 2) and not r.stderr, r.stderr
    return r.returncode, r.stdout


def rewrite(folder, change):
    """The package after somebody worked on it."""
    with zipfile.ZipFile(folder / "p.zip") as z:
        files = {n: z.read(n) for n in z.namelist()}
    change(files)
    with zipfile.ZipFile(folder / "bad.zip", "w") as z:
        for n, data in files.items():
            z.writestr(n, data)
    return check(folder, "bad.zip")


def resum(files):
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in files.items() if not n.startswith("SHA256SUMS")).encode()


def test_a_real_package_passes_the_checker(package):
    code, said = check(package)
    assert code == 0 and signing.fingerprint() in said and "1 runs, 2 files" in said


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")
def test_openssl_can_check_the_signature_too(package):
    with zipfile.ZipFile(package / "p.zip") as z:
        z.extractall(package / "out")
    r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "key.pem", "-rawin", "-in", "out/SHA256SUMS", "-sigfile", "out/SHA256SUMS.sig"], cwd=package, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def raw(files):
    return next(n for n in files if n.endswith("raw.txt"))


@pytest.mark.parametrize("change,why", [
    (lambda f: f.update({raw(f): b"nicer"}), "changed"),
    (lambda f: (f.update({raw(f): b"nicer"}), resum(f)), "signature does not belong"),
    (lambda f: f.pop(raw(f)), "missing"),
    (lambda f: f.update({"runs/extra.txt": b"x"}), "not in the list"),
    (lambda f: f.update({"manifest.json": f["manifest.json"].replace(b'"passed"', b'"failed"', 1)}), "changed"),
    (lambda f: f.update({"SHA256SUMS.sig": bytes(64)}), "signature does not belong"),
    (lambda f: f.update({"manifest.json": b"[" * 100_000}), "WRONG"),
    (lambda f: f.pop("SHA256SUMS"), "not an evidence package"),
])
def test_a_changed_package_is_noticed(package, change, why):
    code, said = rewrite(package, change)
    assert code == 1 and why in said and "OK:" not in said


def test_without_proof_the_checker_does_not_say_ok(package):
    assert check(package, key=None)[0] == 2
    code, said = rewrite(package, lambda f: f.pop("SHA256SUMS.sig"))
    assert code == 2 and "NOT PROVEN" in said
    (package / "odd.zip").write_bytes(b"no zip")
    assert check(package, "odd.zip")[0] == 1


def test_a_package_of_another_platform_does_not_pass(package, monkeypatch):
    monkeypatch.setattr(settings, "signing_key", "x" * 43)
    (package / "other.pem").write_bytes(signing.public_pem())
    assert check(package, key="other.pem")[0] == 1


def test_no_key_means_no_signature_and_a_short_one_is_refused():
    assert signing.sign(b"x") is None and signing.fingerprint() is None
    with TestClient(api.app, base_url="http://127.0.0.1:8100") as c:
        assert c.get("/api/reports/signing-key.pem").status_code == 404
    for wrong in ({"signing_key": "short-secret"}, {"log_header": "X: a\r\nHost: evil"}, {"log_header": "no value"}):
        with pytest.raises(ValidationError) as e:
            Settings(database_url="x", **wrong)
        assert "short-secret" not in str(e.value) and "evil" not in str(e.value)


@pytest.fixture
def siem(monkeypatch):
    say = SimpleNamespace(got=[], code=200)

    class Siem(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            say.got.append((dict(self.headers), body))
            self.send_response(say.code)
            self.end_headers()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Siem)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(settings, "log_url", f"http://127.0.0.1:{server.server_port}/in")
    monkeypatch.setattr(settings, "log_secret", "shared")
    monkeypatch.setattr(settings, "log_header", "Authorization: Splunk abc")
    with Session.begin() as db:
        db.execute(delete(ActivityUnsent))
        db.execute(update(LogStream).values(tries=0, error="", failing_since=None, next_at=func.now()))
    yield say
    server.shutdown()


def note(action, db=None, **detail):
    if db is not None:
        return db.add(Activity(actor="ana", action=action, detail=detail))
    with Session.begin() as db:
        db.add(Activity(actor="ana", action=action, detail=detail))


def rows(say):
    return [json.loads(line) for _, body in say.got for line in body.splitlines()]


def drain():
    while stream.tick():
        pass


def now():
    with Session.begin() as db:
        db.execute(update(LogStream).values(next_at=func.now()))


def test_every_entry_arrives_once_signed_and_with_the_header(siem):
    for n in range(3):
        note("x.y", n=n, odd="line\nbreak ünï")
    drain()
    assert [r["detail"]["n"] for r in rows(siem)] == [0, 1, 2] and rows(siem)[0]["detail"]["odd"] == "line\nbreak ünï" and {"id", "at", "platform", "project"} <= set(rows(siem)[0])
    head, body = siem.got[0]
    assert head["Authorization"] == "Splunk abc" and head["X-Pg-Signature" if "X-Pg-Signature" in head else "X-PG-Signature"] == "sha256=" + hmac.new(b"shared", f"{head['X-PG-Time']}.".encode() + body, hashlib.sha256).hexdigest()
    drain()
    assert len(rows(siem)) == 3
    with Session() as db:
        s = report.log_stream(db)
    assert s["waiting"] == 0 and s["sent_at"] and not s["error"]


@pytest.mark.parametrize("code", [500, 401, 413, 302])
def test_nothing_is_lost_while_the_other_system_is_away(siem, code):
    siem.code = code
    note("a"), note("b")
    drain()
    assert len(siem.got) == 1 and not stream.tick()  # it waits before the next try
    with Session.begin() as db:
        s = report.log_stream(db)
        assert s["waiting"] == 2 and s["error"] and "Splunk" not in s["error"]
        db.execute(update(LogStream).values(failing_since=func.now() - timedelta(hours=1)))
        assert any("activity log" in p for p in report.problems(db))
    siem.code, siem.got = 200, []
    now()
    drain()
    assert [r["action"] for r in rows(siem)] == ["a", "b"]
    with Session() as db:
        assert not any("activity log" in p for p in report.problems(db))


def test_an_entry_that_is_saved_late_is_not_skipped(siem):
    with Session() as slow:
        note("first", slow)
        slow.flush()  # it has its number, but nobody else can see it yet
        note("second")
        drain()
        slow.commit()
    drain()
    assert [r["action"] for r in rows(siem)] == ["second", "first"]


def test_a_large_log_is_sent_in_parts_and_two_workers_do_not_send_at_once(siem, monkeypatch):
    monkeypatch.setattr(stream, "MAX_BYTES", 5000)
    with Session.begin() as db:
        db.add_all(Activity(actor="x", action="big", detail={"t": "x" * 1000}) for _ in range(20))
    drain()
    assert len(siem.got) == 5 and max(len(b) for _, b in siem.got) < 5100 and len({r["id"] for r in rows(siem)}) == 20
    note("last")
    before, turns = len(siem.got), []
    pool = [threading.Thread(target=lambda: turns.append(stream.tick())) for _ in range(5)]
    [t.start() for t in pool], [t.join() for t in pool]
    assert len(siem.got) == before + 1


def test_the_stream_is_off_without_settings_and_the_worker_has_the_rights(siem, monkeypatch):
    note("a")
    with Session.begin() as db:
        db.execute(text("SET LOCAL ROLE proving_ground_worker"))
        db.add(Activity(actor="x", action="by.worker"))  # the trigger may write where the worker may not
        db.flush()
        assert db.scalar(select(func.count()).select_from(ActivityUnsent)) == 2
        db.execute(delete(ActivityUnsent))
        db.execute(update(LogStream).values(tries=0))
    monkeypatch.setattr(settings, "log_secret", "")
    monkeypatch.setattr(settings, "log_header", "")
    note("b")
    assert not stream.tick() and not siem.got
    with Session() as db:
        assert report.log_stream(db) is None


def running(target):
    with Session.begin() as db:
        r = Run(project_id=target.project_id, target_id=target.id, tool="deepeval", category="eval", trigger="Dashboard", status="running", timeout_s=1, memory_mb=1, max_attempts=1,
                model_key_hash=hashlib.sha256(b"key").hexdigest())
        db.add(r)
    return r


@pytest.mark.parametrize("limit,value,words", [("run_max_steps", 3, "3 model calls"), ("run_max_tokens", 40, "40 tokens")])
def test_the_gateway_ends_a_run_that_takes_too_many_steps(door, model, target, monkeypatch, limit, value, words):  # noqa: F811
    monkeypatch.setattr(settings, limit, value)
    run = running(target)
    assert [ask(door, "judge", run.id, "key").status_code for _ in range(3)] == [200] * 3
    r = ask(door, "judge", run.id, "key")
    assert r.status_code == 403 and words in reason(r) and len(model.seen) == 3
    assert ask(door).status_code == 200  # the practice agent belongs to no run


def test_a_run_over_its_limit_is_an_error_even_when_the_tool_was_happy(target):
    run_id = add(target, "ok")
    with Session.begin() as db:
        db.add(ModelCall(source="judge", run_id=run_id, project_id=target.project_id, model="m", status=403, reason="run limit: 3 model calls", tries=0, waited_ms=0, delay_ms=0))
    assert worker().run_once() == run_id
    run = get(run_id)
    assert run.status == "error" and run.error == "limit of 3 model calls in one run reached"


def test_a_running_tool_is_ended_at_its_limit(target):
    run_id = add(target, "hang")
    began = time.monotonic()
    threading.Timer(1.5, lambda: over(run_id, target)).start()
    worker().run_once()
    assert get(run_id).error == "limit of 9 tokens in one run reached" and time.monotonic() - began < 10


def over(run_id, target):
    with Session.begin() as db:
        db.add(ModelCall(source="judge", run_id=run_id, project_id=target.project_id, model="m", status=403, reason="run limit: 9 tokens", tries=0, waited_ms=0, delay_ms=0))


def test_the_sandbox_remembers_that_the_requests_are_used_up():
    r = Rules({"target": "http://x"}, 1000, 1)
    r.turn("target")
    assert not r.spent
    with pytest.raises(Denied):
        r.turn("target")
    assert r.spent


def test_a_new_file_of_settings_gets_a_signing_key(tmp_path):
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/init_env.py", tmp_path / "scripts")
    subprocess.run([sys.executable, str(tmp_path / "scripts/init_env.py")], check=True, capture_output=True)
    made = dict(line.split("=", 1) for line in (tmp_path / ".env").read_text().splitlines())
    assert len(made["PG_SIGNING_KEY"]) >= 43
