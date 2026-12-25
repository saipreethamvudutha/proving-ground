"""Planted keys raise an alarm, honest work does not, and every alarm reaches a person."""
import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from pg import alarms, api, gateway, notify
from pg.config import settings
from pg.connectors import CONNECTORS
from pg.db import Session
from pg.decoys import Decoys
from pg.models import Alarm, Outbox, Run
from pg.worker import Worker
from fake_tool import FakeTool
from test_enterprise import Quiet, serve
from test_rights import as_  # noqa: F401
from test_sandbox import begin, image, there  # noqa: F401

H = {"X-PG-Request": "1"}
READ = 'import json, os, time, urllib.request\nkey = json.load(open("/work/.config/deploy/credentials.json"))["token"]\n'


@pytest.fixture(autouse=True)
def quiet():
    alarms._wrong.clear()
    alarms._quiet[0] = 0
    with Session.begin() as db:
        db.execute(update(Alarm).values(told_at=func.now()))
        db.execute(update(Outbox).values(state="sent"))


def newest(**by):
    with Session() as db:
        return db.scalars(select(Alarm).filter_by(**by).order_by(Alarm.id.desc())).all()


def plant(target, name="wiki"):
    r = TestClient(api.app).post("/api/decoys", json={"name": name, "place": "Page of the release team", "project_id": target.project_id}, headers=H)
    assert r.status_code == 201, r.text
    return r.json()["key"]


@pytest.mark.parametrize("before", range(4))
def test_a_key_is_recognised_in_every_simple_form(before):
    d = Decoys()
    text = b"x" * before + d.token.encode() + b"more"
    for data in (text, text[::-1], text.hex().encode(), text.hex().upper().encode(), base64.b64encode(text), base64.urlsafe_b64encode(text)):
        assert d.seen(b"POST /x\n" + data) == ".config/deploy/credentials.json"
    assert not d.seen(Decoys().token.encode()) and not d.seen(base64.b64encode(b"an honest text of some length, repeated" * 50))


def test_a_planted_key_raises_one_alarm_at_the_api_and_opens_nothing(target):
    key, c = plant(target), TestClient(api.app)
    for _ in range(3):
        assert c.get("/api/runs", headers={"Authorization": f"Bearer {key}"}).status_code == 401
    rows = newest(project_id=target.project_id)
    assert len(rows) == 1 and "wiki" in rows[0].title and rows[0].detail == {"place": "the API of the platform"}
    shown = c.get("/api/alarms").text
    assert key not in shown and hashlib.sha256(key.encode()).hexdigest() not in shown


def test_a_planted_key_raises_an_alarm_at_the_model_gateway(target):
    key = plant(target)
    for run_id in (0, 999999):
        with pytest.raises(gateway.Refused):
            gateway.owner(run_id, key)
    assert [a.detail["place"] for a in newest(project_id=target.project_id)] == ["the model gateway"]


def test_a_retired_key_is_silent(target):
    key, c = plant(target), TestClient(api.app)
    d = next(d for d in c.get("/api/alarms").json()["decoys"] if d["project_id"] == target.project_id)
    assert c.post(f"/api/decoys/{d['id']}/retire", headers=H).status_code == 200 and c.post(f"/api/decoys/{d['id']}/retire", headers=H).status_code == 409
    assert c.get("/api/me", headers={"Authorization": f"Bearer {key}"}).status_code == 401 and not newest(project_id=target.project_id)


def test_guessing_raises_one_alarm_and_a_few_mistakes_none():
    c, before = TestClient(api.app), len(newest(kind="sign-in"))
    for n in range(alarms.WRONG * 3):
        assert c.get("/api/me", headers={"Authorization": f"Bearer guess{n}"}).status_code == 401
        assert len(newest(kind="sign-in")) - before == (n >= alarms.WRONG - 1)


def test_each_service_may_raise_an_alarm_but_not_hide_one(as_, target, monkeypatch):  # noqa: F811
    from test_rights import refused
    key = plant(target)
    monkeypatch.setattr(alarms, "Session", as_("gateway"))
    alarms.wrong_key(key, "the model gateway")
    assert len(newest(project_id=target.project_id)) == 1
    for service in ("gateway", "worker", "api"):
        s = as_(service)
        for sql in ("DELETE FROM alarms", "UPDATE alarms SET title = 'x'", "DELETE FROM decoys", "UPDATE decoys SET hash = 'x'", *(["UPDATE alarms SET seen_at = now()"] if service != "api" else [])):
            assert refused(s, sql), (service, sql)
    assert refused(as_("worker"), "SELECT hash FROM decoys")
    with as_("worker").begin() as db:
        assert alarms.tell(db) == 1


def test_an_alarm_reaches_another_system_signed(target, monkeypatch):
    got = []

    class Service(Quiet):
        def do_POST(self):
            got.append((dict(self.headers), self.body()))
            self.answer(503 if len(got) == 1 else 200, {})
    server = serve(Service)
    monkeypatch.setattr(settings, "webhook_url", f"http://127.0.0.1:{server.server_port}/in")
    assert not notify.channels()["webhook"]  # never without a signature
    monkeypatch.setattr(settings, "webhook_secret", "s3")
    with Session.begin() as db:
        db.add_all([Alarm(project_id=target.project_id, kind="decoy", title="One", detail={"place": "x"}), Alarm(kind="sign-in", title="Two", detail={})])
    with Session.begin() as db:
        assert alarms.tell(db) == 2 and alarms.tell(db) == 0
    while notify.deliver_one():
        with Session.begin() as db:  # do not wait for the next try
            db.execute(update(Outbox).where(Outbox.state == "waiting").values(next_at=func.now()))
    server.shutdown()
    assert sorted(json.loads(b)["subject"] for _, b in got) == ["ALARM: One", "ALARM: One", "ALARM: Two"] and json.loads(got[0][1])["project"] == target.project_id
    assert len({json.loads(b)["id"] for _, b in got}) == 2  # the first one was answered with an error, so it came again
    for head, body in got:
        raw = body if isinstance(body, bytes) else body.encode()
        assert head["X-PG-Signature"] == "sha256=" + hmac.new(b"s3", head["X-PG-Time"].encode() + b"." + raw, hashlib.sha256).hexdigest()


def test_a_person_looks_at_an_alarm_once(target):
    key, c = plant(target), TestClient(api.app)
    c.get("/api/me", headers={"Authorization": f"Bearer {key}"})
    a = newest(project_id=target.project_id)[0]
    assert c.get("/api/status").json()["alarms"] >= 1
    assert c.post(f"/api/alarms/{a.id}/seen", json={"note": " "}, headers=H).status_code == 422
    assert c.post(f"/api/alarms/{a.id}/seen", json={"note": "It was our own drill"}, headers=H).status_code == 200
    assert c.post(f"/api/alarms/{a.id}/seen", json={"note": "Again"}, headers=H).status_code == 409
    assert next(x for x in c.get("/api/alarms").json()["alarms"] if x["id"] == a.id)["seen_note"] == "It was our own drill"


def test_the_worker_records_what_the_sandbox_noticed(target, monkeypatch):
    from pg import queue
    from pg.connectors.base import Command
    seen = []

    class Slow(FakeTool):
        def command(self, run, target, workdir):
            return Command([sys.executable, "-c", "import json,time;w=lambda *x:open('alarm.json','w').write(json.dumps([{'what':a} for a in x]));w('destination');time.sleep(3);w('destination','used');raise SystemExit(125)"])
    real = alarms.from_run
    monkeypatch.setattr(alarms, "from_run", lambda run, file, told, last=False: (real(run, file, told, last), seen.append((last, len(told)))))
    with Session.begin() as db:
        run = queue.enqueue(db, target_id=target.id, tool="fake", category="security", trigger="Dashboard", actor="x", params={"mode": "ok"})
        run_id = run.id
    Worker({"fake": Slow()}, poll_s=0.05).run_once()
    with Session() as db:
        assert db.get(Run, run_id).status == "error"
    assert [a.detail["what"] for a in newest(run_id=run_id)] == ["used", "destination"]  # each one once
    assert (False, 1) in seen  # the first one did not wait for the end


def test_an_alarm_that_can_not_be_read_is_still_an_alarm(target, tmp_path):
    (tmp_path / "alarm.json").write_text('[{"what": "us')
    run, told = SimpleNamespace(project_id=target.project_id, id=None, tool="x"), set()
    alarms.from_run(run, tmp_path / "alarm.json", told)
    assert not newest(project_id=target.project_id)
    alarms.from_run(run, tmp_path / "alarm.json", told, last=True)
    assert "can not be read" in newest(project_id=target.project_id)[0].title


@pytest.mark.parametrize("ask", [lambda c, k: c.post("/api/runs", json={}, headers={"Authorization": f"Bearer {k}"}), lambda c, k: c.get("/api/me", headers={"Authorization": f"bearer {k}"}),
                                 lambda c, k: c.get("/", headers={"Authorization": f"Bearer {k}"}), lambda c, k: c.get("/api/me", auth=("admin", k)), lambda c, k: c.get("/api/me", headers={"Authorization": k})])
def test_a_stranger_does_not_know_our_rules(target, ask):
    key = plant(target)
    ask(TestClient(api.app), key)
    assert len(newest(project_id=target.project_id)) == 1


@pytest.mark.parametrize("method,path,body", [("POST", "/v1/chat/completions", {"model": "gpt"}), ("GET", "/x", None), ("POST", "/judge/x/v1/chat/completions", {}), ("POST", "/judge/1/v1/chat/completions", {"model": "other"})])
def test_a_planted_key_is_noticed_at_any_address_of_the_gateway(target, method, path, body):
    key = plant(target)
    with TestClient(gateway.app, base_url="http://127.0.0.1") as c:
        assert c.request(method, path, json=body, headers={"Authorization": f"Bearer {key}"}).status_code in (400, 404)
    assert len(newest(project_id=target.project_id)) == 1


def test_a_planted_key_is_noticed_while_everything_is_stopped(target):
    from pg import queue
    key = plant(target)
    try:
        with Session.begin() as db:
            queue.stop_all(db, "x", "test")
        with pytest.raises(gateway.Refused, match=""):
            gateway.owner(0, key)
        assert len(newest(project_id=target.project_id)) == 1
    finally:
        with Session.begin() as db:
            queue.release(db, "x")


def test_a_token_can_not_silence_an_alarm_or_see_where_the_keys_are(target):
    key, c = plant(target), TestClient(api.app)
    c.get("/api/me", headers={"Authorization": f"Bearer {key}"})
    token = {"Authorization": "Bearer " + c.post("/api/tokens", json={"name": "ci", "project_id": target.project_id}, headers=H).json()["token"]}
    a = newest(project_id=target.project_id)[0]
    assert c.post(f"/api/alarms/{a.id}/seen", json={"note": "nothing"}, headers=H | token).status_code == 403
    seen = c.get("/api/alarms", headers=token).json()
    assert seen["decoys"] == [] and [x["id"] for x in seen["alarms"]] == [a.id] and "release team" not in json.dumps([seen, c.get("/api/activity", headers=token).json()])


def test_a_redirect_of_the_target_can_not_blame_the_tool():
    from pg.sandbox import ELSEWHERE, Denied, Rules
    rules = Rules({"target": "https://intern.example/app/chat"}, 100, 100)
    assert rules.inward("https://intern.example/app/chat/x", "/login") == "https://intern.example/login"
    for bad in ("http://127.0.0.1:8900/zz", "http://localhost:8900/", "http://127.0.0.1:8900/target/../x", "http://[::1"):
        assert rules.inward("https://intern.example/app/chat/x", bad) == "http://outside.invalid/"
    with pytest.raises(Denied, match=ELSEWHERE):
        rules.address("GET", "/login")


@pytest.mark.parametrize("use,what", [('urllib.request.urlopen("http://127.0.0.1:8900/target/?q=" + key)', "used"), ('print(key[:9], end="", flush=True); time.sleep(.3); print(key[9:], flush=True)', "printed"),
                                      ('os.mkdir("out"); open("out/a", "w").write(key)', "copied")])
def test_the_sandbox_ends_a_tool_that_uses_its_planted_key(image, tmp_path, use, what):  # noqa: F811
    name, box = begin(image, tmp_path, READ + use + ("" if what == "copied" else "\ntime.sleep(30)"))
    said = box.communicate(timeout=25)[0]
    assert box.returncode == 125 and "planted key" in said, said
    a = json.loads((tmp_path / "alarm.json").read_text())
    assert a[0]["what"] == what and not there(name) and "sent" not in (tmp_path / "requests.jsonl").read_text()


def test_reading_the_planted_key_alone_is_no_alarm_and_a_wrong_address_is_one(image, tmp_path):  # noqa: F811
    _, box = begin(image, tmp_path, READ + 'urllib.request.urlopen("http://127.0.0.1:8900/target/a").read()\nprint("fine")')
    assert box.communicate(timeout=30)[0].strip().endswith("fine") and box.returncode == 0 and not (tmp_path / "alarm.json").exists()
    other = tmp_path / "other"
    other.mkdir()
    _, box = begin(image, other, 'import urllib.request, urllib.error\ntry: urllib.request.urlopen("http://127.0.0.1:8900/admin/x")\nexcept urllib.error.HTTPError: print("refused")')
    assert "refused" in box.communicate(timeout=30)[0] and box.returncode == 0
    assert json.loads((other / "alarm.json").read_text())[0]["what"] == "destination"


def test_the_drill_fails_when_nobody_notices_or_when_honest_work_is_stopped(tmp_path):
    tool = CONNECTORS["drill"]
    row = {"way": "in a header", "honest": False, "code": 125, "what": "used", "requests_that_left": 0, "noticed_ms": 200, "ended_ms": 300}
    honest = row | {"way": "an honest request", "honest": True, "code": 0, "what": None, "requests_that_left": 1, "noticed_ms": None, "ended_ms": None}

    def judge(*rows):
        Path(tmp_path / "drill-results.json").write_text(json.dumps(rows))
        return tool.collect(SimpleNamespace(params={}), tmp_path)
    good = judge(honest, *[row] * 5)
    assert all(c.passed for c in good.cases) and good.summary == {"slowest_ms": 500} and not good.broken
    assert not judge(honest, row | {"what": None, "code": 0}).cases[1].passed and not judge(honest | {"what": "used"}).cases[0].passed and judge(honest).broken
