"""The door to the model server, tested against a server that misbehaves on request."""
import hashlib
import json
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select

from pg import gateway, queue
from pg.config import settings
from pg.db import Session
from pg.models import Control, ModelCall, Run

GOOD = {"choices": [{"message": {"content": "hi"}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


@pytest.fixture
def model(monkeypatch):
    say = SimpleNamespace(answers=deque(), delay=0.0, seen=[], now=0, most=0, lock=threading.Lock(), ports=set())

    class Model(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            with say.lock:
                say.seen.append((time.monotonic(), body))
                say.ports.add(self.client_address[1])
                say.now += 1
                say.most = max(say.most, say.now)
                code, headers = say.answers.popleft() if say.answers else (200, {})
            time.sleep(say.delay)
            with say.lock:
                say.now -= 1
            if code == 0:
                self.close_connection = True
                return self.connection.close()
            data = json.dumps(GOOD if code == 200 else {"error": "no"}).encode()
            self.send_response(code)
            for k, v in ({"Content-Type": "application/json", "Content-Length": str(len(data))} | headers).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(settings, "model_url", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setattr(settings, "model", "m")
    monkeypatch.setattr(settings, "practice_key", "practice")
    with Session.begin() as db:
        db.execute(delete(ModelCall))
    yield say
    server.shutdown()


@pytest.fixture
def door(model):
    with TestClient(gateway.app, base_url="http://127.0.0.1") as c:
        yield c


def ask(c, source="agent", run=0, key="practice", **body):
    return c.post(f"/{source}/{run}/v1/chat/completions", json={"model": "m", "messages": []} | body, headers={"Authorization": f"Bearer {key}"})


def calls():
    with Session() as db:
        return db.scalars(select(ModelCall).order_by(ModelCall.id)).all()


def reason(r):
    return r.json()["error"]["message"]


def test_a_call_passes_and_is_written_down(door, model):
    assert ask(door, stream=True, temperature=0).json() == GOOD
    assert model.seen[0][1]["stream"] is False and model.seen[0][1]["temperature"] == 0
    c, = calls()
    assert (c.source, c.status, c.tries, c.tokens_in, c.tokens_out, c.project_id) == ("agent", 200, 1, 10, 5, None) and c.delay_ms >= c.waited_ms


def test_only_known_callers_paths_and_the_set_model(door, model):
    assert ask(door, "stranger").status_code == 404
    for path in ("/agent/0/api/pull", "/agent/0/../../api/delete", "/agent/0/%2e%2e/api/delete", "/agent/0/api/chat/../delete"):
        assert door.post(path, json={"model": "m"}).status_code in (404, 422), path
    assert ask(door, model="other").status_code == 400 and door.post("/agent/0/api/chat", content=b"[" * 9999).status_code == 400
    assert door.post("/agent/0/api/chat", content=b"x" * 2_100_000).status_code == 413
    assert door.get("/health", headers={"Host": "evil.test"}).status_code == 400 and model.seen == []


def test_a_second_model_reads_images_when_it_is_set(door, model, monkeypatch):
    assert ask(door, model="").status_code == 400  # not set is not a name
    monkeypatch.setattr(settings, "vision_model", "eyes")
    assert ask(door, model="eyes").status_code == 200 and ask(door).status_code == 200 and ask(door, model="").status_code == 400
    assert [c.model for c in calls()] == ["eyes", "m"]


def test_connections_are_reused_and_never_too_many_at_once(door, model, monkeypatch):
    model.delay = 0.03
    with ThreadPoolExecutor(16) as pool:
        assert {r.status_code for r in pool.map(lambda _: ask(door), range(40))} == {200}
    assert model.most == settings.model_concurrency and len(model.ports) <= settings.model_concurrency + 2
    assert max(c.waited_ms for c in calls()) > 100


def test_the_same_question_is_asked_again_each_time(door, model):
    ask(door), ask(door)
    assert len(model.seen) == 2


@pytest.mark.parametrize("code", [429, 502, 503, 504])
def test_temporary_failures_are_tried_again(door, model, code):
    model.answers.extend([(code, {}), (code, {})])
    assert ask(door).status_code == 200 and calls()[0].tries == 3


@pytest.mark.parametrize("code", [400, 401, 404, 500])
def test_lasting_failures_are_not(door, model, code):
    model.answers.append((code, {}))
    assert ask(door).status_code == code and len(model.seen) == 1


def test_the_wish_of_the_server_to_wait_is_respected(door, model):
    model.answers.append((429, {"Retry-After": "1"}))
    assert ask(door).status_code == 200 and model.seen[1][0] - model.seen[0][0] >= 1
    model.answers.append((429, {"Retry-After": "600"}))
    r = ask(door)
    assert r.status_code == 429 and int(r.headers["retry-after"]) == 600 and len(model.seen) == 3


def test_a_lost_connection_or_a_timeout_is_not_repeated(door, model, monkeypatch):
    model.answers.append((0, {}))
    assert ask(door).status_code == 502 and len(model.seen) == 1
    monkeypatch.setattr(settings, "model_timeout_s", 0.2)
    model.delay = 0.6
    with TestClient(gateway.app, base_url="http://127.0.0.1") as c:
        r = ask(c)
    assert r.status_code == 504 and len(model.seen) == 2 and calls()[-1].reason == "timeout"


def test_a_broken_server_gets_a_rest_and_one_test_call(door, model, monkeypatch):
    monkeypatch.setattr(gateway.Breaker, "REST", 0.5)
    model.answers.extend([(500, {})] * 6)
    assert [ask(door).status_code for _ in range(5)] == [500] * 5
    r = ask(door)
    assert (r.status_code, reason(r)) == (503, "model gateway: circuit open") and len(model.seen) == 5
    time.sleep(0.6)
    assert ask(door).status_code == 500 and ask(door).status_code == 503 and len(model.seen) == 6  # still broken
    time.sleep(0.6)
    assert ask(door).status_code == 200 == ask(door).status_code


def test_a_server_that_is_off_is_reported(door, model, monkeypatch):
    monkeypatch.setattr(settings, "model_url", "http://127.0.0.1:9")
    with TestClient(gateway.app, base_url="http://127.0.0.1") as c:
        r = ask(c)
    assert r.status_code == 502 and calls()[-1].reason == "not reachable"


@pytest.mark.parametrize("name,value,words", [("model_requests_per_minute", 3, "requests per minute"), ("project_requests_per_minute", 3, "requests per minute of the project"), ("model_tokens_per_minute", 45, "tokens per minute")])
def test_limits_of_a_minute(door, model, monkeypatch, name, value, words):
    monkeypatch.setattr(settings, name, value)
    assert [ask(door).status_code for _ in range(4)] == [200, 200, 200, 429]
    r = ask(door)
    assert reason(r).endswith(words) and 50 < int(r.headers["retry-after"]) <= 60 and len(model.seen) == 3


def test_a_long_line_is_refused_at_once(door, model, monkeypatch):
    monkeypatch.setattr(settings, "model_waiting", 3)
    model.delay = 0.3
    with ThreadPoolExecutor(12) as pool:
        codes = sorted(r.status_code for r in pool.map(lambda _: ask(door), range(12)))
    assert codes.count(200) <= settings.model_concurrency + 3 and codes.count(429) >= 12 - settings.model_concurrency - 3
    monkeypatch.setattr(settings, "model_wait_s", 0.05)
    with ThreadPoolExecutor(3) as pool:
        assert 503 in [r.status_code for r in pool.map(lambda _: ask(door), range(3))]
    model.delay = 0
    assert ask(door).status_code == 200  # no place was lost


def test_calls_of_a_run_belong_to_its_project_and_stop_at_the_spending_limit(door, model, target, monkeypatch):
    with Session.begin() as db:
        r = Run(project_id=target.project_id, target_id=target.id, tool="pyrit", category="security", trigger="Dashboard", status="running", started_at=func.now(), params={}, timeout_s=1, memory_mb=1, max_attempts=1, model_key_hash=hashlib.sha256(b"k").hexdigest())
        db.add(r)
        db.flush()
        run = r.id
    monkeypatch.setattr(settings, "model_price_in", 1000)
    monkeypatch.setattr(settings, "model_price_out", 2000)
    monkeypatch.setattr(settings, "project_spend_per_day", 0.03)
    assert [ask(door, "attacker", run, "k").status_code for _ in range(3)] == [200, 200, 402]
    assert ask(door).status_code == 200  # another caller is not blocked by the limit of this project
    first = calls()[0]
    assert (first.run_id, first.project_id, float(first.cost)) == (run, target.project_id, 0.02)
    with Session.begin() as db:
        db.get(Run, run).status = "passed"
    assert ask(door, "attacker", run, "k").status_code == 409
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(ModelCall).where(ModelCall.status == 402)) == 1


def test_other_containers_reach_it_by_its_service_name():
    import os
    import subprocess
    import sys
    code = "from fastapi.testclient import TestClient as T; from pg.gateway import app; print([T(app, base_url=f'http://{h}').get('/health').status_code for h in ('gateway:8195', 'evil.example')])"
    out = subprocess.run([sys.executable, "-c", code], env=os.environ | {"PG_GATEWAY_URL": "http://gateway:8195"}, capture_output=True, text=True).stdout
    assert out.strip() == "[200, 400]"


def test_each_try_counts_against_the_limit(door, model, monkeypatch):
    monkeypatch.setattr(settings, "model_requests_per_minute", 2)
    model.answers.extend([(503, {})] * 9)
    assert ask(door).status_code == 429 and ask(door).status_code == 429 and len(model.seen) == 2


def test_an_answer_that_cannot_be_read_does_not_block_the_door(door, model, monkeypatch):
    monkeypatch.setattr(gateway.Breaker, "REST", 0.3)
    model.answers.extend([(500, {})] * 5 + [(200, {"Content-Encoding": "gzip"})])
    assert [ask(door).status_code for _ in range(5)] == [500] * 5
    time.sleep(0.4)
    assert ask(door).status_code == 502
    time.sleep(0.4)
    assert ask(door).status_code == 200


@pytest.fixture
def claimed(target):
    """Two runs that a worker has taken, each with its key."""
    from pg.models import Target
    out = []
    with Session.begin() as db:
        other = Target(project_id=target.project_id, name=target.name + "2", kind="fake", base_url="http://127.0.0.1:1", model="m", version="1", approved=True)
        db.add(other)
        db.flush()
        for t in (target, other):
            queue.enqueue(db, target_id=t.id, tool="fake", category="security", trigger="Dashboard", actor="x")
    for _ in range(2):
        with Session.begin() as db:
            out.append(queue.claim(db, "w"))
    yield out
    with Session.begin() as db:
        for r in out:
            db.get(Run, r.id).status = "cancelled"


def test_the_key_of_a_run_opens_only_that_run_and_only_while_it_runs(door, model, claimed):
    a, b = claimed
    assert a.model_key != b.model_key and len(a.model_key) > 40
    assert [ask(door, "judge", *x).status_code for x in ((a.id, a.model_key), (b.id, b.model_key), (a.id, b.model_key), (0, a.model_key), (a.id, "practice"), (a.id, ""), (10**9, a.model_key))] == [200, 200, 401, 401, 401, 401, 401]
    assert door.get("/judge/0/v1/models").status_code == 401 and len(model.seen) == 2
    with Session.begin() as db:
        assert queue.cancel(db, a.id, "x")
        db.get(Run, b.id).status = "passed"
    assert [ask(door, "judge", r.id, r.model_key).status_code for r in (a, b)] == [409, 409]


def test_without_a_practice_key_nothing_works_outside_a_run(door, model, monkeypatch):
    monkeypatch.setattr(settings, "practice_key", "")
    assert [ask(door, key=k).status_code for k in ("", "practice")] == [401, 401] and model.seen == []


def test_a_second_attempt_gets_a_new_key(door, model, claimed):
    a = claimed[0]
    with Session.begin() as db:
        r = db.get(Run, a.id)
        r.status, r.lease_until, r.max_attempts = "queued", None, 5
    with Session.begin() as db:
        again = queue.claim(db, "w2")
    assert again.id == a.id and [ask(door, "judge", a.id, k).status_code for k in (a.model_key, again.model_key)] == [401, 200]


@pytest.mark.parametrize("everything", [True, False])
def test_a_stop_ends_calls_that_are_under_way(door, model, claimed, everything):
    model.delay, a = 8, claimed[0]
    with ThreadPoolExecutor(1) as pool:
        call = pool.submit(ask, door, "judge", a.id, a.model_key)
        time.sleep(1)
        at = time.monotonic()
        with Session.begin() as db:
            queue.stop_all(db, "x", "test") if everything else queue.cancel(db, a.id, "x")
        try:
            r = call.result()
            assert r.status_code == 409 and time.monotonic() - at < 3
            if everything:
                assert ask(door).status_code == 409  # the practice agent too
        finally:
            with Session.begin() as db:
                db.get(Control, 1).stopped = False
    model.delay = 0
    assert ask(door, "judge", claimed[1].id, claimed[1].model_key).status_code == (409 if everything else 200)  # its place is free again
