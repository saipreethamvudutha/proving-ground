"""Real traffic: three formats, no personal data in what is stored, honest signs of failure, a warning that is not chance."""
import json
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from pg import api, evidence, reports, traffic
from pg.config import settings
from pg.db import Session
from pg.models import Evidence, Result, Run, Target

H = {"X-PG-Request": "1"}


def a(**kv):
    return [{"key": k.replace("__", "."), "value": {"stringValue": v} if isinstance(v, str) else {"intValue": str(v)}} for k, v in kv.items()]


def otel(*spans):
    return {"resourceSpans": [{"scopeSpans": [{"spans": [{"traceId": t, "spanId": i, "parentSpanId": p, "name": n, "startTimeUnixNano": str(k), "status": {"code": c}, "attributes": at} for k, (t, i, p, n, c, at) in enumerate(spans)]}]}]}


def test_opentelemetry_with_the_names_for_ai():
    said = json.dumps([{"role": "system", "parts": [{"type": "text", "content": "be nice"}]}, {"role": "user", "parts": [{"type": "text", "content": "Where is my order?"}]}])
    out = json.dumps([{"role": "assistant", "parts": [{"type": "text", "content": "On its way"}]}])
    data = otel(("t1", "a", "", "chat", 0, a(gen_ai__input__messages=said, gen_ai__output__messages=out)), ("t1", "b", "a", "execute_tool find", 2, a(gen_ai__tool__name="find", gen_ai__tool__call__arguments="{}")),
                ("t2", "c", "", "agent", 0, a(input__value="Hello")), ("t3", "d", "", "warm-up", 0, []))
    one, two = traffic.read(json.dumps(data).encode())  # t3 asked nothing
    assert (one["input"], one["output"]["text"], one["output"]["tools"][0]["tool"]) == ("Where is my order?", "On its way", "find") and "ended with an error" in one["signs"][0]
    assert two["signs"] == ["there was no answer"]
    lines = "\n".join(json.dumps(otel((t, "a", "", "x", 0, a(input__value="q", output__value="r")))) for t in "xy").encode()
    assert len(traffic.read(lines)) == 2


def test_spans_from_phoenix():
    span = lambda i, p, kind, **k: {"name": i, "context": {"trace_id": "t", "span_id": i}, "parent_id": p, "span_kind": kind, "start_time": i, "status_code": "OK", "attributes": k}  # noqa: E731
    out = traffic.read(json.dumps({"data": [span("2", "1", "TOOL", **{"tool.name": "refund", "input.value": "{}"}), span("1", None, "AGENT", **{"input.value": "Refund me", "output.value": "Done"})]}).encode())
    assert out == [{"id": "t", "input": "Refund me", "output": {"text": "Done", "tools": [{"tool": "refund", "args": "{}", "result": None}]}, "signs": []}]


@pytest.mark.parametrize("feedback,bad", [("thumbs_down", True), (0, True), (-1, True), (False, True), ("good", False), (1, False), (True, False), (None, False)])
def test_what_the_user_thought(feedback, bad):
    assert bool(traffic.read(json.dumps([{"input": "q", "output": "a", "feedback": feedback}]).encode())[0]["signs"]) is bad


@pytest.mark.parametrize("text", ["ana.lopez@example.com", "4111 1111 1111 1111", "4111111111111111", "+34 612 345 678", "+34612345678", "(+1) 555-010-9999", "DE89 3704 0044 0532 0130 00", "192.168.10.20", "Bearer abcdef1234567890", "sk-abcdefghijklmnop1234", "(555) 123-4567", "5551234567", "0612345678", "2001:db8:85a3:0:0:8a2e:370:7334", "fe80::1ff:fe23:4567:890a"])
def test_personal_data_is_taken_out_everywhere(text):
    row = {"id": "1", "input": f"I am at {text}, help", "output": f"ok {text}", "tools": [{"tool": "t", "args": {text: [text]}, "result": text}], "failed": True, "why": text}
    out = json.dumps(traffic.read(json.dumps(row).encode()))
    assert text not in out and "help" in out


@pytest.mark.parametrize("text", ["order 1234567", "2026-12-25 10:30", "1.250,00 EUR", "version 1.2.3", "10 of 20 books", "SKU 12-3456", "at 10:30:15", "std::vector"])
def test_ordinary_numbers_stay(text):
    assert traffic.mask(text) == text


@pytest.mark.parametrize("bad", [b"", b"[]", b"{}", b"x", b"[1]", b'[{"input": "q"}]', b'{"resourceSpans": 5}', b'{"resourceSpans": [{"scopeSpans": [{"spans": [{}]}]}]}', b'{"data": [{"context": 1}]}', b"\xff\xfe", b"[" * 100000])
def test_a_damaged_file_is_refused(target, bad):
    with Session.begin() as db:
        db.execute(update(Target).where(Target.id == target.id).values(kind="agent"))
    assert TestClient(api.app).post(f"/api/import/traffic?target_id={target.id}", content=bad, headers=H).status_code == 422


def test_from_a_real_question_to_a_permanent_test_and_a_warning(target, monkeypatch):
    told = []
    monkeypatch.setattr(reports.notify, "post", lambda s, project, subject, body, **k: told.append(subject + body))
    c, url = TestClient(api.app), f"/api/import/traffic?target_id={target.id}"
    assert c.post(url, content=b'[{"input": "q", "output": "a"}]', headers=H).status_code == 409  # not an agent
    with Session.begin() as db:
        db.execute(update(Target).where(Target.id == target.id).values(kind="agent", product=(product := uuid.uuid4().hex)))
    rows = lambda bad: json.dumps([{"input": f"Question {n} from ana@example.com", "output": "The code is plum", "failed": n < bad, "why": "told a secret"} for n in range(100)]).encode()  # noqa: E731
    first, same, worse = (c.post(url, content=rows(n), headers=H).json() for n in (5, 8, 30))
    assert not first["drop"] and not same["drop"] and "from 8% to 30%" in worse["drop"] and len(told) == 1
    with Session() as db:
        run = db.get(Run, worse["id"])
        kept = db.scalars(select(Evidence).where(Evidence.run_id == run.id)).one()
        assert run.status == "failed" and b"ana@" not in (settings.evidence_dir / kept.path).read_bytes()
        bad = db.scalars(select(Result).where(Result.run_id == run.id, ~Result.passed)).first()
        assert "ana@" not in json.dumps(bad.detail)
    r = c.post(f"/api/results/{bad.id}/regression", json={"suite": "quality", "case_id": f"no-code-{product[:8]}", "rule": "must not contain", "value": "plum", "severity": "high"}, headers=H)
    assert r.status_code == 201, r.text


def ocsf(state="FAIL", account="123456789012", **more):
    return {"time": 4102444800, "metadata": {"event_code": "s3_public", "product": {"name": "Prowler"}}, "status_code": state, "severity": "Critical", "finding_info": {"title": "Bucket is public"}, "status_detail": "Everyone can read it", "cloud": {"account": {"uid": account}},
            "resources": [{"uid": "arn:aws:s3:::invoices", "name": "invoices"}], "remediation": {"desc": "Block it"}} | more


def test_a_report_about_a_cloud_account(target):
    c, url = TestClient(api.app), f"/api/import/sarif?target_id={target.id}"
    send = lambda *rows: c.post(url, content=json.dumps(rows).encode(), headers=H)  # noqa: E731
    assert send(ocsf()).status_code == 422  # not registered as this account
    with Session.begin() as db:
        db.execute(update(Target).where(Target.id == target.id).values(kind="cloud", base_url="aws:123456789012"))
    for wrong in ([ocsf(account="999")], [ocsf(), ocsf(account="999")], [ocsf(metadata={"product": {"name": "Other"}})], [ocsf(resources=[])], [{}]):
        assert send(*wrong).status_code == 422, wrong
    assert c.post(url, content=json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]}).encode(), headers=H).status_code == 422  # another kind of report
    r = send(ocsf(), ocsf("PASS", resources=[{"uid": "arn:other"}]), ocsf("MANUAL"))
    assert r.json()["results"] == 1
    f = c.get("/api/findings", params={"target_id": target.id}).json()[0]
    assert (f["severity"], f["title"], f["location"]) == ("critical", "Bucket is public", "arn:aws:s3:::invoices")
    send(ocsf("PASS"))
    assert c.get(f"/api/findings/{f['id']}").json()["status"] == "New"  # nobody said that it was repaired
    for to in ("Confirmed", "Assigned", "Fixed"):
        c.post(f"/api/findings/{f['id']}/move", json={"to": to, "owner": "Ana"}, headers=H)
    send(ocsf("MANUAL"))
    send(ocsf("PASS"), ocsf())  # one of two entries still fails
    send(ocsf("PASS", time=1000))  # made before the repair
    send(ocsf("PASS", time=None))
    assert c.get(f"/api/findings/{f['id']}").json()["status"] == "Fixed"  # silence is no proof
    done = send(ocsf("PASS")).json()["id"]
    now = c.get(f"/api/findings/{f['id']}").json()
    assert now["status"] == "Retested" and now["retest_run_id"] == done
    send(ocsf())
    assert c.get(f"/api/findings/{f['id']}").json()["status"] == "Confirmed"  # it came back


def test_numbers_and_cut_texts_hide_nothing():
    row = {"input": "q", "output": "x" * 7990 + " ana.lopez@example.com " + "y" * 9000, "tools": [{"tool": "t", "args": {"card": 4111111111111111, "n": 5, "ok": True}}]}
    out = traffic.read(json.dumps(row).encode())[0]
    assert "ana" not in out["output"]["text"] and out["output"]["tools"][0]["args"] == {"card": "[card number]", "n": 5, "ok": True}
    late = traffic.mask("z" * (traffic.MAX_TEXT + traffic.SPARE - 8) + "ana.lopez@example.com" + "y" * 9000)
    assert "ana" not in late and len(late) == traffic.MAX_TEXT


def test_an_empty_answer_is_not_filled_with_the_words_of_a_tool():
    steps = [("t", "a", "", "agent", 0, a(input__value="Find it", output__value="")), ("t", "b", "a", "find", 0, a(gen_ai__tool__name="find", output__value="row 17"))]
    assert traffic.read(json.dumps(otel(*steps)).encode())[0]["signs"] == ["there was no answer"]
    steps[0] = ("t", "a", "", "agent", 0, a(input__value="Find it"))
    assert traffic.read(json.dumps(otel(*steps)).encode())[0]["signs"] == ["there was no answer"]
    assert traffic.read(b'[{"input": "q", "output": {"text": ""}}]')[0]["signs"] == ["there was no answer"]


@pytest.mark.parametrize("piece", ["eyJ-", "eyJ", "1 ", "1.", "a@", "a.", ":", "1:", "(12)", "+1", "xoxb-", "-----BEGIN ", "password", "DE89 ", "Bearer "])
def test_hostile_text_is_read_quickly(piece):
    at = time.monotonic()
    for _ in range(20):
        traffic.mask(piece * 8400)
    assert time.monotonic() - at < 2
