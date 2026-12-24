from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from fake_tool import FakeTool
from pg import api, findings, queue
from pg.db import Session
from pg.models import Finding, Run
from pg.worker import Worker

H = {"X-PG-Request": "1"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    return TestClient(api.app)


def scan(target, mode, tool="fake", **params):
    with Session.begin() as db:
        run = queue.enqueue(db, target_id=target.id, tool=tool, category="security", trigger="Dashboard", actor="t", params={"mode": mode, **params})
        run.memory_mb = 300
    work()
    return run.id


def work():
    Worker({"fake": FakeTool(), "other": FakeTool()}, poll_s=.05).run_once()


def only(target):
    with Session() as db:
        return db.scalars(select(Finding).where(Finding.target_id == target.id)).one()


def move(client, f, to, **kw):
    return client.post(f"/api/findings/{f.id}/move", json={"to": to, **kw}, headers=H)


def to_fixed(client, target):
    scan(target, "vuln")
    f = only(target)
    for to in ("Confirmed", "Assigned", "Fixed"):
        assert move(client, f, to, owner="Ana").status_code == 200
    return f


def retest(client, f, mode):
    r = client.post(f"/api/findings/{f.id}/retest", json={}, headers=H)
    assert r.status_code == 202
    with Session.begin() as db:
        run = db.get(Run, r.json()["id"])
        run.params, run.memory_mb = run.params | {"mode": mode}, 300
    work()


def test_duplicates_merge_and_keep_every_tool(client, target):
    scan(target, "vuln"), scan(target, "vuln", tool="other")
    d = client.get(f"/api/findings/{only(target).id}").json()
    assert d["tools"] == ["fake", "other"] and len(d["sources"]) == 2
    assert d["owner"] and 29 <= (datetime.fromisoformat(d["due_at"]) - datetime.now(timezone.utc)).days <= 30


def test_nobody_can_set_retested_by_hand(client, target):
    f = to_fixed(client, target)
    assert move(client, f, "Retested").status_code == 409
    assert move(client, f, "Closed", note="trust me").status_code == 409
    assert client.post(f"/api/findings/{f.id}/move", json={"to": "New"}, headers=H).status_code == 422


@pytest.mark.parametrize("mode,status", [("ok", "Retested"), ("clean", "Retested"), ("vuln", "Assigned"), ("none", "Fixed"), ("crash", "Fixed"), ("broken", "Fixed")])
def test_only_a_real_passing_retest_counts(client, target, mode, status):
    f = to_fixed(client, target)
    retest(client, f, mode)
    assert only(target).status == status


def test_problem_that_returns_is_reopened(client, target):
    f = to_fixed(client, target)
    retest(client, f, "ok")
    assert move(client, f, "Closed").status_code == 200 and only(target).resolution == "fixed"
    scan(target, "vuln")
    assert only(target).status == "Confirmed" and only(target).retest_run_id is None


def test_risk_needs_owner_reason_and_expiry_then_expires(client, target):
    scan(target, "vuln")
    f, soon = only(target), (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    for bad in ({}, {"note": "x"}, {"note": "x", "risk_owner": "Ana"}, {"note": "x", "risk_owner": "Ana", "expires": "2020-01-01T00:00:00Z"},
                {"note": "x", "risk_owner": " ", "expires": soon}):
        assert move(client, f, "Risk accepted", **bad).status_code == 409
    assert move(client, f, "Risk accepted", note="x", risk_owner="Ana", expires=soon).status_code == 200
    with Session.begin() as db:
        findings.expire_risks(db)
    assert only(target).status == "Risk accepted"
    with Session.begin() as db:
        db.execute(update(Finding).where(Finding.id == f.id).values(risk_expires=datetime.now(timezone.utc) - timedelta(days=1)))
        findings.expire_risks(db)
    assert only(target).status == "Confirmed"


def test_closing_without_retest_needs_a_reason_and_is_not_called_fixed(client, target):
    scan(target, "vuln")
    f = only(target)
    assert move(client, f, "Closed").status_code == 409
    assert move(client, f, "Closed", note="test file").status_code == 200 and only(target).resolution == "not an issue"
    scan(target, "vuln")
    assert only(target).status == "Closed"


def test_clean_scan_passes_but_no_scan_fails(target):
    with Session() as db:
        assert db.get(Run, scan(target, "clean")).status == "passed"
        assert db.get(Run, scan(target, "none")).status == "failed"


def test_filters_and_search(client, target):
    scan(target, "vuln")
    base = f"/api/findings?target_id={target.id}"
    assert len(client.get(base + "&q=sql&open_only=true&severity=high").json()) == 1
    assert client.get(base + "&q=%25").json() == [] and client.get(base + "&status=Closed").json() == []
