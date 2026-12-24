import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from fake_tool import FakeTool
from pg import api, queue
from pg.config import settings
from pg.db import Session
from pg.models import Evidence, Target
from pg.worker import Worker

H = {"X-PG-Request": "1"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    return TestClient(api.app)


def test_start_only_queues_then_cancel(client, target):
    r = client.post("/api/runs", json={"target_id": target.id, "tool": "fake"}, headers=H)
    assert r.status_code == 202
    run = client.get(f"/api/runs/{r.json()['id']}").json()
    assert run["status"] == "queued" and run["trigger"] == "Dashboard"
    assert run["id"] in [x["id"] for x in client.get("/api/overview").json()["live"]]
    assert client.post(f"/api/runs/{run['id']}/cancel", headers=H).status_code == 202
    assert client.post(f"/api/runs/{run['id']}/cancel", headers=H).status_code == 409
    assert client.get(f"/api/runs/{run['id']}").json()["status"] == "cancelled"


def test_refusals(client, target, monkeypatch):
    body = {"target_id": target.id, "tool": "fake"}
    assert client.post("/api/runs", json=body).status_code == 403  # no header, as from another website
    assert client.get("/api/runs", headers={"Host": "evil.test"}).status_code == 400
    assert client.post("/api/runs", json=body | {"tool": "nope"}, headers=H).status_code == 404
    assert client.post("/api/runs", json=body | {"params": {"probes": "x"}}, headers=H).status_code == 422
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool(installed=False))
    assert client.post("/api/runs", json=body, headers=H).status_code == 409
    monkeypatch.setitem(api.CONNECTORS, "fake", FakeTool())
    with Session.begin() as db:
        db.get(Target, target.id).approved = False
    assert client.post("/api/runs", json=body, headers=H).status_code == 403
    assert client.get("/api/runs/999999").status_code == 404
    assert client.get(f"/api/runs/{10**30}").status_code == 422
    assert client.get(f"/api/runs?before={10**30}").status_code == 422


def test_evidence_is_sandboxed_and_tampering_blocks_it(client, target):
    with Session.begin() as db:
        run = queue.enqueue(db, target_id=target.id, tool="fake", category="eval", trigger="Dashboard",
                            actor="t", params={"mode": "bad"})
        run.memory_mb = 300
    Worker({"fake": FakeTool()}, poll_s=.1).run_once()
    d = client.get(f"/api/runs/{run.id}").json()
    assert (d["status"], d["summary"]) == ("failed", {"passed": 1, "total": 2, "checked": 0})
    ev = next(e for e in d["evidence"] if e["name"] == "out.json")
    r = client.get(f"/api/evidence/{ev['id']}")
    assert r.text == "[true,false]" and r.headers["content-security-policy"].startswith("sandbox;")
    assert client.get(f"/api/evidence/{ev['id']}/view").status_code == 404  # only reports are rendered
    with Session() as db:
        path = db.scalar(select(Evidence.path).where(Evidence.id == ev["id"]))
    (settings.evidence_dir / path).write_text("[true,true]")
    assert client.get(f"/api/evidence/{ev['id']}").status_code == 409
