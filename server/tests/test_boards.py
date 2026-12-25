import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func

from pg import api, boards
from pg.connectors import CONNECTORS
from pg.db import Session
from pg.models import Evidence, Result, Run


def add(db, target, tool, details, params=None, summary=None, status="failed"):
    run = Run(project_id=target.project_id, target_id=target.id, target_version=target.version, tool=tool, category="security", trigger="CI/CD", status=status, params=params or {}, summary=summary or {}, timeout_s=1, memory_mb=1, max_attempts=1)
    db.add(run)
    db.flush()
    proof = Evidence(run_id=run.id, name="r.html", path="r.html", sha256="0" * 64, size=1)
    db.add(proof)
    db.flush()
    db.add_all(Result(run_id=run.id, case_id=c, passed=ok, detail=d, evidence_id=proof.id) for c, ok, d in details)
    db.flush()
    return run


def mine(db, tool, target, monkeypatch):
    monkeypatch.setattr(boards, "latest", lambda d, t, real=boards.latest: [(r, x) for r, x in real(d, t) if x.id == target.id])
    return boards.build(db, tool)


def test_severity_words_of_all_tools_become_one_scale():
    assert [boards.level(x) for x in ("High (Low)", "ERROR", "WARNING", "Informational (Medium)", None, "SAFE")] == ["high", "high", "medium", "info", "info", "info"]


def test_packages_are_grouped_and_the_worst_comes_first(target, monkeypatch):
    with Session() as db:
        d = lambda p, s, fix: {"package": p, "installed": "1", "severity": s, "fixed_in": fix}  # noqa: E731
        add(db, target, "trivy", [("a", False, d("Calm", "LOW", "2")), ("b", False, d("bad", "CRITICAL", "")), ("c", False, d("Bad", "HIGH", "2")),
                                  ("d", False, {"file": "Dockerfile", "severity": "LOW", "message": "x"}), ("e", False, {"file": "Dockerfile", "severity": "HIGH", "message": "y"})])
        packages, settings = mine(db, "trivy", target, monkeypatch)["tables"]
    assert packages["rows"] == [[{"level": "critical"}, "bad", {"code": "1"}, "2", "1 of 2"], [{"level": "low"}, "calm", {"code": "1"}, "1", "1 of 1"]]
    assert [r[2] for r in settings["rows"]] == ["y", "x"]


def test_only_the_newest_whole_valid_run_counts(target, monkeypatch):
    with Session() as db:
        add(db, target, "garak", [("p.One#0", False, {})])
        good = add(db, target, "garak", [("p.One#0", True, {}), ("p.One#1", False, {})])
        add(db, target, "garak", [("p.One#0", True, {})], params={"case": "p.One#0"})
        add(db, target, "garak", [("p.One#0", True, {})], status="error")
        m = mine(db, "garak", target, monkeypatch)["matrices"][0]
    assert [c["run_id"] for c in m["columns"]] == [good.id]
    assert m["rows"] == [{"label": "p.One", "group": "", "cells": [{"passed": 1, "total": 2, "ok": False}]}]


def test_the_hidden_set_stays_hidden(target, monkeypatch):
    with Session() as db:
        add(db, target, "inspect", [("secret-case", False, {"input": "secret question"})], params={"suite": "holdout"}, summary={"hidden": True, "passed": 0, "total": 1})
        assert "secret" not in str(mine(db, "inspect", target, monkeypatch))


@pytest.mark.parametrize("tool", sorted(boards.BUILD))
def test_a_board_survives_strange_results(tool, target, monkeypatch):
    with Session() as db:
        add(db, target, tool, [("odd", False, {}), ("odder/x#1", False, {"severity": 7, "score": 1, "package": 3, "examples": ["x", None], "licences": None, "file": None, "message": "<b>" * 999})])
        mine(db, tool, target, monkeypatch)


def test_board_addresses():
    client = TestClient(api.app)
    assert client.get("/api/tools/nothing/board").status_code == 404
    assert client.get("/api/tools/syft/board").json()["runs"] == []
    d = client.get("/api/dashboards").json()
    assert {v["name"] for v in d["viewers"]} >= {"promptfoo", "inspect"}


def test_every_tool_has_a_board():
    assert {n for n in CONNECTORS if n != "fake" and not CONNECTORS[n].internal} <= set(boards.BUILD)


def test_rejected_runs_and_single_retests_are_not_the_newest_result(target, monkeypatch):
    with Session() as db:
        whole = add(db, target, "garak", [("a#1", True, {})])
        add(db, target, "garak", [("a#1", True, {})], params={"case": "a"})
        no = add(db, target, "garak", [("a#1", True, {})])
        no.review, no.reviewed_by, no.reviewed_at, no.review_note = "rejected", "r", func.now(), "wrong"
        db.flush()
        b = mine(db, "garak", target, monkeypatch)
        assert [r["id"] for r in b["runs"]] == [whole.id] == [r["run_id"] for r in b["reports"] if r["target"] == target.name]


def test_a_board_shows_the_level_of_the_finding(target, monkeypatch):
    from sqlalchemy import select
    from pg import findings
    with Session() as db:
        run = add(db, target, "osv", [("CVE-1", False, {"package": "a", "installed": "1", "severity": "MEDIUM"})])
        row = db.scalar(select(Result).where(Result.run_id == run.id))
        findings.ingest(db, run, row, {"identity": ["dependency", "a", "CVE-1"], "rule": "CVE-1", "category": "dependency", "title": "a", "severity": "critical", "refs": {"kev": True}})
        db.flush()
        assert mine(db, "osv", target, monkeypatch)["tables"][0]["rows"][0][0] == {"level": "critical"}
