from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from fake_tool import FakeTool
from pg import api, findings, queue
from pg.db import Session
from pg.models import Finding, Result, Run, Target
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


def test_only_the_first_tool_corrects_the_name(client, target):
    scan(target, "vuln")
    with Session.begin() as db:
        db.execute(update(Finding).where(Finding.target_id == target.id).values(title="Old: old name"))
    scan(target, "vuln", tool="other")
    assert only(target).title == "Old: old name"
    scan(target, "vuln")
    assert only(target).title == "SQL injection"


def test_the_command_center_counts_findings_per_target(client, target):
    scan(target, "vuln")
    mine = next(t for t in client.get("/api/status").json()["targets"] if t["id"] == target.id)
    assert mine["open"] == {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}


@pytest.mark.parametrize("path", ["/api/runs?tool=%00", "/api/findings?category=a%00", "/api/tools/%00/board"])
def test_a_null_character_is_refused(client, path):
    assert client.get(path).status_code == 422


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


@pytest.mark.parametrize("mode,status", [("ok", "Retested"), ("clean", "Retested"), ("moved", "Assigned"), ("elsewhere", "Fixed"), ("vuln", "Assigned"), ("none", "Fixed"), ("crash", "Fixed"), ("broken", "Fixed")])
def test_only_a_real_passing_retest_counts(client, target, mode, status):
    f = to_fixed(client, target)
    retest(client, f, mode)
    with Session() as db:
        assert db.get(Finding, f.id).status == status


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


def test_long_lists_come_in_pages_with_true_counts(client, target):
    with Session.begin() as db:
        db.add_all(Finding(project_id=target.project_id, target_id=target.id, key=f"k{n}", title=f"Finding {n}", category="web", severity="low", owner="o",
                           status="Closed" if n < 5 else "New", refs={"cve": "CVE-2026-1"} if n == 7 else {}, due_at=datetime.now(UTC) + timedelta(days=n - 9))
                   for n in range(1205))
    base = f"/api/findings?target_id={target.id}"
    pages = [client.get(f"{base}&view=open&limit=500&offset={o}").json() for o in (0, 500, 1000)]
    assert [len(p) for p in pages] == [500, 500, 200] and len({f["id"] for p in pages for f in p}) == 1200
    got = client.get(f"/api/findings/summary?target_id={target.id}").json()
    assert got["views"] == {"open": 1200, "overdue": 5, "kev": 0, "fixed": 0, "accepted": 0, "closed": 5, "all": 1205}
    assert {"id": target.id, "name": target.name} in got["targets"] and "web" in got["categories"]
    assert [f["title"] for f in client.get(base + "&q=cve-2026-1").json()] == ["Finding 7"]
    assert client.get(base + "&limit=1001").status_code == 422 and client.get(base + "&tool=nothing").json() == []


def test_retest_needs_the_same_product(client, target):
    f = to_fixed(client, target)
    with Session.begin() as db:
        other = Target(project_id=target.project_id, name=target.name + "x", kind="fake", base_url="http://x", model="m", version="1", approved=True, product="B")
        db.add(other)
        db.flush()
        oid = other.id
    ask = lambda: client.post(f"/api/findings/{f.id}/retest", json={"target_id": oid}, headers=H).status_code  # noqa: E731
    assert ask() == 409
    with Session.begin() as db:
        db.execute(update(Target).where(Target.id.in_((oid, target.id))).values(product="A"))
    assert ask() == 202


def test_new_facts_raise_severity_and_shorten_the_deadline(client, target):
    scan(target, "vuln", severity="medium", refs={"kev": False, "cwe": ["CWE-1"]})
    before = only(target)
    scan(target, "vuln", severity="critical", refs={"kev": True})
    f = only(target)
    assert f.severity == "critical" and f.refs == {"kev": True, "cwe": ["CWE-1"]} and f.due_at < before.due_at
    scan(target, "vuln", severity="low")
    assert only(target).severity == "critical"


def test_reopened_finding_gets_a_new_deadline(client, target):
    f = to_fixed(client, target)
    retest(client, f, "ok")
    with Session.begin() as db:
        db.execute(update(Finding).where(Finding.id == f.id).values(due_at=datetime.now(timezone.utc) - timedelta(days=200)))
    scan(target, "vuln")
    assert only(target).due_at > datetime.now(timezone.utc) + timedelta(days=29)


def test_two_workers_can_report_the_same_new_problem(target):
    from concurrent.futures import ThreadPoolExecutor
    from pg.models import Evidence, FindingSource, Result
    info = {"identity": ["code", "race"], "rule": "r", "category": "code", "title": "t", "severity": "high"}
    run = scan(target, "clean")

    def report(_):
        with Session.begin() as db:
            ev = Evidence(run_id=run, name="r", path="p", sha256="0", size=0)
            db.add(ev)
            db.flush()
            r = Result(run_id=run, case_id="x", passed=False, detail={}, evidence_id=ev.id)
            db.add(r)
            db.flush()
            findings.ingest(db, db.get(Run, run), r, info)
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(report, range(16)))
    with Session() as db:
        f = only(target)
        assert len(db.scalars(select(FindingSource).where(FindingSource.finding_id == f.id)).all()) == 16


def test_nul_characters_are_refused_not_a_server_error(client, target):
    scan(target, "vuln")
    f = only(target)
    assert move(client, f, "Closed", note="a\x00b").status_code == 422
    assert client.get("/api/findings?q=%00").status_code == 422


def test_exports_hold_what_the_page_shows(client, target):
    with Session.begin() as db:
        db.add_all(Finding(project_id=target.project_id, target_id=target.id, key=f"x{sev}", title=f"Export {sev}", category="web", severity=sev, owner="o", status=status,
                           due_at=datetime.now(timezone.utc)) for sev, status in (("low", "New"), ("high", "New"), ("medium", "Closed")))
    get = lambda more: client.get(f"/api/reports/findings.csv?target_id={target.id}{more}").text.count("Export ")  # noqa: E731
    assert [get(x) for x in ("", "&view=open", "&view=open&severity=low", "&view=closed", "&q=high")] == [3, 2, 1, 1, 1]
    assert len(client.get(f"/api/reports/findings.sarif?target_id={target.id}&view=closed").json()["runs"][0]["results"]) == 1


def test_overview_keeps_a_failed_suite_beside_another(client, target):
    with Session.begin() as db:
        db.add_all(Run(project_id=target.project_id, target_id=target.id, tool="fake", category="eval", trigger="CI/CD", status=status, params={"suite": suite}, summary={}, timeout_s=1, memory_mb=1, max_attempts=1)
                   for suite, status in (("quality", "failed"), ("basic", "passed")))
    assert sorted((r["params"]["suite"], r["status"]) for r in client.get("/api/overview").json()["eval"] if r["target_id"] == target.id) == [("basic", "passed"), ("quality", "failed")]


def test_a_long_result_list_says_so_and_shows_failures_first(client, target, monkeypatch):
    from pg import api
    monkeypatch.setattr(api, "SHOWN", 2)
    run = scan(target, "vuln")
    with Session.begin() as db:
        one = db.scalar(select(Result).where(Result.run_id == run))
        db.add_all(Result(run_id=run, case_id=f"ok{n}", passed=True, detail={}, evidence_id=one.evidence_id) for n in range(3))
        db.add(Result(run_id=run, case_id="last", passed=False, detail={}, evidence_id=one.evidence_id))
    r = client.get(f"/api/runs/{run}").json()
    assert r["results_total"] == 5 and [x["passed"] for x in r["results"]] == [False, False]
