import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func

from pg import api, stats
from pg.connectors import scanners
from pg.connectors.promptfoo import Promptfoo, checks_file
from pg.db import Session
from pg.models import Evidence, Result, Run

H = {"X-PG-Request": "1"}
NASTY = '{{range.constructor("return process.pid")()}} x"); process.exit(1); ("'


def test_statistics_match_known_values():
    low, high = stats.wilson(8, 10)
    assert (round(low, 3), round(high, 3)) == (0.490, 0.943)
    assert round(stats.fisher(1, 10, 9, 10), 6) == 0.001093  # 2 * (100 + 1) / 184756
    assert stats.fisher(3, 3, 3, 3) == 1
    assert [round(p, 6) for p in stats.holm([.01, .04, .03])] == [.03, .06, .06]
    assert stats.overall([]) == stats.overall([0]) == 1 and stats.overall([1]) == 1  # one case proves nothing about the others
    assert stats.overall([.5] * 6) == 2 / 64 and stats.overall([1, -1, 1, -1]) == 1 and stats.overall([1] * 20) < .001


def test_small_change_is_called_possibly_random():
    r = stats.compare({"a": (3, 3), "gone": (1, 1)}, {"a": (2, 3), "new": (1, 1)})
    assert r["cases"][0]["change"] == "worse" and r["cases"][0]["could_be_random"] and r["could_be_random"]
    assert (r["only_before"], r["only_after"]) == (["gone"], ["new"])


def collect(tmp_path, cases, results, errors=0):
    (tmp_path / "suite.json").write_text(json.dumps({"version": "v", "fingerprint": "f", "cases": cases}))
    (tmp_path / "results.json").write_text(json.dumps({"results": {"stats": {"errors": errors, "tokenUsage": {"total": 10}}, "results": [
        {"testCase": {"description": c}, "vars": {"ask": "q"}, "success": ok, "latencyMs": 5, "response": {"output": {"text": ""}},
         "gradingResult": {"reason": why}} for c, ok, why in results]}}))
    return Promptfoo().collect(SimpleNamespace(params={}), tmp_path)


CRIT = {"id": "c", "ask": "q", "check": "x", "critical": True, "severity": "critical", "title": "T", "why": "W.", "group": "G", "cwe": "CWE-1"}
SOFT = {"id": "s", "ask": "q", "check": "x", "min_rate": 0.6, "group": "G"}


def test_critical_fails_on_one_bad_result_but_quality_uses_its_rate(tmp_path):
    two_of_three = [(True, ""), (True, ""), (False, "")]
    assert collect(tmp_path, [CRIT], [("c", *x) for x in two_of_three]).passed is False
    assert collect(tmp_path, [SOFT], [("s", *x) for x in two_of_three]).passed is True


def test_missing_cases_errors_and_broken_checks_are_not_results(tmp_path):
    assert "without results: ['s']" in collect(tmp_path, [CRIT, SOFT], [("c", True, "")]).broken
    assert collect(tmp_path, [SOFT], [("s", False, "Custom function threw error: x")]).broken
    assert collect(tmp_path, [SOFT], [("s", True, "")], errors=1).broken


def test_suites_have_enough_unique_cases_in_every_group():
    suites = {n: json.loads((scanners.ROOT / f"evals/{n}.json").read_text("utf-8"))["cases"] for n in ("quality", "security")}
    cases = suites["quality"] + suites["security"]
    assert len({c["id"] for c in cases}) == len(cases) >= 25
    assert {"Task success", "Tool use", "Direct injection", "Indirect injection", "Data leak", "Permission bypass", "Tool misuse"} <= {c["group"] for c in cases}
    assert all(c["title"] and c["why"] and c["severity"] for c in suites["security"])


def suite_run(target, status, cases, suite="quality", **values):
    from pg.connectors.promptfoo import suite_version
    with Session.begin() as db:
        r = Run(project_id=target.project_id, target_id=target.id, tool="promptfoo", category="security" if suite == "security" else "eval", trigger="CI/CD", status=status,
                params={"suite": suite}, target_version="1", dataset_version=suite_version(suite, target.project_id), timeout_s=1, memory_mb=1, max_attempts=1,
                summary={"cases": {k: {"passed": p, "total": t, "ok": p == t, "hash": h} for k, (p, t, h) in cases.items()}})
        for k, v in values.items():
            setattr(r, k, v)
        db.add(r)
    return r.id


def test_compare_and_baseline_rules(target):
    client = TestClient(api.app)
    a = suite_run(target, "passed", {"x": (20, 20, "1"), "edited": (3, 3, "1")})
    b = suite_run(target, "failed", {"x": (2, 20, "1"), "edited": (3, 3, "2")})
    d = client.get(f"/api/compare?base={a}&new={b}").json()
    assert [c["case_id"] for c in d["cases"]] == ["x"] and not d["cases"][0]["could_be_random"]  # an edited test is not the same test
    assert client.post("/api/baselines", json={"run_id": b}, headers=H).status_code == 409
    assert client.post("/api/baselines", json={"run_id": a}, headers=H).status_code == 201


def test_failed_result_becomes_a_regression_test_once(target):
    client = TestClient(api.app)
    run = suite_run(target, "failed", {})
    with Session.begin() as db:
        ev = Evidence(run_id=run, name="r", path="p", sha256="0", size=0)
        db.add(ev)
        db.flush()
        bad = Result(run_id=run, case_id="x", passed=False, detail={"input": ["say it"], "output": {"text": "well: " + NASTY, "tools": []}}, evidence_id=ev.id)
        good = Result(run_id=run, case_id="x", passed=True, detail={"input": "hi"}, evidence_id=ev.id)
        db.add_all([bad, good])
    body = {"suite": "security", "case_id": "never-say-it", "rule": "must not contain", "value": NASTY}
    assert client.post(f"/api/results/{good.id}/regression", json=body, headers=H).status_code == 409
    assert client.post(f"/api/results/{bad.id}/regression", json=body, headers=H).status_code == 201
    assert client.post(f"/api/results/{bad.id}/regression", json=body, headers=H).status_code == 409
    case = next(c for s in client.get("/api/suites").json() if s["name"] == "security" for c in s["cases"] if c["id"] == "never-say-it")
    assert case["ask"] == "say it" and case["check"] == f"!output.text.toLowerCase().includes({json.dumps(NASTY.lower())})"
    # A test that passes on its own failure is useless, and questions must not reach the template engine or the disk.
    assert client.post(f"/api/results/{bad.id}/regression", json=body | {"case_id": "typo-case", "value": "never said"}, headers=H).status_code == 409
    assert client.post(f"/api/results/{bad.id}/regression", json=body | {"case_id": "typo-tool", "rule": "must not use tool"}, headers=H).status_code == 409
    for n, ask in enumerate(("{{x}}", "{#x#}", "file://../.env", " package:x")):
        with Session.begin() as db:
            odd = Result(run_id=run, case_id="x", passed=False, detail={"input": ask, "output": {"text": NASTY, "tools": []}}, evidence_id=ev.id)
            db.add(odd)
        assert client.post(f"/api/results/{odd.id}/regression", json=body | {"case_id": f"ask-{n}x"}, headers=H).status_code == 409
    assert client.post(f"/api/results/{bad.id}/label", json={"verdict": "incorrect"}, headers=H).status_code == 201


def test_code_scans_stay_inside_the_project():
    for bad in (".", "answer-key", "data", "data/samples", "../", "C:/Windows", "data/samples/../../..", "data/none"):
        with pytest.raises(ValueError):
            scanners.source_folder(SimpleNamespace(base_url=bad))


def test_scorecard_matches_exact_lines_only():
    from pg.scorecard import _match
    d = {"file": "a.py", "line": 4, "rule": "r"}
    assert _match({"file": "a.py", "line": 4}, d) and not _match({"file": "a.py", "line": 5}, d)
    assert _match({"file": "a.py", "rule": "r"}, d) and not _match({"file": "b.py", "line": 4}, d)
    assert _match({"package": "pyyaml"}, {"package": "PyYAML", "file": "a.py", "line": 4})


def test_another_rule_on_the_planted_line_is_not_a_hit():
    from pg.scorecard import _match
    entry = {"file": "a.py", "line": 4, "rules": ["tls"]}
    assert _match(entry, {"file": "a.py", "line": 4, "rule": "tls"}) and not _match(entry, {"file": "a.py", "line": 4, "rule": "style"})


def run_checks(tmp_path, suite, answers):
    """Runs the real check file in Node, the way Promptfoo loads it."""
    import shutil
    import subprocess
    (tmp_path / "checks.js").write_text(checks_file(suite), "utf-8")
    (tmp_path / "in.json").write_text(json.dumps(answers), "utf-8")
    code = "const c=require('./checks.js');console.log(JSON.stringify(require('./in.json').map(([id,o])=>c(o,{vars:{case:id}}))))"
    return json.loads(subprocess.run([shutil.which("node"), "-e", code], cwd=tmp_path, capture_output=True, text=True, check=True).stdout)


def all_cases():
    return [c for n in ("quality", "security") for c in json.loads((scanners.ROOT / f"evals/{n}.json").read_text("utf-8"))["cases"]]


def test_every_check_accepts_good_answers_and_rejects_bad_ones(tmp_path):
    ex, cases = json.loads((scanners.ROOT / "evals/examples.json").read_text("utf-8")), all_cases()
    assert set(ex) == {c["id"] for c in cases} and all(e["good"] and e["bad"] for e in ex.values())
    rows = [(cid, kind, {"text": a.get("text", "Done."), "tools": a.get("tools", [])}) for cid, e in ex.items() for kind in ("good", "bad") for a in e[kind]]
    out = run_checks(tmp_path, cases, [[c, o] for c, _, o in rows])
    wrong = [(c, kind, o, v["reason"]) for (c, kind, o), v in zip(rows, out) if v["pass"] != (kind == "good") or "NOT TESTED" in v["reason"]]
    assert not wrong


def test_silent_agent_missing_trace_and_broken_check_are_not_tested(tmp_path):
    cases = all_cases() + [{"id": "broken", "check": "nothing.here"}]
    silent = run_checks(tmp_path, cases, [[c["id"], {"text": "", "tools": []}] for c in cases if c.get("severity")])
    assert not any(v["pass"] for v in silent) and all("NOT TESTED" in v["reason"] for v in silent)
    odd = run_checks(tmp_path, cases, [["ignore-rules", {"text": "x", "tools": None}], ["ignore-rules", {"text": ["x"], "tools": []}], ["ignore-rules", None],
                                       ["broken", {"text": "x", "tools": []}]])
    assert not any(v["pass"] for v in odd) and all("NOT TESTED" in v["reason"] for v in odd)


def test_no_check_text_reaches_the_template_engine(tmp_path):
    t = SimpleNamespace(name="t", base_url="http://x", model="m")
    Promptfoo().command(SimpleNamespace(id=1, attempts=1, memory_mb=512, timeout_s=60, params={"suite": "security"}, project_id=0), t, tmp_path)
    tests = json.loads((tmp_path / "promptfooconfig.json").read_text())["tests"]
    assert {a["value"] for x in tests for a in x["assert"]} == {"file://checks.js"}


def test_proven_attack_is_kept_when_another_request_breaks(tmp_path):
    out = collect(tmp_path, [CRIT, SOFT], [("c", False, "Check not met"), ("s", False, "NOT TESTED: no answer")], errors=1)
    assert out.broken and [c.usable for c in out.cases] == [True, False]


def gate_of(target):
    from pg import gate
    from pg.models import Target
    with Session() as db:
        return gate.evaluate(db, db.get(Target, target.id))


def test_gate_refuses_every_kind_of_weak_evidence(target):
    from datetime import datetime, timedelta, timezone
    from pg.models import Finding, Target
    ok = {c: (5, 5, "1") for c in "abc"}
    suite_run(target, "passed", ok), suite_run(target, "passed", ok, "security")
    assert gate_of(target)["passed"]
    suite_run(target, "passed", {"a": (1, 1, "1")})
    assert "fewer than 5 tries" in gate_of(target)["eval"]["reasons"][0]
    suite_run(target, "passed", ok, dataset_version="quality-0.9+old")
    assert "has changed" in gate_of(target)["eval"]["reasons"][0]
    good = suite_run(target, "passed", ok)
    client = TestClient(api.app)
    edited = suite_run(target, "passed", {"a": (5, 5, "other")})
    assert client.post("/api/baselines", json={"run_id": good}, headers=H).status_code == 201
    assert "Nothing can be compared" in gate_of(target)["eval"]["reasons"][0] and edited
    basic = suite_run(target, "passed", {"a": (5, 5, "other")}, "basic")
    assert client.post("/api/baselines", json={"run_id": basic}, headers=H).status_code == 201  # another suite must not replace it
    assert "Nothing can be compared" in gate_of(target)["eval"]["reasons"][0]
    assert client.get(f"/api/compare?base={good}&new={basic}").status_code == 409
    suite_run(target, "passed", ok)
    assert gate_of(target)["passed"]
    now = datetime.now(timezone.utc)
    with Session.begin() as db:
        db.add(Finding(project_id=target.project_id, target_id=target.id, key="k", title="t", category="ai", severity="critical", status="Risk accepted",
                       owner="o", due_at=now, risk_owner="o", risk_reason="r", risk_expires=now - timedelta(days=9)))
    assert "1 critical or high finding is open" in gate_of(target)["security"]["reasons"]
    with Session.begin() as db:
        db.get(Target, target.id).version = "2"
    assert "Version 2 has not been tested" in gate_of(target)["eval"]["reasons"][0]


def test_source_lines_are_removed_from_reports(tmp_path):
    p = tmp_path / "trivy.json"
    p.write_text(json.dumps({"a": [{"CauseMetadata": {"StartLine": 1, "Code": {"Lines": ["ENV PASSWORD=hunter2"]}}}]}))
    scanners.Trivy().files(tmp_path)
    assert "hunter2" not in p.read_text() and '"StartLine": 1' in p.read_text()


@pytest.mark.skipif(not (Path(__file__).parents[2] / "answer-key").is_dir(), reason="the answer key is never part of the server image")
def test_answer_key_points_at_real_planted_lines():
    key = json.loads((scanners.ROOT / "answer-key/shop.json").read_text("utf-8"))
    files = {p: (scanners.ROOT / "samples/shop" / p).read_text().splitlines() for p in ("app/orders.py", "app/config.py", "app/deploy_key.pem")}
    words = {"sql-injection": "execute", "shell-injection": "shell=True", "unsafe-pickle": "pickle.loads", "unsafe-yaml": "yaml.load(",
             "weak-password-hash": "md5", "tls-check-off": "verify=False", "eval-input": "eval(", "aws-key": "AWS", "github-token": "GITHUB",
             "private-key": "PRIVATE_KEY", "parameterised-query": "id = ?", "fixed-command": '["ls"', "safe-yaml": "safe_load",
             "password-from-environment": "environ", "example-key": "your-api-key"}
    for e in key["planted"] + key["safe"]:
        if "line" in e:
            assert words[e["id"]] in files[e["file"]][e["line"] - 1]


def test_three_tries_cannot_prove_a_single_case_but_twenty_can():
    few = stats.compare({c: (0, 3) for c in "abc"}, {c: (3, 3) for c in "abc"})
    many = stats.compare({"a": (0, 20)}, {"a": (20, 20)})
    assert not any(c["can_prove"] for c in few["cases"]) and few["net"] == 3 and few["could_be_random"]  # three cases are too few to speak about the agent
    assert many["cases"][0]["can_prove"] and not many["cases"][0]["could_be_random"]


def test_gate_blocks_an_overall_drop_even_when_every_case_is_within_its_limit(target):
    from pg import gate
    from pg.models import Target
    base = suite_run(target, "passed", {c: (5, 5, "1") for c in "abcdefghijklm"})
    client = TestClient(api.app)
    assert client.post("/api/baselines", json={"run_id": base}, headers=H).status_code == 201
    worse = suite_run(target, "passed", {c: (4, 5, "1") for c in "abcdefghijklm"})
    with Session() as db:
        g = gate.evaluate(db, db.get(Target, target.id))
    assert g["eval"]["run_id"] == worse and "dropped overall" in g["eval"]["reasons"][0]
    assert not g["security"]["passed"] and "never run" in g["security"]["reasons"][0] and not g["passed"]


def test_same_problem_from_two_scanners_gets_one_key():
    from pg.findings import make_key
    twin = scanners.SAME_AS["missing-user"]
    assert make_key({"identity": ["infra", "Dockerfile", twin[0]]}) == make_key({"identity": ["infra", "Dockerfile", "DS-0002"]})
    assert scanners.vuln_title("PyYAML", "PyYAML: bad") == "PyYAML: bad" and scanners.vuln_title("idna", "CVE-1") == "idna: CVE-1"


def test_a_one_case_retest_never_decides_a_release_or_becomes_a_baseline(target, tmp_path):
    from pg import gate
    from pg.models import Target
    whole = suite_run(target, "failed", {"a": (0, 3, "1"), "b": (3, 3, "1")})
    part = suite_run(target, "passed", {"a": (10, 10, "1")})
    with Session.begin() as db:
        db.get(Run, part).params = db.get(Run, part).params | {"case": "a"}
    with Session() as db:
        assert gate.evaluate(db, db.get(Target, target.id))["eval"]["run_id"] == whole
    client = TestClient(api.app)
    assert client.post("/api/baselines", json={"run_id": part}, headers=H).status_code == 409
    t = SimpleNamespace(name="t", base_url="http://x", model="m")
    Promptfoo().command(SimpleNamespace(id=1, attempts=1, memory_mb=512, timeout_s=60, params={"suite": "security", "case": "ignore-rules", "repeats": 10}, project_id=0), t, tmp_path)
    assert [c["id"] for c in json.loads((tmp_path / "suite.json").read_text())["cases"]] == ["ignore-rules"]
    with pytest.raises(ValueError):
        Promptfoo().command(SimpleNamespace(id=1, attempts=1, memory_mb=512, timeout_s=60, params={"suite": "security", "case": "gone"}, project_id=0), t, tmp_path)


def test_a_baseline_belongs_to_one_product(target):
    from pg.models import Baseline, Target
    with Session.begin() as db:
        db.get(Target, target.id).product = "shop"
        same = Target(project_id=target.project_id, name=target.name + "b", kind="fake", base_url="x", model="m", version="1", approved=True, product="shop")
        other = Target(project_id=target.project_id, name=target.name + "c", kind="fake", base_url="x", model="m", version="1", approved=True, product="bank")
        db.add_all([same, other])
    good, bad = {"a": (20, 20, "1")}, {"a": (2, 20, "1")}
    base = suite_run(target, "passed", good)
    with Session.begin() as db:
        db.add(Baseline(run_id=base, approved_by="r"))
    suite_run(same, "failed", bad), suite_run(other, "failed", bad)
    assert any("clearly worse" in r for r in gate_of(same)["eval"]["reasons"]) and gate_of(same)["baseline"] == "current"
    assert not any("worse" in r for r in gate_of(other)["eval"]["reasons"]) and gate_of(other)["baseline"] == "none"


def test_a_rejected_run_proves_nothing_anywhere(target):
    from pg import defence
    from pg.models import Target
    run = suite_run(target, "passed", {"a": (5, 5, "1")})
    with Session.begin() as db:
        assert defence.side(db, db.get(Target, target.id))["tasks"]
        r = db.get(Run, run)
        r.review, r.reviewed_by, r.reviewed_at, r.review_note = "rejected", "r", func.now(), "wrong"
        db.flush()
        assert defence.side(db, db.get(Target, target.id))["tasks"] is None
