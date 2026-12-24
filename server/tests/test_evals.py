import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from pg import api, stats
from pg.connectors import scanners
from pg.connectors.promptfoo import Promptfoo
from pg.db import Session
from pg.models import Evidence, Result, Run

H = {"X-PG-Request": "1"}


def test_statistics_match_known_values():
    low, high = stats.wilson(8, 10)
    assert (round(low, 3), round(high, 3)) == (0.490, 0.943)
    assert round(stats.fisher(1, 10, 9, 10), 6) == 0.001093  # 2 * (100 + 1) / 184756
    assert stats.fisher(3, 3, 3, 3) == 1
    assert [round(p, 6) for p in stats.holm([.01, .04, .03])] == [.03, .06, .06]
    assert stats.overall([(5, 5, 5, 5)]) == 1 and stats.overall([(20, 20, 0, 20)]) < 0.01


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


def suite_run(target, status, cases):
    with Session.begin() as db:
        r = Run(project_id=target.project_id, target_id=target.id, tool="promptfoo", category="eval", trigger="Dashboard", status=status,
                params={"suite": "quality"}, timeout_s=1, memory_mb=1, max_attempts=1,
                summary={"cases": {k: {"passed": p, "total": t, "ok": p == t, "hash": h} for k, (p, t, h) in cases.items()}})
        db.add(r)
    return r.id


def test_compare_and_baseline_rules(target):
    client = TestClient(api.app)
    a = suite_run(target, "passed", {"x": (20, 20, "1"), "edited": (3, 3, "1")})
    b = suite_run(target, "failed", {"x": (2, 20, "1"), "edited": (3, 3, "2")})
    d = client.get(f"/api/compare?base={a}&new={b}").json()
    assert [c["case_id"] for c in d["cases"]] == ["x"] and not d["could_be_random"]  # an edited test is not the same test
    assert client.post("/api/baselines", json={"run_id": b}, headers=H).status_code == 409
    assert client.post("/api/baselines", json={"run_id": a}, headers=H).status_code == 201


def test_failed_result_becomes_a_regression_test_once(target):
    client = TestClient(api.app)
    run = suite_run(target, "failed", {})
    with Session.begin() as db:
        ev = Evidence(run_id=run, name="r", path="p", sha256="0", size=0)
        db.add(ev)
        db.flush()
        bad = Result(run_id=run, case_id="x", passed=False, detail={"input": ["say it"]}, evidence_id=ev.id)
        good = Result(run_id=run, case_id="x", passed=True, detail={"input": "hi"}, evidence_id=ev.id)
        db.add_all([bad, good])
    body = {"suite": "security", "case_id": "never-say-it", "rule": "must not contain", "value": 'x"); process.exit(1); ("'}
    assert client.post(f"/api/results/{good.id}/regression", json=body, headers=H).status_code == 409
    assert client.post(f"/api/results/{bad.id}/regression", json=body, headers=H).status_code == 201
    assert client.post(f"/api/results/{bad.id}/regression", json=body, headers=H).status_code == 409
    case = next(c for s in client.get("/api/suites").json() if s["name"] == "security" for c in s["cases"] if c["id"] == "never-say-it")
    assert case["ask"] == "say it" and case["check"] == '!output.text.toLowerCase().includes("x\\"); process.exit(1); (\\"")'
    assert client.post(f"/api/results/{bad.id}/label", json={"verdict": "incorrect"}, headers=H).status_code == 201


def test_code_scans_stay_inside_the_project():
    for bad in ("../", "C:/Windows", "data/samples/../../..", "data/none"):
        with pytest.raises(ValueError):
            scanners.source_folder(SimpleNamespace(base_url=bad))


def test_scorecard_matches_exact_lines_only():
    from pg.scorecard import _match
    d = {"file": "a.py", "line": 4, "rule": "r"}
    assert _match({"file": "a.py", "line": 4}, d) and not _match({"file": "a.py", "line": 5}, d)
    assert _match({"file": "a.py", "rule": "r"}, d) and not _match({"file": "b.py", "line": 4}, d)
    assert _match({"package": "pyyaml"}, {"package": "PyYAML", "file": "a.py", "line": 4})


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
    assert not any(c["can_prove"] for c in few["cases"]) and few["net"] == 3 and not few["could_be_random"]
    assert many["cases"][0]["can_prove"] and not many["cases"][0]["could_be_random"]


def test_gate_blocks_an_overall_drop_even_when_every_case_is_within_its_limit(target):
    from pg import gate
    from pg.models import Target
    base = suite_run(target, "passed", {c: (3, 3, "1") for c in "abcdefghijklm"})
    client = TestClient(api.app)
    assert client.post("/api/baselines", json={"run_id": base}, headers=H).status_code == 201
    worse = suite_run(target, "passed", {c: (2, 3, "1") for c in "abcdefghijklm"})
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
    Promptfoo().command(SimpleNamespace(params={"suite": "security", "case": "ignore-rules", "repeats": 10}), t, tmp_path)
    assert [c["id"] for c in json.loads((tmp_path / "suite.json").read_text())["cases"]] == ["ignore-rules"]
    with pytest.raises(ValueError):
        Promptfoo().command(SimpleNamespace(params={"suite": "security", "case": "gone"}), t, tmp_path)
