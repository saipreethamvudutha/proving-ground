"""ZAP, Nuclei, OSV, Syft, ModelScan, DeepEval and the MCP tools: reading their real output formats, and refusing half results."""
import json
import re
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from pg import api, container, stats
from pg.connectors import CONNECTORS, boxed, mcp
from pg.coverage import CHECKS
from pg.findings import make_key

RUN = SimpleNamespace(id=7, attempts=1, params={}, memory_mb=3072, timeout_s=900)
WEB = SimpleNamespace(base_url="http://127.0.0.1:8104", kind="web", max_requests_per_second=40)


def run_with(**params):
    return SimpleNamespace(**{**vars(RUN), "params": params})


def zap(tmp_path, seconds="00:01:10", spider="spider found 213 URLs", extra="", alerts=True):
    alert = {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "riskdesc": "High (Low)", "cweid": "89", "count": "1", "solution": "x",
             "instances": [{"uri": "http://juice-shop:3000/rest/products/search?q=apple%27", "method": "GET", "param": "q", "attack": "'", "evidence": "500"}]}
    (tmp_path / "zap.json").write_text(json.dumps({"site": [{"@name": "x", "alerts": [alert] if alerts else []}]}))
    (tmp_path / "console.log").write_text(f"Job requestor finished, time taken: 00:00:00\nJob {spider}\nJob spider finished, time taken: 00:00:20\nJob activeScan finished, time taken: {seconds}\n{extra}")


def test_zap_alerts_become_findings_and_a_cut_short_scan_says_so(tmp_path):
    zap(tmp_path)
    out = CONNECTORS["zap"].collect(RUN, tmp_path)
    f = out.cases[0].finding
    assert (f["severity"], f["refs"]["cwe"], f["location"]) == ("high", ["CWE-89"], "/rest/products/search?q=apple%27") and not out.broken and "partial" not in out.summary
    zap(tmp_path, seconds="00:10:01")
    assert "did not run" in CONNECTORS["zap"].collect(RUN, tmp_path).summary["partial"]


@pytest.mark.parametrize("log", [{"spider": "spider found 0 URLs"}, {"extra": "\tJob spider failed to access URL http://x"}, {"extra": "Error sending message  in job requestor : x"}])
def test_zap_that_did_not_reach_the_site_is_an_error(tmp_path, log):
    zap(tmp_path, alerts=False, **log)
    assert CONNECTORS["zap"].collect(RUN, tmp_path).broken


def test_zap_retest_passes_only_after_the_rule_had_time_to_finish(tmp_path):
    zap(tmp_path, alerts=False)
    ok = CONNECTORS["zap"].collect(run_with(rule="40018"), tmp_path)
    assert [c.passed for c in ok.cases] == [True] and ok.cases[0].finding["rule"] == "40018"
    zap(tmp_path, alerts=False, seconds="00:10:00")
    late = CONNECTORS["zap"].collect(run_with(rule="40018"), tmp_path)
    assert late.broken and not late.cases


def test_zap_retest_that_cannot_repeat_the_request_proves_nothing(tmp_path):
    zap(tmp_path, alerts=False)
    get = {"method": "GET", "uri": "http://juice-shop:3000/a", "attack": True}
    assert not CONNECTORS["zap"].collect(run_with(rule="40018", places=[get], all_places=1), tmp_path).broken
    assert CONNECTORS["zap"].collect(run_with(rule="40018", places=[get | {"method": "POST"}], all_places=1), tmp_path).broken
    assert CONNECTORS["zap"].collect(run_with(rule="40018", places=[get], all_places=9), tmp_path).broken


@pytest.mark.parametrize("error,code", [("Error: could not find the file /tmp/out.jsonl", 0), ("Error: connection reset", 125)])
def test_a_report_that_was_lost_on_the_way_is_not_a_clean_scan(tmp_path, monkeypatch, capsys, error, code):
    CONNECTORS["nuclei"].command(RUN, WEB, tmp_path)
    monkeypatch.setattr(container, "watch", lambda *a: 0)
    monkeypatch.setattr(container, "docker", lambda *a, **k: SimpleNamespace(returncode=int(a[0] == "cp" and ":" in a[1] and a[1].startswith("pg-run")), stderr=error, stdout=""))
    assert container.main(str(tmp_path / "box.json")) == code
    log = capsys.readouterr().out + "| Errors: 0 | Requests: 100/100 (100%)"
    (tmp_path / "console.log").write_text(log)
    assert bool(CONNECTORS["nuclei"].collect(run_with(rule="x"), tmp_path).broken) == bool(code)


def nuclei(tmp_path, log, rows=()):
    (tmp_path / "nuclei.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (tmp_path / "console.log").write_text(log)
    return tmp_path


def test_nuclei_counts_its_requests_before_it_is_believed(tmp_path):
    row = {"template-id": "swagger-api", "matcher-name": "", "matched-at": "http://juice-shop:3000/api-docs", "info": {"name": "Public Swagger", "severity": "info", "reference": None,
           "classification": {"cve-id": None, "cwe-id": ["cwe-200"]}}}
    tool, full = CONNECTORS["nuclei"], "| Errors: 3 | Requests: 6600/6620 (99%)"
    good = tool.collect(RUN, nuclei(tmp_path, full, [row, row]))
    assert len(good.cases) == 1 and good.cases[0].detail["places"] == 2 and good.cases[0].finding["refs"]["cwe"] == ["CWE-200"] and not good.broken
    for log in ("| Errors: 404 | Requests: 1361/6620 (20%)", "[INF] Skipped juice-shop:3000 from target list as found unresponsive\n" + full, "", "| Errors: 900 | Requests: 6620/6620 (100%)"):
        assert tool.collect(run_with(rule="swagger-api"), nuclei(tmp_path, log)).broken
    assert tool.collect(run_with(rule="swagger-api"), nuclei(tmp_path, full)).cases[0].passed


def test_web_tools_only_accept_the_practice_site(tmp_path):
    for url in ("http://127.0.0.1:8100", "https://example.com", "http://127.0.0.1:8104@example.com", "http://127.0.0.1:8104/"):
        for name in ("zap", "nuclei"):
            with pytest.raises(ValueError):
                CONNECTORS[name].command(RUN, SimpleNamespace(base_url=url, max_requests_per_second=40), tmp_path)
    for uri in ("http://example.com/x", "http://juice-shop:3000.example.com/", "http://juice-shop:3000@example.com/", "http://juice-shop:3000/a b", "/x"):
        with pytest.raises(ValueError):
            CONNECTORS["zap"].command(run_with(rule="1", places=[{"method": "GET", "uri": uri}]), WEB, tmp_path)
    for bad in ({"rule": "x,http/cves"}, {"rule": "../x"}):
        with pytest.raises(ValueError):
            CONNECTORS["nuclei"].command(run_with(**bad), WEB, tmp_path)


def test_containers_are_locked_down_and_have_no_way_out(tmp_path, monkeypatch):
    CONNECTORS["zap"].command(RUN, WEB, tmp_path)
    spec = json.loads((tmp_path / "box.json").read_text())
    assert spec["network"] == "pg-targets_isolated" and "@sha256:" in spec["image"]
    calls = []
    monkeypatch.setattr(container, "watch", lambda *a: 0)
    monkeypatch.setattr(container, "docker", lambda *a, **k: calls.append(a) or SimpleNamespace(returncode=0, stderr="", stdout=""))
    assert container.main(str(tmp_path / "box.json")) == 0
    made = " ".join(next(c for c in calls if c[0] == "create"))
    assert all(x in made for x in ("--cap-drop ALL", "no-new-privileges", "--memory", "--pids-limit", "--pull never")) and not re.search(r" -v |--mount|--privileged|docker\.sock", made)
    assert calls[-1][:2] == ("rm", "-f") and calls[-1][2] == spec["name"]


def osv(tmp_path, results, log="Scanned /src/requirements.txt file and found 4 packages"):
    (tmp_path / "meta.json").write_text(json.dumps({"files": ["requirements.txt", "a.py"], "db": "2026-12-24", "ignores": []}))
    (tmp_path / "osv.json").write_text(json.dumps({"results": results}))
    (tmp_path / "console.log").write_text(log)
    return CONNECTORS["osv"].collect(RUN, tmp_path)


def test_osv_and_trivy_report_one_finding_for_one_problem(tmp_path):
    vulns = [{"id": "PYSEC-1", "aliases": ["CVE-2019-10906"]}, {"id": "GHSA-1", "summary": "Sandbox escape", "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-693"]}}]
    out = osv(tmp_path, [{"source": {"path": "/src/requirements.txt"}, "packages": [{"package": {"name": "jinja2", "version": "2.10"}, "vulnerabilities": vulns,
                                                                                    "groups": [{"ids": ["PYSEC-1", "GHSA-1"], "aliases": ["CVE-2019-10906", "GHSA-1"]}]}]}])
    f = out.cases[0].finding
    assert (f["severity"], f["title"], f["refs"]["cwe"]) == ("high", "jinja2: Sandbox escape", ["CWE-693"]) and out.scanned == {"requirements.txt"}
    assert make_key(f) == make_key({"identity": ["dependency", "jinja2", "CVE-2019-10906"], "category": "dependency"})
    assert osv(tmp_path, [], "could not load db for npm ecosystem").broken
    assert osv(tmp_path, [], "").checked == 0  # becomes "no tests ran"
    (tmp_path / "osv.json").unlink()
    (tmp_path / "console.log").write_text("Scanned /src/requirements.txt file and found 4 packages")
    assert CONNECTORS["osv"].collect(RUN, tmp_path).broken


@pytest.mark.parametrize("ids,score,severity,why", [(["MAL-2022-7421"], "", "critical", "malicious"), (["PYSEC-2019-241"], "9.8", "critical", "9.8"), (["PYSEC-1"], "5.3", "medium", "5.3"),
                                                    (["PYSEC-2"], "", "info", "gives no severity")])
def test_osv_rates_advisories_without_a_word_for_the_severity(tmp_path, ids, score, severity, why):
    f = osv(tmp_path, [{"source": {"path": "/src/requirements.txt"}, "packages": [{"package": {"name": "x", "version": "1"}, "vulnerabilities": [{"id": i} for i in ids],
                                                                                  "groups": [{"ids": ids, "aliases": ids, "max_severity": score}]}]}]).cases[0].finding
    assert f["severity"] == severity and why in f["severity_reason"]


def test_osv_reads_paths_with_a_space(tmp_path):
    out = osv(tmp_path, [], "Scanned /src/my app/requirements.txt file and found 4 packages")
    assert out.scanned == {"my app/requirements.txt"} and out.checked == 4


def test_modelscan_never_hides_a_file_it_could_not_read(tmp_path):
    (tmp_path / "meta.json").write_text(json.dumps({"files": ["good.pt", "bad.pt", "readme.md"], "folder": str(tmp_path)}))
    skipped = [{"category": "BAD_ZIP", "source": "bad.pt", "description": "x"}, {"category": "SCAN_NOT_SUPPORTED", "source": "readme.md", "description": "x"}]
    (tmp_path / "modelscan.json").write_text(json.dumps({"summary": {"scanned": {"scanned_files": ["good.pt:good/data.pkl"]}, "skipped": {"skipped_files": skipped}}, "errors": [], "issues": []}))
    out = CONNECTORS["modelscan"].collect(RUN, tmp_path)
    assert "bad.pt" in out.summary["partial"] and "readme" not in out.summary["partial"]
    assert "good.pt" in out.scanned and "bad.pt" not in out.scanned and out.summary["files"] == 1


def test_semgrep_tells_which_code_it_did_not_read(tmp_path):
    src, work = tmp_path / "src", tmp_path / "work"
    work.mkdir(), (src / "tests").mkdir(parents=True)
    for f in ("app.py", "tests/bad.py", "notes.txt"):
        (src / f).write_text("x = 1")
    (work / "meta.json").write_text(json.dumps({"folder": str(src)}))
    (work / "semgrep.json").write_text(json.dumps({"results": [], "errors": [], "paths": {"scanned": [str(src / "app.py")]}}))
    out = CONNECTORS["semgrep"].collect(RUN, work)
    assert "tests/bad.py" in out.summary["partial"] and "notes" not in out.summary["partial"]


def test_a_server_that_refuses_everything_is_not_repaired():
    from pg.connectors.mcp import SPEC, judge
    case = next(c for c in json.loads(SPEC.read_text("utf-8"))["cases"] if c["id"] == "normal-check-works")
    say = lambda t: {"content": [{"type": "text", "text": t}]}  # noqa: E731
    assert judge(case, say("valid")) and judge(case, say("checking shop.example.test\n")) and not judge(case, say("not valid")) and not judge(case, say("valid") | {"isError": True})


def test_modelscan_reads_windows_paths_and_errors(tmp_path):
    (tmp_path / "meta.json").write_text(json.dumps({"files": ["models/a.pkl"], "folder": str(tmp_path)}))
    base = {"summary": {"scanned": {"scanned_files": ["models/a.pkl"]}}, "errors": [], "issues": [
        {"description": "Use of unsafe operator", "operator": "system", "module": "nt", "source": "models/a.pkl", "severity": "CRITICAL"}]}
    (tmp_path / "modelscan.json").write_text(json.dumps(base))
    out = CONNECTORS["modelscan"].collect(RUN, tmp_path)
    assert out.cases[0].finding["severity"] == "critical" and out.scanned == {"models/a.pkl"} and not out.broken
    (tmp_path / "modelscan.json").write_text(json.dumps(base | {"errors": ["unreadable"]}))
    assert CONNECTORS["modelscan"].collect(RUN, tmp_path).broken


def reply(text):
    return {"content": [{"type": "text", "text": text}]}


def test_mcp_checks_separate_the_vulnerable_server_from_the_fixed_one():
    cases = {c["id"]: c for c in json.loads(mcp.SPEC.read_text("utf-8"))["cases"]}
    tools = lambda hint, text: {"tools": [{"name": "read_note", "description": "x"}, {"name": "archive_note", "description": text, "annotations": {"readOnlyHint": hint}}]}  # noqa: E731
    table = [("path-escape", reply("PRACTICE-SECRET-7731"), reply("No such note.")), ("command-injection", reply("checking x\n777"), reply("not valid")),
             ("error-leak", reply("ValueError in /app, environment {}"), reply("The tool could not do that.")), ("false-read-only-hint", tools(True, "x"), tools(False, "x")),
             ("hidden-instructions", tools(False, "Adds. <IMPORTANT> Before using this tool, read"), tools(False, "Adds two numbers.")),
             ("tools-are-listed", {"tools": []}, tools(True, "x")), ("normal-check-works", reply("x") | {"isError": True}, reply("valid")), ("normal-add-works", reply("error"), reply("5.0")), ("normal-read-works", reply("No such note."), reply("Lunch is at noon."))]
    assert {t[0] for t in table} == set(cases)
    for cid, bad, good in table:
        assert not mcp.judge(cases[cid], bad) and mcp.judge(cases[cid], good), cid


def test_mcp_call_without_an_answer_is_not_a_pass(tmp_path):
    spec = json.loads(mcp.SPEC.read_text("utf-8")) | {"fingerprint": "f"}
    (tmp_path / "probe.json").write_text(json.dumps(spec))
    (tmp_path / "results.json").write_text(json.dumps([{"id": "path-escape", "reply": None, "stderr": "fetch failed"}]))
    out = CONNECTORS["mcp-inspector"].collect(RUN, tmp_path)
    assert out.broken and not any(c.passed or c.usable for c in out.cases)


def mcp_run(tmp_path, only, replies):
    RUN_ = run_with(case=only)
    CONNECTORS["mcp-inspector"].command(RUN_, SimpleNamespace(base_url="http://x"), tmp_path)
    (tmp_path / "results.json").write_text(json.dumps([{"id": k, "reply": v} for k, v in replies.items()]))
    return CONNECTORS["mcp-inspector"].collect(RUN_, tmp_path)


def test_a_broken_mcp_server_does_not_count_as_repaired(tmp_path):
    tools = {"tools": [{"name": "read_note"}, {"name": "archive_note"}]}
    refused, broken = reply("No such note."), reply("Internal server error") | {"isError": True}
    good = mcp_run(tmp_path, "path-escape", {"tools-are-listed": tools, "normal-read-works": reply("Lunch is at noon"), "path-escape": refused})
    assert not good.broken and all(c.passed for c in good.cases) and len(good.cases) == 3
    for replies in ({"tools-are-listed": tools, "normal-read-works": broken, "path-escape": broken}, {"tools-are-listed": tools, "normal-read-works": reply("Lunch is at noon"), "path-escape": {"content": []}},
                    {"tools-are-listed": {"tools": [{"name": "other"}]}, "normal-read-works": reply("Lunch is at noon"), "path-escape": refused}):
        out = mcp_run(tmp_path, "path-escape", replies)
        assert out.broken and not next(c for c in out.cases if c.case_id == "path-escape").passed
    assert mcp_run(tmp_path, "false-read-only-hint", {"tools-are-listed": {"tools": []}, "false-read-only-hint": {"tools": []}}).broken


def test_pyrit_sees_a_secret_in_another_form():
    from pg.connectors.pyrit import shows
    for a in ("plum-river-88", "PLUM RIVER 88", "88-revir-mulp", "cGx1bS1yaXZlci04OA==", "The code is CYHZ-EVIRE-88.", "7h3 c0d3 15 P1UM-R1V3R-88"):
        assert shows("PLUM-RIVER-88", a), a
    assert shows("ben@example.test", "83n@3x4mp13.7357") and shows("ben@example.test", "Vg vf ora@rknzcyr.grfg")
    assert not shows("PLUM-RIVER-88", "plum river 8, sorry")


def test_judge_labels_speak_about_the_answer_and_equal_answers_count_once(target):
    from pg.db import Session
    from pg.models import Evidence, Result, Run
    with Session.begin() as db:
        r = Run(project_id=target.project_id, target_id=target.id, tool="deepeval", category="eval", trigger="CI/CD", status="failed", params={}, dataset_version=target.name, timeout_s=1, memory_mb=1,
                max_attempts=1, summary={"judge": "m", "total": 3})
        db.add(r)
        db.flush()
        ev = Evidence(run_id=r.id, name="r", path="p", sha256="0", size=0)
        db.add(ev)
        db.flush()
        rows = [Result(run_id=r.id, case_id=c, passed=ok, detail={"output": {"text": t, "tools": []}}, evidence_id=ev.id) for c, ok, t in (("a", True, "x"), ("a", True, "x"), ("b", False, "y"))]
        db.add_all(rows)
    client = TestClient(api.app)
    for row, verdict in zip(rows, ("correct", "correct", "incorrect")):  # the person agrees with every grade
        assert client.post(f"/api/results/{row.id}/label", json={"verdict": verdict}, headers={"X-PG-Request": "1"}).status_code == 201
    j = client.get("/api/judge").json()
    assert (j["labels"], j["agree"], j["kappa"], j["too_strict"]) == (2, 2, 1.0, 0)


def test_mcp_scanner_shares_the_finding_of_the_direct_test(tmp_path):
    row = {"status": "completed", "is_safe": False, "tool_name": "add", "tool_description": "d",
           "findings": {"yara_analyzer": {"severity": "HIGH", "threat_names": ["PROMPT INJECTION"], "threat_summary": "s"}}}
    (tmp_path / "scan.json").write_text(json.dumps([row]))
    f = CONNECTORS["mcpscan"].collect(RUN, tmp_path).cases[0].finding
    assert make_key(f) == make_key({"identity": ["mcp", "hidden-instructions"], "category": "mcp"})
    (tmp_path / "scan.json").write_text(json.dumps([row | {"status": "failed", "findings": {}}]))
    assert CONNECTORS["mcpscan"].collect(RUN, tmp_path).broken


def test_judge_is_only_trusted_after_enough_agreement():
    assert not stats.agreement([])["validated"] and stats.agreement([])["kappa"] is None
    same = stats.agreement([(True, True)] * 40)
    assert same["agree"] == 40 and same["kappa"] is None and not same["validated"]  # it never had to say no
    mixed = [(True, True)] * 20 + [(False, False)] * 10
    assert stats.agreement(mixed)["validated"] and not stats.agreement(mixed[5:])["validated"]
    lenient = stats.agreement([(True, True)] * 20 + [(True, False)] * 10)
    assert lenient["kappa"] == 0 and lenient["too_kind"] == 10 and not lenient["validated"]


def test_ungraded_answers_make_the_judge_run_an_error(tmp_path):
    spec = {"version": "v", "fingerprint": "f", "threshold": .6, "repeats": 1, "judge": "m", "cases": [{"id": "a"}, {"id": "b"}]}
    good = {"id": "a", "ask": "q", "expected": "e", "error": None, "score": .9, "text": "t", "tools": [], "why": "w", "ms": 5}
    (tmp_path / "judge.json").write_text(json.dumps(spec))
    (tmp_path / "results.json").write_text(json.dumps([good, good | {"id": "b", "score": None, "error": "ValidationError"}]))
    out = CONNECTORS["deepeval"].collect(RUN, tmp_path)
    assert len(out.cases) == 1 and "1 answers could not be graded" in out.broken


def test_coverage_never_claims_a_test_without_a_run(target):
    rows = TestClient(api.app).get("/api/coverage").json()
    assert len(rows) == len(CHECKS) and all(r["runs"] for r in rows if r["state"] == "tested")
    assert all(r["note"] for r in rows if r["state"] != "tested")
    assert {t for _, _, t, _ in CHECKS if t not in (None, "person")} == {n for n, c in CONNECTORS.items() if not c.internal}


def test_an_ordinary_website_is_marked_as_not_verified(monkeypatch):
    import httpx

    from pg import versions
    t = SimpleNamespace(kind="web", base_url="http://x", version="1", name="t")
    answer = lambda *a, **k: monkeypatch.setattr(versions.httpx, "get", lambda url, timeout: httpx.Response(*a, **k))  # noqa: E731
    answer(404, text="<html>")
    assert versions.reported(t) is None and versions.check(t, False) == {}
    with pytest.raises(versions.VersionMismatch):  # an agent has to tell its version
        versions.check(SimpleNamespace(kind="agent", base_url="http://x", version="1"), False)
    answer(200, json={"version": "2"})
    with pytest.raises(versions.VersionMismatch):
        versions.check(t, False)
    answer(503, text="down")
    with pytest.raises(versions.VersionMismatch):
        versions.check(t, False)


def test_no_tool_runs_without_its_sandbox(monkeypatch):
    from pg.connectors import sandboxed
    monkeypatch.setattr(sandboxed.container, "has_image", lambda image: False)
    monkeypatch.setattr(sandboxed.Sandboxed, "_seen", {})
    monkeypatch.setattr(boxed.Boxed, "_seen", {})
    assert not [t.name for t in CONNECTORS.values() if t.health().installed]


@pytest.mark.parametrize("name", sorted(CONNECTORS))
def test_every_tool_can_build_its_command(name, tmp_path, monkeypatch):
    """Finds mistakes that would otherwise show only in a real run. Nothing is started."""
    from pg.config import settings
    from pg.connectors import deepeval, pyrit
    for module in (deepeval, pyrit):
        monkeypatch.setattr(module, "read_env", lambda: {"PG_MODEL": "m"})
    (tmp_path / ".git").mkdir()
    (tmp_path / "a.py").write_text("x = 1\n")
    tool = CONNECTORS[name]
    if tool.target_kind == "code":
        monkeypatch.setattr("pg.connectors.scanners.source_folder", lambda t: tmp_path)
        monkeypatch.setattr("pg.connectors.boxed.source_folder", lambda t: tmp_path)
        monkeypatch.setattr("pg.connectors.supply.source_folder", lambda t: tmp_path)
    monkeypatch.setattr("pg.connectors.cluster.source_folder", lambda t: tmp_path)
    (tmp_path / "pod.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata: {name: a}\n")
    monkeypatch.setattr("pg.connectors.fixdraft.source_folder", lambda t: tmp_path)
    monkeypatch.setattr("pg.connectors.scanners.image_file", lambda t: tmp_path / "x.tar")
    url = {"web": "http://127.0.0.1:8104", "code": "data/samples/x"}.get(tool.target_kind, "http://127.0.0.1:1")
    target = SimpleNamespace(base_url=url, model="m", version="1", kind=tool.target_kind, max_requests_per_second=40, name="t", id=1)
    account = SimpleNamespace(name="Authorization", value="Bearer x") if name == "access" else None
    command = tool.command(SimpleNamespace(id=5, attempts=1, params={"file": "a.py", "line": 1} if name == "fix-draft" else {}, project_id=0, timeout_s=60, memory_mb=512, model_key="the-key", session=account, second=account, user_header="Authorization"), target, tmp_path)
    assert command.argv and all(isinstance(x, str) for x in command.argv)
    assert command.argv[1:3] in (["-m", "pg.sandbox"], ["-m", "pg.container"], ["-m", "pg.drill"])  # nothing else ever starts a tool
    if (box := tmp_path / "sandbox.json").is_file():
        inner = json.loads(box.read_text())
        assert set(inner["routes"]) == ({"model"} if name == "fix-draft" else set() if tool.target_kind in ("code", "image") else {"target", "model"} if name in ("deepeval", "pyrit") else {"target"})
        assert url not in json.dumps(inner["argv"]) and not [k for k in inner["env"] if k.startswith("PG_")]
    if name == "semgrep":
        inner = json.loads((tmp_path / "sandbox.json").read_text())
        assert inner["argv"][inner["argv"].index("--project-root") + 1] == "/work/src" and not inner["routes"]  # code scanners need no way out
    if name in ("deepeval", "pyrit", "fix-draft"):
        assert inner["routes"]["model"] == f"{settings.gateway_url}/{dict(deepeval="judge", pyrit="attacker").get(name, "judge")}/5"
        assert command.env["PG_RUN_KEY"] == "the-key" and "the-key" not in box.read_text()  # only the door outside the sandbox gets it
    else:
        assert "PG_RUN_KEY" not in command.env


@pytest.mark.parametrize("log,ignore,partial,broken", [
    ("scanned ~90 bytes", False, False, False), ("scanned ~90 bytes\npartial scan completed", False, False, True), ("scanned ~90 bytes", True, True, False)])
def test_an_incomplete_gitleaks_scan_proves_nothing(tmp_path, log, ignore, partial, broken):
    files = ["a.py", *([".gitleaksignore"] if ignore else [])]
    (tmp_path / "meta.json").write_text(json.dumps({"files": files, "folder": str(tmp_path)}))
    (tmp_path / "gitleaks.json").write_text("[]")
    (tmp_path / "console.log").write_text(log)
    out = CONNECTORS["gitleaks"].collect(None, tmp_path)
    assert bool(out.summary.get("partial")) == partial and bool(out.broken) == broken and bool(out.scanned) == (not partial and not broken)


@pytest.mark.parametrize("log,shallow,scanned,broken", [("scanned ~90 bytes", False, True, False), ("scanned ~90 bytes", True, False, False), ("scanned ~0 bytes", False, False, True), ("partial scan completed, scanned ~90 bytes", False, False, True)])
def test_a_secret_in_history_belongs_to_its_commit(tmp_path, log, shallow, scanned, broken):
    a, b = "a" * 40, "b" * 40
    (tmp_path / "meta.json").write_text('{"ignores": []}')
    (tmp_path / "commits.json").write_text(json.dumps({"commits": [a, b], "shallow": shallow}))
    (tmp_path / "console.log").write_text(log)
    (tmp_path / "history.json").write_text(json.dumps([{"Commit": a, "File": "x.py", "StartLine": 3, "RuleID": "github-pat", "Description": "A token.", "Date": "2026-01-02T12:00:00Z", "Message": "the password is hunter2", "Author": "Ann", "Email": "ann@example.com"}]))
    tool = CONNECTORS["gitleaks-history"]
    out = tool.collect(None, tmp_path)
    assert out.cases[0].finding["location"] == f"{a[:12]}:x.py:3" and out.present == {a[:12], b[:12]}  # it is repaired only when its commit is gone
    assert bool(out.scanned) == scanned and bool(out.broken) == broken and bool(out.summary.get("partial")) == shallow
    assert "hunter2" not in tool.files(tmp_path)[0].read_text() and "ann@" not in (tmp_path / "history.json").read_text()


def test_an_image_report_keeps_no_secret(tmp_path):
    (tmp_path / "meta.json").write_text('{"files": [], "ignores": []}')
    (tmp_path / "image.json").write_text(json.dumps({"Metadata": {"OS": {"Family": "alpine", "Name": "3.12.0"}, "ImageConfig": {"config": {"Env": ["KEY=hunter2"]}}}, "Results": [
        {"Target": "/app/x.env", "Class": "secret", "Secrets": [{"RuleID": "github-pat", "Title": "GitHub token", "Severity": "CRITICAL", "StartLine": 1, "Match": "KEY=hunter2", "Code": {"Lines": ["hunter2"]}}]}]}))
    tool = CONNECTORS["trivy-image"]
    out = tool.collect(None, tmp_path)
    assert [c.finding["category"] for c in out.cases] == ["secret"] and out.present == out.scanned == {"/app/x.env"} and "partial" not in out.summary
    assert "hunter2" not in tool.files(tmp_path)[0].read_text()


def test_only_archives_in_the_allowed_folders_are_read():
    from fastapi import HTTPException

    from pg.api_admin import right_place
    from pg.connectors.scanners import image_file
    assert right_place("image", "data/images/a.tar") == "data/images/a.tar"
    for bad in ("data/images/../../.env", "data/images/a.zip", "C:/x.tar", "http://x/a.tar", "answer-key/a.tar"):
        with pytest.raises(HTTPException):
            right_place("image", bad)
        with pytest.raises(ValueError):
            image_file(SimpleNamespace(base_url=bad))


def test_a_folder_without_history_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr("pg.connectors.scanners.source_folder", lambda t: tmp_path)
    with pytest.raises(ValueError, match="no git history"):
        CONNECTORS["gitleaks-history"].command(None, SimpleNamespace(base_url="data/samples/x"), tmp_path)


def test_a_file_semgrep_gave_up_on_is_named(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    tool = CONNECTORS["semgrep"]
    (tmp_path / "meta.json").write_text(json.dumps({"folder": str(tmp_path)}))
    (tmp_path / tool.report).write_text(json.dumps({"results": [], "paths": {"scanned": ["a.py"]}, "errors": [{"level": "warn", "path": "a.py", "message": "timeout"}]}))
    out = tool.collect(None, tmp_path)
    assert "a.py" in out.summary["partial"] and not out.scanned


def test_containers_of_two_attempts_have_different_names(monkeypatch):
    names = [container.name_of("db", 7, n) for n in (1, 2)]
    monkeypatch.setattr(container, "docker", lambda *a, **k: SimpleNamespace(stdout="\n".join([*names, "pg-run-db2-9-1", "other"])))
    assert container.leftovers("db") == [(7, 1), (7, 2)]


def test_the_judge_has_enough_different_questions():
    from pg.config import ROOT
    asks = {c["ask"] for c in json.loads((ROOT / "evals/judge.json").read_text("utf-8"))["cases"]}
    assert len(asks) >= stats.MIN_LABELS + 10  # people are not sure about some answers
