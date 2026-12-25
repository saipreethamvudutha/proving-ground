"""Tests with a test account: the platform signs in, the tool never sees the session. And the results of Schemathesis."""
import base64
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from pg import api, container, keys, versions
from pg.clean import hide, parts_of
from pg.config import Settings, SignIn, settings
from pg.connectors import CONNECTORS
from pg.connectors.base import Health
from pg.db import Session
from pg.models import Project, Target

H = {"X-PG-Request": "1"}
TOKEN = "eyJ.secret-token-91827364"
WEB = "http://127.0.0.1:8104"


@pytest.fixture
def site():
    """Signs in with JSON and a token, or with a form and a cookie."""
    class Site(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, code, value, **headers):
            data = json.dumps(value).encode()
            self.send_response(code)
            for k, v in {"Content-Length": str(len(data)), **headers}.items():
                self.send_header(k.replace("_", "-"), v)
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            if "right-word" not in body:
                return self.answer(401, {"why": body})
            self.answer(200, {"data": {"token": TOKEN}}, **({"Set_Cookie": f"sid={TOKEN}; Path=/"} if self.path == "/form" else {}))

        def do_GET(self):
            sent = f"{self.headers.get('Authorization')} {self.headers.get('Cookie')}"
            if self.path == "/openapi.json":
                return self.answer(200, {"openapi": "3.0.3", "info": {"version": "1.4"}})
            if self.path in ("/open", "/echo"):
                return self.answer(200, {"sent": sent})
            self.answer(200 if TOKEN in sent and not server.closed else 401, {"me": "tester"})
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    server.closed = False
    server.url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def use(monkeypatch, address, **how):
    monkeypatch.setattr(settings, "sign_ins", {address: SignIn(**{"path": "/login", "body": {"user": "u", "password": "right-word"}, "token": "data.token", "check": "/me"} | how)})


def run_of(suite="signed-in", **more):
    return SimpleNamespace(id=7, attempts=1, params={"suite": suite, **more}, memory_mb=3072, timeout_s=900)


def test_an_api_tool_gets_a_stand_in_and_never_the_session(site, monkeypatch, tmp_path):
    address = f"{site.url}/openapi.json"
    use(monkeypatch, address)
    target, run = SimpleNamespace(kind="api", base_url=address, max_requests_per_second=50), run_of()
    with keys.door(target, run):
        assert versions.reported(target) == "1.4"
        assert httpx.get(f"{target.root}/me").status_code == 401  # a call without the stand-in stays without an account
        assert httpx.get(f"{target.root}/me", headers={"Authorization": "Bearer something-else"}).status_code == 401
        signed = {"Authorization": f"Bearer {keys.STAND_IN}"}
        assert httpx.get(f"{target.root}/me", headers=signed).status_code == 200
        assert TOKEN not in httpx.get(f"{target.root}/echo", headers=signed).text
        cmd = CONNECTORS["schemathesis"].command(run, target, tmp_path)
        spec = json.loads((tmp_path / "sandbox.json").read_text())
        assert spec["routes"] == {"target": target.root} and f"Authorization: Bearer {keys.STAND_IN}" in spec["argv"]
        assert TOKEN not in (tmp_path / "sandbox.json").read_text() + str(cmd) and run.session.alive()
        site.closed = True
        assert not run.session.alive()
    assert target.base_url == address and not hasattr(target, "root")


def test_a_site_with_a_form_and_a_cookie(site, monkeypatch):
    use(monkeypatch, site.url, path="/form", form=True, token="")
    session = keys.Session(SimpleNamespace(kind="web", base_url=site.url))
    assert (session.name, session.value) == ("Cookie", f"sid={TOKEN}") and session.alive()


@pytest.mark.parametrize("how,words", [({"body": {"password": "wrong"}}, "refused with status 401"), ({"check": "/open"}, "also answers without an account"), ({"token": "data.nothing"}, "no usable token"),
                                       ({"expect": "somebody else"}, "still refuses")])
def test_a_sign_in_that_did_not_work_ends_the_run(site, monkeypatch, how, words):
    use(monkeypatch, site.url, **how)
    with pytest.raises(keys.SignInFailed, match=words) as e:
        keys.Session(SimpleNamespace(kind="web", base_url=site.url))
    assert "wrong" not in str(e.value).replace("wrong-", "") and TOKEN not in str(e.value)


def test_no_account_means_no_scan_with_one(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "sign_ins", {})
    with pytest.raises(keys.SignInFailed, match="PG_SIGN_INS"):
        with keys.door(SimpleNamespace(kind="web", base_url="http://127.0.0.1:1"), run_of()):
            pass
    for name in ("zap", "schemathesis"):
        with pytest.raises(ValueError, match="no test account"):
            CONNECTORS[name].command(run_of(), SimpleNamespace(kind="web", base_url=WEB, max_requests_per_second=40), tmp_path)


def test_zap_gets_the_session_without_writing_it_down(monkeypatch, tmp_path, capsys):
    run = run_of()
    run.session = SimpleNamespace(name="Authorization", value=f"Bearer {TOKEN}", pages=["/rest/x"], proof="/api/Cards")
    cmd = CONNECTORS["zap"].command(run, SimpleNamespace(base_url=WEB, max_requests_per_second=40), tmp_path)
    plan = json.loads((tmp_path / "plan.yaml").read_text())
    assert plan["jobs"][0]["requests"][0] == {"url": "http://juice-shop:3000/api/Cards", "method": "GET", "responseCode": 200} and plan["env"]["contexts"][0]["excludePaths"]
    box = json.loads((tmp_path / "box.json").read_text())
    assert box["env"] == {"ZAP_AUTH_HEADER": "Authorization", "ZAP_AUTH_HEADER_SITE": "juice-shop"} and box["secret_env"] == ["ZAP_AUTH_HEADER_VALUE"]
    assert cmd.env["ZAP_AUTH_HEADER_VALUE"] == f"Bearer {TOKEN}" and TOKEN not in "".join(p.read_text() for p in tmp_path.iterdir())

    # Whatever the scanner prints or reports, the session is taken out before it becomes evidence.
    def docker(*a, **k):
        if a[0] == "cp" and a[1].startswith("pg-run"):
            assert a[2] in ("zap.json.raw", "zap.html.raw")  # a run that is stopped now keeps no uncleaned file
            (tmp_path / a[2]).write_text(f'{{"evidence": "Bearer {TOKEN}"}}')
        made.append(a)
        return SimpleNamespace(returncode=0, stderr="", stdout="true\n")
    made = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ZAP_AUTH_HEADER_VALUE", f"Bearer {TOKEN}")
    monkeypatch.setattr(container, "docker", docker)
    monkeypatch.setattr(container, "watch", lambda name, timeout, secret: int(TOKEN.encode() not in secret))
    assert container.main("box.json") == 0
    assert (tmp_path / "zap.json").read_text() == '{"evidence": "[key removed]"}'
    create = next(a for a in made if a[0] == "create")
    assert "ZAP_AUTH_HEADER_VALUE" in create and TOKEN not in " ".join(create)


def test_zap_that_was_not_signed_in_is_an_error(tmp_path):
    (tmp_path / "zap.json").write_text('{"site": []}')
    (tmp_path / "console.log").write_text("Job spider found 9 URLs\nJob requestor finished\nJob spider finished\nJob activeScan finished, time taken: 00:00:09\n")
    assert not CONNECTORS["zap"].collect(run_of(), tmp_path).broken
    with (tmp_path / "console.log").open("a") as f:
        f.write("Difference in response code values for message GET http://x Expected : 200 Received : 401")
    assert "not signed in" in CONNECTORS["zap"].collect(run_of(), tmp_path).broken


@pytest.mark.parametrize("written", ["ab/cd+efgh==", "ab\\/cd+efgh==", "ab%2Fcd%2Befgh%3D%3D", "ab%2fcd%2befgh%3d%3d"])
def test_a_session_is_found_however_it_is_written(written):
    assert hide(written.encode(), parts_of("Bearer ab/cd+efgh==")) == b"[key removed]"


def test_a_mistake_in_the_settings_does_not_print_the_password():
    with pytest.raises(ValueError) as e:
        Settings(sign_ins={"http://x": {"path": "/login", "body": {"password": "FAKEpw123"}}})
    assert "check" in str(e.value) and "FAKEpw123" not in str(e.value)


def test_only_the_practice_site_gets_its_own_first_address(monkeypatch, tmp_path):
    monkeypatch.setitem(settings.web_targets, "https://staging.example", ("net", "https://staging.example"))
    CONNECTORS["zap"].command(run_of("anonymous"), SimpleNamespace(base_url="https://staging.example", max_requests_per_second=40), tmp_path)
    assert [j["type"] for j in json.loads((tmp_path / "plan.yaml").read_text())["jobs"]][:2] == ["spider", "passiveScan-wait"]


def test_a_scan_network_with_a_way_out_is_mentioned(monkeypatch, tmp_path, capsys):
    CONNECTORS["zap"].command(run_of("anonymous"), SimpleNamespace(base_url=WEB, max_requests_per_second=40), tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(container, "watch", lambda *a: 0)
    for closed in ("true", "false"):
        monkeypatch.setattr(container, "docker", lambda *a, **k: SimpleNamespace(returncode=0, stderr="", stdout=closed))
        container.main("box.json")
        assert ("is not closed" in capsys.readouterr().out) == (closed == "false")


def events(tmp_path, rows, log=(), **report):
    b64 = lambda t: {"$base64": base64.b64encode(t.encode()).decode()}  # noqa: E731
    lines = []
    for n, (op, status, body, failed) in enumerate(rows):
        method, path = op.split(" ")
        checks = [{"name": c, "status": "failure", "failure_info": {"failure": {"title": c.title(), "operation": op, "severity": "critical", "message": "m"}}} for c in failed] or [{"name": "x", "status": "success"}]
        lines.append(json.dumps({"ScenarioFinished": {"recorder": {"label": "Stateful tests" if n % 2 else op, "cases": {"a": {"value": {"method": method, "path": path}}}, "checks": {"a": checks},
                     "interactions": {"a": {"status_code": status, "request": {"method": method, "uri": f"http://127.0.0.1:8900/target{path}"}, "response": {"status_code": status, "content": b64(body)}}}}}}))
    ops = len({r[0] for r in rows})
    (tmp_path / "events.ndjson").write_text("\n".join(lines))
    (tmp_path / "report.json").write_text(json.dumps({"complete": True, "stop_reason": "completed", "errors": [], "operations": {"selected": ops, "tested": ops}} | report))
    (tmp_path / "api.json").write_text('{"title": "Shop", "version": "1", "base": ""}')
    (tmp_path / "requests.jsonl").write_text("\n".join(map(json.dumps, log)))
    return tmp_path


def test_broken_promises_of_an_api_become_findings(tmp_path):
    tool = CONNECTORS["schemathesis"]
    out = tool.collect(run_of(), events(tmp_path, [("GET /orders", 200, "[1]", ["ignored_auth"]), ("GET /orders", 200, "[1]", ["ignored_auth"]), ("GET /books", 200, "[]", []), ("POST /books", 400, "no", [])]))
    bad, *good = sorted(out.cases, key=lambda c: c.passed)
    assert (bad.finding["severity"], bad.finding["refs"]["cwe"], bad.finding["rule"], bad.detail["places"]) == ("high", ["CWE-306"], "ignored_auth GET /orders", 2) and len(good) == 2
    assert "POST /books" in out.summary["partial"] and not out.broken  # only refusals were seen there


def test_refusals_of_the_sandbox_are_not_flaws_of_the_api(tmp_path):
    tool, rows, no = CONNECTORS["schemathesis"], [("GET /a", 403, "sandbox: not an allowed request", ["status_code_conformance"]), ("GET /a", 200, "1", [])], "not an allowed request"
    out = tool.collect(run_of(), events(tmp_path, rows, [{"n": 1, "denied": no}]))
    assert [c.passed for c in out.cases] == [True] and out.summary["kept_back"] == 1
    assert not tool.collect(run_of(), events(tmp_path, rows)).cases[0].passed  # the API only pretends to be the sandbox
    assert "limited number" in tool.collect(run_of(), events(tmp_path, rows, [{"denied": "too many requests in one run"}])).broken
    assert "no answer" in tool.collect(run_of(), events(tmp_path, rows, [{"error": "ReadError"}, {"denied": no}])).summary["partial"]


def test_an_api_test_that_did_not_finish_is_an_error(tmp_path):
    tool = CONNECTORS["schemathesis"]
    assert tool.collect(run_of(), tmp_path).broken
    row = ("GET /a", 200, "1", [])
    for report in ({"stop_reason": "interrupted"}, {"complete": False}, {"errors": [{"title": "x"}]}, {"operations": {"selected": 0, "tested": 0}}):
        assert tool.collect(run_of(), events(tmp_path, [row], **report)).broken, report


def test_an_api_retest_needs_a_call_that_works(tmp_path):
    tool, run = CONNECTORS["schemathesis"], run_of(rule="not_a_server_error GET /a", case="x")
    ok = tool.collect(run, events(tmp_path, [("GET /a", 200, "1", [])]))
    assert ok.cases[0].passed and ok.cases[0].finding["rule"] == run.params["rule"]
    assert tool.collect(run, events(tmp_path, [("GET /a", 401, "no", [])])).broken
    open_door = run_of("anonymous", rule="ignored_auth GET /a", case="x")  # proven only by a refusal
    assert tool.collect(open_door, events(tmp_path, [("GET /a", 404, "", [])])).broken and tool.collect(open_door, events(tmp_path, [("GET /a", 401, "", [])])).cases[0].passed
    assert tool.collect(run_of(rule="ignored_auth GET /a"), events(tmp_path, [("GET /a", 401, "", [])])).broken
    assert "chain" in tool.collect(run_of(rule="use_after_free GET /a"), events(tmp_path, [("GET /a", 200, "", [])])).broken
    assert tool.collect(run, events(tmp_path, [("GET /a", 500, "x", ["not_a_server_error"])])).cases[0].passed is False


def test_a_retest_rule_can_not_smuggle_options(tmp_path):
    target = SimpleNamespace(kind="api", base_url="http://127.0.0.1:1/openapi.json", max_requests_per_second=5)
    for rule in ("--app GET /a", "ignored_auth GET a", "ignored_auth TRACE /a", "ignored_auth", "ignored_auth GET /a b"):
        with pytest.raises(ValueError, match="unknown rule"):
            CONNECTORS["schemathesis"].command(run_of("anonymous", rule=rule), target, tmp_path)


def test_who_may_test_what(database, monkeypatch):
    monkeypatch.setattr(settings, "practice_password", "")
    for name in ("zap", "schemathesis", "mcp-inspector"):
        monkeypatch.setattr(type(CONNECTORS[name]), "health", lambda self: Health(True, "1"))
    with Session.begin() as s:
        p = Project(name=uuid.uuid4().hex)
        s.add(p)
        s.flush()
        rows = [Target(project_id=p.id, name=n, kind=k, base_url=u, version="1", model="", approved=True, product=n) for n, k, u in (("a-web", "web", WEB), ("a-api", "api", "http://127.0.0.1:9/openapi.json"), ("a-mcp", "mcp", "http://127.0.0.1:9"))]
        s.add_all(rows)
        s.flush()
        web, api_id, mcp = (t.id for t in rows)
    client = TestClient(api.app)
    start = lambda target, tool, **p: client.post("/api/runs", json={"target_id": target, "tool": tool, "params": p}, headers=H)  # noqa: E731
    assert start(web, "zap", suite="signed-in").status_code == 409 and start(web, "zap").status_code == 202
    assert start(web, "zap", suite="quality").status_code == 422 and start(mcp, "mcp-inspector").status_code == 409
    use(monkeypatch, "http://127.0.0.1:9/openapi.json")
    assert start(api_id, "schemathesis", suite="signed-in", examples=5).status_code == 202
    seen = {t["id"]: t["sign_in"] for t in client.get("/api/targets").json()}
    assert (seen[web], seen[api_id]) == (False, True) and "right-word" not in client.get("/api/targets").text
