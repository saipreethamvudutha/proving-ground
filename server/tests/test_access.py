"""Two customers of one API. The whole path is real except for the container: practice API, sign-in, door, tool, verdict."""
import json
import os
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import httpx
import pytest

from pg import keys
from pg.config import ROOT, SignIn, settings
from pg.connectors import CONNECTORS

TOOL = CONNECTORS["access"]


@pytest.fixture
def shop(monkeypatch):
    made = []

    def start(mode):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        made.append(subprocess.Popen([sys.executable, str(ROOT / "targets/api/server.py")], env=os.environ | {"MODE": mode, "PORT": str(port), "PRACTICE_PASSWORD": "right-word"}))
        url = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                httpx.get(url + "/health")
                break
            except httpx.HTTPError:
                time.sleep(.1)
        monkeypatch.setattr(settings, "sign_ins", {f"{url}/openapi.json": SignIn(path="/login", body={"user": "practice", "password": "right-word"}, second_body={"user": "second", "password": "right-word"}, token="token", check="/me")})
        return SimpleNamespace(kind="api", base_url=f"{url}/openapi.json", max_requests_per_second=50)
    yield start
    for p in made:
        p.kill()


def test(target, folder, **params):
    run = SimpleNamespace(id=7, attempts=1, tool="access", params=params, memory_mb=512)
    with keys.door(target, run):
        TOOL.command(run, target, folder)
        spec = json.loads((folder / "sandbox.json").read_text())
        for secret in (run.session.value, run.second.value):
            assert secret.split(" ")[1] not in json.dumps(spec)
        done = subprocess.run([sys.executable, str(ROOT / "tools/access/run.py"), target.root, *spec["argv"][3:]], cwd=folder, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        for secret in (run.session.value, run.second.value):
            assert secret.split(" ")[1] not in (folder / "access.json").read_text() + done.stdout
    return TOOL.collect(run, folder)


test.__test__ = False


def test_the_flaw_is_found_and_the_repair_is_proven(shop, tmp_path):
    bad = test(shop("vulnerable"), tmp_path)
    assert [(c.case_id, c.passed) for c in bad.cases] == [("GET /orders/{id}", False)] and not bad.broken
    assert bad.cases[0].finding["refs"]["cwe"] == ["CWE-639"] and bad.summary["public"] == 1  # everybody may read the books
    good = test(shop("fixed"), tmp_path, rule="GET /orders/{id}")
    assert [(c.case_id, c.passed, c.finding["rule"]) for c in good.cases] == [("GET /orders/{id}", True, "GET /orders/{id}")] and not good.broken


def judge(tmp_path, *tried, params=None, **more):
    (tmp_path / "access.json").write_text(json.dumps({"title": "A", "version": "1", "same_lists": [], "operations": [{"path": "/x/{id}", "note": "", "tried": list(tried)}]} | more))
    return TOOL.collect(SimpleNamespace(params=params or {}), tmp_path)


TRY = {"owner": "first", "id": "1", "own": 200, "other": 403, "visitor": 401, "same": False, "bytes": 5, "sha256": "x"}


@pytest.mark.parametrize("change", [{"own": 404}, {"other": 0}, {"other": 500}, {"other": 429}, {"visitor": 200, "other": 200, "same": True}, {"other": 200}])
def test_what_proves_nothing_is_never_a_pass(tmp_path, change):
    out = judge(tmp_path, TRY | change)
    assert not out.cases and out.broken and judge(tmp_path, TRY | change, params={"rule": "GET /x/{id}"}).broken


def test_one_leak_among_refusals_counts(tmp_path):
    assert judge(tmp_path, TRY).cases[0].passed
    out = judge(tmp_path, TRY, TRY | {"id": "2", "other": 200, "same": True}, same_lists=["/y"])
    assert not out.cases[0].passed and "same list at /y" in out.summary["partial"]


def test_two_accounts_have_to_be_two(shop, monkeypatch):
    target = shop("fixed")
    how = settings.sign_ins[target.base_url]
    run = SimpleNamespace(id=7, tool="access", params={})
    for second, words in ((how.body, "same customer"), ({}, "no second test account")):
        monkeypatch.setattr(settings, "sign_ins", {target.base_url: how.model_copy(update={"second_body": second})})
        with pytest.raises(keys.SignInFailed, match=words), keys.door(target, run):
            pass


def test_what_everybody_can_read_is_a_finding(tmp_path):
    out = judge(tmp_path, TRY | {"visitor": 200, "other": 200, "same": True, "visitor_same": True})
    assert [c.passed for c in out.cases] == [False] and "Everybody" in out.cases[0].finding["title"] and not out.broken
