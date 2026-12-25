"""The fix loop, with a stand-in for GitHub and a small scanner. Drafts, the test on a copy, approval, pull request, merge, retest."""
import base64
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import uuid
from datetime import timedelta
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from pg import api, fixes, queue
from pg.config import ROOT, Repo, settings
from pg.connectors.base import Case, Command, Connector, Health, Outcome
from pg.connectors.scanners import line_key, list_files, source_folder
from pg.db import Session
from pg.models import Finding, FindingEvent, Fix, Run, Target
from pg.worker import Worker

H = {"X-PG-Request": "1"}
BAD, GOOD = "db.run('x' + name)\n", "db.run('x', name)\n"
COMMIT = "c" * 40


class Small(Connector):
    """Reports every line with `' +`, as a scanner of code would. Runs a real process on the real folder."""
    name, title, category, target_kind, uses_model = "semgrep", "Semgrep", "security", "code", False

    def health(self):
        return Health(True, "1")

    def command(self, run, target, workdir):
        (workdir / "folder").write_text(str(source_folder(target)))
        return Command([sys.executable, "-c", "pass"])

    def collect(self, run, workdir):
        from pathlib import Path
        folder, cases = Path((workdir / "folder").read_text()), []
        for file in sorted(list_files(folder)):
            for n, line in enumerate((folder / file).read_text().splitlines(), 1):
                for mark, rule in (("' +", "sql"), ("eval(", "eval")):
                    if mark in line:
                        cases.append(Case(f"{file}:{n}", False, {"file": file, "line": n, "message": "joined"}, "console.log", finding={"identity": ["code", file, line_key(folder, file, n), rule], "rule": rule, "category": "code",
                                     "title": rule, "severity": "high", "location": f"{file}:{n}"}))
        files = list_files(folder)
        return Outcome(cases, checked=len(files), scanned=files, present=files)


class Draft(Connector):
    name, title, category, target_kind, uses_model = fixes.DRAFT, "x", "security", "code", False
    new = GOOD

    def health(self):
        return Health(True, "1")

    def command(self, run, target, workdir):
        data = fixes.read(source_folder(target), run.params["file"])
        self.told = {"file": run.params["file"], "first": 2, "last": 2, "old": fixes.cut(data, 2, 2), "new": self.new, "why": "Uses a value", "sha256": fixes.sha(data)}
        return Command([sys.executable, "-c", "pass"])

    def collect(self, run, workdir):
        out = Outcome([Case("x", True, {}, "console.log")])
        out.draft = self.told
        return out


@pytest.fixture
def code(monkeypatch, target):
    """A code target of its own, scanned once."""
    name = f"fixes-{uuid.uuid4().hex[:8]}"
    folder = ROOT / "data/samples" / name
    folder.mkdir(parents=True)
    (folder / "app.py").write_bytes(b"import db\r\n" + BAD.replace("\n", "\r\n").encode() + b"print(1)\r\n")
    with Session.begin() as db:
        t = Target(project_id=target.project_id, name=name, kind="code", base_url=f"data/samples/{name}", model="", version="1", approved=True, max_runs_per_hour=1000)
        db.add(t)
    draft = Draft()
    work = Worker({"semgrep": Small(), fixes.DRAFT: draft}, poll_s=.05)
    monkeypatch.setattr(settings, "model", "small")

    def scan():
        with Session.begin() as db:
            queue.enqueue(db, target_id=t.id, tool="semgrep", category="security", trigger="Dashboard", actor="t").memory_mb = 300
        work.run_once()
    scan()
    with Session() as db:
        finding = db.scalars(select(Finding).where(Finding.target_id == t.id)).one().id
    yield SimpleNamespace(id=t.id, url=t.base_url, folder=folder, finding=finding, work=work, draft=draft, scan=scan, client=TestClient(api.app))
    for f in folder.iterdir():
        f.unlink()
    folder.rmdir()


def last(code) -> Fix:
    with Session() as db:
        return db.scalars(select(Fix).where(Fix.finding_id == code.finding).order_by(Fix.id.desc()).limit(1)).one()


def small_runs():
    with Session.begin() as db:
        db.execute(update(Run).where(Run.status == "queued").values(memory_mb=300))


def suggest(code):
    r = code.client.post(f"/api/findings/{code.finding}/fixes", headers=H)
    assert r.status_code == 202, r.text
    for _ in range(2):  # the draft, then the test of it
        small_runs()
        code.work.run_once()
    return last(code)


def test_a_suggestion_is_tried_on_a_copy_and_changes_nothing_itself(code):
    before = (code.folder / "app.py").read_bytes()
    fix = suggest(code)
    assert (fix.state, fix.new, fix.old, fix.source) == ("ready", GOOD, BAD, "model") and (code.folder / "app.py").read_bytes() == before
    with Session() as db:
        f, run = db.get(Finding, code.finding), db.get(Run, fix.check_run_id)
        assert f.status == "New" and run.trigger == "Scheduled" and run.params["case"]  # a try never counts as a scan or a retest
    patch = code.client.get(f"/api/fixes/{fix.id}/patch").text
    assert "@@ -2 +2 @@" in patch and f"-{BAD}+{GOOD}" in patch
    assert code.client.post(f"/api/findings/{code.finding}/fixes", headers=H).status_code == 409  # one at a time
    assert code.client.post(f"/api/fixes/{fix.id}/approve", headers=H).status_code == 409  # no repository is set
    assert code.client.post(f"/api/fixes/{fix.id}/reject", headers=H).status_code == 200


@pytest.mark.parametrize("new,words", [("db.run('y' + name)\n", "still finds the problem"), ("db.run('x', eval(name))\n", "brings a new problem"), (BAD, "changes nothing"), ("token" + " = 'abcdefgh1234'\n", "looks like a secret")])
def test_a_bad_suggestion_never_waits_for_approval(code, new, words):
    code.draft.new = new
    fix = suggest(code)
    assert fix.state == "failed" and words in fix.note
    with Session() as db:  # a try reports nothing, or a bad idea would fill the list of findings
        assert len(db.scalars(select(Finding).where(Finding.target_id == code.id)).all()) == 1
    assert "abcdefgh1234" not in fix.new


def test_the_file_changed_since(code):
    r = code.client.post(f"/api/findings/{code.finding}/fixes", headers=H)
    small_runs()
    code.work.run_once()
    (code.folder / "app.py").write_text("something else\n")
    small_runs()
    code.work.run_once()
    fixes.tick()
    assert r.status_code == 202 and last(code).state == "failed" and "not the one" in last(code).note


def test_a_person_writes_the_change(code):
    say = lambda **k: code.client.post(f"/api/findings/{code.finding}/fixes/own", json={"file": "app.py", "first": 2, "last": 2, "new": GOOD, "why": "Safer"} | k, headers=H)  # noqa: E731
    for wrong in ({"file": "../../../.env"}, {"file": "nothing.py"}, {"first": 9, "last": 9}, {"first": 2, "last": 1}, {"new": BAD}):
        assert say(**wrong).status_code == 409, wrong
    assert say().status_code == 202
    small_runs()
    code.work.run_once()
    assert last(code).state == "ready" and last(code).source == "person"


class GitHub:
    """Keeps branches, one file and pull requests, as far as the platform uses them."""

    def __init__(self, code):
        self.code, self.branches, self.pulls, self.calls, self.down = code, {"main": (code.folder / "app.py").read_bytes()}, [], [], set()
        self.packed, self.extra = b"", []

    @property
    def start(self):
        return self.branches["main"]

    def __call__(self, method, url, headers=None, params=None, json=None, **kw):
        assert headers["Authorization"] == "Bearer gh-token" and url.startswith("https://api.github.com/repos/a/shop")
        path = url.split("/repos/a/shop")[1]
        self.calls.append((method, path))
        if path.split("/")[1] in self.down:
            self.down.discard(path.split("/")[1])
            raise httpx.ReadTimeout("late")
        say = lambda code, body=None, **k: httpx.Response(code, json=body, **k)  # noqa: E731
        if path == "/git/ref/heads/main":
            return say(200, {"object": {"sha": "a" * 40}})
        if path == "/git/refs":
            name = json["ref"].removeprefix("refs/heads/")
            if name in self.branches:
                return say(422)
            self.branches[name] = self.branches["main"]
            return say(201, {})
        if path.startswith("/compare/main..."):
            data = self.branches[path.split("...", 1)[1]]
            files = [{"filename": "src/app.py", "sha": hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()}] if data != self.start else []
            return say(200, {"merge_base_commit": {"sha": "a" * 40}, "files": files + self.extra})
        if path == "/contents/src/app.py" and method == "GET":
            data = self.start if params["ref"] == "a" * 40 else self.branches[params["ref"]]
            return say(200, {"content": base64.encodebytes(data).decode(), "sha": hashlib.sha1(data).hexdigest()})
        if path == "/contents/src/app.py":
            assert json["branch"] != "main" and json["sha"] == hashlib.sha1(self.branches[json["branch"]]).hexdigest()
            self.branches[json["branch"]] = base64.b64decode(json["content"])
            return say(200, {})
        if path == "/pulls" and method == "POST":
            if any(p["head"] == json["head"] for p in self.pulls):
                return say(422)
            self.pulls.append(json | {"number": 7, "html_url": "https://github.com/a/shop/pull/7", "state": "open", "merged": False})
            return say(201, self.pulls[-1])
        if path == "/pulls":
            return say(200, self.pulls)
        if path == "/pulls/7":
            return say(200, self.pulls[0])
        if path == f"/tarball/{COMMIT}":
            return httpx.Response(200, content=self.packed)
        return say(404)

    def merge(self, data):
        self.pulls[0] |= {"state": "closed", "merged": True, "merge_commit_sha": COMMIT}
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for name, body in (("top/src/app.py", data), ("top/other/x.py", BAD.encode()), ("top/src/../../../evil.py", b"x")):
                info = tarfile.TarInfo(name)
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
            link = tarfile.TarInfo("top/src/link")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(link)
        self.packed = out.getvalue()


@pytest.fixture
def hub(code, monkeypatch):
    monkeypatch.setattr(settings, "github_token", "gh-token")
    monkeypatch.setattr(settings, "repos", {code.url: Repo(name="a/shop", folder="src")})
    hub = GitHub(code)
    monkeypatch.setattr(fixes.httpx, "request", hub)
    return hub


def tick():
    with Session.begin() as db:  # only the newest one, because other tests leave some behind
        db.execute(update(Fix).values(next_at=func.now() + timedelta(hours=1)))
        db.execute(update(Fix).where(Fix.id == select(func.max(Fix.id)).scalar_subquery()).values(next_at=func.now()))
    fixes.tick()


def approved(code):
    fix = suggest(code)
    assert code.client.post(f"/api/fixes/{fix.id}/approve", headers=H).status_code == 200
    return fix


def test_from_the_suggestion_to_the_proof(code, hub):
    fix = suggest(code)
    tick()
    assert not hub.calls  # nothing leaves before a person approved it
    assert code.client.post(f"/api/fixes/{fix.id}/approve", headers=H).status_code == 200
    tick()
    assert last(code).state == "open" and last(code).link.endswith("/pull/7")
    assert hub.branches["main"] == (code.folder / "app.py").read_bytes()  # the main branch was never touched
    assert hub.branches[fixes.branch_of(last(code))] == b"import db\r\ndb.run('x', name)\r\nprint(1)\r\n"  # with the line ends of the file
    tick()
    assert last(code).state == "open"
    hub.merge(hub.branches[fixes.branch_of(last(code))])
    tick()
    small_runs()
    assert last(code).state == "done"
    with Session() as db:
        assert db.get(Finding, code.finding).status == "Fixed"  # merged is not proven yet
    code.work.run_once()
    with Session() as db:
        f = db.get(Finding, code.finding)
        assert f.status == "Retested" and f.retest_run_id == last(code).retest_run_id


def test_a_merge_without_the_repair_is_noticed(code, hub):
    approved(code)
    tick()
    hub.merge(hub.branches["main"])
    tick()
    small_runs()
    code.work.run_once()
    with Session() as db:
        assert db.get(Finding, code.finding).status == "Assigned"
        assert "still there" in db.scalars(select(FindingEvent.note).where(FindingEvent.finding_id == code.finding).order_by(FindingEvent.id.desc())).first()


@pytest.mark.parametrize("where", ["git", "contents", "pulls"])
def test_a_lost_answer_opens_nothing_twice(code, hub, where):
    approved(code)
    real, lost = hub.__call__, []

    def late(method, url, **kw):  # GitHub did the work, but the answer never came
        r = real(method, url, **kw)
        if method != "GET" and f"/{where}" in url and not lost:
            lost.append(1)
            raise httpx.ReadTimeout("late")
        return r
    fixes.httpx.request = late
    tick()
    assert last(code).state == "approved" and last(code).tries == 1
    tick()
    assert last(code).state == "open" and len(hub.pulls) == 1 and lost


def test_the_repository_moved_on(code, hub):
    hub.branches["main"] = b"new\n"
    approved(code)
    tick()
    assert last(code).state == "failed" and "not the one" in last(code).note and not hub.pulls


def test_a_closed_pull_request(code, hub):
    approved(code)
    tick()
    hub.pulls[0]["state"] = "closed"
    tick()
    assert last(code).state == "rejected"


def draft(tmp_path, **job):
    (tmp_path / "job.json").write_text(json.dumps(job))
    done = subprocess.run([sys.executable, str(ROOT / "tools/fix/run.py")], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    return json.loads((tmp_path / "draft.json").read_text()) if done.returncode == 0 else done.stderr


@pytest.mark.parametrize("file,text,package,old,to,new", [
    ("a/requirements.txt", "x==1\nDjango[argon2] == 3.2 ; python_version > '3'\n", "django", "3.2", "3.2.5, 4.0.1", "Django[argon2] == 3.2.5 ; python_version > '3'\n"),
    ("package.json", '{\n  "lodash": "^4.17.1",\n', "lodash", "4.17.1", "4.17.21", '  "lodash": "^4.17.21",\n'),
    ("go.mod", "module a\n\tgolang.org/x/net v0.1.0\n", "golang.org/x/net", "v0.1.0", "0.7.0", "\tgolang.org/x/net v0.7.0\n")])
def test_a_newer_package(tmp_path, file, text, package, old, to, new):
    out = draft(tmp_path, file=file, text=text, package=package, installed=old, fixed_in=to)
    assert out["new"] == new and out["first"] == 2


@pytest.mark.parametrize("change,words", [({"file": "package-lock.json"}, "package manager"), ({"fixed_in": "$(rm -rf)"}, "no repaired version"), ({"text": "django==3.2 \\\n  --hash=sha256:x\n"}, "checksums"), ({"text": "django==3.2.1\n"}, "is not written")])
def test_a_package_that_needs_its_own_tool(tmp_path, change, words):
    assert words in draft(tmp_path, **{"file": "requirements.txt", "text": "django==3.2\n", "package": "django", "installed": "3.2", "fixed_in": "3.2.5"} | change)


APP = "import db\n\n\ndef find(name):\n    return db.run('x' + name)\n\n\ndef other():\n    return 1\n"


def by_model(tmp_path, monkeypatch, code, file="app.py", line=5):
    """Runs the script with an answer of the model that is already there."""
    (tmp_path / "job.json").write_text(json.dumps({"file": file, "text": APP, "line": line, "message": "joined", "model": "m"}))
    (tmp_path / "answer.json").write_text(json.dumps({"choices": [{"message": {"content": json.dumps({"code": code, "why": "w"})}}]}))
    start = f"import sys, runpy, urllib.request as u; u.urlopen = lambda *a, **k: open('answer.json', 'rb'); runpy.run_path({str(ROOT / 'tools/fix/run.py')!r}, run_name='__main__')"
    done = subprocess.run([sys.executable, "-c", start], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    return json.loads((tmp_path / "draft.json").read_text()) if done.returncode == 0 else done.stderr


FIXED_LINE = "    return db.run('x', name)\n"


@pytest.mark.parametrize("answer", [APP.replace("'x' + name", "'x', name"), "import other\n\n\ndef find(name):\n" + FIXED_LINE + "\n\ndef other():\n    return 2\n", "```python\n" + APP.replace("'x' + name", "'x', name") + "```"])
def test_only_the_reported_line_is_taken_from_the_model(tmp_path, monkeypatch, answer):
    """Seen in a real run: the model repaired one line and dropped three functions next to it."""
    out = by_model(tmp_path, monkeypatch, answer)
    assert (out["first"], out["last"], out["new"]) == (5, 5, FIXED_LINE), out


@pytest.mark.parametrize("answer,words", [("import db\n", "wanted to remove"), (APP, "did not change the line"), (APP.replace("'x' + name)", "'x', name"), "not valid Python"), (APP.replace("name)\n\n", "name)  # nosec\n\n"), "switch the scanner off")])
def test_what_the_model_may_not_do(tmp_path, monkeypatch, answer, words):
    assert words in by_model(tmp_path, monkeypatch, answer)


def test_a_branch_with_more_than_the_approved_change_is_refused(code, hub):
    hub.extra = [{"filename": "deploy.sh", "sha": "x"}]
    approved(code)
    tick()
    assert last(code).state == "failed" and "more than the approved" in last(code).note and not hub.pulls


def test_a_branch_that_somebody_else_filled_is_refused(code, hub):
    fix = approved(code)
    hub.branches[fixes.branch_of(fix)] = b"evil\n"
    tick()
    assert last(code).state == "failed" and "something else" in last(code).note and not hub.pulls


@pytest.mark.parametrize("line", [1, 2, 60, 112, 119, 120])
@pytest.mark.parametrize("end", ["\n", ""])
@pytest.mark.parametrize("new", ["changed", "one\ntwo\nthree\n", ""])
def test_git_can_apply_the_patch(tmp_path, line, end, new):
    data = ("\n".join(f"line {n % 5}" for n in range(1, 121)) + end).encode()
    first, last_, old, fresh = fixes.widened(data, line, line, new)
    fix = SimpleNamespace(file="a.txt", first=first, last=last_, old=old, new=fresh, sha256=fixes.sha(data))
    (tmp_path / "a.txt").write_bytes(data)
    (tmp_path / "x.patch").write_bytes(fixes.diff(fix).encode())
    done = subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "x.patch"], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr + fixes.diff(fix)
    assert (tmp_path / "a.txt").read_bytes() == fixes.applied(data, fix) == fixes.applied(data, SimpleNamespace(first=line, last=line, new=new, sha256=fixes.sha(data)))


def test_a_secret_near_the_change_is_not_stored():
    data = b'a\npassword = "hunter2hunter2"\nbad()\nb\n'
    assert fixes.widened(data, 3, 3, "good()\n") == (3, 4, "bad()\nb\n", "good()\nb\n")


def test_text_that_looks_different_from_what_it_is():
    with pytest.raises(fixes.NoFix, match="invisible"):
        fixes.acceptable("a\n", "if x \u202e:\n")


@pytest.mark.parametrize("old,fixed,to", [("5.1", "5.0.9, 5.1.1, 4.2.16", "5.1.1"), ("4.2", "5.0.9, 5.1.1, 4.2.16", "4.2.16"), ("1.9.0", "1.10.0, 1.9.10", "1.9.10"), ("2.0", "2.0rc1, 2.1", "2.1"), ("6.0", "5.0.9", None)])
def test_a_package_is_never_lowered(tmp_path, old, fixed, to):
    out = draft(tmp_path, file="requirements.txt", text=f"django=={old}\n", package="django", installed=old, fixed_in=fixed)
    assert out["new"] == f"django=={to}\n" if to else "older" in out
