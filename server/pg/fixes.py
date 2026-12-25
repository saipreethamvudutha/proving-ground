"""The fix loop: a suggested change is tried on a copy by the scanner that found the problem, a person approves it, a pull
request is opened, and after the merge the merged code is scanned again. Only that last scan can prove the repair.

A suggestion is hostile text like any other tool output. It is only ever written into a copy that a scanner reads, never run.
"""
import base64
import difflib
import hashlib
import io
import logging
import re
import shutil
import tarfile
import tempfile
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session as DbSession

from . import findings, queue
from .clean import clean
from .config import Repo, settings
from .db import Session
from .models import Activity, Finding, FindingSource, Fix, Run, Target

log = logging.getLogger("pg.fixes")
DRAFT = "fix-draft"  # the tool that writes suggestions
SCANNERS = ("semgrep", "trivy", "osv")  # they can say afterwards that a problem is gone from a file
MAX_FILE, MAX_TEXT, TRIES = 1_000_000, 8000, 6
MAX_SNAPSHOT, MAX_FILES = 500 * 1048576, 50_000
BUSY, WAITING = ("drafting", "checking"), ("approved", "open", "merged")
SECRET = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_\w{20,}|-----BEGIN [A-Z ]*PRIVATE|xox[abpr]-\S{10,}|(?i:password|passwd|secret|token|api_?key)[\"']?\s*[:=]\s*[\"'][^\"'\s{}$]{8,}[\"']")

HIDDEN = re.compile("[\u061c\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069]")


class NoFix(Exception):
    """This change can not be made. The text is shown to the person."""


def place(f: Finding, detail: dict) -> tuple[str, int]:
    """File and line of a finding in source code."""
    file = str(detail.get("file") or detail.get("path") or "")
    line = detail.get("line")
    if not file or f.category not in ("code", "infra", "dependency"):
        raise NoFix("a change can be suggested for problems in source code, settings and packages only")
    return file, line if isinstance(line, int) else 0


def read(folder: Path, file: str) -> bytes:
    path = (folder / file).resolve()
    if not path.is_relative_to(folder.resolve()) or ".git" in Path(file).parts or (folder / file).is_symlink() or not path.is_file():
        raise NoFix(f"{file[:200]} is not a file of this target")
    if path.stat().st_size > MAX_FILE:
        raise NoFix("the file is too large")
    data = path.read_bytes()
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise NoFix("the file is not text in UTF-8") from None
    return data


def cut(data: bytes, first: int, last: int) -> str:
    """These lines, counted from 1, with \\n at each end."""
    lines = data.decode("utf-8").splitlines(keepends=True)
    if not 1 <= first <= last <= len(lines):
        raise NoFix("these lines are not in the file")
    return "".join(lines[first - 1:last]).replace("\r\n", "\n")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def applied(data: bytes, fix) -> bytes:
    """The file with the change. It has to be the very file that the change was written for."""
    if sha(data) != fix.sha256:
        raise NoFix("the file is not the one that the change was written for, so it was not applied")
    lines = data.decode("utf-8").splitlines(keepends=True)
    if not 1 <= fix.first <= fix.last <= len(lines):
        raise NoFix("these lines are not in the file")
    end = "\r\n" if lines[fix.first - 1].endswith("\r\n") else "\n"
    new = fix.new.replace("\r\n", "\n")
    if new and not new.endswith("\n") and (fix.last < len(lines) or lines[-1].endswith("\n")):
        new += "\n"
    return "".join([*lines[:fix.first - 1], new.replace("\n", end), *lines[fix.last:]]).encode("utf-8")


def widened(data: bytes, first: int, last: int, new: str) -> tuple[int, int, str, str]:
    """The same change with up to three lines around it, because tools that apply a patch look for them. Lines with a secret stay out."""
    count, new = len(data.decode("utf-8").splitlines()), new.replace("\r\n", "\n")
    a, b = max(1, first - 3), min(count, last + 3)
    before, after = cut(data, a, first - 1) if a < first else "", cut(data, last + 1, b) if b > last else ""
    if SECRET.search(before):
        a, before = first, ""
    if SECRET.search(after):
        b, after = last, ""
    if after and new and not new.endswith("\n"):
        new += "\n"
    return a, b, cut(data, a, b), before + new + after


def diff(fix) -> str:
    """A patch in the usual form, with the line numbers of the whole file."""
    old, new = fix.old, fix.new
    if new and old.endswith("\n") and not new.endswith("\n"):
        new += "\n"  # as in `applied`
    out = []
    for line in difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True), f"a/{fix.file}", f"b/{fix.file}", n=3):
        line = re.sub(r"^@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@", lambda m: f"@@ -{int(m[1]) + fix.first - 1}{m[2] or ''} +{int(m[3]) + fix.first - 1}{m[4] or ''} @@", line)
        out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def acceptable(old: str, new: str) -> None:
    if len(new) > MAX_TEXT or len(old) > MAX_TEXT:
        raise NoFix("the change is too large")
    if new.strip() == old.strip():
        raise NoFix("the change changes nothing")
    if HIDDEN.search(new) or HIDDEN.search(old):
        raise NoFix("these lines hold invisible characters that change the order of the text, so what you see may not be what is there")
    if SECRET.search(old) or SECRET.search(new):
        raise NoFix("these lines hold something that looks like a secret. It is not stored here. Replace the secret, and change the file by hand")


def repo_of(target: Target) -> Repo | None:
    return settings.repos.get(target.base_url)


@contextmanager
def folder_for(run: Run, target: Target):
    """Points the (detached) target to a changed copy, or to the merged code from GitHub. Both are deleted afterwards."""
    from .connectors.scanners import source_folder
    number, commit = run.params.get("fix"), run.params.get("commit")
    if run.tool == DRAFT or not (number or commit):
        yield target
        return
    home = Path(tempfile.mkdtemp(prefix=f"pgfix{run.id}-"))
    folder = home / "src"
    try:
        if commit:
            snapshot(repo_of(target), str(commit), folder)
        else:
            with Session() as db:
                fix = db.get(Fix, number)
            shutil.copytree(source_folder(target), folder, symlinks=True, ignore=shutil.ignore_patterns(".git"))
            changed = applied(read(folder, fix.file), fix)
            (folder / fix.file).write_bytes(changed)
        target.folder = folder
        yield target
    finally:
        shutil.rmtree(home, ignore_errors=True)


def settle(db: DbSession, run: Run, status: str, outcome) -> None:
    """After a draft: try it. After a try: did the scanner that found the problem stay quiet, and did nothing new appear?"""
    fix = db.get(Fix, run.params["fix"], with_for_update=True)
    if fix is None or run.id != (fix.draft_run_id if fix.state == "drafting" else fix.check_run_id) or fix.state not in BUSY:
        return
    if fix.state == "drafting":
        draft = getattr(outcome, "draft", None)
        if status != "passed" or not draft:
            return end(fix, "failed", outcome.broken or "no change was suggested")
        try:
            acceptable(draft["old"], draft["new"])
        except NoFix as exc:
            return end(fix, "failed", str(exc))
        fix.file, fix.first, fix.last, fix.old, fix.new, fix.sha256 = clean(draft["file"]), draft["first"], draft["last"], clean(draft["old"]), clean(draft["new"]), draft["sha256"]
        fix.why = clean(draft["why"])[:1000]
        return try_it(db, fix, "Scheduled", "platform")
    f = db.get(Finding, fix.finding_id)
    bad = [c.finding for c in outcome.cases if c.finding and not c.passed and c.usable]
    keys = {findings.make_key(i): i for i in bad}
    if status == "error" or fix.file not in outcome.scanned:
        return end(fix, "failed", f"the scanner did not read {fix.file} completely after the change, so it proves nothing")
    if f.key in keys or findings.still_there(db, f, run.tool, bad):
        return end(fix, "failed", "the scanner still finds the problem after the change")
    known = set(db.scalars(select(Finding.key).where(Finding.target_id == run.target_id)))
    if extra := [i for k, i in keys.items() if k not in known]:
        return end(fix, "failed", f"the change brings a new problem: {str(extra[0]['title'])[:200]}")
    fix.state, fix.note = "ready", ""


def end(fix: Fix, state: str, note: str = "") -> None:
    fix.state, fix.note = state, clean(note)[:1000]


def try_it(db: DbSession, fix: Fix, trigger: str, actor: str, user_id: int | None = None) -> None:
    """Queues the scanner that found the problem, on a copy with the change."""
    source = db.scalar(select(FindingSource).where(FindingSource.finding_id == fix.finding_id, FindingSource.tool.in_(SCANNERS)).order_by(FindingSource.id.desc()).limit(1))
    try:
        run = queue.enqueue(db, target_id=db.get(Finding, fix.finding_id).target_id, tool=source.tool, category="security", trigger=trigger, actor=actor, user_id=user_id, params={"fix": fix.id, "case": f"change {fix.id}"})
    except (queue.Refused, queue.NotApproved) as exc:
        return end(fix, "failed", str(exc))
    fix.state, fix.check_run_id = "checking", run.id


# From here on: GitHub. Everything can be repeated, so a crash in between costs nothing and opens nothing twice.

def ask(method: str, path: str, ok=(200, 201), **kw) -> httpx.Response:
    r = httpx.request(method, settings.github_api.rstrip("/") + path, timeout=30, follow_redirects=False, headers={"Authorization": f"Bearer {settings.github_token}", "Accept": "application/vnd.github+json"}, **kw)
    if r.status_code == 429 or r.status_code >= 500 or (r.status_code == 403 and r.headers.get("x-ratelimit-remaining") == "0"):
        raise httpx.TransportError(f"GitHub answered with status {r.status_code}")
    if r.status_code not in ok:
        raise NoFix(f"GitHub refused {method} {path.split('?')[0]} with status {r.status_code}")
    return r


def publish(fix: Fix, f: Finding, repo: Repo) -> tuple[int, str]:
    """Branch, commit and pull request. It never merges and never touches another branch."""
    root, branch = f"/repos/{repo.name}", branch_of(fix)
    path = "/".join(p for p in (repo.folder.strip("/"), fix.file) if p)
    if any(p in ("", ".", "..") for p in path.split("/")) or re.search(r"[?#%\\\x00-\x1f]", path):
        raise NoFix("the name of this file can not be used in an address")
    head = ask("GET", f"{root}/git/ref/heads/{repo.branch}").json()["object"]["sha"]
    ask("POST", f"{root}/git/refs", ok=(201, 422), json={"ref": f"refs/heads/{branch}", "sha": head})  # 422: it is there from the last try
    start = ask("GET", f"{root}/compare/{repo.branch}...{branch}").json()["merge_base_commit"]["sha"]
    changed = applied(base64.b64decode(ask("GET", f"{root}/contents/{path}", params={"ref": start}).json()["content"]), fix)
    now = ask("GET", f"{root}/contents/{path}", params={"ref": branch}).json()
    if (there := sha(base64.b64decode(now["content"]))) != sha(changed):
        if there != fix.sha256:
            raise NoFix(f"the branch {branch} holds something else")
        ask("PUT", f"{root}/contents/{path}", json={"message": f"Fix finding {f.id}: {one_line(f.title)}", "content": base64.b64encode(changed).decode(), "sha": now["sha"], "branch": branch})
    # Only what a person approved may go into the request, whoever made the branch.
    seen = ask("GET", f"{root}/compare/{repo.branch}...{branch}").json()["files"]
    if [(x["filename"], x["sha"]) for x in seen] != [(path, hashlib.sha1(b"blob %d\0" % len(changed) + changed, usedforsecurity=False).hexdigest())]:
        raise NoFix(f"the branch {branch} holds more than the approved change")
    from .notify import plain
    body = f"Suggested by Proving Ground for finding {f.id} and approved by a person there.\n\n{plain(fix.why)}\n\nThe scanner no longer finds the problem in a copy with this change. No other test was run.\n\n{settings.public_url}/#/finding/{f.id}"
    r = ask("POST", f"{root}/pulls", ok=(201, 422), json={"title": plain(f"Fix: {one_line(f.title)}")[:250], "head": branch, "base": repo.branch, "body": body})
    if r.status_code == 422:
        there = ask("GET", f"{root}/pulls", params={"head": f"{repo.name.split('/')[0]}:{branch}", "state": "all"}).json()
        if not there:
            raise NoFix("GitHub did not open the pull request")
        return int(there[0]["number"]), str(there[0]["html_url"])
    return int(r.json()["number"]), str(r.json()["html_url"])


def branch_of(fix: Fix) -> str:
    """The same after a crash, and another one for another change with the same number, for example after a restore."""
    return f"proving-ground/fix-{fix.id}-{sha(f'{fix.sha256}{fix.first}{fix.new}{fix.created_at}'.encode())[:10]}"


def one_line(text: str) -> str:
    return " ".join(text.split())[:150]


def snapshot(repo: Repo | None, commit: str, folder: Path) -> None:
    """The code of one commit. Only files and folders are unpacked, and none outside of the folder."""
    if repo is None or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise NoFix("no repository is set for this target")
    r = ask("GET", f"/repos/{repo.name}/tarball/{commit}", ok=(200, 302))
    # GitHub sends the reader to another host with a short-lived address. The token does not go along.
    link, size, packed = r.headers.get("location"), 0, io.BytesIO(r.content if r.status_code == 200 else b"")
    if r.status_code == 302:
        if not str(link).startswith("https://"):
            raise NoFix("GitHub gave no safe address for the code")
        with httpx.stream("GET", link, timeout=120, follow_redirects=False) as s:
            if s.status_code != 200:
                raise httpx.TransportError(f"the code could not be loaded: status {s.status_code}")
            for part in s.iter_bytes():
                size += len(part)
                if size > MAX_SNAPSHOT:
                    raise NoFix("the repository is too large")
                packed.write(part)
        packed.seek(0)
    folder.mkdir(parents=True)
    inner, total, count = [p for p in repo.folder.strip("/").split("/") if p], 0, 0
    with tarfile.open(fileobj=packed, mode="r:gz") as tar:
        for m in tar:
            parts = m.name.split("/")[1:]  # the first part is a folder that GitHub adds
            if not m.isfile() or parts[:len(inner)] != inner or not (rest := parts[len(inner):]) or any(p in ("", ".", "..", ".git") or re.search(r'[\\:\x00]', p) for p in rest):
                continue
            total, count = total + m.size, count + 1
            if total > MAX_SNAPSHOT or count > MAX_FILES:
                raise NoFix("the repository is too large")
            to = folder.joinpath(*rest)
            to.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(m) as src, to.open("wb") as out:
                shutil.copyfileobj(src, out)
    if not count:
        raise NoFix("the commit holds no file in the folder of this target")


def tick() -> bool:
    """One step of one change. Runs in the thread of the worker that keeps house, so it never holds a lock while it waits for GitHub."""
    with Session.begin() as db:
        for fix, run in db.execute(select(Fix, Run).join(Run, Run.id == func.coalesce(Fix.check_run_id, Fix.draft_run_id)).where(Fix.state.in_(BUSY), Run.status.in_(("passed", "failed", "error", "cancelled"))).with_for_update(of=Fix, skip_locked=True).limit(20)):
            end(fix, "failed", f"run {run.id} ended without a result: {run.error[:300] or run.status}")  # a run with a result has settled it already
        fix = db.scalar(select(Fix).where(Fix.state.in_(WAITING), Fix.next_at <= func.now()).order_by(Fix.next_at).limit(1).with_for_update(skip_locked=True))
        if fix is None:
            return False
        fix.next_at = func.now() + timedelta(minutes=2)
        db.flush()
        db.refresh(fix)
        f = db.get(Finding, fix.finding_id)
        repo = repo_of(db.get(Target, f.target_id))
        db.expunge_all()
    values, commit = {}, ""
    try:
        if not repo or not settings.github_token:
            values = {"state": "failed", "note": "no repository is set for this target. Download the change and apply it by hand"}
        elif fix.state == "approved":
            number, link = publish(fix, f, repo)
            values = {"state": "open", "number": number, "link": clean(link)[:500] if link.startswith(("https://", "http://")) else "", "note": "", "tries": 0}
        elif fix.state == "open":
            now = ask("GET", f"/repos/{repo.name}/pulls/{fix.number}").json()
            if now.get("merged") and re.fullmatch(r"[0-9a-f]{40}", str(now.get("merge_commit_sha"))):
                commit = now["merge_commit_sha"]
            elif now.get("state") == "closed":
                values = {"state": "rejected", "note": "the pull request was closed without a merge"}
        elif fix.state == "merged":
            commit = fix.commit
    except NoFix as exc:
        values = {"state": "failed", "note": str(exc)}
    except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
        log.warning("change %s: %s", fix.id, type(exc).__name__)
        values = {"tries": fix.tries + 1, "note": "GitHub did not answer. It is tried again"}
        if fix.state == "approved" and fix.tries + 1 >= TRIES:
            values |= {"state": "failed", "note": "GitHub did not answer"}
    with Session.begin() as db:
        if commit:
            merged(db, fix.id, commit)
        elif values:
            db.execute(update(Fix).where(Fix.id == fix.id, Fix.state == fix.state).values(**values))
            if "state" in values:
                db.add(Activity(actor="platform", action=f"fix.{values['state']}", detail={"finding": fix.finding_id, "fix": fix.id}, project_id=fix.project_id))
    return True


def merged(db: DbSession, number: int, commit: str) -> None:
    """The merge is no proof. The finding waits as Fixed until the scanner has read the merged code."""
    fix = db.get(Fix, number, with_for_update=True)
    if fix.state not in ("open", "merged"):
        return
    fix.state, fix.commit = "merged", commit
    f = db.get(Finding, fix.finding_id, with_for_update=True)
    if f.status in ("New", "Confirmed", "Assigned"):
        findings._move(db, f, "Fixed", "platform", f"The pull request with change {fix.id} was merged")
    if f.status != "Fixed":
        return end(fix, "done", f"merged, but the finding is {f.status}, so it was not tested again")
    source = db.scalar(select(FindingSource).where(FindingSource.finding_id == f.id, FindingSource.tool.in_(SCANNERS)).order_by(FindingSource.id.desc()).limit(1))
    try:
        run = queue.enqueue(db, target_id=f.target_id, tool=source.tool, category="security", trigger="Scheduled", actor="platform", params={"retest_finding": f.id, "case": f"merged change {fix.id}", "commit": commit})
    except (queue.Refused, queue.NotApproved) as exc:
        fix.note = f"The retest waits: {exc}"[:1000]
        return
    fix.state, fix.retest_run_id, fix.note = "done", run.id, ""
