"""Suggested changes for findings. Nothing here changes code: the worker does, and only after a person approved it."""
from typing import Annotated

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import fixes, queue, report
from .api_admin import note
from .api_work import Id, find
from .auth import Db, Me, need
from .clean import clean
from .config import settings
from .connectors.scanners import source_folder
from .models import Finding, FindingSource, Fix, Result, Target

router = APIRouter(prefix="/api")
SHOWN = ("id", "state", "source", "file", "first", "last", "old", "new", "why", "note", "created_by", "created_at", "decided_by", "decided_at", "draft_run_id", "check_run_id", "retest_run_id", "link")


def start(s: DbSession, finding_id: int) -> tuple[Finding, Target, dict]:
    f = find(s, Finding, finding_id, lock=True)
    target = s.get(Target, f.target_id)
    detail = s.scalar(select(Result.detail).join(FindingSource, FindingSource.result_id == Result.id).where(FindingSource.finding_id == f.id, FindingSource.tool.in_(fixes.SCANNERS)).order_by(FindingSource.id.desc()).limit(1))
    if target.kind != "code" or detail is None:
        raise HTTPException(409, "a change can be suggested only for findings of Semgrep, Trivy and OSV-Scanner in source code")
    if f.status not in ("New", "Confirmed", "Assigned"):
        raise HTTPException(409, f"this finding is {f.status}, so there is nothing to change")
    if s.scalar(select(Fix.id).where(Fix.finding_id == f.id, Fix.state.in_((*fixes.BUSY, "ready", *fixes.WAITING))).limit(1)):
        raise HTTPException(409, "there is a change for this finding already. Reject it first")
    return f, target, detail


@router.get("/findings/{finding_id}/fixes")
def listed(finding_id: Id, s: DbSession = Db):
    f = find(s, Finding, finding_id)
    rows = s.scalars(select(Fix).where(Fix.finding_id == f.id).order_by(Fix.id.desc()).limit(20)).all()
    target = s.get(Target, f.target_id)
    source = target.kind == "code" and s.scalar(select(FindingSource.id).where(FindingSource.finding_id == f.id, FindingSource.tool.in_(fixes.SCANNERS)).limit(1))
    return {"possible": bool(source) and f.category in ("code", "infra", "dependency"), "pull_requests": target.base_url in report.repos(s), "fixes": [{k: getattr(x, k) for k in SHOWN} for x in rows]}


@router.post("/findings/{finding_id}/fixes", status_code=202, dependencies=[need("tester")])
def suggest(finding_id: Id, me: Me, s: DbSession = Db):
    f, target, detail = start(s, finding_id)
    try:
        file, line = fixes.place(f, detail)
    except fixes.NoFix as exc:
        raise HTTPException(409, str(exc)) from None
    if f.category == "dependency":
        if not detail.get("fixed_in"):
            raise HTTPException(409, "no repaired version was published yet")
        params = {k: str(detail.get(k) or "")[:200] for k in ("package", "installed", "fixed_in")}
    elif not line:
        raise HTTPException(409, "the scanner did not say which line it is")
    elif not settings.model:
        raise HTTPException(409, "no language model is set up. Write the change yourself")
    else:
        params = {"line": line, "message": str(detail.get("message") or f.title)[:1500]}
    fix = Fix(project_id=f.project_id, finding_id=f.id, source="rule" if f.category == "dependency" else "model", state="drafting", created_by=me.name, created_by_id=me.user_id or me.behalf_of)
    s.add(fix)
    s.flush()
    run = queue.enqueue(s, target_id=target.id, tool=fixes.DRAFT, category="security", trigger=me.trigger, actor=me.name, user_id=me.user_id or me.behalf_of, params={"fix": fix.id, "case": f"suggestion {fix.id}", "file": file, **params})
    fix.draft_run_id = run.id
    return {"id": fix.id, "run": run.id}


Line = Annotated[int, Field(ge=1, le=10**7)]


class Own(BaseModel):
    file: Annotated[str, Field(min_length=1, max_length=400, pattern=r"^[^\x00]*$")]
    first: Line
    last: Line
    new: Annotated[str, Field(max_length=fixes.MAX_TEXT, pattern=r"^[^\x00]*$")]
    why: Annotated[str, Field(min_length=3, max_length=1000, pattern=r"^[^\x00]*$")]


@router.post("/findings/{finding_id}/fixes/own", status_code=202, dependencies=[need("tester")])
def own(finding_id: Id, body: Own, me: Me, s: DbSession = Db):
    """A change that a person wrote. It has to pass the same test."""
    f, target, _ = start(s, finding_id)
    try:
        data = fixes.read(source_folder(target), body.file)
        old, new = fixes.cut(data, body.first, body.last), body.new.replace("\r\n", "\n")
        new = new if new.endswith("\n") or not new else new + "\n"
        fixes.acceptable(old, new)
        first, last, old, new = fixes.widened(data, body.first, body.last, new)
    except (fixes.NoFix, ValueError) as exc:
        raise HTTPException(409, str(exc)) from None
    fix = Fix(project_id=f.project_id, finding_id=f.id, source="person", state="checking", created_by=me.name, created_by_id=me.user_id or me.behalf_of, file=clean(body.file), first=first, last=last, old=old, new=clean(new), why=clean(body.why), sha256=fixes.sha(data))
    s.add(fix)
    s.flush()
    fixes.try_it(s, fix, me.trigger, me.name, me.user_id or me.behalf_of)
    if fix.state == "failed":
        raise HTTPException(409, fix.note)
    return {"id": fix.id, "run": fix.check_run_id}


@router.post("/fixes/{fix_id}/approve", dependencies=[need("reviewer")])
def approve(fix_id: Id, me: Me, s: DbSession = Db):
    fix = find(s, Fix, fix_id, lock=True)
    if me.trigger != "Dashboard":
        raise HTTPException(403, "a person has to approve a change, not a token")
    if fix.state != "ready":
        raise HTTPException(409, "only a change that passed its test can be approved")
    if settings.oidc_issuer and fix.source == "person" and fix.created_by_id == me.user_id:
        raise HTTPException(409, "somebody else has to approve a change that you wrote")
    target = s.get(Target, s.get(Finding, fix.finding_id).target_id)
    if target.base_url not in report.repos(s):
        raise HTTPException(409, "no repository is set for this target. Download the change and apply it by hand, or set PG_REPOS, see docs/DEPLOY.md")
    fix.state, fix.decided_by, fix.decided_at, fix.next_at = "approved", me.name, func.now(), func.now()
    note(s, me, "fix.approved", {"fix": fix.id, "finding": fix.finding_id}, fix.project_id)
    return {"id": fix.id}


@router.post("/fixes/{fix_id}/reject", dependencies=[need("tester")])
def reject(fix_id: Id, me: Me, s: DbSession = Db):
    fix = find(s, Fix, fix_id, lock=True)
    if fix.state != "ready":
        raise HTTPException(409, "only a change that waits for a decision can be rejected")
    fix.state, fix.decided_by, fix.decided_at = "rejected", me.name, func.now()
    note(s, me, "fix.rejected", {"fix": fix.id, "finding": fix.finding_id}, fix.project_id)
    return {"id": fix.id}


@router.get("/fixes/{fix_id}/patch")
def patch(fix_id: Id, s: DbSession = Db):
    fix = find(s, Fix, fix_id)
    if not fix.new and not fix.old:
        raise HTTPException(409, "there is no change yet")
    return Response(fixes.diff(fix), media_type="text/plain; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="fix-{fix.id}.patch"', "X-Content-Type-Options": "nosniff"})
