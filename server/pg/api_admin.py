"""People, projects, targets, schedules, run review, emergency stop and connections to other systems."""
import re
import secrets
import shutil
import time
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession, object_session

from . import auth, gate, notify, queue, report, schedules, signing
from .api_work import Id, MAX_ID, Name, Text, careful, find
from .auth import Db, Me, need
from .clean import clean
from .config import settings
from .connectors import CONNECTORS
from .connectors.base import Connector
from .connectors.promptfoo import PRACTICE, fits, own_suite
from .db import Session
from .models import Activity, ApiToken, Control, Finding, Member, ModelCall, MissedRun, Outbox, Project, Run, Schedule, Target, User, WorkerSeen

router = APIRouter(prefix="/api")
Small = Annotated[int, Field(ge=1, le=2**31 - 1)]
Filled = Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[^\x00-\x1f]*\S[^\x00-\x1f]*$")]
SUITES = {"promptfoo": ("quality", "security", "basic"), "inspect": ("conversations", "holdout"), **{name: ("anonymous", "signed-in") for name in ("zap", "schemathesis")}}


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suite: Literal["quality", "security", "basic", "conversations", "holdout", "anonymous", "signed-in"] | None = None
    repeats: int | None = Field(default=None, ge=1, le=20)
    prompts: int | None = Field(default=None, ge=1, le=256)
    minutes: int | None = Field(default=None, ge=1, le=12)
    examples: int | None = Field(default=None, ge=1, le=500)


def checked(tool: Connector, target: Target | None, params: Params, me: auth.Who) -> dict:
    """The settings of a run, or a clear refusal. Used for runs and for schedules."""
    if target is None:
        raise HTTPException(404, "unknown target")
    if tool.internal:
        raise HTTPException(409, "suggestions start from a finding")
    if target.kind != tool.target_kind:
        raise HTTPException(409, f"{tool.title} tests targets of type {tool.target_kind}, not {target.kind}")
    careful(tool, target, me)
    if tool.only_product and target.product != tool.only_product:
        raise HTTPException(409, f"the tests of {tool.title} are written for the practice server, so they say nothing about {target.name}. Use Cisco MCP Scanner")
    out, allowed = params.model_dump(exclude_none=True), SUITES.get(tool.name)
    if tool.practice_only and target.product not in ("", PRACTICE):
        if out.get("suite") == "holdout":
            raise HTTPException(409, f"the hidden test set asks about the shop of the practice agent, so it says nothing about {target.product}")
        if not own_suite(object_session(target), tool.own_kind, target.project_id, target.product):
            raise HTTPException(409, f"{target.product} has no {tool.own_kind} of its own for {tool.title} yet. Write them under Evals, Datasets")
    if tool.name == "access" and target.base_url.rstrip("/") not in report.sign_ins(object_session(target)):
        raise HTTPException(409, f"{target.name} has no test accounts. Add two of them to PG_SIGN_INS, see docs/DEPLOY.md")
    if allowed:
        if out.setdefault("suite", allowed[0]) not in allowed:
            raise HTTPException(422, f"{tool.title} has no suite called {out['suite']}")
        if tool.name == "promptfoo" and not fits(object_session(target), out["suite"], target.project_id, target.product):
            raise HTTPException(409, f"{target.product} has no {out['suite']} tests of its own yet. Write them under Evals, Datasets" if out["suite"] != "basic" else "the basic suite asks about the shop of the practice agent")
        if out["suite"] == "signed-in" and target.base_url not in report.sign_ins(object_session(target)):
            raise HTTPException(409, f"{target.name} has no test account. Add it to PG_SIGN_INS, see docs/DEPLOY.md")
    elif "suite" in out:
        raise HTTPException(422, f"{tool.title} has no suites")
    return out


def note(db: DbSession, me: auth.Who, action: str, detail: dict, project_id: int | None = None) -> None:
    db.add(Activity(actor=me.name, action=action, detail=clean(detail), project_id=project_id))


@router.get("/me")
def about_me(me: Me):
    with Session.begin() as db:  # the menu lists every project of this person, also while one is chosen
        mine = None if me.role == "admin" else me.projects if me.user_id is None else tuple(db.scalars(select(Member.project_id).where(Member.user_id == me.user_id)))
        c = db.get(Control, 1)
        projects = db.scalars(select(Project).where(True if mine is None else Project.id.in_(mine)).order_by(Project.name)).all()
    return {"name": me.name, "role": me.role, "sign_on": bool(settings.oidc_issuer), "projects": [{"id": p.id, "name": p.name} for p in projects],
            "stopped": {"by": c.actor, "reason": c.reason, "at": c.at} if c.stopped else None}


@router.get("/system")
def system(s: DbSession = Db):
    """Is the platform itself healthy?"""
    began = time.perf_counter()
    s.execute(text("SELECT 1"))
    delay = round((time.perf_counter() - began) * 1000, 1)
    now, disk = datetime.now(timezone.utc), shutil.disk_usage(settings.evidence_dir if settings.evidence_dir.is_dir() else settings.evidence_dir.parent)
    waiting = s.execute(select(func.count(), func.min(Run.created_at)).where(Run.status == "queued")).one()
    return {"database_ms": delay, "disk_free_gb": round(disk.free / 2**30, 1), "disk_low": disk.free < report.LOW_DISK, "problems": report.problems(s), "queued": waiting[0], "oldest_queued": waiting[1],
            "workers": [{"id": w.id, "seen_at": w.seen_at, "alive": now - w.seen_at < timedelta(seconds=90)} for w in s.scalars(select(WorkerSeen).order_by(WorkerSeen.seen_at.desc()).limit(20))],
            "channels": report.channels(s), "log_stream": report.log_stream(s), "signing_key": signing.fingerprint(),
            "limits": {"requests": settings.run_max_requests, "steps": settings.run_max_steps, "tokens": settings.run_max_tokens, "seconds": settings.default_timeout_s}}


@router.get("/model-calls")
def model_calls(s: DbSession = Db):
    """What the model server had to do in the last day, by caller. Delay includes waiting in line."""
    c, at = ModelCall, ModelCall.delay_ms
    rows = s.execute(select(c.source, c.model, func.count(), func.count().filter(c.status != 200), func.coalesce(func.sum(func.greatest(c.tries - 1, 0)), 0), func.percentile_cont(0.5).within_group(at), func.percentile_cont(0.95).within_group(at),
                            func.percentile_cont(0.5).within_group(c.waited_ms), func.sum(c.tokens_in), func.sum(c.tokens_out), func.sum(c.cost)).where(c.at > func.now() - timedelta(days=1)).group_by(c.source, c.model).order_by(c.source)).all()
    names = ("source", "model", "calls", "errors", "retries", "median_ms", "p95_ms", "waited_ms", "tokens_in", "tokens_out", "cost")
    return {"rows": [dict(zip(names, (round(v) if isinstance(v, float) else float(v) if n == "cost" else v for n, v in zip(names, r)))) for r in rows],
            "limits": {"concurrency": settings.model_concurrency, "requests_per_minute": settings.model_requests_per_minute, "tokens_per_minute": settings.model_tokens_per_minute, "spend_per_day": settings.model_spend_per_day,
                       "priced": bool(settings.model_price_in or settings.model_price_out)}}


class Reason(BaseModel):
    reason: Annotated[str, Field(min_length=3, max_length=500, pattern=r"^[^\x00]*$")]


@router.post("/stop", dependencies=[need("reviewer")])
def stop(body: Reason, me: Me):
    with Session.begin() as db:  # it covers all projects, so it does not use the limited view
        return {"stopped": queue.stop_all(db, me.name, body.reason)}


@router.post("/release", dependencies=[need("admin")])
def release(me: Me):
    with Session.begin() as db:
        queue.release(db, me.name)
    return {"ok": True}


class Review(BaseModel):
    verdict: Literal["accepted", "rejected"]
    note: Text = ""


@router.post("/runs/{run_id}/review", dependencies=[need("reviewer")])
def review(run_id: Id, body: Review, me: Me, s: DbSession = Db):
    """A run somebody started by hand counts as evidence only after another person looked at it."""
    run = find(s, Run, run_id, lock=True)
    if run.status not in ("passed", "failed"):
        raise HTTPException(409, "only a finished run with a valid result can be reviewed")
    if run.trigger == "Tool UI":
        raise HTTPException(409, "runs from a tool's own screen are exploration and never count as evidence")
    if run.review:
        raise HTTPException(409, f"already {run.review} by {run.reviewed_by}")
    if me.user_id is not None and run.requested_by_id == me.user_id:
        raise HTTPException(409, "somebody else has to review a run that you started")
    if body.verdict == "rejected" and not body.note.strip():
        raise HTTPException(422, "a rejection needs a reason")
    run.review, run.reviewed_by, run.review_note, run.reviewed_at = body.verdict, me.name, clean(body.note), func.now()
    note(s, me, f"run.{body.verdict}", {"run": run.id, "note": body.note}, run.project_id)
    return {"id": run.id, "review": body.verdict}


@router.get("/gate/{target_id}")
def one_gate(target_id: Id, s: DbSession = Db):
    target = find(s, Target, target_id)
    if target.kind != "agent":
        raise HTTPException(409, "only agents have a release gate")
    return gate.evaluate(s, target)


# Schedules

class NewSchedule(BaseModel):
    target_id: Small
    tool: str = Field(max_length=40)
    params: Params = Field(default_factory=Params)
    weekday: int | None = Field(default=None, ge=0, le=6)
    hour: int = Field(ge=0, le=23)
    minute: int = Field(default=0, ge=0, le=59)


@router.get("/schedules")
def list_schedules(me: Me, s: DbSession = Db):
    last = dict(s.execute(select(Run.schedule_id, func.max(Run.id)).where(Run.schedule_id.is_not(None)).group_by(Run.schedule_id)).all())
    return [{k: getattr(x, k) for k in ("id", "tool", "params", "weekday", "hour", "minute", "enabled", "next_at", "created_by", "approved_by", "target_id")} | {"mine": me.user_id is not None and x.created_by_id == me.user_id, "target": t, "last_run": last.get(x.id)}
            for x, t in s.execute(select(Schedule, Target.name).join(Target).order_by(Schedule.enabled.desc(), Schedule.next_at))]


@router.post("/schedules", status_code=201, dependencies=[need("reviewer")])
def add_schedule(body: NewSchedule, me: Me, s: DbSession = Db):
    tool, target = CONNECTORS.get(body.tool), s.get(Target, body.target_id)
    if tool is None:
        raise HTTPException(404, "unknown tool")
    params = checked(tool, target, body.params, me)
    if not target.approved:
        raise HTTPException(403, "this target is not on the approved list")
    x = Schedule(project_id=target.project_id, target_id=target.id, tool=tool.name, params=params, weekday=body.weekday, hour=body.hour, minute=body.minute, created_by=me.name, created_by_id=me.user_id,
                 enabled=me.user_id is None, approved_by=me.name if me.user_id is None else "",  # with one local user there is no second person
                 next_at=schedules.following(body.weekday, body.hour, body.minute, datetime.now(timezone.utc)))
    s.add(x)
    s.flush()
    note(s, me, "schedule.added", {"schedule": x.id, "tool": tool.name, "target": target.name}, target.project_id)
    return {"id": x.id, "next_at": x.next_at}


class Switch(BaseModel):
    enabled: bool


@router.post("/schedules/{schedule_id}", dependencies=[need("reviewer")])
def switch_schedule(schedule_id: Annotated[int, Field(ge=1, le=2**31 - 1)], body: Switch, me: Me, s: DbSession = Db):
    x = find(s, Schedule, schedule_id, lock=True)
    if body.enabled and not x.approved_by:
        if me.user_id is not None and x.created_by_id == me.user_id:
            raise HTTPException(409, "its runs will count as evidence, so another reviewer has to approve this schedule")
        x.approved_by = me.name
        note(s, me, "schedule.approved", {"schedule": x.id, "added_by": x.created_by}, x.project_id)
    x.enabled = body.enabled
    if body.enabled:  # times that passed while it was off were not planned, so they are not missed
        x.next_at = schedules.following(x.weekday, x.hour, x.minute, datetime.now(timezone.utc))
    note(s, me, "schedule.on" if body.enabled else "schedule.off", {"schedule": x.id}, x.project_id)
    return {"id": x.id, "enabled": x.enabled}


@router.get("/missed")
def missed(s: DbSession = Db):
    rows = s.execute(select(MissedRun, Schedule.tool, Target.name).join(Schedule, Schedule.id == MissedRun.schedule_id).join(Target, Target.id == Schedule.target_id)
                     .where(MissedRun.at > func.now() - timedelta(days=14)).order_by(MissedRun.due_at.desc()).limit(100))
    return [{"id": m.id, "tool": tool, "target": target, "due_at": m.due_at, "reason": m.reason} for m, tool, target in rows]


# Tickets and messages

class Ticket(BaseModel):
    channel: Literal["jira", "github"]


@router.post("/findings/{finding_id}/ticket", status_code=202, dependencies=[need("tester")])
def ticket(finding_id: Id, body: Ticket, me: Me, s: DbSession = Db):
    f = find(s, Finding, finding_id, lock=True)
    if not report.channels(s)[body.channel]:
        raise HTTPException(409, f"{body.channel} is not connected. Fill in its settings in {'.env' if settings.runs_tools else 'server.env'}")
    if s.scalar(select(Outbox.id).where(Outbox.finding_id == f.id, Outbox.channel == body.channel, Outbox.state != "failed").limit(1)):
        raise HTTPException(409, "a ticket for this finding was already sent to that system")
    notify.post(s, f.project_id, f"[{f.severity}] {f.title}", f"{f.location}\n{f.severity_reason}\nOwner: {f.owner}. Due {f.due_at:%Y-%m-%d}.\n{settings.public_url}/#/finding/{f.id}",
                to=(body.channel,), finding_id=f.id, actor=me.name, on=report.channels(s))
    note(s, me, "ticket.requested", {"finding": f.id, "channel": body.channel}, f.project_id)
    return {"ok": True}


@router.get("/outbox")
def outbox(finding_id: Annotated[int | None, Field(ge=1, le=MAX_ID)] = None, s: DbSession = Db):
    q = select(Outbox).order_by(Outbox.id.desc()).limit(100)
    if finding_id is not None:
        q = q.where(Outbox.finding_id == finding_id)
    return [{k: getattr(m, k) for k in ("id", "channel", "subject", "state", "attempts", "error", "link", "finding_id", "created_by", "created_at")} for m in s.scalars(q)]


@router.post("/outbox/{message_id}/retry", dependencies=[need("tester")])
def send_again(message_id: Id, me: Me, s: DbSession = Db):
    m = find(s, Outbox, message_id, lock=True)
    if m.state not in ("failed", "unknown"):
        raise HTTPException(409, "only a message that failed can be sent again")
    m.state, m.attempts, m.next_at, m.error = "waiting", 0, func.now(), ""
    note(s, me, "message.again", {"message": m.id}, m.project_id)
    return {"id": m.id}


# Administration

class NewProject(BaseModel):
    name: Filled


@router.post("/projects", status_code=201, dependencies=[need("admin")])
def add_project(body: NewProject, me: Me):
    try:
        with Session.begin() as db:
            p = Project(name=body.name.strip())
            db.add(p)
            db.flush()
            note(db, me, "project.added", {"name": p.name}, p.id)
            return {"id": p.id}
    except IntegrityError:
        raise HTTPException(409, "a project with this name exists") from None


@router.post("/projects/{project_id}", dependencies=[need("admin")])
def rename_project(project_id: Annotated[int, Field(ge=1, le=2**31 - 1)], body: NewProject, me: Me):
    try:
        with Session.begin() as db:
            p = find(db, Project, project_id, lock=True)
            before, p.name = p.name, body.name.strip()
            db.flush()
            note(db, me, "project.renamed", {"from": before, "to": p.name}, p.id)
            return {"id": p.id}
    except IntegrityError:
        raise HTTPException(409, "a project with this name exists") from None


def right_place(kind: str, base_url: str) -> str:
    if kind == "image":
        if not base_url.startswith(("data/images/", "data/samples/")) or ".." in base_url or not base_url.endswith(".tar"):
            raise HTTPException(422, "an image has to be a .tar file in data/images, made with docker save")
    elif kind == "cloud":
        if not re.fullmatch(r"[a-z0-9]{2,20}:[\w.-]{1,100}", base_url):
            raise HTTPException(422, "a cloud account is written as provider and number, for example aws:123456789012")
    elif kind != "code":
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise HTTPException(422, "give a plain http or https address without a password in it")
    elif not base_url.startswith(("data/samples/", "data/checkouts/")) or ".." in base_url:
        raise HTTPException(422, "source code has to be in data/samples or data/checkouts")
    return base_url.rstrip("/")


Place = Annotated[str, Field(min_length=3, max_length=500, pattern=r"^[^\x00-\x20]+$")]


class NewTarget(BaseModel):
    project_id: Small
    name: Filled
    kind: Literal["agent", "web", "api", "mcp", "code", "image", "cloud"]
    base_url: Place
    model: Name = ""
    version: Annotated[str, Field(min_length=1, max_length=50, pattern=r"^[^\x00-\x1f]+$")]
    product: Name = ""
    environment: Literal["practice", "development", "staging", "production"] = "practice"


@router.post("/targets", status_code=201, dependencies=[need("admin")])
def add_target(body: NewTarget, me: Me):
    """A new target can not be scanned until it is approved in a second step."""
    base_url, product = right_place(body.kind, body.base_url), body.product.strip() or (body.name.strip()[:100] if body.kind == "agent" else "")  # the tests of an agent belong to its product
    try:
        with Session.begin() as db:
            find(db, Project, body.project_id)
            t = Target(**body.model_dump() | {"base_url": base_url, "product": product}, approved=False)
            db.add(t)
            db.flush()
            note(db, me, "target.added", {"name": t.name, "address": t.base_url}, t.project_id)
            return {"id": t.id}
    except IntegrityError:
        raise HTTPException(409, "a target with this name exists") from None


class TargetSettings(BaseModel):
    approved: bool | None = None
    name: Filled | None = None
    base_url: Place | None = None
    model: Name | None = None
    product: Name | None = None
    environment: Literal["practice", "development", "staging", "production"] | None = None
    version: Annotated[str, Field(min_length=1, max_length=50, pattern=r"^[^\x00-\x1f]+$")] | None = None
    max_runs_per_hour: int | None = Field(default=None, ge=1, le=1000)
    max_requests_per_second: int | None = Field(default=None, ge=1, le=150)


@router.post("/targets/{target_id}", dependencies=[need("admin")])
def change_target(target_id: Annotated[int, Field(ge=1, le=2**31 - 1)], body: TargetSettings, me: Me, s: DbSession = Db):
    t, change = find(s, Target, target_id, lock=True), body.model_dump(exclude_none=True)
    change |= {k: change[k].strip() for k in ("name", "model", "product", "version") if k in change}
    if t.kind == "agent" and "product" in change and not change["product"]:
        raise HTTPException(422, "an agent needs a product, because its tests belong to the product")
    if "base_url" in change:
        change["base_url"] = right_place(t.kind, change["base_url"])
        if change["base_url"] != t.base_url:  # the approval was for the old address
            if body.approved:
                raise HTTPException(409, "save the new address first. It needs a new approval")
            change["approved"] = False
    change = {k: v for k, v in change.items() if v != getattr(t, k)}
    if change.keys() & {"base_url", "model"}:
        t.changed_at = func.now()
    before = {k: getattr(t, k) for k in change}
    for k, v in change.items():
        setattr(t, k, v)
    try:
        s.flush()
    except IntegrityError:
        raise HTTPException(409, "a target with this name exists") from None
    ended = 0
    if change.get("approved") is False:  # withdrawing approval also ends what is going on
        for run_id in s.scalars(select(Run.id).where(Run.target_id == t.id, Run.status.in_(("queued", "running")))).all():
            ended += queue.cancel(s, run_id, me.name)
    if change:
        note(s, me, "target.changed", {"name": t.name, "from": before, "to": change}, t.project_id)
    return {"id": t.id, "cancelled": ended, "approved": t.approved}


@router.get("/users", dependencies=[need("admin")])
def users():
    with Session.begin() as db:
        member: dict[int, list[int]] = {}
        for u, p in db.execute(select(Member.user_id, Member.project_id)):
            member.setdefault(u, []).append(p)
        return [{"id": u.id, "name": u.name, "role": u.role, "disabled": u.disabled, "last_seen_at": u.last_seen_at, "projects": sorted(member.get(u.id, []))}
                for u in db.scalars(select(User).order_by(User.name))]


class UserSettings(BaseModel):
    disabled: bool = False
    projects: list[Small] = Field(max_length=200)


@router.post("/users/{user_id}", dependencies=[need("admin")])
def change_user(user_id: Annotated[int, Field(ge=1, le=2**31 - 1)], body: UserSettings, me: Me):
    """Roles come from the sign-on server. Here an administrator decides which projects a person sees."""
    if user_id == me.user_id and body.disabled:
        raise HTTPException(409, "you cannot switch off your own account")
    with Session.begin() as db:
        u, wanted = find(db, User, user_id, lock=True), set(body.projects)
        if len(set(db.scalars(select(Project.id).where(Project.id.in_(wanted))))) != len(wanted):
            raise HTTPException(404, "unknown project")
        u.disabled, ended = body.disabled, 0
        db.execute(Member.__table__.delete().where(Member.user_id == u.id))
        db.add_all(Member(user_id=u.id, project_id=p) for p in wanted)
        if body.disabled:
            db.execute(auth.SignIn.__table__.delete().where(auth.SignIn.user_id == u.id))
            ended = db.execute(update(ApiToken).where(ApiToken.created_by_id == u.id, ~ApiToken.revoked).values(revoked=True)).rowcount
        note(db, me, "user.changed", {"name": u.name, "disabled": u.disabled, "projects": sorted(wanted), "tokens_revoked": ended})
    return {"id": user_id, "tokens_revoked": ended}


class NewToken(BaseModel):
    name: Filled
    project_id: Small
    days: int = Field(default=90, ge=1, le=365)


@router.get("/tokens", dependencies=[need("admin")])
def tokens():
    with Session.begin() as db:
        return [{k: getattr(t, k) for k in ("id", "name", "project_id", "created_by", "created_at", "expires_at", "revoked")} for t in db.scalars(select(ApiToken).order_by(ApiToken.id.desc()))]


@router.post("/tokens", status_code=201, dependencies=[need("admin")])
def add_token(body: NewToken, me: Me):
    """The token is shown once. Only its hash is stored."""
    secret = "pgt_" + secrets.token_urlsafe(32)
    with Session.begin() as db:
        find(db, Project, body.project_id)
        db.add(ApiToken(name=body.name.strip(), hash=auth.hashed(secret), project_id=body.project_id, created_by=me.name, created_by_id=me.user_id, expires_at=datetime.now(timezone.utc) + timedelta(days=body.days)))
        note(db, me, "token.added", {"name": body.name}, body.project_id)
    return {"token": secret}


@router.post("/tokens/{token_id}/revoke", dependencies=[need("admin")])
def revoke_token(token_id: Annotated[int, Field(ge=1, le=2**31 - 1)], me: Me):
    with Session.begin() as db:
        t = find(db, ApiToken, token_id)
        db.execute(update(ApiToken).where(ApiToken.id == t.id).values(revoked=True))
        note(db, me, "token.revoked", {"name": t.name}, t.project_id)
    return {"id": token_id}


class Channel(BaseModel):
    channel: Literal["slack", "email", "jira", "github", "webhook"]
    project_id: Small


@router.post("/integrations/test", status_code=202, dependencies=[need("admin")])
def test_channel(body: Channel, me: Me, s: DbSession = Db):
    find(s, Project, body.project_id)
    if not notify.post(s, body.project_id, "Test message from Proving Ground", "If you can read this, the connection works.", to=(body.channel,), actor=me.name, on=report.channels(s)):
        raise HTTPException(409, f"{body.channel} is not connected. Fill in its settings in {'.env' if settings.runs_tools else 'server.env'}")
    note(s, me, "connection.tested", {"channel": body.channel}, body.project_id)
    return {"ok": True}
