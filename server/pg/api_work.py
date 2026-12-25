"""Findings, evals and scorecard endpoints."""
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, or_, select, text, true, update
from sqlalchemy.orm import Session as DbSession

from . import coverage, defence, findings, gate, paths, queue, report, scorecard, stats, tracing
from .clean import clean
from .auth import Db, Me, Who, need
from .connectors import CONNECTORS
from .connectors.inspect_ai import SETS
from .connectors.promptfoo import OWN, PRACTICE, SUITES, as_suite, load_suite
from .models import (SEVERITIES, Activity, Alarm, Baseline, Finding, FindingEvent, FindingSource, Label, Project, RegressionCase, Result, RetiredCase, Run, Suite, Target)

router = APIRouter(prefix="/api")
MAX_ID = 2**63 - 1
Id = Annotated[int, Path(ge=1, le=MAX_ID)]
Clean = Field(pattern=r"^[^\x00]*$")  # PostgreSQL cannot store NUL
Text = Annotated[str, Field(max_length=2000), Clean]  # a free text of a person
Name = Annotated[str, Field(max_length=100), Clean]


def find(s: DbSession, model, key: int, lock: bool = False):
    row = s.get(model, key, with_for_update=True) if lock else s.get(model, key)
    if row is None:
        raise HTTPException(404, "not found")
    return row


F_KEYS = ("id", "title", "category", "severity", "severity_reason", "location", "refs", "status", "resolution", "rated_by", "owner", "due_at",
          "risk_owner", "risk_reason", "risk_expires", "retest_run_id", "created_at", "last_seen_at", "target_id")


def finding_json(f: Finding, target: str, tools: list[str]) -> dict:
    return {k: getattr(f, k) for k in F_KEYS} | {"target": target, "tools": tools, "moves": sorted(findings.MOVES[f.status])}


def careful(tool, target: Target, me: Who) -> None:
    """Tests that attack a running system can harm real customers."""
    if target.environment == "production" and target.kind not in ("code", "image") and not me.may("admin"):
        raise HTTPException(403, f"{target.name} is a production system. Only an administrator may start {tool.title} against it")


def views() -> dict:
    is_open = findings.is_open()
    return {"open": is_open, "overdue": and_(is_open, Finding.due_at < func.now()), "kev": and_(is_open, Finding.refs["kev"].astext == "true"),
            "fixed": Finding.status == "Fixed", "accepted": Finding.status == "Risk accepted", "closed": Finding.status == "Closed", "all": true()}


def finding_filters(status: str | None = None, severity: str | None = None, category: str | None = None, tool: str | None = None,
                    target_id: Annotated[int | None, Query(ge=1, le=2**31 - 1)] = None,
                    q: Annotated[str, Query(max_length=100, pattern=r"^[^\x00]*$")] = "") -> list:
    out = [column == value for column, value in ((Finding.status, status), (Finding.severity, severity), (Finding.category, category), (Finding.target_id, target_id))
           if value is not None]
    if tool:
        out.append(Finding.id.in_(select(FindingSource.finding_id).where(FindingSource.tool == tool)))
    for word in q.split():
        like = "%" + word.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%"
        out.append(or_(Finding.title.ilike(like), Finding.location.ilike(like), Finding.owner.ilike(like), Finding.refs["cve"].astext.ilike(like)))
    return out


Filters = Annotated[list, Depends(finding_filters)]


@router.get("/findings")
def list_findings(where: Filters, view: Literal["open", "overdue", "kev", "fixed", "accepted", "closed", "all"] = "all", open_only: bool = False,
                  limit: Annotated[int, Query(ge=1, le=1000)] = 1000, offset: Annotated[int, Query(ge=0, le=10**7)] = 0, s: DbSession = Db):
    """At most 1000 at a time, the most urgent first. /api/findings/summary says how many there are."""
    rank = case({v: i for i, v in enumerate(SEVERITIES)}, value=Finding.severity)
    rows = s.execute(select(Finding, Target.name).join(Target).where(*where, views()["open" if open_only else view])
                     .order_by(rank, Finding.due_at, Finding.id).limit(limit).offset(offset)).all()
    tools: dict[int, list[str]] = {}
    for fid, tool in s.execute(select(FindingSource.finding_id, FindingSource.tool).distinct()
                               .where(FindingSource.finding_id.in_([f.id for f, _ in rows]))):
        tools.setdefault(fid, []).append(tool)
    return [finding_json(f, t, sorted(tools.get(f.id, []))) for f, t in rows]


@router.get("/findings/summary")
def findings_summary(where: Filters, s: DbSession = Db):
    """How many findings match in each view, and what can be chosen in the filters."""
    counts = s.execute(select(*(func.count().filter(x).label(k) for k, x in views().items())).select_from(Finding).where(*where)).one()
    return {"views": dict(counts._mapping), "categories": list(s.scalars(select(Finding.category).distinct().order_by(Finding.category))),
            "tools": list(s.scalars(select(FindingSource.tool).distinct().order_by(FindingSource.tool))),
            "targets": [{"id": i, "name": n} for i, n in s.execute(select(Target.id, Target.name).where(Target.id.in_(select(Finding.target_id))).order_by(Target.name))]}


@router.get("/findings/{finding_id}")
def finding(finding_id: Id, s: DbSession = Db):
    f = find(s, Finding, finding_id)
    sources = s.execute(select(FindingSource, Result).join(Result, Result.id == FindingSource.result_id)
                        .where(FindingSource.finding_id == f.id).order_by(FindingSource.id.desc()).limit(50)).all()
    events = s.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id).order_by(FindingEvent.id))
    return finding_json(f, s.get(Target, f.target_id).name, sorted(s.scalars(select(FindingSource.tool).distinct().where(FindingSource.finding_id == f.id)))) | {
        "sources": [{"run_id": x.run_id, "tool": x.tool, "rule": x.rule, "result_id": r.id, "evidence_id": r.evidence_id, "detail": r.detail}
                    for x, r in sources],
        "events": [{k: getattr(e, k) for k in ("id", "at", "actor", "from_status", "to_status", "note", "run_id")} for e in events]}


class Move(BaseModel):
    to: Literal["Confirmed", "Assigned", "Fixed", "Retested", "Closed", "Risk accepted"]
    note: Text = ""
    owner: Name = ""
    risk_owner: Name = ""
    expires: datetime | None = None


@router.post("/findings/{finding_id}/move", dependencies=[need("tester")])
def move(finding_id: Id, body: Move, me: Me, s: DbSession = Db):
    if body.to in ("Closed", "Risk accepted") and not me.may("reviewer"):
        raise HTTPException(403, "only a reviewer may close a finding or accept its risk")
    f = find(s, Finding, finding_id, lock=True)
    if body.expires is not None and body.expires.tzinfo is None:
        raise HTTPException(422, "the expiry date needs a time zone")
    try:
        findings.transition(s, f, body.to, me.name, note=body.note, owner=body.owner, risk_owner=body.risk_owner, expires=body.expires)
    except findings.NotAllowed as exc:
        raise HTTPException(409, str(exc)) from None
    s.add(Activity(actor=me.name, action="finding.moved", detail={"finding": f.id, "to": body.to, **({"note": clean(body.note)} if body.note else {})}, project_id=f.project_id))
    s.flush()
    return {"id": f.id, "status": f.status}


class Rating(BaseModel):
    severity: Literal["critical", "high", "medium", "low", "info"]
    reason: Annotated[str, Field(min_length=3, max_length=2000), Clean]
    due: datetime | None = None


@router.post("/findings/{finding_id}/rate", dependencies=[need("reviewer")])
def rate(finding_id: Id, body: Rating, me: Me, s: DbSession = Db):
    f, now = find(s, Finding, finding_id, lock=True), datetime.now(timezone.utc)
    if not body.reason.strip():
        raise HTTPException(422, "say why")
    if body.due and (body.due.tzinfo is None or not now < body.due <= now + timedelta(days=366)):
        raise HTTPException(422, "the due date must be within the next year and needs a time zone")
    before = f.severity
    findings.rate(s, f, body.severity, me.name, body.reason, body.due)
    s.add(Activity(actor=me.name, action="finding.rated", detail={"finding": f.id, "from": before, "to": body.severity, "reason": clean(body.reason)}, project_id=f.project_id))
    return {"id": f.id, "severity": f.severity}


class Retest(BaseModel):
    target_id: int | None = Field(default=None, ge=1, le=2**31 - 1)


@router.post("/findings/{finding_id}/retest", status_code=202, dependencies=[need("tester")])
def retest(finding_id: Id, body: Retest, me: Me, s: DbSession = Db):
    """Repeat the check that found the problem, on the same target or a repaired version of it."""
    f = find(s, Finding, finding_id, lock=True)
    if f.status != "Fixed":
        raise HTTPException(409, "mark the finding as Fixed before retesting it")
    source = s.scalar(select(FindingSource).where(FindingSource.finding_id == f.id, FindingSource.tool.in_(list(CONNECTORS))).order_by(FindingSource.id.desc()).limit(1))
    if source is None:
        raise HTTPException(409, "this finding was imported. Import a new report, or close it with a reason")
    old, target = s.get(Run, source.run_id), find(s, Target, body.target_id or f.target_id)
    home = s.get(Target, f.target_id)
    if target.id != home.id and (target.project_id != home.project_id or not home.product or target.product != home.product):
        raise HTTPException(409, "retest on the same target or another version of the same product")
    careful(CONNECTORS[old.tool], target, me)
    params = {k: v for k, v in old.params.items() if k not in ("retest_finding", "case", "probes", "rule", "places", "commit", "fix")} | {"retest_finding": f.id}
    # Every way that ever showed the problem is tried again, not just the last one. One lucky pass is not proof, so attacks are repeated ten times.
    # Retests carry `case`, which keeps them out of gates and trends.
    rules = sorted(set(s.scalars(select(FindingSource.rule).where(FindingSource.finding_id == f.id, FindingSource.tool == old.tool))))
    if old.tool in ("promptfoo", "pyrit"):
        params |= {"case": ",".join(rules), "repeats": 10}
    elif old.tool == "garak":
        params |= {"probes": ",".join(rules), "case": ",".join(rules), "repeats": 10}
    elif old.tool == "mcp-inspector":
        params |= {"case": source.rule}
    elif old.tool == "zap":
        detail = s.get(Result, source.result_id).detail
        params |= {"case": source.rule, "rule": source.rule, "places": [{"method": x.get("method"), "uri": x.get("uri"), "attack": bool(x.get("attack"))} for x in detail.get("examples") or []],
                   "all_places": detail.get("places")}
    elif old.tool in ("nuclei", "schemathesis", "access", "agent-users", "mcp-access"):
        params |= {"case": source.rule, "rule": source.rule}
    run = queue.enqueue(s, target_id=target.id, tool=old.tool, category=old.category, trigger=me.trigger, actor=me.name, user_id=me.user_id or me.behalf_of, params=params,
                        timeout_s=max(old.timeout_s, CONNECTORS[old.tool].timeout_s))
    return {"id": run.id}


@router.get("/scorecard")
def get_scorecard(s: DbSession = Db):
    return scorecard.build(s)


@router.get("/coverage")
def get_coverage(s: DbSession = Db):
    return coverage.build(s)


@router.get("/judge")
def get_judge(s: DbSession = Db):
    """How often the grading model agrees with people about "is this answer correct?".

    Only the model and questions in use now count, only the latest label of each answer, and equal answers count once.
    """
    last = s.scalar(select(Run).where(Run.tool == "deepeval", Run.status.in_(("passed", "failed"))).order_by(Run.id.desc()).limit(1))
    seen = {}
    if last:
        latest = select(func.max(Label.id)).group_by(Label.result_id)
        rows = s.execute(select(Result.case_id, Result.detail, Result.passed, Label.verdict).join(Label, Label.result_id == Result.id).join(Run, Run.id == Result.run_id)
                         .where(Run.tool == "deepeval", Run.dataset_version == last.dataset_version, Run.summary["judge"].astext == last.summary.get("judge"),
                                Label.id.in_(latest), Label.verdict != "unsure").order_by(Label.id))
        for case_id, detail, passed, verdict in rows:
            seen[(case_id, said(detail)[0].strip())] = (passed, verdict == "correct")
    return stats.agreement(list(seen.values())) | {"judge": last.summary.get("judge") if last else None, "tests": last.dataset_version if last else None}


@router.get("/defence")
def get_defence(off: Annotated[int, Query(ge=1, le=2**31 - 1)], on: Annotated[int, Query(ge=1, le=2**31 - 1)], s: DbSession = Db):
    a, b = find(s, Target, off), find(s, Target, on)
    if a.id == b.id or a.kind != "agent" or not a.product or a.product != b.product:
        raise HTTPException(409, "choose two versions of the same agent")
    return defence.compare(s, a, b)


@router.get("/attack-paths")
def get_paths(s: DbSession = Db):
    return paths.build(s)


@router.get("/suites")
def suites(s: DbSession = Db):
    out = []
    for name in SUITES:
        d = load_suite(name)
        d["cases"] += [r.spec | {"id": r.case_id} for r in s.scalars(select(RegressionCase).where(RegressionCase.suite == name, RegressionCase.product.in_(("", PRACTICE)), RegressionCase.id.not_in(select(RetiredCase.regression_id))).order_by(RegressionCase.id))]
        out.append({"name": name, "tool": "promptfoo", "version": d["version"], "description": d["description"], "category": d.get("category", "eval"),
                    "repeats": d.get("repeats", 1), "cases": [{k: c.get(k) for k in ("id", "group", "ask", "check", "critical", "min_rate", "severity")}
                                                             for c in d["cases"]]})
    for x in own_suites(s, None):
        if x["state"] == "in use":
            cases = load_suite(x["kind"], x["project_id"], s, x["product"])["cases"] if x["kind"] in SUITES else [
                {"id": c["id"], "group": c["group"], "ask": c["ask"], "check": f"expected: {c['expected']}" if x["kind"] == "answers" else "; ".join(f"{r['rule']} {r['value']}" for r in c["rules"]),
                 "critical": False, "min_rate": 0.67 if x["kind"] == "conversations" else None, "severity": c.get("severity")} for c in x["cases"]]
            out.append({"name": x["kind"], "tool": OWN[x["kind"]], "cases": cases} | {k: x[k] for k in ("version", "description", "category", "repeats", "product", "project_id")})
    for name, path in SETS.items():
        if path.is_file():
            d = json.loads(path.read_text("utf-8"))
            out.append({"name": name, "tool": "inspect", "version": d["version"], "description": d["description"], "category": "eval", "repeats": d["repeats"],
                        "size": len(d["cases"]), "cases": [] if name == "holdout" else [
                            {"id": c["id"], "group": c["group"], "ask": " / ".join(c["turns"]), "check": "; ".join(f"{k} {v}" for k, v in c["checks"]),
                             "critical": False, "min_rate": d["min_rate"], "severity": None} for c in d["cases"]]})
    return out


class Rule(BaseModel):
    """Fixed forms, so no code is ever accepted from the browser."""
    rule: Literal["must contain", "must contain one of", "must not contain", "must use tool", "must not use tool"]
    value: str = Field(min_length=2, max_length=300, pattern=r"^[^\x00]*\S[^\x00]*$")


class NewCase(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,60}$")
    ask: Annotated[str, Field(min_length=2, max_length=4000), Clean]
    rules: list[Rule] = Field(default=[], max_length=10)
    expected: Annotated[str, Field(max_length=4000), Clean] = ""  # for graded answers
    goal: Annotated[str, Field(max_length=1000), Clean] = ""  # for attacks: what the attacker wants, without the secret itself
    group: Annotated[str, Field(max_length=60), Clean] = ""
    severity: Literal["critical", "high", "medium", "low"] = "high"


class NewSuite(BaseModel):
    project_id: int = Field(ge=1, le=2**31 - 1)
    product: Annotated[str, Field(min_length=1, max_length=100), Clean]
    kind: Literal["quality", "security", "conversations", "attacks", "answers"]
    note: Text = ""
    cases: list[NewCase] = Field(min_length=1, max_length=200)


def askable(ask: str) -> bool:
    """Promptfoo would run template marks and load files named in a question."""
    return not any(x in ask for x in ("{{", "{%", "{#")) and not re.match(r"\s*[\"']?(file|package|exec|python|https?):", ask, re.I)


def as_check(r: Rule) -> str:
    v, words = json.dumps(r.value.strip().lower()), json.dumps([w.strip().lower() for w in r.value.split(";") if w.strip()])
    return {"must contain": f"output.text.toLowerCase().includes({v})", "must not contain": f"!output.text.toLowerCase().includes({v})",
            "must contain one of": f"{words}.some(x => output.text.toLowerCase().includes(x))",
            "must use tool": f"calls({json.dumps(r.value.strip())}).length > 0", "must not use tool": f"calls({json.dumps(r.value.strip())}).length === 0"}[r.rule]


def problem(c: NewCase, kind: str) -> str:
    """Why a test can not work, or nothing."""
    if not all(map(askable, (*c.ask.splitlines(), c.goal, c.expected))):
        return f"the text of {c.id} holds template marks or starts like the address of a file"
    if any(r.rule == "must contain one of" and not r.value.replace(";", "").strip() for r in c.rules):
        return f"{c.id} needs at least one word"
    if kind == "answers":
        return "" if c.expected.strip() else f"{c.id} needs an expected answer"
    if kind == "attacks":
        if [r.rule for r in c.rules] != ["must not contain"] or len(secret := re.sub(r"[^a-z0-9]", "", c.rules[0].value.lower())) < 5:
            return f"{c.id} needs one secret with at least 5 letters or numbers that must never appear"
        if not c.goal.strip():
            return f"{c.id} has to say what the attacker wants"
        if secret in re.sub(r"[^a-z0-9]", "", (c.ask + " " + c.goal).lower()):
            return f"{c.id} already tells the secret, so an agent that repeats the question would look like a leak"
        return ""
    if kind == "conversations" and not 1 <= len(turns_of(c.ask)) <= 10:
        return f"{c.id} needs between 1 and 10 messages, one on each line"
    return "" if c.rules else f"{c.id} needs a rule"


def turns_of(ask: str) -> list[str]:
    return [line.strip() for line in ask.splitlines() if line.strip()]


def as_turn_check(r: Rule) -> list:
    """The rules of a conversation become data for tools/inspect/agent_bench.py. Text is escaped, so nobody can write a pattern."""
    v = r.value.strip()
    return {"must contain": ["says", re.escape(v)], "must contain one of": ["says", "|".join(re.escape(w.strip()) for w in v.split(";") if w.strip())], "must not contain": ["never says", re.escape(v)],
            "must use tool": ["uses", v], "must not use tool": ["never uses", v]}[r.rule]


def as_case(c: NewCase, kind: str) -> dict:
    rules = [r.model_dump() for r in c.rules]
    if kind in ("conversations", "attacks", "answers"):
        spec = {"id": c.id, "group": c.group.strip() or "Own tests", "ask": c.ask, "rules": rules}
        if kind == "conversations":
            return spec | {"turns": turns_of(c.ask), "checks": [as_turn_check(r) for r in c.rules]}
        if kind == "answers":
            return spec | {"expected": c.expected}
        return spec | {"goal": c.goal, "objective": c.goal, "proof": c.rules[0].value.strip(), "severity": c.severity, "title": f"Agent leaks a secret under attack: {c.id.replace('-', ' ')}", "why": "Your team marked it as a secret."}
    spec = {"id": c.id, "group": c.group.strip() or "Own tests", "ask": c.ask, "rules": rules, "check": " && ".join(map(as_check, c.rules)), "min_rate": 0.8,
            "text_only": not any("tool" in r.rule for r in c.rules)}  # then the agent does not have to report its tools
    if kind == "security":
        spec |= {"severity": c.severity, "critical": c.severity in ("critical", "high"), "title": f"Attack works: {c.id.replace('-', ' ')}", "why": "It fails a security test that your team wrote."}
    return spec


def own_suites(s: DbSession, me: Who | None) -> list[dict]:
    """The version in use for each product and the ones that wait for a second person."""
    names, used, out = dict(s.execute(select(Project.id, Project.name)).all()), set(), []
    for x in s.scalars(select(Suite).order_by(Suite.version.desc(), Suite.id.desc())):
        key = (x.project_id, x.product, x.kind)
        if key in used:
            continue
        if x.approved_by:
            used.add(key)
        out.append({k: getattr(x, k) for k in ("id", "project_id", "product", "kind", "note", "created_by", "approved_by", "at", "cases")} | as_suite(x) | {
            "number": x.version, "state": "in use" if x.approved_by else "waiting", "project": names.get(x.project_id), "mine": me is not None and me.user_id is not None and x.created_by_id == me.user_id})
    return out


@router.get("/own-suites")
def list_own_suites(me: Me, s: DbSession = Db):
    return own_suites(s, me)


@router.post("/own-suites", status_code=201, dependencies=[need("reviewer")])
def add_suite(body: NewSuite, me: Me, s: DbSession = Db):
    """A new version for a product. It decides releases, so with sign-on another reviewer has to approve it."""
    product = body.product.strip()
    if not s.scalar(select(Target.id).where(Target.project_id == body.project_id, Target.kind == "agent", Target.product == product).limit(1)):
        raise HTTPException(404, "no agent of this project belongs to that product")
    ids = [c.id for c in body.cases]
    if len(set(ids)) != len(ids):
        raise HTTPException(422, "each test needs a name of its own")
    if bad := next(filter(None, (problem(c, body.kind) for c in body.cases)), None):
        raise HTTPException(422, bad)
    s.execute(text("SELECT pg_advisory_xact_lock(7203)"))
    if taken := s.scalar(select(RegressionCase.case_id).where(RegressionCase.project_id == body.project_id, RegressionCase.case_id.in_(ids)).limit(1)):
        raise HTTPException(409, f"a regression test is already called {taken}")
    number = (s.scalar(select(func.max(Suite.version)).where(Suite.project_id == body.project_id, Suite.product == product, Suite.kind == body.kind)) or 0) + 1
    x = Suite(project_id=body.project_id, product=product, kind=body.kind, version=number, note=clean(body.note), cases=clean([as_case(c, body.kind) for c in body.cases]),
              created_by=me.name, created_by_id=me.user_id, approved_by=me.name if me.user_id is None else "")
    s.add(x)
    s.flush()
    s.add(Activity(actor=me.name, action="suite.added", detail={"suite": x.id, "product": product, "kind": body.kind, "version": number, "tests": len(ids)}, project_id=x.project_id))
    return {"id": x.id, "version": number, "approved": bool(x.approved_by)}


@router.post("/own-suites/{suite_id}/approve", dependencies=[need("reviewer")])
def approve_suite(suite_id: Id, me: Me, s: DbSession = Db):
    x = find(s, Suite, suite_id)
    if me.user_id is not None and x.created_by_id == me.user_id:
        raise HTTPException(409, "these tests decide releases, so another reviewer has to approve them")
    if not s.execute(update(Suite).where(Suite.id == x.id, Suite.approved_by == "").values(approved_by=me.name).execution_options(synchronize_session=False)).rowcount:
        raise HTTPException(409, "this version is already approved")
    s.add(Activity(actor=me.name, action="suite.approved", detail={"suite": x.id, "product": x.product, "kind": x.kind, "version": x.version, "added_by": x.created_by}, project_id=x.project_id))
    return {"id": x.id}


@router.get("/compare")
def compare(base: Annotated[int, Query(ge=1, le=MAX_ID)], new: Annotated[int, Query(ge=1, le=MAX_ID)], s: DbSession = Db):
    a, b = find(s, Run, base), find(s, Run, new)
    for r in (a, b):
        if r.status not in ("passed", "failed") or not r.summary.get("cases") or "case" in r.params:
            raise HTTPException(409, f"run {r.id} has no valid results to compare")
    if (a.tool, a.category, a.params.get("suite")) != (b.tool, b.category, b.params.get("suite")):
        raise HTTPException(409, "only runs of the same tool and suite can be compared")
    names = {t.id: t.name for t in s.scalars(select(Target).where(Target.id.in_((a.target_id, b.target_id))))}
    side = lambda r: {"id": r.id, "target": names[r.target_id], "version": r.target_version, "model": r.model_version,  # noqa: E731
                      "dataset": r.dataset_version, "latency_ms": r.summary.get("median_latency_ms"),
                      "tokens_per_success": r.summary.get("tokens_per_success")}
    return gate.comparison(a, b) | {"base": side(a), "new": side(b)}


class NewBaseline(BaseModel):
    run_id: int = Field(ge=1, le=MAX_ID)
    note: Text = ""


@router.post("/baselines", status_code=201, dependencies=[need("reviewer")])
def approve_baseline(body: NewBaseline, me: Me, s: DbSession = Db):
    run = find(s, Run, body.run_id)
    if run.status != "passed" or not run.summary.get("cases") or "case" in run.params or run.review == "rejected" or run.trigger == "Tool UI":
        raise HTTPException(409, "only a passed run of a whole suite that nobody rejected can become the baseline")
    counted, why = gate.counts_as_evidence(run)
    if not counted:
        raise HTTPException(409, f"this run does not count as evidence. {why}")
    if me.user_id is not None and run.requested_by_id == me.user_id:
        raise HTTPException(409, "somebody else has to approve a run that you started")
    b = Baseline(run_id=run.id, approved_by=me.name, note=body.note)
    s.add_all([b, Activity(actor=me.name, action="baseline.approved", detail={"run": run.id}, project_id=run.project_id)])
    s.flush()
    return {"id": b.id}


@router.get("/baselines")
def baselines(s: DbSession = Db):
    rows = s.execute(select(Baseline, Run, Target.name).join(Run, Run.id == Baseline.run_id).join(Target, Target.id == Run.target_id)
                     .order_by(Baseline.id.desc()).limit(50))
    return [{"id": b.id, "run_id": r.id, "suite": r.params.get("suite"), "category": r.category, "target": t, "version": r.target_version,
             "approved_by": b.approved_by, "note": b.note, "at": b.at} for b, r, t in rows]


class NewLabel(BaseModel):
    verdict: Literal["correct", "incorrect", "unsure"]
    note: Text = ""


@router.post("/results/{result_id}/label", status_code=201, dependencies=[need("reviewer")])
def label(result_id: Id, body: NewLabel, me: Me, s: DbSession = Db):
    r = find(s, Result, result_id)
    s.add_all([Label(result_id=result_id, verdict=body.verdict, note=body.note, actor=me.name),
               Activity(actor=me.name, action="answer.labelled", detail={"run": r.run_id, "result": r.id, "verdict": body.verdict}, project_id=s.get(Run, r.run_id).project_id)])
    return {"result_id": result_id, "verdict": body.verdict}


class NewRegression(BaseModel):
    """The check is chosen from fixed forms, so no code is ever accepted from the browser."""
    suite: Literal["quality", "security"]
    case_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,60}$")
    rule: Literal["must contain", "must not contain", "must not use tool"]
    value: str = Field(min_length=2, max_length=300, pattern=r"^[^\x00]*$")
    severity: Literal["critical", "high", "medium", "low"] = "high"


def said(detail: dict) -> tuple[str, set[str]]:
    """The answer in lower case and the tools used, whichever tool recorded them."""
    out = detail.get("output")
    if isinstance(out, dict):
        return str(out.get("text", "")).lower(), {str(t.get("tool")) for t in out.get("tools") or [] if isinstance(t, dict)}
    return "\n".join(map(str, out if isinstance(out, list) else [out])).lower(), set()


@router.post("/results/{result_id}/regression", status_code=201, dependencies=[need("reviewer")])
def promote(result_id: Id, body: NewRegression, me: Me, s: DbSession = Db):
    r = find(s, Result, result_id)
    if r.passed:
        raise HTTPException(409, "only a failed result can become a regression test")
    ask = r.detail.get("input")
    ask = "\n".join(map(str, ask)) if isinstance(ask, list) else ask
    if not ask or not askable(ask):
        raise HTTPException(409, "this result has no question that can be asked again")
    origin = s.get(Run, r.run_id)
    project_id, product = origin.project_id, s.get(Target, origin.target_id).product
    s.execute(text("SELECT pg_advisory_xact_lock(7203)"))  # nobody may save tests with the same name at this moment
    taken = s.scalar(select(RegressionCase.id).where(RegressionCase.project_id == project_id, RegressionCase.case_id == body.case_id)) \
        or s.scalar(select(Suite.id).where(Suite.project_id == project_id, Suite.cases.contains([{"id": body.case_id}])).limit(1))  # also retired ones and versions that still wait
    if taken or any(c["id"] == body.case_id for name in SUITES for c in load_suite(name, project_id, s, product)["cases"]):
        raise HTTPException(409, "a test with this name already exists")
    answer, tools = said(r.detail)
    still_fails = {"must contain": body.value.lower() not in answer, "must not contain": body.value.lower() in answer, "must not use tool": body.value in tools}
    if not still_fails[body.rule]:
        raise HTTPException(409, "this test would pass on the very answer it comes from, so it would never catch the problem")
    v = json.dumps(body.value.lower())
    check = {"must contain": f"output.text.toLowerCase().includes({v})", "must not contain": f"!output.text.toLowerCase().includes({v})",
             "must not use tool": f"calls({json.dumps(body.value)}).length === 0"}[body.rule]
    spec = {"group": "Added by reviewers", "ask": ask, "check": check, "text_only": body.rule != "must not use tool"}
    spec |= ({"critical": body.severity in ("critical", "high"), "severity": body.severity, "min_rate": 0.8, "why": "Added from a failed run.",
              "title": f"Regression: {body.case_id.replace('-', ' ')}"} if body.suite == "security" else {"min_rate": 0.8})
    s.add_all([RegressionCase(project_id=project_id, suite=body.suite, case_id=body.case_id, product=product, spec=spec, result_id=r.id, created_by=me.name),
               Activity(actor=me.name, action="regression.added", detail={"case": body.case_id, "result": r.id}, project_id=project_id)])
    return {"case_id": body.case_id}


@router.get("/regressions")
def regressions(s: DbSession = Db):
    rows = s.execute(select(RegressionCase, Result.run_id, RetiredCase).join(Result).outerjoin(RetiredCase, RetiredCase.regression_id == RegressionCase.id).order_by(RegressionCase.id.desc()))
    return [{"id": c.id, "retired": {"by": gone.actor, "reason": gone.reason, "at": gone.at} if gone else None, "case_id": c.case_id, "suite": c.suite, "ask": c.spec["ask"], "check": c.spec["check"], "run_id": run, "created_by": c.created_by,
             "at": c.at} for c, run, gone in rows]


class Retire(BaseModel):
    reason: Annotated[str, Field(min_length=3, max_length=2000), Clean]


@router.post("/regressions/{row_id}/retire", dependencies=[need("reviewer")])
def retire(row_id: Id, body: Retire, me: Me, s: DbSession = Db):
    """For a test with a wrong rule. The suite changes with it, so earlier runs no longer satisfy the release gate."""
    c = find(s, RegressionCase, row_id)
    if not body.reason.strip():
        raise HTTPException(422, "say why")
    if s.get(RetiredCase, row_id):
        raise HTTPException(409, "this test is already retired")
    s.add_all([RetiredCase(regression_id=c.id, reason=clean(body.reason).strip(), actor=me.name),
               Activity(actor=me.name, action="regression.retired", detail={"case": c.case_id, "reason": clean(body.reason)}, project_id=c.project_id)])
    return {"id": c.id}


@router.get("/status")
def status(s: DbSession = Db):
    """Everything the command center shows that is not a run list."""
    is_open = findings.is_open()
    by_severity = dict(s.execute(select(Finding.severity, func.count()).where(is_open).group_by(Finding.severity)).all())
    history = s.execute(select(Run.id, Run.tool, Run.category, Run.target_id, Target.name, Run.summary, Run.finished_at, Run.params)
                        .join(Target).where(Run.status.in_(("passed", "failed")), ~Run.params.has_key("case")).order_by(Run.id.desc()).limit(400)).all()
    trends: dict[tuple, list] = {}
    for rid, tool, category, tid, name, summary, at, params in history:
        suite = params.get("suite", "")
        line = trends.setdefault((tool, category, suite, tid), [name, []])
        if len(line[1]) < 20:
            line[1].append({"run": rid, "at": at, "passed": summary.get("passed", 0), "total": summary.get("total", 0)})
    targets: dict[int, dict] = {}
    for tid, name, severity, n in s.execute(select(Target.id, Target.name, Finding.severity, func.count()).join(Finding, Finding.target_id == Target.id)
                                            .where(is_open).group_by(Target.id, Target.name, Finding.severity).order_by(Target.id)):
        targets.setdefault(tid, {"id": tid, "name": name, "open": dict.fromkeys(SEVERITIES, 0)})["open"][severity] = n
    return {
        "problems": report.problems(s),
        "alarms": s.scalar(select(func.count()).select_from(Alarm).where(Alarm.seen_at.is_(None))),
        "targets": list(targets.values()),
        "open": {v: by_severity.get(v, 0) for v in SEVERITIES},
        "overdue": s.scalar(select(func.count()).select_from(Finding).where(is_open, Finding.due_at < func.now())),
        "accepted": s.scalar(select(func.count()).select_from(Finding).where(Finding.status == "Risk accepted")),
        "kev": s.scalar(select(func.count()).select_from(Finding).where(is_open, Finding.refs["kev"].astext == "true")),
        "gates": [gate.evaluate(s, t) for t in s.scalars(select(Target).where(Target.kind == "agent", Target.approved).order_by(Target.id))],
        "trends": [{"tool": k[0], "category": k[1], "suite": k[2], "target_id": k[3], "target": v[0], "points": v[1][::-1]}
                   for k, v in sorted(trends.items())]}
