"""HTTP API. Requests only read data or change the queue. They never run a tool."""
import socket
import threading
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Annotated
from urllib.parse import unquote, urlsplit

from fastapi import FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import api_admin, api_alarms, api_fixes, auth, boards, evidence, findings, gate, queue, report, reports, tracing
from .config import ROOT, settings
from .connectors import CONNECTORS
from .db import Session
from .api_work import find, router
from .api_admin import Params, checked
from .auth import Db, Me, need
from .models import Control, Evidence, EvidenceRemoved, Finding, Label, Result, Run, Target, WorkerSeen

@asynccontextmanager
async def lifespan(_: FastAPI):
    auth.check_settings()
    # Version checks start each tool once. Do it early, so the first page load is not slow.
    threading.Thread(target=lambda: [c.health() for c in list(CONNECTORS.values())], daemon=True).start()
    yield


app = FastAPI(title="Proving Ground API", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None)  # those pages load scripts from another site
# These checks stop other websites in the user's browser from driving the API.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver", urlsplit(settings.public_url).hostname])

for part in (router, api_admin.router, api_alarms.router, api_fixes.router, reports.router, auth.router):
    app.include_router(part)


def not_allowed(request: Request) -> JSONResponse | None:
    if request.method not in ("GET", "HEAD") and request.headers.get("x-pg-request") != "1":
        return JSONResponse({"detail": "missing X-PG-Request header"}, 403)
    path, size = request.url.path, request.headers.get("content-length", "0")
    if "transfer-encoding" in request.headers or not size.isdigit() or int(size) > (10 * 1048576 if path in ("/api/import/sarif", "/api/import/traffic") else 1048576):
        return JSONResponse({"detail": "the request is too large"}, 413)
    if "\x00" in path or "\x00" in unquote(request.url.query):  # PostgreSQL can not even compare with it
        return JSONResponse({"detail": "the address contains a character that is not allowed"}, 422)
    return None


@app.middleware("http")
async def guard(request: Request, call_next):
    refusal, path = not_allowed(request), request.url.path
    # Everything that is not a page, a sign-in step or the health check needs a known person.
    closed = path.startswith("/api/") and path not in ("/api/health", "/api/ready") or path in ("/docs", "/redoc", "/openapi.json")
    # A key is always looked at, because somebody who tries a planted one does not know our rules.
    me = await run_in_threadpool(auth.identify, request) if (closed and not refusal) or "authorization" in request.headers else None
    if refusal:
        return refusal
    if closed:
        if me is None:
            return JSONResponse({"detail": "please sign in"}, 401)
        request.state.who = auth.chosen(request, me)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    if path.startswith(("/api/", "/auth/")):
        response.headers["Cache-Control"] = "no-store"
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                           "frame-ancestors 'none'; base-uri 'none'")
    return response


@app.exception_handler(queue.Refused)
@app.exception_handler(queue.NotApproved)
async def refused(_: Request, exc: Exception):
    return JSONResponse({"detail": str(exc)}, 403 if isinstance(exc, queue.NotApproved) else 409)


MAX_ID = 2**63 - 1
Id = Annotated[int, Path(ge=1, le=MAX_ID)]


class NewRun(BaseModel):
    target_id: int = Field(ge=1, le=2**31 - 1)
    tool: str
    params: Params = Field(default_factory=Params)
    timeout_s: int | None = Field(default=None, ge=10, le=7200)


def reachable(url: str) -> bool:
    parts = urlsplit(url)
    try:
        socket.create_connection((parts.hostname, parts.port), 0.3).close()
        return True
    except OSError:
        return False


def run_json(r: Run, target: Target) -> dict:
    keys = ("id", "tool", "category", "trigger", "status", "summary", "progress", "error", "tool_version",
            "dataset_version", "target_version", "model_version", "attempts", "cancel_requested", "created_at", "started_at",
            "finished_at", "params", "timeout_s", "requested_by", "review", "reviewed_by", "review_note", "reviewed_at")
    return {k: getattr(r, k) for k in keys} | {"target": target.name, "target_id": target.id}


@app.get("/api/health")
def health():
    with Session() as s:
        s.scalar(select(1))
    return {"ok": True}


@app.get("/api/ready")
def ready():
    """For monitoring. Unlike /api/health it also notices a missing worker, a full disk and a stuck queue."""
    with Session() as s:
        wrong = report.problems(s)
    return JSONResponse({"ok": not wrong, "problems": wrong}, 503 if wrong else 200)


@app.get("/api/metrics")
def metrics(s: DbSession = Db):
    """Numbers for Prometheus. A token for CI works as the bearer token and shows the numbers of its project."""
    count = lambda t, *rule: s.scalar(select(func.count()).select_from(t).where(*rule))  # noqa: E731
    rows = [("workers", "Workers seen in the last 90 seconds", {"": count(WorkerSeen, WorkerSeen.seen_at > func.now() - timedelta(seconds=90))}),
            ("stopped", "1 while the emergency stop is on", {"": int(bool((c := s.get(Control, 1)) and c.stopped))}),
            ("runs", "Runs by state", {f'{{status="{k}"}}': n for k, n in s.execute(select(Run.status, func.count()).group_by(Run.status).order_by(Run.status))}),
            ("open_findings", "Open findings by severity", {f'{{severity="{k}"}}': n for k, n in s.execute(select(Finding.severity, func.count()).where(findings.is_open()).group_by(Finding.severity).order_by(Finding.severity))}),
            ("overdue_findings", "Open findings after their due date", {"": count(Finding, findings.is_open(), Finding.due_at < func.now())})]
    lines = [x for name, about, values in rows for x in (f"# HELP proving_ground_{name} {about}", f"# TYPE proving_ground_{name} gauge", *(f"proving_ground_{name}{k} {v}" for k, v in values.items()))]
    return PlainTextResponse("\n".join(lines) + "\n")


@app.get("/api/targets")
def targets(s: DbSession = Db):
    accounts = report.sign_ins(s)
    return [{"sign_in": t.base_url in accounts} | {k: getattr(t, k) for k in ("id", "name", "kind", "base_url", "model", "version", "product", "approved", "project_id", "environment", "max_runs_per_hour", "max_requests_per_second")}
            for t in s.scalars(select(Target).order_by(Target.id))]


def sees_viewers(me) -> bool:
    """The viewers of the tools show every project, so on a server they are for administrators only, see viewer_access."""
    return not settings.oidc_issuer or me.may("admin")


@app.get("/api/tools")
def tools(me: Me, s: DbSession = Db):
    out, health = [], report.health(s, list(CONNECTORS.values()))
    for c in (c for c in CONNECTORS.values() if not c.internal):
        inside, public = settings.viewers.get(c.viewer, ("", None))
        out.append({"name": c.name, "title": c.title, "category": c.category, "official_ui": c.official_ui, "ui_url": public if sees_viewers(me) else None,
                    "target_kind": c.target_kind, "ui_running": bool(inside) and reachable(inside), **vars(health[c.name])})
    return out


@app.get("/api/tools/{name}/board")
def board(name: str, s: DbSession = Db):
    if name not in CONNECTORS:
        raise HTTPException(404, "unknown tool")
    return boards.build(s, name)


OFFICIAL = (("promptfoo", "Promptfoo", "Every question, answer and check of the Promptfoo suites, side by side."),
            ("inspect", "Inspect View", "Whole conversations with the agent, turn by turn, with the score of each one."),
            ("phoenix", "Phoenix", "Traces: each step, tool call and guard check of an answer, with its time."))


@app.get("/api/dashboards")
def dashboards(me: Me, s: DbSession = Db):
    """The original interfaces of the tools. They open in their own tab and are never copied."""
    places = settings.viewers | ({"phoenix": (settings.trace_url, settings.trace_public_url)} if settings.trace_url else {})
    may = sees_viewers(me)
    return {"viewers": [{"name": n, "title": title, "about": about, "url": places[n][1] if may else None, "running": reachable(places[n][0]), "allowed": may} for n, title, about in OFFICIAL if n in places],
            "reports": boards.reports(s)}


@app.get("/api/viewer-access", status_code=204, dependencies=[need("admin")])
def viewer_access():
    """Asked by the entry server before it opens an official viewer. Those viewers show the runs of every project, so only administrators may."""


@app.get("/api/overview")
def overview(s: DbSession = Db):
    """Latest finished run per tool, suite and target. Scores of different tools are never combined."""
    latest = (select(func.max(Run.id)).where(Run.status.in_(("passed", "failed", "error")), ~Run.params.has_key("case"))
              .group_by(Run.tool, Run.target_id, Run.category, Run.params["suite"].astext))
    rows = s.execute(select(Run, Target).join(Target).where(Run.id.in_(latest)).order_by(Run.tool, Target.id)).all()
    live = s.execute(select(Run, Target).join(Target).where(Run.status.in_(("queued", "running"))).order_by(Run.id)).all()
    out = {"live": [run_json(r, t) for r, t in live]}
    for category in ("eval", "security"):
        out[category] = [run_json(r, t) for r, t in rows if r.category == category]
    return out


@app.get("/api/runs")
def runs(tool: str | None = None, before: Annotated[int | None, Query(ge=1, le=MAX_ID)] = None, limit: int = 50,
         suites: bool = False, s: DbSession = Db):
    q = select(Run, Target).join(Target).order_by(Run.id.desc()).limit(max(1, min(limit, 200)))
    if tool:
        q = q.where(Run.tool == tool)
    if suites:
        q = q.where(Run.tool.in_(("promptfoo", "inspect")), Run.params.has_key("suite"))
    if before:
        q = q.where(Run.id < before)
    return [run_json(r, t) for r, t in s.execute(q)]


@app.post("/api/runs", status_code=202, dependencies=[need("tester")])
def start(body: NewRun, me: Me, s: DbSession = Db):
    tool = CONNECTORS.get(body.tool)
    if tool is None:
        raise HTTPException(404, "unknown tool")
    if not (h := report.health(s, [tool])[tool.name]).installed:
        raise HTTPException(409, f"{tool.title} is not installed. {h.message}")
    params = checked(tool, s.get(Target, body.target_id), body.params, me)
    run = queue.enqueue(s, target_id=body.target_id, tool=tool.name, category=tool.category_of(params), trigger=me.trigger,
                        actor=me.name, user_id=me.user_id or me.behalf_of, params=params, timeout_s=body.timeout_s or tool.timeout_s)
    return {"id": run.id}


@app.post("/api/runs/{run_id}/cancel", status_code=202, dependencies=[need("tester")])
def cancel(run_id: Id, me: Me, s: DbSession = Db):
    find(s, Run, run_id)
    if not queue.cancel(s, run_id, me.name):
        raise HTTPException(409, "run already finished")
    return {"id": run_id}


SHOWN = 2000


@app.get("/api/runs/{run_id}")
def run_detail(run_id: Id, me: Me, s: DbSession = Db):
    run = find(s, Run, run_id)
    many = s.scalar(select(func.count()).where(Result.run_id == run_id))
    # When not everything fits, the failed ones come first.
    results = s.scalars(select(Result).where(Result.run_id == run_id).order_by(*([Result.passed] if many > SHOWN else []), Result.id).limit(SHOWN))
    files = s.scalars(select(Evidence).where(Evidence.run_id == run_id).order_by(Evidence.id))
    counted, why = gate.counts_as_evidence(run)
    removed = dict(s.execute(select(EvidenceRemoved.evidence_id, EvidenceRemoved.at).join(Evidence, Evidence.id == EvidenceRemoved.evidence_id).where(Evidence.run_id == run_id)).all())
    labels = dict(s.execute(select(Label.result_id, Label.verdict).join(Result, Result.id == Label.result_id).where(Result.run_id == run_id).order_by(Label.id)).all())  # the last one counts
    return run_json(run, s.get(Target, run.target_id)) | {"counts_as_evidence": counted, "why": why, "results_total": many, "mine": me.user_id is not None and run.requested_by_id == me.user_id,
        "results": [{k: getattr(r, k) for k in ("id", "case_id", "passed", "detail", "evidence_id")} | {"label": labels.get(r.id, ""), "traces": [
            f"{settings.trace_public_url}/redirects/traces/{tracing.trace_id(r.id, n)}" for n in range(len(tracing.answers(r.detail)))] if settings.trace_url and sees_viewers(me) else []}
            for r in results],
        "evidence": [{"id": e.id, "name": e.name, "sha256": e.sha256, "size": e.size, "removed_at": removed.get(e.id), "intact": e.id not in removed and evidence.verify(e)}
                     for e in files]}


def intact(s: DbSession, evidence_id: int) -> Evidence:
    ev = find(s, Evidence, evidence_id)
    if s.get(Run, ev.run_id).params.get("suite") == "holdout":
        raise HTTPException(403, "this file holds the hidden test set, which is reported only as totals")
    if gone := s.get(EvidenceRemoved, evidence_id):
        raise HTTPException(410, f"this file was removed on {gone.at:%Y-%m-%d}, after the time it had to be kept. Its hash is still recorded")
    if not evidence.verify(ev):
        raise HTTPException(409, "file is missing or does not match its recorded hash")
    return ev


@app.get("/api/evidence/{evidence_id}")
def raw(evidence_id: Id, s: DbSession = Db):
    """The exact stored bytes, always as plain text, because tool output is hostile."""
    ev = intact(s, evidence_id)
    return FileResponse(settings.evidence_dir / ev.path, media_type="text/plain; charset=utf-8",
                        headers={"Content-Security-Policy": "sandbox; default-src 'none'"})


# Sandboxed pages have no localStorage, and some reports crash without it.
MEMORY_STORAGE = """<script>for (const name of ["localStorage", "sessionStorage"]) {
  const m = new Map();
  Object.defineProperty(window, name, {value: {getItem: k => m.get(String(k)) ?? null, setItem: (k, v) => void m.set(String(k), String(v)),
    removeItem: k => void m.delete(String(k)), clear: () => m.clear(), key: i => [...m.keys()][i] ?? null, get length() { return m.size; }}});
}</script>"""


def report_html(s: DbSession, evidence_id: int) -> str:
    ev = intact(s, evidence_id)
    if not ev.name.endswith(".html"):
        raise HTTPException(404, "not a report")
    return (settings.evidence_dir / ev.path).read_text("utf-8", "replace")


@app.get("/api/evidence/{evidence_id}/view")
def view(evidence_id: Id, s: DbSession = Db):
    """A tool's HTML report inside a frame that may only ever show this server.

    A sandbox alone lets a script leak data by navigating away. The wrapper's
    frame-src stops that.
    """
    report_html(s, evidence_id)
    return HTMLResponse(f"""<!doctype html><html lang="en"><title>Tool report</title>
<style>html,body,iframe{{margin:0;border:0;width:100%;height:100%;display:block}}</style>
<iframe title="Tool report" sandbox="allow-scripts" src="/api/evidence/{evidence_id}/content"></iframe></html>""", headers={
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'; frame-ancestors 'none'"})


@app.get("/api/evidence/{evidence_id}/content")
def content(evidence_id: Id, request: Request, s: DbSession = Db):
    if request.headers.get("sec-fetch-dest") != "iframe":
        raise HTTPException(403, "reports open only inside the viewer")
    html = report_html(s, evidence_id)
    return HTMLResponse(html.replace("<head>", "<head>" + MEMORY_STORAGE, 1), headers={
        "Content-Security-Policy": "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; "
                                   "style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'"})


WEB = ROOT / "web/dist"
if WEB.is_dir():
    app.mount("/", StaticFiles(directory=WEB, html=True), name="web")
