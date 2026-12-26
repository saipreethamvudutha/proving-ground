"""One door to the model server. It keeps the limits, retries only what can be retried, and writes down every call.

Address: /{source}/{run id, or 0}/{path of the model server}. Answers are never cached, because repeated tests must stay independent.
Each run has a key of its own, which works only while it runs. Number 0 is for the practice agent and needs PG_PRACTICE_KEY.
"""
import asyncio
import hashlib
import hmac
import json
import random
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, time as clock, timezone

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import alarms
from .config import settings
from .db import Session
from .models import RUN_LIMIT, Control, ModelCall, Run

SOURCES = ("agent", "guard", "judge", "attacker")
POSTS, GETS = ("v1/chat/completions", "api/chat"), ("api/tags", "v1/models")
TEMPORARY = (429, 502, 503, 504)
TRIES, MAX_BODY, MAX_WAIT = 3, 2_000_000, 60


class Refused(Exception):
    def __init__(self, status: int, reason: str, after: float = 1):
        self.status, self.reason, self.after = status, reason, after


class Window:
    """Counts what happened in the last minute."""

    def __init__(self):
        self.rows: deque[tuple[float, int]] = deque()
        self.sum = 0

    def left(self, limit: int) -> float:
        """0 when there is room, else the seconds until there is."""
        now = time.monotonic()
        while self.rows and self.rows[0][0] <= now - 60:
            self.sum -= self.rows.popleft()[1]
        return 0 if not limit or self.sum < limit else self.rows[0][0] + 60 - now

    def add(self, n: int) -> None:
        self.rows.append((time.monotonic(), n))
        self.sum += n


class Breaker:
    """After several failures in a row the server gets a rest, then one call tests whether it is back."""
    LIMIT, REST = 5, 30

    def __init__(self):
        self.failures, self.until, self.testing = 0, 0.0, False

    def check(self) -> None:
        if self.failures < self.LIMIT:
            return
        wait = self.until - time.monotonic()
        if wait > 0 or self.testing:
            raise Refused(503, "circuit open", max(wait, 1))
        self.testing = True

    def dropped(self) -> None:
        """The call ended without telling anything about the server."""
        self.testing = False

    def note(self, ok: bool) -> None:
        self.testing = False
        self.failures = 0 if ok else self.failures + 1
        if self.failures >= self.LIMIT:
            self.until = time.monotonic() + self.REST


class Gate:
    """The limits of one provider."""

    def __init__(self):
        self.slots, self.waiting, self.breaker = asyncio.Semaphore(settings.model_concurrency), 0, Breaker()
        self.requests, self.tokens = Window(), Window()
        self.projects: dict[int, tuple[asyncio.Semaphore, Window]] = {}

    def of(self, project: int | None) -> tuple[asyncio.Semaphore, Window]:
        return self.projects.setdefault(project or 0, (asyncio.Semaphore(settings.project_concurrency), Window()))

    def admit(self, project: int | None) -> None:
        mine = self.of(project)[1]
        for reason, wait in (("requests per minute", self.requests.left(settings.model_requests_per_minute)), ("tokens per minute", self.tokens.left(settings.model_tokens_per_minute)),
                             ("requests per minute of the project", mine.left(settings.project_requests_per_minute))):
            if wait:
                raise Refused(429, reason, wait)
        self.requests.add(1)
        mine.add(1)

    @asynccontextmanager
    async def slot(self, project: int | None):
        """Waits in line for a free place. A long line is refused at once, so callers do not pile up."""
        if self.waiting >= settings.model_waiting:
            raise Refused(429, "too many waiting", 5)
        held = []
        self.waiting += 1
        try:
            try:
                async with asyncio.timeout(settings.model_wait_s):
                    for s in (self.of(project)[0], self.slots):
                        await s.acquire()
                        held.append(s)
            except TimeoutError:
                raise Refused(503, "waited too long", 5) from None
            finally:
                self.waiting -= 1
            yield
        finally:
            for s in held:
                s.release()


def pause(attempt: int, retry_after: str | None) -> float:
    """Random waiting, so many callers do not come back in the same moment. What the server asks for counts more."""
    asked = float(retry_after) if (retry_after or "").replace(".", "", 1).isdigit() else 0
    if asked > MAX_WAIT:
        raise Refused(429, "the server asks for a long wait", asked)
    return asked + random.uniform(0, 0.5 * 2 ** attempt)


async def forward(client: httpx.AsyncClient, gate: Gate, path: str, body: dict | None, count) -> httpx.Response:
    """Asking a model changes nothing, so it may be repeated. A call that ran out of time is not: the server may still be working on it."""
    for attempt in range(TRIES):
        count(attempt + 1)  # may refuse another try, so it comes before the breaker counts on an answer
        gate.breaker.check()
        try:
            r = await client.request("GET" if body is None else "POST", "/" + path, json=body)
        except httpx.ConnectError:
            gate.breaker.note(False)
            r = None
        except httpx.TimeoutException:
            gate.breaker.note(False)
            raise Refused(504, "timeout", 5) from None
        except httpx.RequestError:  # also an answer that cannot be read
            gate.breaker.note(False)
            raise Refused(502, "connection lost", 5) from None
        except asyncio.CancelledError:
            gate.breaker.dropped()
            raise
        else:
            gate.breaker.note(r.status_code < 500)
            if r.status_code not in TEMPORARY:
                return r
        if attempt < TRIES - 1:
            await asyncio.sleep(pause(attempt, r.headers.get("retry-after") if r is not None else None))
    if r is None:
        raise Refused(502, "not reachable", 5)
    return r


PLACE = "the model gateway"


def wrong(key: str) -> None:
    alarms.wrong_key(key, PLACE)
    raise Refused(401, "wrong key", 60)


def owner(run_id: int, key: str) -> int | None:
    """The project that pays for this call. Refuses what does not belong to a run that is going on."""
    with Session() as db:
        if db.scalar(select(Control.stopped).where(Control.id == 1)):
            alarms.planted(key, PLACE)
            raise Refused(409, "everything was stopped", 60)
        if not run_id:
            if not settings.practice_key or not hmac.compare_digest(key.encode(), settings.practice_key.encode()):
                wrong(key)
            return None
        run = db.execute(select(Run.project_id, Run.status, Run.cancel_requested, Run.model_key_hash).where(Run.id == run_id)).first()
    if run is None or not run.model_key_hash or not hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), run.model_key_hash):
        wrong(key)
    if run.status != "running" or run.cancel_requested:
        raise Refused(409, "the run is not active", 60)
    return run.project_id


async def while_active(work, run_id: int, key: str):
    """Gives up a call when its run ends or everything is stopped, so the model is free again within about a second."""
    task = asyncio.ensure_future(work)
    try:
        while not (await asyncio.wait({task}, timeout=1))[0]:
            await run_in_threadpool(owner, run_id, key)
        return task.result()
    finally:
        if not task.done():
            task.cancel()
            await asyncio.wait({task})


def used_up(run_id: int) -> None:
    """A run has a number of steps and tokens. Beyond it every call is refused, and the worker ends the run."""
    with Session() as db:
        began = db.scalar(select(Run.started_at).where(Run.id == run_id))  # a second attempt starts from zero
        steps, used = db.execute(select(func.count(), func.coalesce(func.sum(ModelCall.tokens_in + ModelCall.tokens_out), 0)).where(ModelCall.run_id == run_id, ModelCall.tries > 0, ModelCall.at >= began)).one()
    if steps >= settings.run_max_steps:
        raise Refused(403, f"{RUN_LIMIT}{settings.run_max_steps} model calls", 3600)
    if used >= settings.run_max_tokens:
        raise Refused(403, f"{RUN_LIMIT}{settings.run_max_tokens} tokens", 3600)


def spent(project: int | None) -> tuple[float, float]:
    day = datetime.combine(datetime.now(timezone.utc), clock.min, timezone.utc)
    with Session() as db:
        q = select(func.coalesce(func.sum(ModelCall.cost), 0)).where(ModelCall.at >= day)
        return float(db.scalar(q)), float(db.scalar(q.where(ModelCall.project_id == project))) if project else 0.0


def write(**row) -> None:
    with Session.begin() as db:
        db.add(ModelCall(**row))


def tokens(data) -> tuple[int, int]:
    if not isinstance(data, dict):
        return 0, 0
    u = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    pick = lambda *v: next((x for x in v if type(x) is int and 0 <= x < 10**8), 0)  # noqa: E731
    return pick(u.get("prompt_tokens"), data.get("prompt_eval_count")), pick(u.get("completion_tokens"), data.get("eval_count"))


@asynccontextmanager
async def life(app: FastAPI):
    limits = httpx.Limits(max_connections=settings.model_concurrency + 2, max_keepalive_connections=settings.model_concurrency)
    async with httpx.AsyncClient(base_url=settings.model_url, limits=limits, timeout=httpx.Timeout(settings.model_timeout_s, connect=5),
                                 headers={"Authorization": f"Bearer {settings.model_key}"} if settings.model_key else {}) as client:
        app.state.client, app.state.gate = client, Gate()
        yield


app = FastAPI(title="Proving Ground model gateway", lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", httpx.URL(settings.gateway_url).host])


@app.get("/health")
def health():
    return {"ok": True}


@app.api_route("/{source}/{run_id}/{path:path}", methods=["GET", "POST"])
async def call(source: str, run_id: str, path: str, request: Request):
    key = alarms.key_in(request.headers.get("authorization", ""))

    async def no(status: int, why: str) -> JSONResponse:
        await run_in_threadpool(alarms.planted, key, PLACE)  # somebody who found a key does not know our addresses
        return JSONResponse({"error": {"message": why}}, status)
    if source not in SOURCES or path not in (POSTS if request.method == "POST" else GETS) or not run_id.isascii() or not run_id.isdigit() or int(run_id[:20]) >= 2**63:
        return await no(404, "not found")
    client, gate, run_id = request.app.state.client, request.app.state.gate, int(run_id)
    if request.method == "GET":
        try:
            await run_in_threadpool(owner, run_id, key)
            r = await forward(client, gate, path, None, lambda n: None)
        except Refused as x:
            return JSONResponse({"error": {"message": x.reason}}, x.status)
        return Response(r.content, r.status_code, media_type="application/json")
    raw = b""
    async for part in request.stream():
        raw += part
        if len(raw) > MAX_BODY:
            return await no(413, "the request is too large")
    try:
        body = json.loads(raw)
        if not isinstance(body, dict) or body.get("model") not in (settings.model, settings.vision_model) or not body["model"]:
            raise ValueError
    except (ValueError, RecursionError):
        return await no(400, f"send JSON for the model {settings.model}")
    asked = body["model"]
    body["stream"] = False  # whole answers only, so tokens can be counted
    began, tries, waited, project, reason, used, status = time.monotonic(), 0, 0.0, None, "", (0, 0), 500

    def count(n: int) -> None:
        nonlocal tries
        if n > 1:
            gate.admit(project)
        tries = n
    try:
        project = await run_in_threadpool(owner, run_id, key)
        if project:
            await run_in_threadpool(used_up, run_id)
        if settings.model_price_in or settings.model_price_out:
            total, mine = await run_in_threadpool(spent, project)
            if (settings.model_spend_per_day and total >= settings.model_spend_per_day) or (settings.project_spend_per_day and mine >= settings.project_spend_per_day):
                raise Refused(402, "spending limit of the day", 3600)
        gate.admit(project)
        async with gate.slot(project):
            waited = time.monotonic() - began
            if waited > 0.5:  # much can happen while standing in line
                await run_in_threadpool(owner, run_id, key)
                if project:
                    await run_in_threadpool(used_up, run_id)
            r = await while_active(forward(client, gate, path, body, count), run_id, key)
        status, out = r.status_code, Response(r.content, r.status_code, media_type="application/json")
        try:
            used = tokens(r.json()) if r.is_success else (0, 0)
        except ValueError:
            reason = "answer is not JSON"
        gate.tokens.add(sum(used))
    except Refused as x:
        status, reason = x.status, x.reason
        out = JSONResponse({"error": {"message": f"model gateway: {x.reason}"}}, x.status, {"Retry-After": str(max(1, round(x.after)))})
    cost = (used[0] * settings.model_price_in + used[1] * settings.model_price_out) / 1e6
    await run_in_threadpool(write, source=source, run_id=run_id if project else None, project_id=project, model=asked, status=status, reason=reason, tries=tries,
                            waited_ms=round(waited * 1000), delay_ms=round((time.monotonic() - began) * 1000), tokens_in=used[0], tokens_out=used[1], cost=cost)
    return out


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def nothing_here(request: Request):
    alarms.planted(alarms.key_in(request.headers.get("authorization", "")), PLACE)
    return JSONResponse({"error": {"message": "not found"}}, 404)


def serve() -> None:
    import uvicorn
    port = httpx.URL(settings.gateway_url).port
    uvicorn.run(app, host=settings.service_host, port=port, log_level="warning", access_log=False)
