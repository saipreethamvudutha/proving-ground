"""Sends the activity log to another system, for example Splunk, Elastic, Vector or a SIEM that takes JSON lines over HTTP.

A trigger of the database notes every new entry in the table `activity_unsent`, in the same transaction. An entry leaves that table only after
the other system said that it has it. So nothing is lost while it is away, and an entry may arrive twice: `id` tells.
"""
import hashlib
import hmac
import json
import logging
import time
from datetime import timedelta
from random import uniform

from sqlalchemy import delete, func, select, update

from . import notify
from .config import settings
from .db import Session
from .models import Activity, ActivityUnsent, LogStream, Project

log = logging.getLogger("pg.stream")
MOST, MAX_BYTES, LONGEST = 500, 1_000_000, 300


def ready() -> bool:
    return bool(settings.log_url and (settings.log_secret or settings.log_header))


def lines(rows) -> tuple[list[int], bytes]:
    ids, out, size = [], [], 0
    for a, project in rows:
        line = json.dumps({"id": a.id, "at": a.at.isoformat(), "platform": settings.public_url, "project_id": a.project_id, "project": project, "actor": a.actor, "action": a.action, "detail": a.detail}).encode()
        size += len(line) + 1
        if out and size > MAX_BYTES:
            break
        ids.append(a.id)
        out.append(line)
    return ids, b"\n".join(out) + b"\n"


def send(body: bytes) -> None:
    head = {"Content-Type": "application/x-ndjson"}
    if settings.log_header:
        name, _, value = settings.log_header.partition(":")
        head[name.strip()] = value.strip()
    if settings.log_secret:
        at = str(int(time.time()))
        head |= {"X-PG-Time": at, "X-PG-Signature": "sha256=" + hmac.new(settings.log_secret.encode(), f"{at}.".encode() + body, hashlib.sha256).hexdigest()}
    notify.http("POST", settings.log_url, content=body, headers=head)


def tick() -> bool:
    """Send one part of the log. True when there may be more."""
    if not ready():
        return False
    with Session.begin() as db:  # taking a turn is short, so the database does not wait for the other system
        s = db.scalar(select(LogStream).where(LogStream.next_at <= func.now()).with_for_update(skip_locked=True))
        if s is None:
            return False
        rows = db.execute(select(Activity, Project.name).join(ActivityUnsent, ActivityUnsent.activity_id == Activity.id).outerjoin(Project, Project.id == Activity.project_id)
                          .order_by(Activity.id).limit(s.size)).all()
        if not rows:
            return False
        ids, body = lines(rows)
        tries, size = s.tries, s.size
        s.next_at = func.now() + timedelta(seconds=60)  # nobody else sends meanwhile. Longer than one request can take
    error = ""
    try:
        send(body)
    except Exception as exc:  # the text never holds an address or a key
        error = str(exc) if isinstance(exc, (notify.Retry, notify.Unknown)) or type(exc) is ValueError else type(exc).__name__
        log.warning("the activity log was not delivered: %s", type(exc).__name__)
    with Session.begin() as db:
        if error:  # forever, because a log with holes is worth little
            if size > 1 and error.endswith(("HTTP 413", "HTTP 400")):  # perhaps too much at once, so a smaller part follows soon
                db.execute(update(LogStream).values(size=min(size, len(ids)) // 2 or 1, error=error[:300], failing_since=func.coalesce(LogStream.failing_since, func.now()), next_at=func.now()))
                return True
            if len(ids) == 1:
                error = f"entry {ids[0]}: {error}"
            wait = min(LONGEST, 5 * 2 ** min(tries, 10)) * uniform(.7, 1.3)
            db.execute(update(LogStream).values(tries=tries + 1, error=error[:300], failing_since=func.coalesce(LogStream.failing_since, func.now()), next_at=func.now() + timedelta(seconds=wait)))
            return False
        db.execute(delete(ActivityUnsent).where(ActivityUnsent.activity_id.in_(ids)))
        db.execute(update(LogStream).values(tries=0, size=min(MOST, size + max(1, size // 10)), error="", failing_since=None, sent_at=func.now(), next_at=func.now()))
    return True


def state(db) -> dict:
    s = db.scalar(select(LogStream))
    return {"waiting": db.scalar(select(func.count()).select_from(ActivityUnsent)), "sent_at": s.sent_at, "error": s.error, "failing_since": s.failing_since}
