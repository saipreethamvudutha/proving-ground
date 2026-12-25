"""Alarms: somebody used a planted key, a tool tried to leave its sandbox, or many sign-ins were refused.

The API and the gateway only write a row. The worker sends the messages, because only it knows the connections.
"""
import base64
import hashlib
import json
import logging
import threading
import time
from collections import deque
from datetime import timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import notify
from .clean import clean
from .config import settings
from .db import Session
from .models import Alarm, Decoy, Run

log = logging.getLogger("pg.alarms")
QUIET = timedelta(minutes=10)  # one alarm for a key that is tried again and again
WRONG, WITHIN, REST = 10, 300, 900  # so many refused sign-ins in so many seconds, then silence for a while
WORDS = {"used": "A tool used a planted key", "printed": "A tool showed a planted key", "copied": "A tool copied a planted key into its results", "destination": "A tool asked for an address that it may not reach",
         "flood": "A tool was ended after too many forbidden requests", "unreadable": "The sandbox raised an alarm that can not be read"}
_wrong: deque[float] = deque()
_quiet, _lock = [0.0], threading.Lock()


def hashed(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def key_in(header: str) -> str:
    """The key in an Authorization header, however it is written."""
    scheme, _, rest = header.strip().partition(" ")
    if scheme.lower() == "basic":
        try:
            name, _, secret = base64.b64decode(rest).decode("utf-8", "replace").partition(":")
        except ValueError:
            return rest
        return secret or name
    return rest.strip() if scheme.lower() == "bearer" else header.strip()


def planted(secret: str, place: str) -> bool:
    """Raises an alarm when this is a planted key."""
    if not secret:
        return False
    with Session.begin() as db:
        d = db.execute(select(Decoy.id, Decoy.project_id, Decoy.name, Decoy.created_at).where(Decoy.hash == hashed(secret), Decoy.retired_at.is_(None))).first()
        if d and not db.scalar(select(Alarm.id).where(Alarm.decoy_id == d.id, Alarm.detail["place"].astext == place, Alarm.at > func.now() - QUIET).limit(1)):
            db.add(Alarm(project_id=d.project_id, decoy_id=d.id, kind="decoy", title=f"Somebody used the planted key {d.name}"[:300], detail={"place": place}))
    return d is not None


def wrong_key(secret: str, place: str) -> None:
    """Called for each key that opens nothing. Planted ones raise an alarm, others only count."""
    if not planted(secret, place):
        refused()


def refused() -> None:
    """Many refused sign-ins in a short time look like guessing."""
    now = time.monotonic()
    with _lock:
        _wrong.append(now)
        while _wrong[0] < now - WITHIN:
            _wrong.popleft()
        if len(_wrong) < WRONG or now < _quiet[0]:
            return
        n, _quiet[0] = len(_wrong), now + REST
        _wrong.clear()
    with Session.begin() as db:  # it belongs to no project, so only administrators see it
        db.add(Alarm(kind="sign-in", title=f"{n} sign-ins or keys were refused within {WITHIN // 60} minutes", detail={}))


def from_run(run: Run, file: Path, told: set[str], last: bool = False) -> None:
    """What the sandbox wrote down so far. It lies outside the container, so the tool could not change it. Asked again and again
    while the tool runs, so an alarm does not wait for the end of the run. `told` holds what is stored already."""
    if not file.is_file():
        return
    try:
        rows = [a for a in json.loads(file.read_text("utf-8")) if a["what"] not in told]
    except (OSError, ValueError):
        rows = [{"what": "unreadable"}] if last else []
    if not rows:
        return
    with Session.begin() as db:
        db.add_all(Alarm(project_id=run.project_id, run_id=run.id, kind="sandbox", title=f"{WORDS[a['what']]}: {run.tool}"[:300], detail=clean(a)) for a in rows)
    told |= {a["what"] for a in rows}


def tell(db: DbSession) -> int:
    """Hand new alarms to the connections. Runs in the worker every few seconds."""
    new = db.scalars(select(Alarm).where(Alarm.told_at.is_(None)).order_by(Alarm.id).limit(50).with_for_update(skip_locked=True)).all()
    for a in new:
        body = [f"{k.replace('_', ' ')}: {v}" for k, v in a.detail.items() if v not in (None, "")]
        a.sent_to = notify.post(db, a.project_id, f"ALARM: {a.title}", "\n".join([*body, f"{settings.public_url}/#/alarms"]))
        a.told_at = func.now()
    return len(new)
