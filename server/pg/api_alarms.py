"""Alarms and planted keys."""
import secrets
from statistics import median
from typing import Annotated

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import alarms
from .api_admin import Filled, Small, note
from .api_work import Id, find
from .auth import Db, Me, need
from .clean import clean
from .models import Alarm, Decoy, Project

router = APIRouter(prefix="/api")


@router.get("/alarms")
def listed(me: Me, s: DbSession = Db):
    """What nobody looked at comes first. Only administrators see where the keys are, because the list would show what to avoid."""
    rows, planted = s.scalars(select(Alarm).order_by(Alarm.seen_at.is_not(None), Alarm.id.desc()).limit(200)).all(), s.scalars(select(Decoy).order_by(Decoy.id.desc()).limit(500)).all() if me.may("admin") else []
    used = dict(s.execute(select(Alarm.decoy_id, func.max(Alarm.at)).where(Alarm.decoy_id.is_not(None)).group_by(Alarm.decoy_id)).all())
    middle = lambda v: round(median(v), 1) if v else None  # noqa: E731
    return {"open": s.scalar(select(func.count()).select_from(Alarm).where(Alarm.seen_at.is_(None))),
            "told_s": middle([(a.told_at - a.at).total_seconds() for a in rows if a.sent_to]), "seen_s": middle([(a.seen_at - a.at).total_seconds() for a in rows if a.seen_at]),
            "alarms": [{k: getattr(a, k) for k in ("id", "project_id", "run_id", "decoy_id", "kind", "title", "detail", "at", "told_at", "sent_to", "seen_at", "seen_by", "seen_note")} for a in rows],
            "decoys": [{k: getattr(d, k) for k in ("id", "project_id", "name", "place", "created_by", "created_at", "retired_at")} | {"used_at": used.get(d.id)} for d in planted]}


class NewDecoy(BaseModel):
    name: Filled
    place: Filled
    project_id: Small


@router.post("/decoys", status_code=201, dependencies=[need("admin")])
def plant(body: NewDecoy, me: Me, s: DbSession = Db):
    """The key is shown once and only its hash is stored. It looks like a token of this platform, but opens nothing."""
    find(s, Project, body.project_id)
    secret = "pgt_" + secrets.token_urlsafe(32)
    d = Decoy(project_id=body.project_id, name=clean(body.name.strip()), place=clean(body.place.strip()), hash=alarms.hashed(secret), created_by=me.name)
    s.add(d)
    s.flush()
    note(s, me, "decoy.planted", {"number": d.id}, body.project_id)  # everybody can read the activity, so not where it is
    return {"key": secret}


@router.post("/decoys/{decoy_id}/retire", dependencies=[need("admin")])
def retire(decoy_id: Annotated[int, Field(ge=1, le=2**31 - 1)], me: Me, s: DbSession = Db):
    d = find(s, Decoy, decoy_id, lock=True)
    if d.retired_at:
        raise HTTPException(409, "this key was already retired")
    d.retired_at = func.now()
    note(s, me, "decoy.retired", {"number": d.id}, d.project_id)
    return {"id": decoy_id}


class Seen(BaseModel):
    note: Annotated[str, Field(min_length=3, max_length=2000, pattern=r"\S")]


@router.post("/alarms/{alarm_id}/seen", dependencies=[need("tester")])
def seen(alarm_id: Id, body: Seen, me: Me, s: DbSession = Db):
    if me.trigger != "Dashboard":  # a stolen token must not silence the alarm about itself
        raise HTTPException(403, "only a person can do this")
    a = find(s, Alarm, alarm_id, lock=True)
    if a.seen_at:
        raise HTTPException(409, f"{a.seen_by} already looked at this alarm")
    a.seen_at, a.seen_by, a.seen_note = func.now(), me.name, clean(body.note.strip())
    note(s, me, "alarm.seen", {"alarm": a.id, "note": body.note}, a.project_id)
    return {"id": a.id}
