"""What the workers can do. On a server the API neither runs tools nor holds the keys to other systems, so the workers tell it through the database."""
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import notify
from .config import settings
from .connectors.base import Connector, Health
from .models import WorkerSeen


def collect(connectors: dict[str, Connector]) -> dict:
    return {"tools": {name: vars(tool.health()) for name, tool in connectors.items()}, "channels": notify.channels()}


def _living(db: Session) -> list[dict]:
    return list(db.scalars(select(WorkerSeen.info).where(WorkerSeen.seen_at > func.now() - timedelta(seconds=90), WorkerSeen.info != {}).order_by(WorkerSeen.seen_at.desc())))


def health(db: Session, tools: list[Connector]) -> dict[str, Health]:
    if settings.runs_tools:
        return {t.name: t.health() for t in tools}
    living = _living(db)
    out = {}
    for t in tools:
        told = [i["tools"][t.name] for i in living if t.name in i.get("tools", {})]
        best = next((x for x in told if x["installed"]), told[0] if told else None)
        out[t.name] = Health(**best) if best else Health(False, message="No worker has reported yet. Look at System and access")
    return out


def channels(db: Session) -> dict[str, bool]:
    if settings.runs_tools:
        return notify.channels()
    living = _living(db)
    return {c: any(i.get("channels", {}).get(c) for i in living) for c in notify.channels()}
