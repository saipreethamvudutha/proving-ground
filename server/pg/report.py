"""What the workers can do. On a server the API neither runs tools nor holds the keys to other systems, so the workers tell it through the database."""
import shutil
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import keys, notify, stream
from .config import settings
from .connectors.base import Connector, Health
from .models import Control, LogStream, Run, Schedule, WorkerSeen

LOW_DISK = 5 * 2**30


def collect(connectors: dict[str, Connector]) -> dict:
    return {"tools": {name: vars(tool.health()) for name, tool in connectors.items()}, "channels": notify.channels(), "log_stream": stream.ready(), "sign_ins": keys.addresses(), "repos": repositories()}


def repositories() -> list[str]:
    return sorted(settings.repos) if settings.github_token else []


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
        out[t.name] = Health(**best) if best else Health(False, message="No worker has reported yet. Look at the System page")
    return out


def problems(db: Session) -> list[str]:
    """What stops the platform from doing its work, in words. Empty means healthy. No names or numbers of projects, because monitoring reads it too."""
    out, folder = [], settings.evidence_dir if settings.evidence_dir.is_dir() else settings.evidence_dir.parent
    ago = lambda **t: func.now() - timedelta(**t)  # noqa: E731
    if not db.scalar(select(func.count()).select_from(WorkerSeen).where(WorkerSeen.seen_at > ago(seconds=90))):
        out.append("No worker is running, so no job will start")
    if shutil.disk_usage(folder).free < LOW_DISK:
        out.append("The disk for evidence is almost full")
    if not (c := db.get(Control, 1)) or not c.stopped:
        if db.scalar(select(func.count()).select_from(Run).where(Run.status == "queued", Run.created_at < ago(hours=1))) and not db.scalar(select(func.count()).select_from(Run).where(Run.status == "running")):
            out.append("Jobs have been waiting for more than an hour")
    if db.scalar(select(func.count()).select_from(Schedule).where(Schedule.enabled, Schedule.approved_by != "", Schedule.next_at < ago(minutes=10))):
        out.append("A planned run did not start on time")
    if log_stream(db) and db.scalar(select(func.count()).select_from(LogStream).where(LogStream.failing_since < ago(minutes=15))):
        out.append("The other system does not take the activity log. The entries wait here")
    return out


def log_stream(db: Session) -> dict | None:
    """How far the activity log is with the other system. None when none is set up."""
    on = stream.ready() if settings.runs_tools else any(i.get("log_stream") for i in _living(db))
    return stream.state(db) if on else None


def channels(db: Session) -> dict[str, bool]:
    if settings.runs_tools:
        return notify.channels()
    living = _living(db)
    return {c: any(i.get("channels", {}).get(c) for i in living) for c in notify.channels()}


def sign_ins(db: Session) -> set[str]:
    """Addresses of the targets that can be tested with an account."""
    return set(keys.addresses()) if settings.runs_tools else {a for i in _living(db) for a in i.get("sign_ins", [])}


def repos(db: Session) -> set[str]:
    """Addresses of the code targets whose approved changes can become pull requests."""
    return set(repositories()) if settings.runs_tools else {a for i in _living(db) for a in i.get("repos", [])}
