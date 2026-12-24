"""Raw evidence: files are written once, hashed, and checked against the hash."""
import hashlib
from pathlib import Path
from sqlalchemy.orm import Session
from .config import settings
from .models import Evidence


def digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def store(db: Session, run_id: int, source: Path) -> Evidence:
    sha = digest(source)
    rel = Path(str(run_id)) / f"{sha[:12]}-{source.name}"
    dest = settings.evidence_dir / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        with dest.open("xb") as f:
            f.write(source.read_bytes())
    if digest(dest) != sha:
        raise RuntimeError(f"evidence {rel} does not match its hash")
    ev = Evidence(run_id=run_id, name=source.name, path=rel.as_posix(), sha256=sha, size=dest.stat().st_size)
    db.add(ev)
    db.flush()
    return ev


def verify(ev: Evidence) -> bool:
    path = settings.evidence_dir / ev.path
    return path.is_file() and digest(path) == ev.sha256
