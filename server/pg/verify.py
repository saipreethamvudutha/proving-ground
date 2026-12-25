"""python -m pg.verify: compares every stored evidence file with the checksum recorded when it was made."""
import hashlib
import sys

from sqlalchemy import func, select, text

from .config import settings
from .db import Session
from .models import Activity, Evidence, EvidenceRemoved, Finding, Run


def main() -> int:
    bad, seen = [], 0
    with Session() as db:
        print("schema", db.scalar(text("SELECT version_num FROM alembic_version")), *(f"{m.__tablename__} {db.scalar(select(func.count()).select_from(m))}" for m in (Run, Finding, Evidence, Activity)))
        for e in db.scalars(select(Evidence).where(Evidence.id.not_in(select(EvidenceRemoved.evidence_id))).order_by(Evidence.id)):
            seen += 1
            path = (settings.evidence_dir / e.path).resolve()
            if not path.is_relative_to(settings.evidence_dir.resolve()) or not path.is_file():
                bad.append(f"missing: {e.path}")
                continue
            with path.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != e.sha256:
                    bad.append(f"changed: {e.path}")
    print(*bad, sep="\n", end="\n" if bad else "")
    print(f"{seen} evidence files checked, {len(bad)} wrong")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
