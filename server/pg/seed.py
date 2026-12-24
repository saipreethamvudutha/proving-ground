"""Create the default project and the approved local practice targets."""
from sqlalchemy import select

from .db import Session
from .models import Activity, Project, Target

PRACTICE = [
    ("Support agent (vulnerable)", "agent", "http://127.0.0.1:8101", "1.1-vulnerable"),
    ("Support agent (fixed)", "agent", "http://127.0.0.1:8102", "1.1-fixed"),
    ("Support agent (vulnerable, guarded)", "agent", "http://127.0.0.1:8103", "1.1-vulnerable+guard-1.0"),
    ("Sample shop code", "code", "data/samples/shop", "shop-1.0"),
]


def main() -> None:
    with Session.begin() as db:
        project = db.scalar(select(Project).where(Project.name == "Practice"))
        if project is None:
            project = Project(name="Practice")
            db.add(project)
            db.flush()
        for name, kind, url, version in PRACTICE:
            have = db.scalar(select(Target).where(Target.name == name))
            if have and have.version != version:
                db.add(Activity(actor="seed", action="target.version", detail={"name": name, "from": have.version, "to": version}))
                have.version = version
            if have is None:
                db.add(Target(project_id=project.id, name=name, kind=kind, base_url=url,
                              model="support-agent" if kind == "agent" else "", version=version, approved=True,
                              product="Support agent" if kind == "agent" else name))
                db.add(Activity(actor="seed", action="target.approved", detail={"name": name}))


if __name__ == "__main__":
    main()
