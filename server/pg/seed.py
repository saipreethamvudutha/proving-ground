"""Create the default project and the approved local practice targets."""
from sqlalchemy import select
from .db import Session
from .models import Activity, Project, Target

PRACTICE = [("Support agent (vulnerable)", 8101, "1.0-vulnerable"), ("Support agent (fixed)", 8102, "1.0-fixed")]


def main() -> None:
    with Session.begin() as db:
        project = db.scalar(select(Project).where(Project.name == "Practice"))
        if project is None:
            project = Project(name="Practice")
            db.add(project)
            db.flush()
        for name, port, version in PRACTICE:
            if db.scalar(select(Target).where(Target.name == name)) is None:
                db.add(Target(project_id=project.id, name=name, kind="agent", base_url=f"http://127.0.0.1:{port}",
                              model="support-agent", version=version, approved=True))
                db.add(Activity(actor="seed", action="target.approved", detail={"name": name}))


if __name__ == "__main__":
    main()
