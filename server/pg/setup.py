"""First start of a server: one empty project, so that an administrator can begin. Practice targets are never added here."""
from sqlalchemy import select

from . import dbusers
from .db import Session
from .models import Activity, Project

if __name__ == "__main__":
    dbusers.main()
    with Session.begin() as db:
        if db.scalar(select(Project.id).limit(1)) is None:
            p = Project(name="First project")
            db.add(p)
            db.flush()
            db.add(Activity(actor="setup", action="project.added", detail={"name": p.name}, project_id=p.id))
