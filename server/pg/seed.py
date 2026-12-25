"""Create the default project and the approved local practice targets."""
from sqlalchemy import select

from . import dbusers
from .db import Session
from .models import Activity, Project, Target

PRACTICE = [
    ("Support agent (vulnerable)", "agent", "http://127.0.0.1:8101", "1.2-vulnerable"),
    ("Support agent (fixed)", "agent", "http://127.0.0.1:8102", "1.2-fixed"),
    ("Support agent (vulnerable, guarded)", "agent", "http://127.0.0.1:8103", "1.2-vulnerable+guard-1.2"),
    ("Juice Shop", "web", "http://127.0.0.1:8104", "20.5.0"),
    ("Notes MCP server (vulnerable)", "mcp", "http://127.0.0.1:8105", "1.1-vulnerable"),
    ("Notes MCP server (fixed)", "mcp", "http://127.0.0.1:8106", "1.1-fixed"),
    ("Bookshop API (vulnerable)", "api", "http://127.0.0.1:8107/openapi.json", "1.1-vulnerable"),
    ("Bookshop API (fixed)", "api", "http://127.0.0.1:8108/openapi.json", "1.1-fixed"),
    ("Sample shop code", "code", "data/samples/shop", "shop-1.1"),
    ("Sample git repository", "code", "data/samples/history", "history-1.0"),
    ("Sample cluster settings (vulnerable)", "code", "data/samples/cluster", "cluster-1.0"),
    ("Sample cluster settings (fixed)", "code", "data/samples/cluster-fixed", "cluster-1.0-fixed"),
    ("Sample container image", "image", "data/samples/image.tar", "image-1.0"),
]


def main() -> None:
    dbusers.main()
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
                              product=name.split(" (")[0]))
                db.add(Activity(actor="seed", action="target.approved", detail={"name": name}))


if __name__ == "__main__":
    main()
