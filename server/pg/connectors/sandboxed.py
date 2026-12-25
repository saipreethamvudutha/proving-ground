"""For tools that run in the sandbox of pg.sandbox: a container without a network, mounts or rights, that is deleted after the run."""
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from .. import container
from ..config import ROOT, settings
from .base import Command, Connector, Health

SRC = "/work/src"  # where the code of a target is inside


def scope() -> str:
    """Keeps the containers of two databases apart."""
    return re.sub(r"[^a-z0-9]", "", urlsplit(settings.database_url).path.lower())


def inside(path: str, folder: Path) -> str:
    """The name of a source file as a tool reported it, relative to the source folder."""
    p = str(path).replace("\\", "/")
    for root in (SRC, folder.as_posix()):
        if p.startswith(root + "/"):
            return p[len(root) + 1:]
    return Path(p).relative_to(folder).as_posix() if Path(p).is_absolute() else Path(p).as_posix()


class Sandboxed(Connector):
    boxed = True
    version = ""
    build = 1  # raise it when tools/sandbox changes without a new version of the tool
    _seen: dict[str, tuple[float, bool]] = {}

    @property
    def image(self) -> str:
        return f"localhost/pg-tool-{self.name}:{self.version}-{self.build}"

    def health(self) -> Health:
        """Without its image a tool does not run at all. It never falls back to running without the sandbox."""
        at, ok = self._seen.get(self.image, (0, False))
        if time.monotonic() - at > (60 if ok else 5) or not at:
            ok = container.has_image(self.image)
            self._seen[self.image] = (time.monotonic(), ok)
        return Health(ok, self.version if ok else "", "" if ok else f"Run scripts/install_tools.sh {self.name}, and check that the container engine is running")

    def sandboxed(self, run, workdir: Path, argv: list[str], results: list[str], copy_in=(), env=None, routes=None, per_second=40, ok_codes=(0,)) -> Command:
        attempt = run.attempts or 1
        (workdir / "sandbox.json").write_text(json.dumps({
            "name": container.name_of(scope(), run.id, attempt), "scope": scope(), "image": self.image, "argv": argv, "env": env or {}, "routes": routes or {}, "per_second": per_second,
            "max_requests": 20000, "memory_mb": run.memory_mb, "work_mb": settings.max_work_mb, "results_mb": settings.max_evidence_mb, "copy_in": list(copy_in), "results": results}, indent=1), "utf-8")
        return Command([sys.executable, "-m", "pg.sandbox", "sandbox.json"],
                       env={"PYTHONPATH": str(ROOT / "server"), "USERPROFILE": str(workdir), "HOME": str(workdir)} | container.engine_env(), ok_codes=ok_codes)

    def orphans(self) -> list[tuple[int, int]]:
        return container.leftovers(scope())

    def cleanup(self, run) -> None:
        container.remove(scope(), run.id, run.attempts or 1)
