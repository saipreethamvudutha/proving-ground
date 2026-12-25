"""For tools that run in the sandbox of pg.sandbox: a container without a network, mounts or rights, that is deleted after the run."""
import hashlib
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
TARGET, MODEL = "http://127.0.0.1:8900/target", "http://127.0.0.1:8900/model"  # the only two addresses a tool can reach


def pinned(name: str, package: str = "") -> str:
    """The version that install_tools.sh puts into the image."""
    found = re.search(rf"^{re.escape(package or name)}==([^\s;\\]+)", (ROOT / f"tools/requirements/{name}.txt").read_text("utf-8"), re.M)
    return found[1]


def pinned_node(folder: str, package: str) -> str:
    return json.loads((ROOT / f"tools/{folder}/package-lock.json").read_text("utf-8"))["packages"][f"node_modules/{package}"]["version"]


def scope() -> str:
    """Keeps the containers of two platforms apart, also when both use the same engine and the same name for their database."""
    at = urlsplit(settings.database_url)  # without the user, because each service has its own
    return re.sub(r"[^a-z0-9]", "", at.path.lower()) + hashlib.sha256(f"{at.hostname}:{at.port}{at.path}{settings.evidence_dir}".encode()).hexdigest()[:8]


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
    pack = ""  # the tool whose image this one shares
    build = 2  # raise it when tools/sandbox changes without a new version of the tool
    _seen: dict[str, tuple[float, bool]] = {}

    @property
    def image(self) -> str:
        return f"localhost/pg-tool-{self.pack or self.name}:{self.version}-{self.build}"

    def health(self) -> Health:
        """Without its image a tool does not run at all. It never falls back to running without the sandbox."""
        at, ok = self._seen.get(self.image, (0, False))
        if time.monotonic() - at > (60 if ok else 5) or not at:
            ok = container.has_image(self.image)
            self._seen[self.image] = (time.monotonic(), ok)
        return Health(ok, self.version if ok else "", "" if ok else f"Run scripts/install_tools.sh {self.pack or self.name}, and check that the container engine is running")

    def sandboxed(self, run, workdir: Path, argv: list[str], results: list[str], copy_in=(), env=None, target=None, model="", ok_codes=(0,)) -> Command:
        """`target` and `model` are the places the tool may talk to. A scanner of files names none."""
        attempt = run.attempts or 1
        routes = ({"target": target.base_url} if target else {}) | ({"model": f"{settings.gateway_url}/{model}/{run.id}"} if model else {})
        (workdir / "sandbox.json").write_text(json.dumps({
            "name": container.name_of(scope(), run.id, attempt), "scope": scope(), "image": self.image, "argv": argv, "env": env or {}, "routes": routes, "per_second": getattr(target, "max_requests_per_second", None) or 40,
            "max_requests": settings.run_max_requests, "memory_mb": run.memory_mb, "work_mb": settings.max_work_mb, "results_mb": settings.max_evidence_mb, "copy_in": list(copy_in), "results": results}, indent=1), "utf-8")
        return Command([sys.executable, "-m", "pg.sandbox", "sandbox.json"],
                       env={"PYTHONPATH": str(ROOT / "server"), "USERPROFILE": str(workdir), "HOME": str(workdir)} | ({"PG_RUN_KEY": getattr(run, "model_key", "")} if model else {}) | container.engine_env(), ok_codes=ok_codes)

    def orphans(self) -> list[tuple[int, int]]:
        return container.leftovers(scope())

    def cleanup(self, run) -> None:
        container.remove(scope(), run.id, run.attempts or 1)
