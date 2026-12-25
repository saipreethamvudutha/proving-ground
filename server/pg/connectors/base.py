"""One interface for every tool. Connectors only describe work; the worker runs it."""
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

from ..config import settings
from ..models import Run, Target


# Only these reach a tool. The database password and other secrets never do.
PASS_ENV = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR", "HOME", "LANG",
            "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE")


def tool_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.upper() in PASS_ENV} | {"PYTHONUTF8": "1", "NO_COLOR": "1"}


def venv_python(name: str) -> Path:
    return settings.tools_dir / name / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def dist_version(env: str, package: str) -> str:
    """Version of a package in a tool's own environment, or '' when it is missing. Reads files only, so it is fast."""
    root = settings.tools_dir / env
    site = [str(p) for p in (root / "Lib/site-packages", *root.glob("lib/python3*/site-packages")) if p.is_dir()]
    d = next(iter(metadata.distributions(name=package, path=site)), None) if site else None
    return d.version if d and venv_python(env).is_file() else ""


@dataclass
class Command:
    argv: list[str]
    env: dict[str, str] = field(default_factory=dict)
    ok_codes: tuple[int, ...] = (0,)


@dataclass
class Case:
    case_id: str
    passed: bool
    detail: dict
    source: str  # evidence file name this case was read from
    usable: bool = True  # False when nothing was proven, for example no answer arrived
    finding: dict | None = None  # how to record a failed case as a security finding


@dataclass
class Outcome:
    cases: list[Case]
    summary: dict = field(default_factory=dict)
    dataset_version: str = ""
    checked: int = 0  # files or rules a scanner read, so a clean scan differs from no scan
    passed: bool | None = None  # verdict of a suite with its own rules, else all cases must pass
    scanned: set[str] = field(default_factory=set)  # source files a scanner really checked in full
    present: set[str] | None = None  # all source files, so a deleted file can count as repaired
    broken: str = ""  # set when results cannot be trusted; the run ends as error


def gaps(partly=(), ignores=()) -> dict:
    """The part of a summary that keeps an incomplete scan from looking like a clean one."""
    some = lambda files: ", ".join(sorted(files)[:5]) + (f" and {len(files) - 5} more" if len(files) > 5 else "")  # noqa: E731
    words = ([f"Only partly checked: {some(partly)}."] if partly else []) + ([f"Files that tell the scanner to ignore something, so problems may be hidden: {some(ignores)}."] if ignores else [])
    return {"partial": " ".join(words)} if words else {}


@dataclass
class Health:
    installed: bool
    version: str = ""
    message: str = ""


class Connector(ABC):
    name: str
    title: str
    category: str
    uses_model: bool = True
    official_ui: str | None = None  # how the tool's own UI or report is reached
    target_kind: str = "agent"
    timeout_s: int = 900  # used when nobody asks for another limit
    boxed: bool = False  # runs in a container that has to be removed after the job
    internal: bool = False  # started by the platform itself, so nobody can pick it from a list
    practice_only: bool = False  # its questions ask about the shop of the practice agent
    only_product: str = ""  # the one product that its tests are written for
    own_kind: str = ""  # the kind of tests that a team can write for its own agent instead
    viewer: str = ""  # name in settings.viewers, when the official UI runs as a service

    @abstractmethod
    def health(self) -> Health: ...

    @abstractmethod
    def command(self, run: Run, target: Target, workdir: Path) -> Command: ...

    @abstractmethod
    def collect(self, run: Run, workdir: Path) -> Outcome: ...

    def files(self, workdir: Path) -> list[Path]:
        """Raw output worth keeping, also after a crash. Missing files are fine."""
        return []

    def show(self, workdir: Path) -> None:
        """Give the official viewer a copy. Called after the results were read, never for hidden tests."""

    def cleanup(self, run: Run) -> None:
        """Remove what outlives the process. Called after every job, also when it was cancelled."""

    def category_of(self, params: dict) -> str:
        return self.category

    def progress(self, log_tail: str) -> str:
        lines = [ln.strip() for ln in log_tail.replace("\r", "\n").splitlines() if ln.strip()]
        return lines[-1][:300] if lines else ""
