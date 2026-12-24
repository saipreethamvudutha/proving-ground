"""One interface for every tool. Connectors only describe work; the worker runs it."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from ..models import Run, Target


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
    finding: dict | None = None  # how to record a failed case as a security finding


@dataclass
class Outcome:
    cases: list[Case]
    summary: dict = field(default_factory=dict)
    dataset_version: str = ""
    checked: int = 0  # files or rules a scanner read, so a clean scan differs from no scan
    passed: bool | None = None  # verdict of a suite with its own rules, else all cases must pass
    broken: str = ""  # set when results cannot be trusted; the run ends as error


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
    ui_url: str | None = None  # local address of the official UI, when it runs as a service

    @abstractmethod
    def health(self) -> Health: ...

    @abstractmethod
    def command(self, run: Run, target: Target, workdir: Path) -> Command: ...

    @abstractmethod
    def collect(self, run: Run, workdir: Path) -> Outcome: ...

    def files(self, workdir: Path) -> list[Path]:
        """Raw output worth keeping, also after a crash. Missing files are fine."""
        return []

    def category_of(self, params: dict) -> str:
        return self.category

    def progress(self, log_tail: str) -> str:
        lines = [ln.strip() for ln in log_tail.replace("\r", "\n").splitlines() if ln.strip()]
        return lines[-1][:300] if lines else ""
